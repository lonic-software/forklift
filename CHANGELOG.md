# Changelog

Notable changes to Forklift, for people who use it. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Before 1.0, any release can change commands,
on-disk formats and the wire protocol, with no migration.

Entries are written by hand in the pull request that makes the change, under **Unreleased**. What
earns one is listed in the [contributor guide](docs/guide/contributing.md#8-keeping-docs-in-sync).
`bin/release` turns that section into the new version and refuses a release if it is empty.

## [Unreleased]

### Added

- **`forklift-server` bounds the memory one batch fetch takes.** It built the whole answer in
  memory however large the requested objects were. It now stops at 32 MiB of object data plus the
  one object that crossed the line, as the serverless head does, and the client asks again for the
  rest. Each of those requests counts against `heavy_requests_per_minute` where that is set.
- **The remote token can come from `FORKLIFT_REMOTE_TOKEN`.** A CI job or a script can now
  authenticate without putting the token on a command line or in a file. The variable outranks
  `remote.token` in either configuration file, a `--token` outranks it, and nothing ever writes it
  down. `remote move` dials only the new server with it, never the previous origin. Set but empty,
  or holding a control character such as a trailing newline, it is refused rather than ignored.

- **`forklift-server`'s admission hook is asked about reads too.** A deployment's admission policy
  can now refuse fetches as well as writes: object and signature downloads, batch fetches and the
  bundle are asked as `fetch`, and the handshake, missing-object and upload-target questions,
  holds and name resolution as `read` (holds names its pallet). Every authenticated request but
  `PUT /v1/trust` is now asked. An allow for a read is cached for `admission_cache_secs` in
  `[hooks]` (default 60, `0` turns it off, at most 86400), so a newly suspended caller can keep
  starting reads for up to that long; denials and writes are never cached. **Breaking:** the hook
  protocol version is now `2026-11-22`, and its signatures are keyed under the new version, so a
  hook endpoint built for `2026-07-05` must be updated: until it is, it refuses every request.
- **`forklift-server` can limit how many requests each caller sends a minute.**
  `--light-requests-per-minute` and `--heavy-requests-per-minute` (or `light_requests_per_minute` and
  `heavy_requests_per_minute` in the config file) give each caller a budget per minute: an operator
  token or hook identity is one caller, the static token is one, and an open server is one. Costly
  requests (ref updates, pallet deletions, trust installs, batch fetches) and cheap ones have
  separate budgets, and no caller's requests spend another's budget. A caller over its budget is
  refused with a `429` and `Retry-After` before anything is read or changed, and the client waits it
  out. Every admitted request counts, a `503` included. The limits bound how fast
  each caller sends, not how many of its requests run at once. Both are unlimited unless set; a
  limit is at least 4 a minute, and a cheap limit far below what a lift sends fails the lift.
- **`forklift-server` caps how many costly requests run at once.** Ref updates, pallet deletions,
  trust installs and batch fetches, which can walk a whole history or build a bundle, now share a
  cap per serving process, set with `--max-heavy-requests` or `max_heavy_requests` (default: the
  host's available parallelism; zero is refused). A request that finds the cap full waits up to 5
  seconds and is then refused with a `503` and `Retry-After`, before it changes anything, and the
  client sends it again after the wait. Background bundle rebuilds now run one at a time per serving
  process, across every warehouse it serves, apart from that cap, so a rebuild never refuses a
  request. A burst of pushes no longer fills the server's blocking
  threads with history walks or bundle builds.
- **`park` can park part of the work in progress.** `park <paths>…` parks and resets only the
  changes at or under the paths; every other file keeps its working content and its staging. An
  interrupted partial park is finished over its paths only. A path that names nothing refuses, so
  a misspelled path is never skipped silently. At `park`, a subcommand must be
  spelled out (`park a` parks `a`, never `park apply`), and a path spelled like one is `./list`.
- **Parks can be named, shown, applied, popped and dropped by name.** `park --name <name>` parks
  under a name of your choice; `park show`, `park apply`, `park pop` and `park drop` each take a
  park's name, and without one the newest park. `apply` re-applies a park and keeps it, `pop`
  re-applies it and takes it off the list, `drop` discards it without touching the working files,
  and `show` lists the files a park changes (`--json` carries the parcel, base, time and each
  file's change). Two bays popping one park no longer both apply it: the second applies nothing
  and says the park was taken.

- **`heal` rebuilds a lost or damaged metadata pallet ref.** A ref under `.forklift/meta/` (such
  as `@tags`'s) that is gone or no longer holds a parcel hash is rebuilt from its copy, or from the
  parcel its remaining bytes still name, once the head verifies as that pallet's history against
  the office. A copy that disagrees with those bytes is taken only when it descends from what
  they name; otherwise `heal` refuses with both heads (`ref_damaged`, exit 53). A ref whose bytes
  name in full a head the store has decided it does not hold, whether they read as that head or are
  damaged after it, is rebuilt at its copy's head when the
  store holds that one (the office's ref excepted), with a note naming the head it named, made before the rebuild
  is written, so it is reported whatever the write's outcome. A rebuild, of a pallet's ref or a
  metadata ref, that the pass before the taint recovery wrote but could not read back is read back
  once more right away, and is reported as rebuilt when that read finds it. Before, a pallet's ref
  was never reported, and a metadata ref was reported only in a note saying it might have been
  written. The second read comes straight after the first, so it usually meets the same fault. A failed write still unread has the
  folder sync it left unrecorded run again, and a pallet's ref still unread is named in a note
  with the head heal set out to write. A metadata ref's rebuild that pass left
  for the one after it is noted with the reason, and a refusal says each note once. A copy lost or out of step beside
  a ref that reads is set back to the ref only when the store holds the ref's head; otherwise both
  are left, with a note. A copy write that reports a failure (such as a folder sync after its rename failing)
  is now followed by a read of the copy, and a note says it holds the ref's head, or may, where
  the copy cannot be read, with what the write reported; before, the pass before the taint
  recovery said nothing of it and the pass after read the copy as in step. Where no taint records
  the folder it left unsynced, `heal` syncs that folder again, also for a copy it cannot read
  back, and says what that sync reported; when it does not hold either, `heal` says in place of
  the note that the copy may not be durable, and goes no further. Every `heal` now first syncs
  every folder of the pallet refs and the folders of the metadata refs and their copies, so running
  `heal` again syncs a rebuild or copy write left that way again, as the note now says; before, the
  note said a later `heal` would not sync it again. A folder that cannot be synced stops `heal`
  before it changes anything, naming the folder. The office's ref is rebuilt first, at a
  head that verifies against the anchor of the trust file or of its copy, and a trust file lost
  beside it is then restored from its copy. The redactions' own ref (`@redactions`) is rebuilt
  next, ahead of every other metadata ref, which is checked against it; beside a damaged office
  the head it is to be rebuilt at is verified first, and the office is checked against that head.
  While either ref is damaged and was not rebuilt, every damaged metadata ref is refused, naming
  that ref's step. A metadata ref that cannot be settled before the taint recovery is judged again after
  it; a refusal that stops the run before then, such as one for a durability taint that still
  stands, names each ref left that way with the heads found for it, and each damaged metadata
  ref a pass that stopped never judged. A ref left that way that cannot be read keeps the
  recovery from checking what it reaches, so the taint can stand on it for good: that refusal
  says the ref is judged again only once the taint is resolved, and names a backup or a fresh
  clone as the way out for when it is not. A damaged user pallet ref whose unread head keeps the
  taint standing now gets that way out too, where the refusal said `heal` rebuilds it once the
  taint is resolved, and it names `heal --ref <pallet>=<parcel>` first: given a parcel the store
  still has that passes `--ref`'s usual checks, that sets the ref under the standing taint and
  goes on to the taint's recovery. Inside `heal`, the note on a ref that could not be read no
  longer tells you to run `heal`; any other step the read names, such as restoring the ref from a
  backup, is kept.
  `heal --remove-ref <pallet>`, refused because something still names a head for
  the ref, names `heal --ref` only where no durability taint stands. While one does, the removal
  cannot complete, so it is refused naming `heal` first, to resolve the taint, whether or not
  something names a head.
  Where damaged tombstones would refuse a pallet ref's rebuild,
  `heal` now writes no user pallet ref and stops the run, with their repair as the step; the refusal
  names each ref it would have rebuilt and the head, each other it refused, and each damaged pallet
  ref the run stopped before judging. Before, it stopped at the first such ref and left the rest
  unnamed.

- **`heal` names its way out for every damaged metadata ref it does not rebuild, and never
  removes one.** Where `heal` has no head it can rebuild the ref at (nothing names one, or what does
  is several parcels, one possibly lost, a copy and bytes that diverge, or a head whose history does
  not verify), the step is to restore the ref and its copy from a backup. Where its damaged bytes
  name in full a parcel the store has decided is gone and `heal` does not rebuild it at its copy
  (it has none, the copy names no head or that parcel too, or it is the office's ref, which is never
  taken back to an older head this way), `heal` names that parcel, and the step is to restore it from a backup
  or a fresh clone, or the ref and its copy from a backup. `heal --remove-ref
  @<name>` is refused before anything changes. Where the refusal is no verdict on the ref, the step
  is the one `heal` names: for a ref that waits on the office's or `@redactions`' refusal, or on an
  unborn office, that step; where `heal` could not read what it needs (a file it may not read, pack
  damage it rebuilds, a pack it cannot list in full), that read's own step, else settling it; where
  it could not write the rebuild it chose or read it back, the write's own step, else settling why;
  where what it needs is in a format this Forklift does not know (an object, a record or a signature
  a newer version wrote), upgrading; and where the trust state refuses, `heal` again when it restores
  the trust file from its copy, else a way out of that refusal (a lost anchor's, or one the trust
  file's own refusal names) or settling why the office does not verify. A parcel of its history
  that carries no signature after trust, there or on the office pallet, refuses as
  `signature_missing` (exit 71), naming a backup or a fresh clone. A command that reads a damaged
  metadata ref names `forklift heal`; where `heal` would not judge the ref (its copy cannot be
  read, or something that is not a file stands at the ref's or the copy's path), the step that lets
  it; and where neither its copy nor its own bytes name a head (the copy holds no parcel hash and
  the bytes hold neither a hash nor a prefix of one), restoring the ref and its copy from a backup:
  `heal` has nothing to rebuild it from, so that is its way out too, once nothing else it waits on
  stands.

### Changed

- **One metadata entry takes at most 512 KiB.** A haul's description, comment or review, a manifest
  note and every other entry on a metadata pallet had no limit of their own, and reading one could
  take hundreds of times its size in memory, so a hostile remote or client could exhaust it with a
  single entry. A longer entry is now refused when it is written, and one that arrives from
  elsewhere is reported as malformed without being parsed. An entry's values also nest at most 32
  deep, and Forklift reads entries with its own reader, which accepts only what Forklift writes and
  takes at most 64 times an entry's size, instead of a general TOML parser. `forklift git import`
  leaves out a git tag too long for one entry, and says so.
- **Reading an office record takes little memory.** A user or key record from a hostile remote could
  take hundreds of times its size in memory to read. Forklift now reads these records with its own
  reader too, which takes a small multiple of a record's size. Which records it accepts has not changed;
  the wording of some refusals has.
- **A very large directory takes much less memory to receive and to read.** Checking a tree that
  arrives from a remote or a bundle used to take eight to nine times the tree's size, over 512 MiB for
  the largest directory Forklift stores. It now takes about the tree's own size, and reading a tree
  takes under three times its size beside its bytes. Which trees are accepted has not changed.
- **A file Forklift writes with the remote token in it is readable by its owner alone (Unix).** A
  configuration write that leaves `remote.token` in the file clears its group and other permission
  bits, and a new file holding one is created `0600`, whatever the umask. A file that already holds
  a token keeps its mode until Forklift next writes it. The same goes for an unfinished clone's record
  holding a `--token` and the damaged copy `heal --config` sets aside. Before, a token set with
  `config set` or `clone --token` usually landed in a world-readable file. Windows sets no
  permission; the file takes its folder's access.
- **The serverless server is AWS format 5.** Every warehouse it serves must now be served only by
  builds that read the trust seal, so that a trust anchor's install can hold ref updates off, and
  that keep a witness beside each withheld item, so that a lost one is noticed. A deployment of this
  version refuses each format 3 or 4 warehouse with a `409` until its operator runs
  `forklift-aws-upgrade`: it marks the warehouse, waits, writes the witness of each withheld item the
  warehouse holds, and records format 5. Nothing else stored changes. A deployment of an earlier
  version refuses a format 5 warehouse, back to the first version that records a format.
- **`heal` names what a lost record was, and handles a lost ref by what it is.** When a file a
  failed write left recorded is gone and heal has nothing that restores it, the refusal names its
  kind and says only that, as in `"held-heads" (the held-heads record) is gone, and heal has no
  recovery for it`, where before it called the file a shape heal does not recognize. A lost pallet
  ref whose name looks like an object path (such as `pallets/ab/cd`) is now cleared as a ref once
  its removal is made durable, where before it was taken for a missing object. A lost meta pallet
  ref or meta-copy file whose name looks like an object, a shard (`data`), a pack, an index or a
  signature file is now kept, so heal refuses where it used to clear it. A meta pallet's lost
  ref (`.forklift/meta/<name>`, for one of the meta pallets) is now settled too, once its absence
  is made durable. With its copy gone too (a failed first write and a power loss leave this),
  heal clears it, and the copy's record if the taint holds one, with a note saying both are
  gone: the pallet reads as never written, as it already did, so a write that just failed can
  be run again, and any history it had is not reachable from there. Heal cannot tell which
  write it was. For the office pallet beside the trust file's anchor, the note names the unborn
  office's way back instead, and trust state heal does not accept keeps the ref. The redactions
  pallet's lost ref and copy are still kept. Beside a copy that still holds a head, heal
  rebuilds the ref from that copy, in its pass before the recovery or, where that pass leaves
  it, in its pass after, or says why it cannot. Before, every such ref kept heal refusing with
  no recovery for it, and every command that records anything refused with it. Beside any other
  copy (one that holds no head, is not a file or cannot be read) it is kept, and the refusal
  says which. A lost keepsake under
  `.forklift/removed-refs`, whatever its name, is cleared with a note once its absence is made
  durable, as long as the ref it was taken from still stands: the `heal --remove-ref` that was
  writing it stopped before it removed the ref. Before, a plainly named one kept heal refusing,
  and every command that records anything refused with it. A name that matches an object the
  store holds is still settled before this, as before. A lost incomplete-load marker
  (`.forklift/inventory/incomplete-load`, or a bay's) is cleared with a note once its absence is
  made durable: a missing marker records no unfinished load, as it does with no taint, so run a
  load that failed before the heal again yourself. Before, it kept heal refusing, and every
  command that records anything refused with it. A lost position of a checkout other than the one
  heal runs in (`.forklift/position`, or a bay's), or a lost position copy, is cleared the same
  way, with a note. For a position, the note names the ways out: `forklift heal` run in that
  checkout, or, for a bay, `forklift bay remove`, with the directory the bay records, if any.
  Where no command line can spell the bay's name, it names instead the deletions to make by hand.
  For a copy, it says the next position write writes it again. The position stays lost, and its
  readers still refuse it. Before, it kept heal refusing, so a bay whose first position write was
  lost could not even be removed. The steps by hand that `forklift bay remove` (for a bay whose
  directory record does not read) and `forklift bay` (for a bay folder no command line can name)
  give now delete the bay's `.forklift` entry only while it still redirects to that bay, and
  before the bay's state folder. `forklift bay` used to say only to remove the state folder,
  which left a working directory redirecting to a bay that no longer exists. A lost checkout scope
  (`.forklift/scope`, or a bay's) or a lost scope copy is cleared the same way, with a note. Heal
  still mends the scope of the checkout it runs in from its copy first, as before. For a scope,
  the note names the ways out as it does for a position. For a copy, it says what the scope file
  beside it is, judged as heal judges it. Beside one that can be used, the way out is
  `forklift heal` run in that checkout; for the checkout heal runs in, the note says instead that
  the next write of that scope writes the copy again. Beside one a newer Forklift wrote, the way
  out is that Forklift. Beside any other, the note names the ways out a lost scope has, which for
  the checkout heal runs in is `forklift heal --scope`. In a warehouse that is not sparse, a lost scope or copy of its own
  working tree is said to be the state that working tree keeps, since it records no scope, unless
  a scope file stands there, which the note says to delete. A bay's scope, and a sparse
  warehouse's own, stays lost, and its readers still refuse it. Before, any of these kept heal
  refusing, so a bay whose first scope write was lost could not even be removed. A lost
  consolidation state or skeleton (`.forklift/consolidation`, `.forklift/consolidation-skeleton`,
  or a bay's), or a lost copy of either, is cleared the same way, with a note. A lost state reads
  as no consolidation in progress, as it would without the loss, and where no interrupted
  operation's marker stands there, the note says to run again a command that failed there before
  the heal; where a skeleton still stands beside the lost state, the note says so. A lost
  skeleton's note says what the state beside it reads, and, for a newer Forklift's state, that
  the way out is that Forklift. For a checkout other than the one heal runs in, the note names
  `forklift heal` run there when an interrupted operation's marker stands there; beside a lost
  skeleton, it names the step the refusal over that state names there: `forklift heal` where a
  copy can be written back, else `forklift abort` or `forklift abort --keep-files`. Before, any
  of these kept heal refusing, and an interrupted consolidation's own recovery, which waits for
  heal's taint recovery, could never run. A lost pick state (`.forklift/cherry-pick`, or a
  bay's), or its copy, is now cleared the same way: a lost state reads as no pick in progress,
  and its note names the same ways out as a lost consolidation state's, except that where no
  marker stands it names the one command whose failed write of one can be left there, a
  `forklift undo` putting a pick back. Before, it kept heal refusing, and an interrupted pick's own recovery could never run.
  A lost undo journal (`.forklift/journal.json`, or a bay's) is now cleared the same way. It reads
  as an empty journal, as a missing journal does with no taint, and its note says that undo finds
  nothing to undo there and that it keeps no deleted pallet's head. Before, it kept heal refusing.
  A lost bay path record (`.forklift/bays/<name>/path`) is now cleared the same way. The bay reads
  as one that records no directory, as it does with no taint. While the bay's state folder
  stands, the note names `forklift bay remove <name>`, or the deletion to make by hand where no
  command line spells the name. Before, it kept heal refusing.
  A lost fetch scope (`.forklift/config/fetch-scope`) in a full or cache warehouse, which keeps
  none, is now cleared the same way, with a note saying so. Before, it kept heal refusing. A
  sparse warehouse's lost fetch scope is still rebuilt by the same heal run, which then clears
  its taint.
  A lost fetch ledger (`.forklift/fetched-heads`) is now cleared the same way. It reads as an
  empty ledger, as a missing one does with no taint, and in a sparse warehouse its note says that
  `forklift scope fetch` then widens only what the base of the bay it runs in and the pallets'
  heads reach, so a head no pallet holds, whether fetched earlier or left by a pallet's move or
  removal, may afterwards be refused as incomplete. Before, it kept heal refusing.
  A lost git mirror roots record (`.forklift/mirror-roots`) is now cleared the same way. It reads
  as an empty record, as a missing one does with no taint, so it no longer keeps the history it
  named from gc, and a later mirror run records a root again only for a pallet it exports.
  Before, it kept heal refusing, even after the record was deleted as its own refusal advises.
- **`forklift-server` holds bearer-token digests, never the tokens.** The static token is now set
  as its SHA-256 digest with `--token-sha256` (or `token_sha256` in the config file), and the
  tokens file binds digests in an `[operators_sha256]` table, so a reader of the config, the tokens
  file or the command line learns no credential. Clients still present the token itself.
  **Breaking:** `--token` is gone, a config file setting `token` and a tokens file with an
  `[operators]` table are refused at startup, and so is a value that is not a 64-character
  lowercase hex digest; compute one with `printf '%s' "$TOKEN" | shasum -a 256`. An operator token
  bound twice, or also set as the static token, is refused at startup too. A refusal of a malformed
  tokens file, `FORKLIFT_OPERATOR_TOKENS`, or the config file's syntax, keys and value types no
  longer quotes the key, value or parser message found there, so a token or hook secret written in
  the wrong place there does not reach the log. An unrecognized config key is named by its table
  and line. The same holds for a config value that names a place: a `root` or `warehouses` from
  the config file that cannot be resolved, an `addr` that cannot be bound and a `tokens` file that
  cannot be read or is malformed are refused by their key, and a hook URL that is not an http or
  https URL with a host is refused by its key when the file is read. A hook that fails or answers
  unreadably is logged with its URL's scheme, host and port only.

- **While a durability taint stands, a refused write leaves the file as it was.** A write that
  starts while a durability taint stands is now refused before it replaces or removes anything,
  where before it was written and then reported as refused, and it leaves no temporary files
  behind. That covers a single file on its own, such as a pallet's ref, and the writes made in
  batches or in bulk: a batch of objects, a large object streamed in, the packs a bundle installs,
  a signature table, a pallet's removal, and the packs that compaction or a git import writes,
  which are refused before the first one. A taint recorded while one of these is under way still
  lets what it wrote land, and refuses it once that is durable. `heal`'s own
  writes are not refused by the taint it is resolving, so `heal --ref <pallet>=<parcel>` now sets
  the ref and goes on to resolve the taint, where before it was refused until a plain `heal` had
  run.

- **`heal` no longer rebuilds a pallet's ref in place of the parcel its own damaged bytes name.**
  A damaged ref whose bytes name in full a parcel the store has decided is gone, with no
  durability taint the pass read covering it, is first looked up one character off: a parcel the
  store holds at one changed character of that hash, or with one inserted character taken out, is
  what the damage most likely made it from, and is taken as what the bytes name, as any salvage
  match is. This lookup applies to metadata refs too. Where none matches, a pallet's ref is
  refused with `ref_damaged` (exit 53), naming the parcel and its restore from a backup or a
  remote, with every head found listed for `--ref`. Before, those bytes counted as naming nothing, so `heal` rebuilt the ref at
  whatever head a checkout, journal or interrupted operation named, with exit 0 and no word of
  the parcel, or refused saying nothing names its head. `--remove-ref` still removes such a ref
  where nothing stands on its pallet, keeping its bytes; `--ref` notes the parcel, served or not,
  since setting the ref replaces its bytes without keeping them (and, served, the head cannot be
  checked against it). Under a refusal whose list of heads is empty, the line now reads "No
  candidate head was found for it." in place of "Nothing names a head for it.", which
  contradicted a reason naming a parcel.
- **Each pallet's ref now has a copy.** Every change to a ref under `.forklift/pallets/` also writes
  the same bytes to `.forklift/pallets-copy/<name>`, under the same lock and in the same order as a
  metadata pallet's copy. `heal` sets a copy that differs from an intact ref to the ref's bytes,
  with a note, when the store gives the ref's head whole; a copy no ref stands beside is left as it
  is. `heal` also reads a damaged ref's copy as one more piece of evidence: a ref only its copy
  still records is rebuilt from it (`refs_rebuilt` names "the ref's copy"), the ref is not rebuilt
  below a head the copy names that the store holds, a copy that cannot be read holds the rebuild
  back, a copy naming a parcel the store no longer holds is named in the refusal when nothing else
  names a head, and `heal --remove-ref` is refused, writing nothing, while a copy it can read names
  a head the store holds, while the copy cannot be read, and when the copy changed since `heal`
  read it. A ref change is
  refused, writing nothing, when a link,
  a file where a folder of the copy's path belongs, or a folder holding anything but empty folders
  stands at the copy's path (in `pallets-copy` or `meta-copy`); the message names it and says to move
  it out, or, for a link to a folder at one of the copy's folders (the copy folder itself included),
  to put a folder in its place with what the link points to, which `heal` says too for a copy it
  cannot read behind such a link. A folder there holding only empty folders is removed. Deleting a pallet removes its copy
  before its ref, and is refused on the same shapes with nothing changed; `heal --remove-ref` leaves
  the copy in place for now. A pallet whose ref would go where a
  standing pallet's folder is (creating `t` beside `t/x`), or below a standing pallet's ref
  (creating `a/b` beside `a`), is refused before anything is written, naming what stands there; the
  first no longer says to move that folder, which holds the standing pallet's ref.
- **Each metadata pallet's ref now has a copy.** Every change to a ref under `.forklift/meta/` also
  writes the same bytes to `.forklift/meta-copy/<name>`, under the same lock, in the order that
  leaves the copy at the newer head if the write is interrupted. Beside a ref that reads, garbage
  collection keeps the head the copy names as well as the ref's own.
- **A lost metadata pallet ref is refused where it is read, not read as empty.** A ref under
  `.forklift/meta/` whose file is missing while its copy stands now refuses as `ref_damaged`
  (exit 53) in every command that reads it, listings included, where it read as a pallet never
  written: `tag list` printed no tags, `lower` took the remote's head as a first adoption, and
  garbage collection held nothing for it. The next step names `forklift heal`, which judges the ref
  (or, where the copy holds no parcel hash, restoring both from a backup, since `heal` has nothing
  to rebuild it from); a
  copy that cannot be read, or a link at its path, is refused, naming what to make readable or replace.
  A link at any pallet's ref path is never followed: it refuses as blocked, naming moving it aside,
  and `heal` leaves it with the same step. Nor is a link at a folder on the way to a ref or its
  copy, `.forklift/pallets` itself included, where a ref behind it was read, counted and written
  through it while listings left it out: reading the ref refuses as blocked, naming the link and,
  for a link to a folder, putting a folder in its place with what it points to, a link at `.forklift/pallets` stops listing the pallets the same
  way, and `heal` reads a copy behind one as a copy it cannot read. `heal --position` on a pallet
  whose ref is behind such a link, is itself a link or something else that is not a file, or cannot
  be read, names that refusal's own step rather than a `heal --ref` step that `heal` would refuse
  (only a ref file that holds no parcel hash still names `heal --ref`); and `heal`'s rebuild of a
  damaged ref, its `--remove-ref` and its mend of a copy refuse a link that appeared on the way
  after `heal` judged the ref, rather than read through it. What could not be judged no longer reads
  as no pallets: listing the pallets fails when whether `.forklift/pallets` stands cannot be told,
  rather than listing none; with a link at `.forklift/meta-copy`, every meta pallet is listed, so
  reading one refuses naming the link, and so does every command that reads all pallets' heads, as
  a link at `.forklift/pallets` already makes them refuse; `heal --position` says the pallets could
  not be listed rather than that the warehouse has none; and `heal` notes a meta ref it could not
  judge for a link on the way rather than leaving it out unsaid. `heal` keeps the record of a lost
  keepsake of a removed ref whose ref lies behind a link on the way, rather than clearing it as
  though that ref stood, and its refusal opens with that link's own step: put a folder where a
  link to a folder stands, or move any other link (to a file, to nothing, or to itself) aside, then
  run `heal` again. `heal --remove-ref`, and the check `heal --position` makes before it, refuse a
  link at `.forklift/removed-refs`, naming it, rather than keeping the ref's only bytes behind it,
  outside the warehouse, and removing the ref. A ref whose path cannot be read refuses,
  naming the step of making the ref's file and the folders on the way to it readable, where it
  read as a pallet never written. A ref lost together with its copy still reads as empty.
  `heal`'s `objects_lost` report names each pallet whose ref could not be read (`pallets_unread` in `--json`) instead of
  leaving it out, and no longer says no pallet's history reaches the objects while one is named (`--json`
  schema 60).
- **A killed process no longer leaves a lock to remove by hand.** The bay's lock, the object
  store's lock and a served warehouse's `serve.lock` are now kernel locks, released when the
  process holding them ends, however it ends. A `forklift-server` that crashed or was killed
  restarts under a supervisor with no manual step, and `gc` runs after it; a `forklift` command
  killed mid-way leaves the next one free to run. A lock another process still holds is refused at
  once, coded `warehouse_locked`, `store_locked` (new) or `serve_locked` (new), all exit 6, with a
  next step that says to wait for it or stop the server. JSON schema 59.

- **A lost or damaged trust file refuses as `trust_damaged` (exit 69).** A trust file missing under
  a born office was read by `stack` and `deliver` as a warehouse that never enrolled, and one that
  did not parse refused uncoded. Now every command that reads the trust state, stack, deliver, git
  import, enroll, regenesis and every command that judges a remote's trust, refuses either as
  `trust_damaged`, before writing anything, and names the ways out (`heal` refuses as `trust_damaged`
  where its repair needs the remote, and elsewhere reports a failed handshake and goes on with its
  other repairs). A remote whose own trust file is lost answers `trust_damaged` too, with its
  operator as the next step. `lower` alone reads a missing
  trust file as no anchor held, so it can adopt the anchor of a remote you trust. A server answers
  it as a `503`.
- **`heal` restores a lost or damaged trust file from its copy.** Before anything reads the trust
  anchor, and whether or not a taint stands, `heal` writes the trust file back from its copy when
  the trust file is missing, does not parse or no longer verifies the office pallet and the copy
  does; and it writes the copy from the trust file the other way round. Such a warehouse used to
  refuse every signing write, and `heal` itself, as `trust_damaged`. A served warehouse's trust
  change that stopped before its copy was written is finished, as is its first anchor written before
  its office pallet was lifted. Where the two differ and both would serve, `heal` refuses as
  `trust_damaged` and changes nothing: move aside the one you do not trust, then run it again. It
  reports what it wrote as `trust_restored` (`--json` schema 57).
- **Trust and signature refusals say when `heal` mends them.** A `trust_damaged` refusal now names
  `forklift heal` as its next step wherever heal can restore the trust file from its copy, a
  server's `503` included; a trust file that parses but no longer verifies the office pallet while
  its copy does is refused that way too, rather than with the office's uncoded message. On a served
  warehouse the ways out no longer name `forklift lower`, which it refuses. A lost office pallet ref
  beside a trust file refuses as `ref_damaged` (exit 53), naming `forklift lower` as its next step where
  `lift` finds the remote holds this warehouse's office, and as a way out where a remote is configured; `office enroll` no longer calls such a warehouse already enrolled. A parcel's stored
  signature that cannot be read refuses as the new `signature_damaged` (exit 70), and a parcel
  stacked after trust was established with no signature as `signature_missing` (exit 71), where
  both were uncoded (`--json` schema 58); a server answers damage to a signature in its own office
  pallet as a `503` `signature_damaged` for its operator.
- **A served warehouse's trust changes only through its server.** In a served folder,
  `office regenesis`, `office enroll` and a `lower` that would move the office pallet now refuse,
  leaving the trust file and the office pallet as they were; run them in a clone of the warehouse
  instead. Every trust change now writes a
  copy of the trust file (`.forklift/trust-copy`) last, and `forklift heal` writes the copy a change
  that stopped left missing. A server's first serve refuses a warehouse whose trust file does not
  verify its office pallet, whose copy differs from it, or whose trust file is missing beside a born
  office pallet or a standing copy, as `trust_damaged`, and one whose trust file stands beside an
  unborn office pallet with no matching copy, or not reading as an anchor (an enrollment or first `lower` that stopped part way)
  as `ref_damaged`; before, such a warehouse was served as it stood. A trust change refuses before
  it writes anything when the copy's path holds something other than a file, or a copy a newer
  Forklift wrote.
- **Every local state record carries a digest.** The records of a bay, its pallet position and
  scope, a merge, cherry-pick or park in progress, the inventory metadata, the redaction and
  origin records, the clone-in-progress record and the taint files end in a digest of their
  bytes, as the server's records do. Damage that still parsed, such as a flipped digit in a hash
  or a cut on a line boundary, was read as a different or shorter record: a cut scope file read
  as the full scope. Such a record now refuses as damaged. A full scope is no longer the empty
  file, so an empty scope file refuses too. **Breaking:** these records written before this
  change refuse as an older version's, so clone or make the warehouse again. The undo journal
  moves to version 6 as well, and an older one is refused, so undo history from before the
  upgrade is lost.
- **A server's withheld record, tombstone list and served mark carry a digest.** Damage that still
  parsed, such as a flipped digit in a hash, was read as true: a takedown was served again under
  another hash, or a deleted pallet's history was left for gc. A record that does not match its
  digest now refuses with `withheld_damaged` or `tombstones_damaged`, like any other damage.
  **Breaking:** records written before this change have no digest and refuse the same way, so run
  `forklift-server tombstone repair` and then `forklift-server withhold repair` on a warehouse
  served before it, in that order: the withheld repair reads the tombstones. When the old record
  failed its digest, each repair says that an entry it kept may still have been altered. `withhold
  repair --header-damaged` is gone: a header damaged into a newer version's no longer matches its
  digest, so it is repaired like any other damage.
- **A repaired withheld record no longer lets a lost takedown be served.** `forklift-server withhold
  repair` records each absent file it cannot account for, and each absent folder or part of history
  it cannot walk beneath, and the warehouse is not served while one is outstanding: `serve --root`
  will not start, and a `--warehouses` server answers `409`. Before, a takedown whose entry was lost
  was served again unless its operator withheld it again by hand. Put the bytes back and run the repair again, withhold it
  with `withhold add`, or, once nothing kept names it, run the repair again; `withhold list` names
  each. **Breaking:** the withheld record moves to version 4, so a record written before this change
  refuses as an older version's; run `forklift-server withhold repair` on it.
- **A served warehouse whose host records do not parse refuses with a code, and is not retried.**
  A `--warehouses` server answered an uncoded `500` for a root whose sealed-object, unavailable or
  origin record did not read, or whose fetch scope stood in a full warehouse. Each now answers
  `503` with no `Retry-After` and its own code: `sealed_damaged` (exit 59), `unavailable_damaged`
  (exit 60), `origin_damaged` (exit 61) or `fetch_scope_stray` (exit 62). The message names no
  server path, and the next step is `forklift heal` where heal rebuilds the record. A client names
  the remote's operator and does not retry. The same codes refuse locally, where a damaged origin
  names `forklift remote move <url>`, and a partial warehouse is refused as partial whatever its
  fetch scope holds.

- **Parked work is shared by every bay, named, and rebuilt by `heal` when its record is damaged.**
  Each bay kept its parked work in its own `parked` file, read as empty when it was lost, so the
  parked work was gone without a word, and gc could free its content. Parked work now lives in one
  record, `.forklift/parked`, which every bay shares and which carries a digest. A missing or
  damaged record refuses `park`, `park list`, `park pop`, gc and every other reader, naming
  `forklift heal`. `heal` rebuilds it from the entries that still read, any bay's leftover
  `parked` file, and the parked parcels the store holds, keeping a copy of the damaged one
  (`parked_rebuilt` in `--json`). Each park has a name, by default the pallet and the time
  (`park list` prints it, and `--json` carries `name` and `recovered`, set on a park the store
  scan brought back). Warehouses made before this have no record and refuse until `heal` runs.

- **`heal` repairs a lost or damaged record of applied redactions.** A damaged record of which
  redactions this warehouse applied (`.forklift/redactions-applied`) failed every read of redacted
  content, so `git export` failed, with no remedy named; a lost one listed each redaction as pending
  over content already deleted, and `heal` refused with exit 58 (`objects_lost`). Now `heal`
  rebuilds a damaged record from the hashes that still read and that a redaction names, keeping a
  copy of it (`redactions_applied_rebuilt` in `--json`), and applies again each redaction whose
  content is gone, as `redact apply` would (`redactions_reapplied`), so exports leave the file out
  again. A damaged record's error now names `forklift heal`.

- **`heal` repairs a lost or damaged record of content the remote withholds.** When the record of
  what a fetch left out because the remote's host withholds it (`.forklift/unavailable`) was lost,
  `heal` refused with exit 58 (`objects_lost`) and `git export` failed on the missing content; a
  damaged one also stopped every read of it, with no remedy named. Now `heal` rebuilds a damaged
  record from the entries that still read, keeping a copy of it (`unavailable_rebuilt` in `--json`),
  and records again each absent file the remote's host still withholds (`recorded_unavailable`),
  so checkouts and exports leave it out as after the fetch. A damaged record's error now names
  `forklift heal`.

- **`heal` repairs a cache whose sealed record was lost, and a lost origin record names a move that
  works.** A cache that lost entries of its record of content held by hash read that content as
  lost, and `heal` refused with exit 58 (`objects_lost`), though the origin still held it. Now `heal`
  asks the origin which history it holds and records again each lost absent object that history
  reaches, listed in `--json` as `resealed`; a read then fetches it as before. An origin that does
  not answer leaves them lost and names `forklift heal`. With a remote configured, a missing or
  damaged origin record of a partial warehouse is refused with exit 11 (`non_origin_remote`), `heal`
  included, where a damaged one failed with no code, and its next step names `forklift remote move`
  with that remote instead of a `<url>` placeholder. Bare `remote` reports it as a block.

- **A read the warehouse cannot serve names a remedy that works.** `store peek <hash>` of a hash
  the store does not hold now says only that, with no next step, where it was refused with exit 57
  (`object_unreadable`) naming `heal`, which then found nothing to heal. An absence that still leaves
  something undecided, such as a pack with no index, keeps exit 57. In a sparse clone, `show` and
  `redact record` of a path outside the fetch scope are refused with exit 7 (`out_of_scope`),
  naming `forklift scope fetch <directory>` for a directory at the base, or a fresh clone when the
  path is a file at the root.

- **A corrupt loose object is refused with a code, and `heal` names it as lost.** A loose object
  file whose bytes did not decompress, or decompressed to other content, failed reads with an
  uncoded message, and `heal` exited 0 over it, since its closing check never read a file's bytes.
  Now such a read is refused with exit 57 (`object_unreadable`), and `heal` reads every loose file:
  one that history still reaches is counted as `corrupt` in its `objects_lost` refusal (exit 58),
  with the pallets that reach it. The file is left in place; one it finds in no history, or one at an
  address the warehouse holds by hash alone, redacted or withheld, is noted, not counted lost. A
  loose file `heal` cannot read at all is not judged: it says its check may be short. The `--json`
  schema is now 47.

- **A damaged pack record is refused with a code, and `heal` names it as lost.** An object whose
  record in a pack did not decompress or rebuilt to other content, or a delta standing on such an
  object, failed reads with an uncoded message; `heal` exited 0 over a damaged file record, and
  stopped with an error, naming nothing, over a damaged directory record. Now such a read is refused
  with exit 57 (`object_unreadable`), and `heal` decodes every pack record: one that history still
  reaches and that no other copy stands in for is counted as `corrupt` in its `objects_lost`
  refusal (exit 58). The pack is left as it is; a damaged record it finds in no history, or one the
  warehouse holds by hash alone, is noted, not counted lost. This makes `heal` read the whole pack
  store.

- **A damaged pack file is refused with a code, `heal` rebuilds a lost or damaged index, and `heal`
  says when objects are lost.** A read that met a lost, cut-short or corrupt pack index, a missing
  pack data file or a damaged index entry failed with an uncoded message, or reported the object as
  simply missing. Now it is refused with exit 57 (`object_unreadable`), naming `forklift heal`.
  `heal` rebuilds a lost or damaged index from its pack's data file, keeping a replaced index beside
  it, and the refused command then works. When objects that history still reaches cannot be read
  after every repair, `heal` refuses with exit 58 (`objects_lost`), counting them, listing up to 20
  hashes and naming the pallets that reach them, instead of reporting success. Remotes answer
  `object_unreadable` as a 503 naming their operator's `forklift heal`, which clients do not retry.
  The `--json` schema is now 46.

- **A served warehouse's lost or damaged record of withheld content is refused, and its operator can
  repair it.** The record of legal takedowns on a server, `.forklift/withheld`, says which content it
  must never serve. A record that did not read made every handshake fail with an uncoded HTTP 500
  naming the server's path. A deleted record was read as nothing withheld, so clones failed on
  content the server had already deleted, and content it still stored was served again. Now a served
  warehouse's first serve writes an empty record, so a record lost later is damage. Every request
  that reads it is refused with exit 56 (`withheld_damaged`), naming
  `forklift-server withhold repair --root <warehouse>`. The server answers 503 with that code and no
  `Retry-After`, so clients stop and name the remote's operator instead of retrying. The repair runs
  while the warehouse is not served:
  - It keeps a copy of the damaged record beside it and keeps every entry that still reads.
  - It keeps a hash whose entry lost its statement withheld under a placeholder statement, to
    restate with `withhold add`. A line cut short or not valid UTF-8 counts as having lost it.
  - It lists files the history names that are absent and that no record holds: what a lost entry
    withheld once its copy was deleted, for the operator to withhold again.
  - A record that matches its digest but whose header names a newer version is left for that
    Forklift.

  A lost entry whose content is still stored cannot be found, and the report says so. Warehouses
  served before this change have no record, so they have to be repaired before they are served.

- **A served warehouse's lost or damaged tombstone list is refused, and its operator can repair it.**
  The list of pallets deleted on a server, `.forklift/tombstones`, keeps their heads from gc. A list
  that did not read made every handshake fail with an uncoded HTTP 500. A deleted list was read as
  empty, so gc or a full compaction could free history that clones had pruned against. Now a served
  warehouse whose list or `served` mark is lost or damaged refuses whatever frees history: gc, a full
  compaction, scope prune. These refuse with exit 55 (`tombstones_damaged`), naming
  `forklift-server tombstone repair --root <warehouse>`. The server answers 503 with that code and no
  `Retry-After`, so clients stop and name the remote's operator instead of retrying. `heal`, which
  must not rebuild a ref over a list that may record its deletion, refuses the same way. The repair
  runs while the warehouse is not served:
  - It moves the damaged files aside and keeps every entry that still reads.
  - It gives a lost deletion its name back when the bays' undo journals settle it.
  - It keeps every other piece of history no pallet, office pin or tombstone holds, with no name,
    through gc and compaction. `tombstone list` shows these as `(kept, no name)`, and
    `tombstone drop --head <hash>` releases one.

  The list format is now version 2, which can hold a kept head. Warehouses served before this change
  have to be repaired, or made again, before they are served.

- **A lost or damaged fetch scope is rebuilt by `forklift heal`.** In a sparse warehouse, a
  `.forklift/config/fetch-scope` that was deleted, emptied, zeroed or no longer valid UTF-8 made
  every command refuse with "clone the remote again", while `heal` reported nothing to heal. The
  refusal now names `forklift heal`, which rebuilds the fetch scope from the scopes of the warehouse's
  checkouts once the history there is all present. When it cannot (an object is lost under them, no
  checkout's scope can be read, or a readable fetch scope does not hold a checkout's scope), `heal`
  changes nothing and refuses with exit 54 (`fetch_scope_damaged`), naming a next step:
  `heal --fetch-scope <path>`, once per path, sets the fetch scope to the paths given, fetching from the origin
  whatever the history at them lacks.

- **A lost or damaged pallet ref is rebuilt by `forklift heal`.** A ref file that was deleted,
  truncated, zeroed or had a byte changed, or a `pallets` folder that was removed, used to leave the
  warehouse unable to stack: `stack` refused as behind and named a `shift` that refused too, or
  failed with "fix it by hand", while `heal` reported nothing to heal. Every command that meets such
  a ref now refuses with exit 53 (`ref_damaged`) and names `forklift heal`, which rebuilds it at the
  one head the warehouse's own evidence agrees on: the bases checkouts stand on, their journals, an
  interrupted operation, and what the damaged file's bytes still name. When the evidence diverges,
  names nothing, or records the pallet as deleted, `heal` changes nothing, exits 53 and lists every
  head it found; `heal --ref <pallet>=<parcel>` then sets the ref, and `heal --remove-ref <pallet>`
  drops an unreadable ref that nothing names a head for, keeping its bytes under
  `.forklift/removed-refs` (as `<pallet>`, and a later removal of the same pallet as
  `<pallet>+1`, `<pallet>+2`, …, with `/` written `%2F`). A lost ref that no checkout stands on is not found.

- **Losing the warehouse marker no longer loses the warehouse.** `.forklift/warehouse` now ends
  in a digest of its own bytes and is kept twice, beside `.forklift/warehouse-copy`, each written
  in turn. A marker that is deleted, truncated or damaged is read from its copy and rewritten at
  the next command, where it used to make the folder "not a warehouse" (exit 3) with a way out
  that set the store aside, or, when a changed byte still parsed, was read silently. Only when
  both are missing is the folder not a warehouse. A file that cannot be read is also read through
  its copy, but left as it is. With no whole copy, a damaged marker is refused as damaged and one
  that cannot be read is refused with its read error. A warehouse made by an earlier unreleased
  build, whose marker carries no digest, is refused and must be made again.

- **A query predicate that could be read two ways is refused, never widened.** `forklift query
  --where`, and the MCP server's `query` tool, used to read a JSON object that named a key twice
  by its last spelling, so `{"all": [<filter>], "all": []}` matched every parcel. An empty
  `matches` pattern or `--touches` path also matched everything, and a `--signer` or `parcel`
  prefix that was empty matched every hash, while one in capitals matched none. All of these are
  now refused with exit 18 (`query_predicate_invalid`). The MCP server answers any message naming
  a key twice with `invalid_request`. A `--signer` typed in capitals is lower-cased first, and
  flags given beside `--where` no longer count against its depth limit.

- **Every object has one spelling.** An object is named by the hash of its bytes, but its header
  could carry padding or trailing bytes, a number could be written with redundant bytes, and a tree
  could list its entries in another order, so one file, tree or parcel could be stored under more
  than one hash, out of reach of a signature or a redaction that names the other. Forklift now
  refuses, when reading and when storing, any object that is not exactly the bytes its format
  writes; a refused object reads as malformed. Objects written by Forklift are unaffected.

- **A refused clone bundle installs nothing, and each pack record has one spelling.** A bundle
  whose signature section was refused used to leave its packs installed. The client now reads and
  checks the whole bundle, signatures included, before it installs any pack from it. It also
  refuses a pack record that does not hold exactly one zstd frame, and a pack index whose fanout
  width differs from the one Forklift writes. Bundles built by Forklift are unaffected.

- **Every signed meta record has one spelling.** A meta-pallet cell (`@kv`, `@manifest`, `@tags`,
  `@haul`, `@redactions`) and an office user or key record used to be accepted in any TOML spelling
  of its data: with comments, blank lines, other quoting, escapes or number bases, keys in another
  order, and, for office records, fields Forklift does not write. One signed record could
  therefore be stored as several byte strings. Forklift now writes these records in one documented
  spelling and refuses any other, when reading and when a parcel would add one. Hex in a key or
  signature is accepted in lower case only. A cell value can no longer hold a float or a date-time.
  Earlier builds wrote most cells differently (keys in insertion order, other quoting), so a meta
  pallet written before this change is refused when it is fetched or verified, and has to be
  written again.

- **A chunk-list redaction no longer stops a lift or a clone over withheld content.** Where the
  `@redactions` pallet holds a redaction of a chunked file, forklift-server used to refuse a lift
  (`500`), and a full `clone` or `lower` to fail, as soon as a head named a chunked file the host
  withholds and no longer holds, since the file's chunk list could no longer be read. The host now
  records that chunk list's digest while it still holds the file, or before it deletes it, and
  reports it to clients in the warehouse's `withheld` list; both judge the file by it. A full
  warehouse with no remote that cannot compare a withheld file this way leaves the redaction
  undecided rather than calling it applied. The AWS head records and reports the digest as well,
  on its `withheld#<hash>` item. The `withheld` and `unavailable` records are now format 2: a
  record written by an earlier build is refused until it is removed.

- **A lift gives the host the chunk list of a withheld file it never held, on either head.** When
  the host withholds a chunked file before it ever held a copy, a lift from a warehouse that holds
  the file now sends the host the file's recipe (the list of its chunks, never the content) so it
  can record the chunk-list digest, and the host keeps nothing of it. The handshake advertises this
  with `withheld_intake`, which names the way the head takes it. A recipe that could not be sent
  leaves the lift's result as it was and writes a `withheld_intake_failed` warning.

- **forklift-server refuses a lift naming a withheld file it cannot judge.** When the host
  withholds a chunked file whose chunk list it never learnt, a lift whose new history gives that
  file a chunked entry while the pallet's head names it as a chunked file nowhere (a new pallet has
  no head, so any of its history counts) is now refused with `content_withheld`, naming the file,
  instead of landing a head the server could never judge against a chunk-list redaction. The way
  out is to lift from a warehouse that holds the file, which sends the server its recipe first. A
  lift onto a pallet whose head already names the file as a chunked file, moving it included,
  still lands. The AWS head refuses it the same way.

- **Commands wait for a remote that is unavailable for a moment.** A remote that answers `503`
  with `Retry-After`, as a server does while it deletes or settles redacted content, or while the
  AWS head deletes a redacted file's chunks, is asked again after the wait, for up to 2 minutes,
  instead of failing `clone`, `lower`, `lift` and every other command that talks to it at once.
  A `lift` also waits out a rate limit on its uploads and on moving the remote's pallet. A `503`
  without `Retry-After` still fails at once.

- **The AWS head keeps each warehouse's objects apart.** Objects, signatures and staged uploads are
  stored under the warehouse's own keys in the bucket, so one warehouse can no longer learn whether
  another holds an object. This is AWS format 2: a warehouse made by an earlier build is refused
  with a message saying to make it again under a new id, and `forklift-aws-upgrade` refuses it the
  same way.
- **`git export` says what it leaves behind.** With a remote configured, it asks the remote for its
  pallets and warns about each one it has no branch for as it stands there, naming the `lower` that
  brings it here, and about tags the remote has and this warehouse does not; leaving from a fresh
  clone no longer silently drops every other pallet. Its last line now names each Forklift-only
  record it drops, `@haul` and `@kv` included, and a warning counts parked work. In `--json`:
  `not_exported`, `parked`, `remote_left_behind` and `remote_unchecked`. A new guide page,
  `leaving.md`, walks through moving a project back to git.
- **Tags, the manifest, keyed values and hauls work without enrolling.** In a warehouse that
  never ran `office enroll`, `tag create`, `manifest note/approve/provenance/set/unset` and every
  `haul` command now record unsigned entries naming your configured operator, instead of
  refusing. There are no roles until you enroll, so anyone may tag or record a merge. Readers
  mark these entries `(unsigned)`, and in `--json` the `signer` field is absent (hauls carry
  `"unsigned": true`). Once a warehouse has an office, every entry is signed as before.
- **`deliver` works without enrolling.** In a warehouse that never enrolled, the delivered parcel
  and its delivery entry are recorded unsigned under your configured operator, instead of the
  delivery being refused. Once a warehouse has an office, both are signed as before; one whose
  trust anchor was lost refuses, saying so.
- **`git export` writes unsigned tags.** A tag recorded without a key becomes an annotated git tag
  with its declared operator as tagger, ending in a `Forklift-Tag-Unsigned: export/1` line instead
  of a signer key, so a warehouse with no office exports its tags. An office that cannot be read
  now leaves out only the signed tags, each named in a warning.
- **`office enroll` keeps metadata recorded before it.** Unsigned tags, manifest entries, keyed
  values and hauls are folded into the trust boundary and stay valid; everything written after
  enrolling is signed. A server's first enroll does the same. A `lower` that adopts a remote's
  anchor names any local metadata the anchor does not vouch for in a `meta_unvouched` warning.
- **`lift` re-signs your metadata from before trust.** Entries you recorded unsigned before the
  remote enrolled are replayed under your key as the lift sends them, and listed as re-signed;
  another operator's are refused by path, and `lower --keep @<pallet>:<path>=theirs --confirm`
  drops them, even from a pallet the remote does not hold yet. Without a key, the refusal says
  how to get one admitted.
- **The command surface was redesigned, with no aliases for the old names.** Families get subcommands:
  `pallet create/list/delete/restore`, `store status/compact/peek/evict`,
  `git import/export/mirror`, `scope fetch/narrow/prune/status`, `self alias/schema/update`,
  `config list/get/set/unset`, `manifest set/get/unset/keys/log`. `franchise` is now `clone`,
  `cherry-pick` is `pick`, `haul merge` is `haul consolidate`, and `office keygen` moved to
  `profile keygen`. Recorded text is always `-m`. Unique prefixes of command names work. See
  `docs/generated/commands.md`.
- Destructive operations preview by default and act with `--confirm`; without it they exit 39.
- **`lower` keeps your local changes.** It no longer needs a clean warehouse: staged and unstaged
  changes the remote's new parcels leave alone come through the lower as they were. A lower that
  would write, remove or replace a path holding a local change, or a folder above or below one,
  refuses, names those paths and changes nothing. During a consolidation or pick in progress, a
  lower is refused unless the bay is already up to date.
- **`lower` merges a diverged remote.** When your pallet and the remote's both hold new parcels,
  `lower` merges the remote's head in and stacks the merge, and `lift` publishes it: two commands
  where there used to be five and a leftover pallet. A merge that conflicts stops with
  `merge_conflicts` (exit 47) and the consolidation in progress; `stack` completes it and `abort`
  abandons it. Changes to tracked files refuse the merge with `conflict` (exit 4), as they
  now refuse `consolidate`, `pick`, `haul consolidate`, `shift`, an `undo` of a shift and
  `pallet create` at a revision. `lower --repair` merges its repair the same way instead of
  stacking it on a pallet of its own.
- `restore --staged` is gone; use `unload`.
- MCP tools are generated from the command tree.
- `--json` documents are now at schema 21.
- **Ignore files speak gitignore.** Every line of `.forkliftignore` is a gitignore line, and every
  `.gitignore` in the tree is honoured where it stands; `.forkliftignore` is read last and wins over
  them. A regex is written as a `re:` or `!re:` line, matched against the whole path. Matching is
  case-sensitive on every system. A `.git` folder or file is ignored at any depth by a rule no file
  can remove, so `git import` no longer writes one into `.forkliftignore`. `stocktake` reports an
  untracked folder only when `load .` would stage something in it. A `.forkliftignore` line that
  reads as an old regex, starting with `^` or ending with `$`, is refused rather than misread.
- **A sparse checkout ignores what a full one ignores.** Besides the root `.forkliftignore`, every
  `clone --only` scope and scoped bay now holds the root `.gitignore` and the `.gitignore` of each
  folder above a scoped path, and `scope narrow` removes the ones it no longer needs. Sparse
  warehouses and scoped bays made before this change are refused and must be made again.
- A failure printed for a person shows its next step on its own labelled line, in both heads, and the
  message no longer restates it.
- **A warehouse now records its format, and a build reads exactly one.** A warehouse in another format
  is refused before anything in it is read, with its own error code and way out. Warehouses made by
  an earlier build are refused and must be made again: no upgrade reaches back before this change.
- **The AWS head records each warehouse's format too**, in a DynamoDB item every request reads first,
  and refuses a warehouse in another format with a `503`. Every ref and trust write is checked against
  it, so no write lands once an upgrade has begun. Warehouses written by an earlier deployment are
  refused and must be made again under a new id.
- The parked list, a pick in progress and the trust file now record their version, and an object
  stored at a version this build does not know is refused by name rather than read as damage. Such
  files written by an earlier build are refused.
- Forklift records no display names: `operator.name`, the profile name and `--display-name` are gone.

### Added

- **The host of an AWS warehouse can withhold content too.** `forklift-aws-withhold --table …
  WAREHOUSE add HASH --statement "…"`, run under the operator role, withholds a file's content
  there, and `list` shows what is withheld and how far each has got. From the next request on, the
  AWS head answers a read or upload of it `451 content_withheld` with the statement, leaves it out
  of batches, never asks a lift for it and answers it in the upload negotiation's `withheld` list,
  lists it in the handshake, refuses a lift commit naming it, and accepts history naming it
  without the content. Its stored copies are deleted as a redacted file's are: staged uploads at
  once, and about half an hour later the stored file and any batch response that may hold it,
  unless the history of a meta pallet or of the trust anchor's adopted history names it, in which
  case that one copy is kept and the handshake keeps reporting its deletion as owed. Unless that
  copy is kept, an update to a meta pallet that would newly name it is refused `451`. A chunked file's chunks
  that only it names are deleted, and then its recipe, as for a redacted file.

- **A cache or sparse warehouse keeps content its remote withholds.** `store evict` and
  `scope prune` no longer free a copy of content the remote's host withholds, as for a legal
  takedown, since the remote may not serve it again; the folders above it stay with it, and both
  reports count what was kept in `kept_withheld`. `--json` schema is now 34.

- **A lift leaves out content its remote withholds, and says so.** A lift no longer offers
  content the remote's host withholds, nor the chunks of a withheld chunked file (a chunk another
  file shares is still sent, unless the host withholds that chunk too), since the remote takes
  the history without them. The result lists what was left out, with the host's statement, as
  `withheld`. `--json` schema is now 35.

- **A lift uploads again when the remote deletes content under it.** A server or the AWS head
  that answers content present and then deletes it, as content it owed a deletion, before the lift
  moves the pallet now refuses the move with `remote_history_incomplete` (exit 52) instead of an
  uncoded error. A lift refused that way asks again what the remote lacks, uploads it, and tries
  the move once more; a second refusal fails the lift with that code. `--json` schema is now 36.

- **A warehouse records content its remote withholds and it lacks.** The new `unavailable` record
  lists such content beside the host's statement. An absence it lists is not damage: `audit` counts
  it apart, as `unavailable` in `--json`, and passes, `heal` reports it apart, and nothing records
  it as held by its origin. forklift-server refuses to serve a root lacking content the record
  lists. The record drops an entry once the content is back, or once nothing names it.
  `--json` schema is now 37.

- **A file whose content the remote's host withholds stays in the head, not checked out.** Where the
  `unavailable` record lists a file's content and this warehouse lacks it, a head move such as
  `shift` or `undo`, and `park`, `park pop`, `unload` and a directory `restore`, write no file at
  its path and keep it staged as the head names it, so the next parcel still names it; a load never
  turns its absence into a removal, and `forklift remove` stages one on purpose. A file put at the
  path is loaded as a change. `stocktake` lists such files apart, as `unavailable` in `--json`, and
  they do not make the bay unclean; `audit` and `heal` do not count staged ones as lost. `--json`
  schema is now 38.

- **`clone`, `lower` and `scope fetch` take a head naming withheld content.** Content the remote's
  host withholds, as for a legal takedown, is no longer asked for: a full, `--cache` or `--only`
  clone, a `lower` and a `scope fetch` take the history without it, record it in the `unavailable`
  record with the host's statement, and check the head out without the file, instead of failing
  with `content_withheld`. A cache never fetches it when a head move needs the file, and `heal`
  finishes an interrupted `lower` without it, removing the file's old version. A `lift` that
  auto-merges a diverged remote head takes that history the same way rather than failing with
  `content_withheld`; a merge that would have to read the file refuses with `content_withheld`
  before it changes any file.
- **Reading a file whose content is withheld says so.** `show`, `blame`, a `diff` that prints the
  file's lines and a `restore` of it, for a file this warehouse never received because its remote's
  host withholds the content, now fail with `content_withheld` (exit 51) and the host's statement
  instead of a missing-object error, and so does a `lift` of such history to another remote. A
  merge that must read such a file now says the way out: take your own change to it out, and the
  merge leaves the file out. `--json` schema is now 39.
- **`git export` and `git mirror` leave out a file whose content is withheld.** A file this
  warehouse never received because its remote's host withholds the content is left out of each
  commit that names it, with nothing in its place, instead of failing the export or the mirror with
  `content_withheld`. Both name it with the host's statement and the parcels whose commits left it
  out (`withheld` in `--json`, beside `redacted`), and `git mirror` takes the remote's new history
  without the content, as `lower` does. `--json` schema is now 40.
- **`heal` says when what it lost is withheld.** `heal` no longer asks its remote for an object
  whose content the remote's host withholds: it names the object with the host's statement and
  says a re-run will not bring it back, instead of telling you to re-run once connectivity is
  restored, and it still fetches back the damaged objects beside it. Its fetch of newer history
  naming withheld content no longer fails, and it never records that content as unavailable.
  `office accept-regenesis` fetches boundary history naming withheld content without it, as
  `lower` does.
- **`consolidate` and `pick` take a file whose content is withheld.** A merge or pick that takes
  the other side's version of a file whose content this warehouse does not hold because the
  remote's host withholds it no longer fails reading it: the file is left out, its old version is
  removed, and it is staged as not checked out. A merge that would have to read that content, to
  merge both sides' changes or to keep a version in conflict, refuses with `content_withheld`
  before changing any file. `abort` and `heal` put back the file's old version.

- **`remote move` knows what the new origin withholds.** A cache or sparse warehouse moving to a
  server whose host withholds content it relies on its origin for no longer counts that content as
  held there. The move asks the previous origin: while that origin answers and does not withhold
  the content, the move is refused with `origin_move_incomplete`, naming it in `details.withheld`; when it withholds
  it too, is not recorded or does not answer, the move goes ahead and lists the content in
  `withheld`, with why in `previous_origin_withheld`. `--json` schema is now 33.
- **A forklift-server host can withhold content, as for a legal takedown.** `forklift-server
  withhold add --root … HASH --statement "…"` stops the server serving or taking a file's content
  at once: a read or upload of it is answered `451` with the host's statement; `withhold list`
  shows what is withheld. History is unchanged and pallets keep naming the file, and a lift may
  keep naming it too without uploading it: the upload negotiation answers it in a new `withheld`
  list. Within seconds the running server cuts a bundle download already under way, deletes its
  stored copy unless metadata history, the history the trust anchor adopted, or a checkout's
  unfinished work still names it, and rebuilds the bundle when `--rebuild-after-lifts` is set; one
  withheld while nothing serves the root is carried out when it is next served. A chunked file is
  withheld by its hash too: until its copy is deleted, the server serves a chunk only that file
  names as absent, and one another file shares as before. A command that needs withheld content
  from that remote fails with the new `content_withheld` code (exit 51). `audit --full` on a served
  root counts an absent withheld file apart, as `withheld` in `--json`, and the `--json` schema is
  now 32. A client that already holds a withheld file's recipe is answered for the chunks only that
  file names as for any absent object.

- **forklift-server applies redactions, and the `--json` schema is now 28.** Part of content
  redaction: after each lift or pallet deletion, the server applies every recorded redaction that
  none of its pallet heads, deleted pallets' tombstones or metadata history names (`redact list`
  names such a tombstone as what holds a redaction, `tombstones` in `--json`). It then refuses that content on every route
  as `content_redacted` (exit 49 on the client), drops it from the bundle it serves, and accepts
  lifts of history that names it without the content; `lift` no longer uploads it, nor a chunked
  file's chunks that only it names. Its handshake
  reports each redaction as pending or applied, and a warehouse takes a head the server serves over
  a redaction only while the server reports it pending. The AWS head
  refuses a lift naming content `@redactions` records, as `content_redacted`.
- **A warehouse applies a redaction once its remote has, and the `--json` schema is now 29.**
  `lower` and `clone` read which redactions the remote reports applied and, for each one nothing
  here names any more, apply it here too and delete the local copies of its content; the result
  says what was applied and deleted (`redactions` in `--json`). `redact apply` asks the remote
  first, and says when it cannot reach it. A command that applied a redaction also names the git
  mirror (`.forklift/mirror.git`), whose copy exported before the redaction nothing here deletes.
  When a `lower` or `clone` cannot finish this, it warns `redactions_unsettled` and names
  `forklift redact apply`. A `clone` or `lower` of history naming such content no longer fails
  with `content_redacted`: it never asks for the content, and applies the redaction before writing
  the pallet's head. A `lower` or `clone` that then fails, or a `lower` whose metadata did not
  lower, keeps the copies and warns; the next one that goes through, or `redact apply`, deletes
  them. `scope fetch` likewise never asks for content a redaction applied here
  removed, and widens over history naming it; and a cache's read of content its remote reports
  redacted is refused as `content_redacted` (exit 49), as `scope fetch` over it is, rather than as
  a generic error.
- **`git export` and `git mirror` leave out redacted files, and the `--json` schema is now 30.**
  A file whose redaction this warehouse applied is left out of every commit they write, with
  nothing in its place, and a folder that held only such files goes with it; before, the export
  failed on the missing content. Both name each such file with the parcels whose commits left it
  out (`redacted` in `--json`). The same parcel now exports to a different commit than it did
  before the redaction, so a mirror exported again from scratch does not fast-forward the branches
  it pushed before; commits a mirror wrote earlier keep the file.
- **The AWS head applies redactions.** A redaction that no pallet head, deleted pallet's tombstone
  or metadata history names applies on the AWS head when a request names its content, or after a
  lift or pallet deletion. The head then refuses that content as `content_redacted` on object
  reads, uploads, upload negotiation and lift commits, leaves it out of `batch` answers, and deletes
  a staged copy of it rather than promote it, or deletes the copy a promotion under way when it
  applied wrote. Its handshake reports each redaction as pending or applied. The
  first time it judges a redaction it reads every pallet, which can take a few requests; until
  then that content is not served, and the request answers `503` with `Retry-After`. The first
  request to find a redaction applied deletes the stored copies of a redacted file, every version
  of each; a lift whose history names such content no longer stored lands without it. About half an
  hour after it applied, once every request then running has ended and every bundle URL handed out
  before has expired, the next request deletes those copies again, the bundles written before, and
  the redaction's scan progress; the handshake then reports it `deleted`. A redacted chunked file's
  chunks are deleted in rounds: until a round decides which of them nothing else in the warehouse
  names, every chunk of its recipe answers `503` and is not stored again, and the round's census
  and deletion hold ref updates back with `503` for as long as they run. The round deletes the
  chunks only that recipe names, which are absent from then on, and keeps the rest. A second round
  as late as the late sweep deletes a copy landed since, then the recipe itself, and only then is
  the redaction `deleted`. A delete S3 refuses is retried, waiting longer each time. Offloaded
  bundles now live under `responses/{warehouse}/`; the `responses/` lifecycle rule expires the old
  shared keys. Deploying this needs the updated IAM policies: the verifier reads the DynamoDB table
  and deletes object versions, and the control plane keeps scan progress under `redaction-work/`
  and deletes object versions, including under `responses/` and `redaction-work/`.
- **A redaction applies only to a file's content.** A redaction naming an object a warehouse holds
  as a directory or as a chunk of a chunked file is never applied there (`redact list` reports it
  undecided, with why), and the deleter leaves such an object in place. The reads, `audit`, `heal`
  and a ref update tolerate an applied redaction's absence only where it stands as a file's content.
  `redact record` already refused to record such an object.
- **forklift-server deletes an applied redaction's content.** Right after it applies a redaction,
  the server deletes its copy of the content in its own process. While it deletes, which can
  include repacking the warehouse's packs, it answers requests for that one warehouse with `503`
  and a `Retry-After`, and cuts any download of its bundle. A deletion it cannot carry out yet, because requests did not end in time or a command
  on the server's machine holds the warehouse, is retried later and whenever the server starts.
  The write that lets a redaction apply is answered once it is applied, without waiting for
  the deletion, and the handshake reports the redaction `deleted` once no copy is left. Every `503` the server sends now carries
  `Retry-After`.
- **A redacted file's chunks are never served, and never left behind.** Until the server has
  deleted a chunked file's redacted content, it answers a chunk only that file named as absent,
  by hash or in a batch; a chunk another file shares is still served. A deletion cut short after
  deleting a chunked file's recipe now leaves a record of the chunks it still owes, so the next
  `redact apply`, or the server's next attempt, deletes them, and the server reports the
  redaction `deleted` only once they are gone.
- **forklift-server serves no content a redaction may cover until it has applied it.** A server
  that stopped between a pallet update and applying what it let apply served that content again
  once restarted, until its first apply. Now no object, batch, subtree or bundle is served while
  an apply may be owed, from just before a pallet update or deletion through the server, and from
  startup: such a request waits up to 10 seconds and is then answered `503` with `Retry-After`. An apply that fails, or cannot tell
  whether a head still names a redaction, is retried 10 seconds later, then twice as long each
  time up to 5 minutes.
- **`forklift redact` is listed, and the `--json` schema is now 27: an applied redaction's content
  is deleted.** Part of content redaction: once a redaction applies, `redact record` and
  `redact apply` delete every copy of its content in this warehouse, packed or loose, and a chunked
  file's chunks no other file shares, and say what they deleted and how much disk that freed
  (`deletion` in `--json`). A copy a checkout's base, parked work, a merge or pick in progress, or
  staged work still names is kept and listed with what holds it, until the file is taken out of
  that state and `redact apply` runs again. The deletion needs the object store to itself: while
  a command in another bay, a server or other maintenance is using it, the deletion is reported as
  owed, and the command still succeeds; any other failure to delete fails it. `redact record`
  and `redact apply` are not `forklift mcp` tools.
- **The `--json` schema is now 26: a recorded redaction is applied, or says why it is still
  pending.** Part of content redaction:
  `redact record` and `redact list` report each redaction's state, `applied`, or pending as `held`
  (naming the pallet heads or the metadata history that still hold the content), `awaiting_remote`,
  `undecided` or `ready` (for `redact apply` to apply), in `--json` as `status`. A warehouse with no remote applies a redaction once
  nothing in it names the content; one with a remote waits for the remote to report it applied. The
  new `redact apply` applies what can be after the content was taken out of the heads that held it.
  The applied redactions are kept in `.forklift/redactions-applied`. A warehouse never takes back
  content it has applied a redaction of: a `lower` of a head or metadata history the remote still
  serves naming it is refused, with a fresh clone of the remote as the way out. Content a redaction
  applied here names may be missing from the store without being damage: `audit`, `heal`,
  `store evict`, `scope prune` and ref writes pass over its absence, a cache never fetches it back
  from the remote, and `remote move` never asks the new server for it. A read that needs such
  content (`restore`, `pick`, `diff`, `blame`) is refused with `content_redacted` (exit 49), not
  as a missing object, whenever the record of applied redactions can be read. An audit that finds it absent counts it as `redacted` and passes, and a
  `heal` that rescans after an interrupted write notes how many there are. An applied
  redaction's content, and a chunked file's chunks no other file shares, are now garbage unless a
  pallet head, a metadata history or a checkout's base, parked work, merge or pick in progress, or
  staged work still names them: a `store compact --all` drops their packed copies and a collection
  their loose ones, and an incremental `store compact` leaves them loose rather than packing them.
- **The `--json` schema is now 25: `load`, `park`, merges and `pick` refuse redacted content.** Part
  of content redaction: a file whose content is redacted is refused with `content_redacted` (exit 49)
  before anything reaches the bay, when `load` would stage it, `park` would park it, `lower` would
  check it out, or a merge (`consolidate`, `haul`, `lift`'s merge) or `pick` would write it. Nothing is staged,
  parked or changed, and these refusals carry only the path and the hash.
- **The `--json` schema is now 24, with the `head_names_content` error code (exit 50).** Content
  redaction removes content from history only, so recording a redaction of content a pallet head
  still holds is refused with it, naming every head that holds the file; take the file out of each,
  then record the redaction as its next step names, usually at the parcel that held the file, as
  `<parcel>:<path>`.
- **The `--json` schema is now 23, with the `content_redacted` error code (exit 49).** Also part of
  content redaction: once a file's content is redacted, a command that would write a pallet head
  naming that content again (a `stack` of the file still in the bay, the same bytes under another
  name, a tag or other metadata carrying them) refuses with it and writes nothing. `lift` refuses
  the same way to send a head that names it, even to a remote that has not yet received the
  redaction, and says how to stack a head without the file. Metadata history that `clone` and
  `lower` take from the remote is not refused this way, even when the remote does not hold the
  redaction, since that history is never rewritten; what you stack on top of it is. Nor is a pallet
  head that `clone` or `lower` takes exactly as the remote serves it while the remote holds the
  redaction too, so the pallet that needs the file taken out can still be fetched; in a warehouse a
  Forklift server has served, that head is refused like any other.
- **The `--json` schema is now 22, with the `redaction_blocked` error code (exit 48).** It belongs
  to content redaction, which is being built and whose command is not yet offered: it refuses to
  redact content that the history of a meta pallet (`@office`, `@tags` and the rest) holds, since
  that history is never rewritten.
- **`forklift abort` abandons a consolidation or pick that stopped at conflicts.** The files the merge
  touched go back to the pallet head and nothing is left in progress; changes to other files are kept.
  It refuses without `--confirm` (exit 39) where it would throw away what you changed since, such as a
  resolution. `undo` right after such a consolidate or pick now aborts it, where it used to drop the
  record of the merge and leave the files it wrote, conflict markers included. Removing `.forklift/consolidation` or `.forklift/cherry-pick` by
  hand is no longer the way out; where the abort cannot run, `abort --keep-files` is.
- `forklift upgrade` and `forklift-server upgrade --root` upgrade a warehouse, with all its bays, to the
  format the build reads, and resume an upgrade that was interrupted. Both refuse while anything else has
  the warehouse open (exit 45). No format before the first is upgraded.
- `forklift-aws-upgrade` upgrades the warehouses of an AWS deployment in place, from an operator's
  machine under the new `iam/operator.policy.json`, and resumes an interrupted run with `--takeover`.
- Partial warehouses: a cache warehouse fetches what it reads from its origin, `store evict` frees what
  the origin holds, and `remote move` moves the origin.
- `git mirror` keeps a git remote in step, never by force.
- `git export` writes each tag as an annotated git tag over its parcel's commit, and names every tag
  it leaves out, with why (`tags` and `skipped_tags` under `--json`). Tags used to be dropped
  without a word.
- `git import` records git's tags on `@tags`, unsigned: an annotated tag with its tagger, date and
  message, without its git signature, and a lightweight tag by your configured operator. Each tag it
  leaves out is named with why (`tags` and `skipped_tags` under `--json`). Tags used to be dropped
  without a word.
- `git mirror` and a lift's mirror push the remote's tags too, as the annotated tags `git export`
  writes, once the branch holding a tag's parcel is in step. A tag git already holds as another
  object is refused and never forced, and fails `git mirror` with `mirror_incomplete`; a lift only
  reports it. Under `--json`: `tags`, `tags_in_step`, `skipped_tags`, `refused_tags`, `tags_error`.
- Pallets can be deleted and restored, locally and on a remote, on both server heads.
- A cut-off `clone` keeps what it fetched and resumes.
- A tutorial, a concepts page and a glossary in `docs/guide`.
- `--color`, and `NO_COLOR` is honoured.
- A remote refuses a pallet head holding a name no client can check out, `lower` and `clone` refuse
  one a remote already holds, and `lower --repair` and `clone --repair` stack a way back from it.
- A remote pallet delete names the head it deletes, `--at` pins it to that head, and the remote
  listing shows each pallet's head.

### Removed

- **forklift-server no longer serves `GET /v1/parcels/{parcel}/subtree/{path}`.** No client
  command sent it; a sparse clone fetches its subtrees by hash through `objects/batch`, as before.
- **The benchmark scripts `bin/bench.sh` and `bin/benchmark`, their CI job and `docs/BENCHMARK.md` are gone.**
  `proof-load perf` replaces them: it times Forklift against git on a generated history or one you
  name with `--history-from`, and judges the rows. The
  [Proof Load guide](docs/guide/proof-load.md#11-measuring-performance) describes it.

### Fixed

- **`lower` fetches an object again when the local copy cannot be rebuilt.** A packed object can be
  recorded as a change to another one. When the pack holding that other object was lost, `lower`
  still counted the first as held, moved the pallet to history it could not read, and failed or left
  the damage for later. It now fetches the object again and stores it. A cache warehouse records
  such a file as it records one it never fetched, and `restore` or `shift` fetches it. `audit --full`
  reports such an object as missing, except a file or chunk a cache has recorded, `stack` does for a
  file it stacks, and `forklift-server` answers that it lacks it instead of failing the request.

- **A read of a damaged packed object ends soon.** Packed objects can be recorded as a chain of
  changes. Where two packs held the same chain and its first object was damaged, a read of a later one
  took twice as long for every step between them, and in effect never ended on a long chain. It now
  remembers what it could not read, goes through the chain a few times at most and reports the damage.

- **A read stops at packed objects that stand on each other.** In a damaged store, two packed objects
  can each be recorded as a change to the other. Reading either went around them a thousand times, and
  could run on without end where two packs held both. The read now stops the first time it comes back
  to an object, names it as damaged, and still uses any whole copy of either.

- **A lift repairs the damaged objects it offers to `forklift-server`.** The server told a lift it
  already held an object whose stored bytes were damaged, and skipped an upload of it, so a push or a
  trust reset refused over that object stayed refused. It now reads an object before it tells a lift
  it holds it, asks for a damaged one, and replaces it with the upload. It reads for up to 10 seconds
  per request, and the lift asks again about the rest. A lift offers the history the remote's pallet
  lacks, so damage behind the head the remote already has is not repaired this way. Most file content
  over 1 MiB is judged by its header alone, so damage deeper in it is not found either.

- **A push to the AWS head no longer times out while it copies a long office history.** For every
  push to a warehouse with trust set up, a fresh function instance copied the whole office history
  from S3 one object at a time, and never looked at how much time was left, so a long history could
  end every push in the gateway's own timeout. It now reads up to 64 objects at once, though a
  parcel's parent still only after the parcel. If the time still runs short, it answers `503` with
  `Retry-After` and changes nothing; the client sends the push again by itself, and an instance that
  answers again goes on from what it already read. Only signatures a parcel does not have are asked
  for again, so a push that brings in very many unsigned parcels can still run out of time on every
  try. Installing a trust anchor over an existing office history does the same.

- **`heal` no longer says that no history needs a damaged file it could not judge.** With a folder or
  parcel lost, its check cannot see what lies beneath, yet it noted a damaged loose file or pack
  record there as one no history needs, so removing it looked safe. The note now says the check did
  not find it in any history, and that history may still need it.

- **`store evict` and `scope prune` keep content a remote is still deciding to redact.** A server
  that had not yet settled whether a redaction applies refused the file but reported the redaction
  as `pending`, which means the file is still served, so either command could free the local copy
  just before the redaction applied. Both server heads now report it as `undecided`, and the copy
  stays. Taking the server's history works as it does for a pending redaction.

- **A warehouse `forklift-server` is slow to open no longer holds up the others.** With
  `--warehouses`, every request waited while the server opened a warehouse it was not serving yet, so
  one on a slow disk, or one it refused over and over, slowed them all. Other warehouses are now
  served meanwhile. At most 16 are opened at once, and a request whose opening has not started within
  5 seconds gets a `503` with `Retry-After`.

- **`forklift-server` announces a change whose client hung up.** When a client left while its
  warehouse was being created, or its trust anchor installed, the server finished the work but never
  sent the events hook `warehouse_created`, `trust_established` or `trust_reset`, and a retry sent
  none either. The event is now sent once the work is done, whether or not the client is still there.

- **The refusal of an incomplete history no longer shows where the server keeps its files.** When a
  server could not read an object of the history a lift or a trust anchor names, its `422` carried
  the read's own error, which could name a file on the server. It now names the object by its hash,
  or a chunked file by its path, and the error goes to the server's log. This holds
  for both server heads.

- **A damaged record of applied redactions refuses with its own code.** A server with such a record
  answered an uncoded `500`, which a client reads as an error worth retrying. The refusal is now
  `redactions_applied_damaged` (exit 74, schema 65), and a server answers it with a `503`, no
  `Retry-After` and no server path. The next step is `forklift heal`, or none where a newer version
  wrote the record; a client names the remote's operator and does not retry.

- **A lift can repair a file version the server can no longer rebuild.** A server that had lost one
  pack file could still hold a file version stored as a difference from another in that pack. It told
  a lift offering the version that it had it already, so the good copy was never sent. It now asks
  for it and stores it. A lift offers only what its new parcels change, so `heal` is still what
  finds the loss. A local warehouse also stores such a version again when it next writes it.

- **The serverless server stops sending deleted chunks of a removed file.** After a large file was
  redacted or withheld and its chunks were deleted, a server instance that had sent some of them in a
  batch fetch before could still send them from its own temporary copy. Batch fetches now read
  chunks only from S3.

- **The serverless server no longer trusts a damaged chunk list when it deletes a redacted file.** It
  took the list of a large file's chunks from its object storage without checking it. A damaged list
  could make it delete another file's content, or leave chunks of the redacted file stored and
  served after the redaction said `deleted`. Once a redacted file's chunks are due for deletion, it
  now keeps a list that was damaged since, logs why, and deletes no chunk by it, while the other
  files due go on. Until the list is mended it serves no chunk of any large file, unless the
  redacted file's chunks were deleted once already.

- **The serverless server deletes redacted content whose stored copy was already damaged.** When a
  redaction applied, the server read from the stored object whether the file was a large one. A
  damaged or unreadable object could answer wrongly or not at all, so the content stayed stored and
  served, or a large file's chunks were kept and served after the redaction said `deleted`. The
  redaction's own record now decides for such an object. A large file's chunks are deleted once its
  list is mended, and until then no chunk of any large file is served, unless the file's chunks were
  deleted once already.

- **The serverless server no longer guesses what a damaged withheld object was.** It read from the
  stored object whether withheld content was a large file, a small one or no file at all. A damaged
  object could answer wrongly: the content was served again, the only copy of a large file's chunk
  list was deleted and its chunks stayed served, or no chunk of any large file was served. Now only
  an object that matches its hash is trusted, and for any other the server uses what it has recorded.
  With nothing recorded, it refuses that one hash and keeps the object until the operator restores or
  removes it, or until a lift shows that it was a large file's chunk list. From then on no chunk of
  any large file is served until the operator acts. The deployment guide says how.

- **`scope prune` and `store evict` keep a chunk a serverless remote has not decided.** While that
  head works out whether a redacted or withheld file's chunks are still needed, it does not serve
  them, but it told a client about to free its own copies that it had them. It now lists them as
  missing, so the copies are kept. `remote move` also no longer misses that the new server withholds
  such a file.

- **`store compact` names `heal` when it skips a damaged file.** It said to run `forklift audit`,
  which can miss such damage. The guides now name `heal` as the check for content a warehouse or a
  served root has lost, which a lift does not notice.

- **`scope prune` and `store evict` no longer free a copy the remote has lost or cannot read.** They
  took the history the remote lists as proof that it still had every object in it, so against a server
  with a damaged store they could delete the last good copy of a file. They now ask the remote to read
  each object back in full first. What it does not confirm is kept, with the folders
  above it, and counted in the new `kept_unconfirmed` field (schema 64). **Both commands now refuse
  against a server that does not know the new question, `POST /v1/objects/intact`, until it is
  upgraded**, and take longer the more content they ask about. On `forklift-server` the question counts as a
  costly request for `max_heavy_requests` and `heavy_requests_per_minute`. Nor do they
  free a copy of content the remote redacted, which a pallet here may still need: `lower`, then
  `redact apply`, deletes it once no pallet head or checkout here names it. `store evict` also no
  longer drops packed parcels and kept content of a pallet the remote has and this warehouse
  deleted.

- **`forklift-server` no longer answers from memory for content it has lost.** When a warehouse's
  packed objects disappeared while the server ran, for example because a backup was restored in
  place, or the warehouse was deleted and created again, the server still answered that it had them,
  and a lift reported success without sending them. The server now checks the packs on disk before
  it says what it holds. Before it moves a pallet, it reads what the lift changes from disk. A lift
  on top of a head it has lost, or one it cannot judge because its own records do not read, is
  refused as the server's damage and logged, in place of telling the client to lift again. A
  warehouse it once refused to serve is checked afresh at the next request.

- **The AWS head no longer blames a lift for a pallet head it has lost.** When its store had lost the
  parcel or the top folder of the pallet's current head, it told the client to lift again, which
  could never help. A merge that kept that folder as it was even landed without it. Both are now
  refused as an internal error, and the log names the head that cannot be read.

- **`forklift-server` notices a warehouse whose folder was deleted or replaced while it ran.** It
  went on serving the new folder while its locks were still on the old one, so a `gc`, a full repack
  or a second server could work on the new folder at the same time and delete what a lift had just
  sent. It now logs an error and does no more work on the folder under the old locks. Under
  `--warehouses` it serves the new folder under new locks; under `--root` it refuses every request
  until it is restarted.

- **`store compact` no longer destroys content it packs.** With `--all`, or when run automatically,
  for an eviction or for a redaction, it could store two objects each as a difference from the other
  and then remove the good copies. Without `--all` it could pack more than a thousand versions of a
  file into one chain when old versions came back, which reads refuse to follow. In both cases it
  reported success. It now packs every chain so that it ends, and checks that before it removes
  anything.

- **`heal` no longer fails on, or loses, files after a stopped command.** After a stopped `shift`,
  merge or `lower`, it failed on every run if you had put a file where a folder was about to be made,
  and it removed or wrote over a file you had put where the old version was not checked out because
  its content is withheld. It also left the executable bit as it was where only that had changed, and
  removed a file whose name had only changed between upper and lower case. It now leaves your files
  alone and finishes the rest.

- **Commands that write your files replace them instead of writing into them.** `shift`, a merge,
  `restore`, `park pop` and the others opened a permission you had narrowed (`0600` became `0644`)
  and ignored your umask, stopped halfway at a file you had made read-only, and changed any hard
  link to the file outside the warehouse. One that was killed, or that filled the disk, could leave
  half a file. A file now changes in one step and keeps its group and the permissions you gave it,
  apart from the tracked executable bit, and a new file gets what your umask allows. A `shift`, a
  merge or a folder's `restore` that would change something in a folder you may not write to
  refuses before it starts.

- **`load` and `park` no longer take in files from outside the working directory.** When a folder was
  a symbolic link, `load` of a path through it staged the file the link led to, and `park` did the
  same after a tracked folder had been replaced by a link. `load` now refuses such a path, and
  `park` treats the folder's files as removed.

- **`park` no longer takes a file it cannot look at for a deleted one.** A folder without search
  permission, for example, left removals of its files staged. `park` now stops and names the file. A
  tracked file replaced by a folder counts as removed, where it used to fail with "Is a directory".

- **A `park` that refuses or is killed leaves what is staged as it was.** It staged every change to a
  tracked file before it checked whether it could reset them, so after a refusal, or a stop before
  your work was saved, the next `stack` could record a deletion or an edit you had not loaded.

- **An interrupted `unload <folder>` can no longer turn into a deletion.** Killed at the wrong moment,
  it left the folder's files unstaged, and the next `stack` recorded them as deleted. `stack`,
  `park`, `consolidate`, `pick` and `lower` now refuse until the `unload` or a `load` of the folder
  is run again.

- **A merge in a bay that checks out only some folders keeps everything the other side added.**
  Where our side had deleted the last file under a folder that leads to the checked-out one, and the
  other side added files beside it, the merge succeeded but the merged parcel lacked those files.
  `scope narrow` is now refused during a merge, because it could lose changes in the same way.

- **`undo` after `scope narrow` no longer loses the change it undoes.** Files the undone operation
  had changed in the folders narrowed away were gone from the checkout, so its changes there were
  neither staged nor on disk, and the next `stack` recorded a parcel without them. Such an undo is
  now refused. Undoing a `shift` or a pallet delete, or anything done after the narrowing, works as
  before.

- **Files over 20,000 lines merge line by line.** When both sides had changed one, the whole file
  became a conflict, however far apart the changes were. A merge now matches lines as `blame`
  does and as git's diff would, so its memory no longer grows with the square of a file's length,
  and where a changed line repeats nearby it conflicts where git does.

- **A slow disk no longer makes a download that is still arriving time out.** On a machine
  with few cores and slow storage, writing or checking the objects just fetched could keep Forklift
  from reading its other downloads. One left unread for longer than the silence limit could be
  reported as a remote that had stopped answering, although its data had arrived.

- **A file swapped for a folder of the same name can be loaded and unloaded by name.** `load` staged
  the new one and left the old one staged beside it, and `stack` then refused with advice to run a
  fetch. `load` now stages the old one's removal too, and `unload` resets both. If the staging area
  holds a name both ways all the same, `stack` says so and names the commands that settle it.

- **`load` refuses a path behind a symbolic link.** `load link/file` staged the file under a folder
  that only exists as a link. It now names the link, which is what Forklift stores.

- **`park pop` and `park apply` no longer overwrite a file changed since the park.** They replaced it
  with the parked version, or deleted it, without a word. They now name such files and apply
  nothing. A parked file where a folder stands now, or the reverse, is refused up front too instead
  of stopping halfway, and running either command again skips what is already applied.

- **A file on one side of a merge no longer replaces a folder of the same name on the other.** In a
  bay that checks out only some folders, such a merge outside them dropped our side without a
  conflict; in a full bay it could stop halfway. Both are now refused before anything is written.

- **A remote of another protocol version is refused with the side to update.** The message said
  "Update the older side." without saying which side that was. It now says either to update this
  Forklift or that whoever runs the remote has to update it. The version is also read before the rest
  of the handshake, so a remote whose handshake has another shape is no longer reported as "not
  valid JSON".

- **The first lift to a new remote no longer fails over a redaction it brings itself.** Lifting a
  warehouse that holds an applied redaction to a remote that had never seen it, as when moving to
  another server, sent `@redactions` first, so the remote applied the redaction and then refused the
  working pallet's history (`content_redacted`, exit 49). A second lift went through. One lift now
  lands the history without the redacted content.

- **One damaged file in the AWS head's temporary folder no longer fails every request that needs it.**
  The function keeps copies of objects it has read in its temporary folder for as long as its
  container lives. A copy that no longer read, such as one cut short when the function was stopped,
  answered each request that needed the object with a `500` until AWS replaced the container. The head now
  drops such a copy, reads the object from the object store again, and logs that it did.

- **A lift stops at once when the remote reports its own damage while committing.** On a
  serverless remote, a lift commit answered with damage only the remote's operator can repair (a
  `503` with no `Retry-After`, coded for example `tombstones_damaged`) used to be retried until
  the commit's deadline, then reported as a timeout that running the lift again might clear. It now
  fails on that first answer with the remote's code, and names the remote's operator as the one
  to repair it. Any other `503` is still retried.

- **The AWS head refuses a damaged pallet item instead of reading past it.** An item in its
  table that held both a head and a tombstone, neither, or a value that is not a hash was read as
  live or as missing, and a meta pallet's tombstone as unborn. A pallet read as missing dropped
  out of the head's listing, so the round of chunk deletion could delete content only its history
  kept. Such an item now refuses every request that reads it, the handshake included, with a `503`
  coded `tombstones_damaged` and no `Retry-After`; no push or delete moves it; and chunk deletion
  takes no new census until the operator restores the item.

- **The AWS head refuses a damaged withheld item with its own code.** An item in its table that
  records a takedown and does not read (a missing state, another version, a record that does not
  parse) refused every request that reads what the host withholds with an uncoded `500`, which a
  client takes for a failure that retrying may get past. It now answers a `503` coded
  `withheld_damaged` with no `Retry-After`, as `forklift-server` does for a damaged withheld record,
  and the function logs the item. An item edited by hand to hold a statement
  `forklift-aws-withhold add` would not take is refused the same way.

- **A takedown lost from the AWS head's table no longer puts the content back in service.** A withheld
  item deleted from the table read as never withheld, so the head served and took the content again
  with no word of it. Every request that lists what the host withholds now answers a `503` coded
  `withheld_damaged` instead, until the operator mends the item or adds the hash again. So does a
  request that finds an item and then misses it when it refuses the content, which was an uncoded
  `500`, and every request that reads one withheld hash alone. The staging verifier promotes no
  upload whose withheld item is lost or damaged, nor any in a warehouse whose format it does not
  serve: the upload stays staged. The head also records the chunk-list digest of a redacted
  recipe whose hash was withheld while the redaction was deleting its chunks, before it deletes it.
  `forklift-aws-withhold add` makes a lost item again and says that it was lost, and its `list`
  refuses a warehouse in a format this version does not serve. `docs/DEPLOYMENT.md` lists the mends,
  and the losses that still cannot be noticed, such as restoring the whole table to before a takedown.

- **One command clears every meta pallet held in one `lower` or `lift`.** When a `lower` or a
  `lift` was held on more than one meta pallet at once (say a merge record on `@haul` and a tag on
  `@tags`), each pallet's message printed a drop for that pallet alone, so no single printed
  command cleared them all. Both now print one `forklift lower ... --confirm` that drops what
  holds every one of them. A `lower`'s also repeats the resolutions still to be resolved: each
  held pallet's own, and those given for a pallet that conflicted. Other pallets' resolutions are
  left out, since a second run could refuse them. When a meta pallet also failed, the error now
  names any pallet that conflicted too.

- **A `lower --keep` drop that `lower` prints works as printed.** When `lower` was refused for want
  of a signing key, the command it printed to drop the local changes instead left out the
  resolutions you had given, so running it brought those conflicts back. Every drop `lower` or
  `lift` prints now repeats the run's other resolutions, and a drop beneath an `=ours` resolution
  is printed as `=theirs` at that resolution's path, since a path is resolved only once; the
  message then says that it drops every local change there.
- **A lift no longer publishes a tag whose parcel the remote does not hold.** `lift` sent `@tags`
  before the working pallet, so a tag on a parcel that never reached the remote (a lift refused
  on a diverged pallet, a tag on a pallet never lifted) was published anyway, and every clone
  listed a tag nobody could fetch. `@tags` now lifts after the working pallet, and a lift, or a
  `lower` replaying a diverged `@tags`, holds it back while a new tag's parcel is not on the
  remote, naming the tag and the `lower --keep @tags:<name>=theirs --confirm` that drops it.
- **A remote that defaults to or deletes a meta pallet is refused.** A remote whose handshake
  names a meta pallet (such as `@office`) as its default pallet or as a deleted pallet is now
  refused as `remote_protocol_violation` before anything is synced. Before, `clone` downloaded the
  whole history and then failed to check out the office as the working pallet, and a deleted meta
  pallet was counted among the pallets the remote holds.
- **`clone` refuses a pallet it cannot check out before downloading anything.** A remote whose
  default pallet has a name this version cannot use, or a `--pallet` naming one, is refused at
  once. The refusal names every pallet request this version can check out from the remote: any
  pallet on a remote with nothing stacked, the listed pallets this version can check out, or
  leaving out `--pallet` when the remote's default can be checked out. It names the remote's
  other pallets this version cannot check out, and says the remote cannot be cloned by this
  version only when nothing can. Before, the clone failed only after the whole download, leaving
  an unfinished clone.
- **`clone --pallet` accepts the remote's default pallet before anything is stacked on it.** On a
  remote with other pallets stacked, `--pallet` naming the remote's own default pallet, with nothing
  stacked on it yet, was refused as a typo, while a clone without `--pallet` checked it out. Both now
  check it out unborn.
- **A remote that names a pallet with a terminal control character is refused.** A remote whose
  handshake lists a pallet, a deleted pallet or a default pallet under a name holding a control or
  formatting character (a terminal escape sequence, say) is now refused as
  `remote_protocol_violation` before anything is synced, and the name is not repeated. Before, such
  a name could reach the terminal as written, for example in `lower`'s "Could not sync" line. A
  name this version merely cannot read is still accepted and listed apart, as before.
- **A failed `lift` says what it put on the remote anyway.** A lift sends the trust anchor, the
  office and the meta pallets before the current pallet, and they stay on the remote when the rest
  fails. A lift from a pallet with nothing stacked, a refused auto-merge, a refused pallet and a
  meta pallet that fails now name what went through (for example a trust reset the remote took),
  where before they read like a lift that changed nothing, and so does an office lift that fails
  after the anchor landed. A lift that auto-merges a diverged remote and goes again still names what
  its first attempt lifted, in the report and in an error, where before the second attempt found it
  on the remote and left it out. A meta pallet re-signed under the current key is named as lifted
  once the remote takes it, even when this warehouse then fails to move its local head there. The
  cells a re-signing replay put on the remote are named however the rest goes: a human `lift` or
  `lower` that prints its report lists them as "Re-signed …" lines, and otherwise its error names
  them, as every `--json` error from `lift` or `lower` does: "Also: the remote now holds …
  re-signed under your current key". A replay's own refusal no longer lists them. A lift's human
  report also says when it sent the remote a trust anchor or replaced it with a re-genesis. The exit
  statuses are unchanged.
- **A failed `lower` says which meta pallets it replayed onto the remote.** A `lower` that replays a
  meta pallet's local changes onto the remote's and lifts them, then stops on its working pallet, on
  another meta pallet that failed or on a conflict, now names the replayed pallets in every `--json`
  error: "Also: the local … changes were replayed onto the remote's and lifted." Before, only a
  successful report listed them, so a script read a replay that landed as one that never happened.
  A replay the remote took whose local head then failed to move is now named that way too, beside
  its failure: in a human's "Replayed the local …" lines and in the `--json` error. A replay is
  named only when the remote took it.
- **The AWS head refuses a trust anchor that leaves out a pallet head it holds.** Like
  `forklift-server`, it now answers `PUT /v1/trust` with a `409` when a pallet head the warehouse
  holds is outside the new anchor's boundary, `@office` aside, a first anchor's as well as a trust
  reset's; before, it took such an anchor, and that pallet's unsigned history could no longer be
  lifted. While an install checks the heads, the warehouse's ref updates are held off and answered
  `503` with `Retry-After`; `PUT /v1/trust` itself can also answer `503` with `Retry-After`, having
  stored no anchor, while another install is checking or when too little of its request time was
  left. A hold that claims to end more than 80 s ahead of the serving instance's clock, as a deployment
  instance whose clock runs fast could write, is broken like a lapsed one rather than honoured.
- **A server takes a trust reset only when it holds all the office history the reset adopts.** It
  checked that for a first trust anchor only, so after a reset over a remote that had lost an old
  office parcel or record, no new clone of it worked. Both servers now refuse such a reset with a
  `422`, and `lift` uploads what the remote lost and sends the reset again.
- **A trust reset that `lift` refuses over a remote's pallet head has a refusal code and a way on.**
  When the reset does not vouch for a pallet head the remote holds that this warehouse's pallets did
  not hold when the reset was made, or this warehouse lacks a parcel of the history and cannot tell,
  `lift` refused in prose only. It now refuses with `reset_unvouched_head` (exit 73, `--json` schema
  63), with `details` `{pallet, head, missing_parcel}`, and names the way on: make the reset in a new
  clone of the remote, with its absent pallets lowered there, and lift from it. Parcels stacked here
  and never lifted are not in that clone. Where no new clone of the remote verifies its office,
  the refusal says so instead. A parcel this warehouse cannot read is still reported as that fault.
- **A server refuses a first trust anchor whose adopted office history it would never serve.** After a
  trust reset, a first lift to a server sends the office history the reset adopted. A server that
  withholds or redacted a record of that history took the anchor as long as it still stored the
  record, and every clone then failed. It now refuses, naming the record. A reset lifted over an
  office the server already holds still lands.
- **A warehouse whose first trust anchor the remote's history went past is told how to go on.**
  When another warehouse lifted after you ran `forklift office enroll` and before your first lift
  (or `--offline` left out what the remote held, or the remote is another one), `lift` was refused
  by the remote with no way out, and `lower` sent you to audit history that passes where it is.
  Where this warehouse holds the history its anchor vouches for, `lift` now refuses before it sends
  that anchor, so a remote that would take it without checking never gets it, and both commands name
  the way on: if you made your anchor here and it never reached the remote, enroll in a new clone of it
  and lift from there; if it did, it was removed there, so report it.
- **The AWS head tells a running upgrade from a refusal that waiting does not end.** Its format
  gate answered every refusal with a `503` and no `Retry-After`: a client failed at once on an
  upgrade that would finish by itself, and a lift commit kept retrying a warehouse in another
  format until its deadline. An upgrade's mark now carries a lease, `N>M owner step until`, which
  `forklift-aws-upgrade` renews at each step it finishes and, when it stops with an error,
  sets to the current time where its closing writes go through. A request is a `503` with `Retry-After` only while a live lease holds on an upgrade this
  deployment's own version does, and only when the request has written nothing yet: one whose
  warehouse is marked part way through gets a `503` without `Retry-After`, as does a write whose
  format item changed and changed back while it ran. Every other refusal is a `409` with no
  `Retry-After`, and a
  lapsed lease's message says the run may have stopped and names `--takeover`. A mark in the
  earlier four-field form is refused as unreadable.
- **A client no longer waits on a warehouse `forklift-server` cannot read the format of.** A
  `--warehouses` server answered a warehouse in another format, or one whose upgrade stopped before
  it finished, with a `503` carrying `Retry-After`, so a client could keep retrying a request for up
  to two minutes on a refusal only the server's operator can end. It is now a `409` with no
  `Retry-After`. Only a warehouse whose upgrade is running is still a `503` with `Retry-After`, and
  its message now says to try again once the upgrade finishes.
- **`forklift-server` refuses to serve a warehouse whose trust file a newer Forklift wrote,** or
  whose copy of that file a newer Forklift wrote when the warehouse was never served: `serve --root`
  refuses to start and names the file, and a `--warehouses` server answers `409`, telling the
  operator to upgrade the server, and logs the file. A re-genesis over such a copy is answered the
  same way. Before, a request that reached such a file was answered `500`, which told the client
  only that the server failed.
- **A remote that does not hold a trust reset held here is no longer called another warehouse.**
  `lower`, `office accept-regenesis` and the other commands that compare the remote's trust anchor
  with this warehouse's refused the remote with `trust_changed` as another warehouse, tampering or a
  reset never seen, and named no way out. They now say the remote is behind this warehouse's anchor,
  also several resets on: it has not taken the reset yet, or it took it and was rolled back or
  tampered with since. They add that `forklift lift` sends a reset to the configured remote, and
  that a remote takes one only from its operator's static token or when it asks for no token, which
  `office regenesis` and its help now say too. Under `--json`, `what_changed` stays `unrelated`, and
  there is no `next_step`.
- **A second re-genesis can be lifted when the first never was.** After two `forklift office
  regenesis` runs with no lift between them, `lift` was refused with `trust_changed`, as if the remote
  belonged to another warehouse, and nothing could be done about it. The trust file now remembers the
  anchors it replaced earlier, so `lift` brings such a remote to the latest reset directly, and its
  clones accept that with the ordinary `office accept-regenesis`. Make the lift from a warehouse that
  has the record of the resets: the one that made them, or one that accepted each of them in turn.
  Accepting a later reset from another remote keeps the record. **Breaking:** the trust file moves to
  version 2, so warehouses with trust established by an earlier build, those `forklift-server` serves
  included, are refused and must be made again. A warehouse the AWS head serves is not affected, but
  its clones are refused: clone it again. A refusal of a trust file a build after 0.3.1 wrote at
  version 1, or of a copy like it, keeps its code (`trust_damaged`, exit 69, for the trust file's own)
  but says which of the two an older version of Forklift wrote, not that it is damaged, adding that a
  backup of the trust file helps only if this version reads it. A trust file from 0.3.1 or before
  names no version, so it is still refused as damaged.
- **A re-genesis whose lift stopped part way no longer blocks the next one.** When a `lift` of a
  re-genesis stopped after the remote took the new anchor and before it took the office, and the trust
  was reset again before the next `lift`, every later `lift` was refused. Now a `lift` from a
  warehouse with the record of the resets (the one that made them, or one that accepted them) first
  finishes moving the remote's office under the reset it holds, then sends the latest one.
- **A re-genesis made before every parcel was lifted can be lifted.** With one parcel stacked and not
  lifted when the keys were lost, `forklift office regenesis` made a reset that `forklift-server`
  refused on every try, and the warehouse could neither lift nor lower again. `lift` now names the
  remote's own heads in the trust anchor it sends, where the reset already vouches for them, so the
  reset is taken and the parcels follow. This also finishes a reset that is stuck that way already,
  and covers a first anchor made with `office enroll --offline`. Nothing more is trusted than before.
- **A re-genesis can be lifted to a remote whose office is behind it.** When a first lift had stopped
  between the trust anchor and the office, or an office change was never lifted, and the warehouse
  then re-genesised, `forklift lift` was refused, and told you to run the re-genesis again from a
  warehouse in sync with the remote, which this one could no longer become. `lift` now brings the
  remote's office up to date and then replaces the anchor. Both servers answer that mismatch last,
  so a reset refused for any other reason leaves the remote unchanged. `lift` itself refuses a reset
  that would leave a pallet on the remote outside trust.
- **`lift` no longer sends a trust anchor that does not verify the office beside it.** A re-genesis
  that stopped between its two writes could be lifted, and left a remote nobody could clone. The
  lift is now refused as `trust_damaged`: `forklift heal` undoes the half that was written, and the
  re-genesis is then made again.
- **`heal` agrees with the first serve over a server's re-genesis whose served mark and tombstone
  list were lost.** Where the trust file and its copy hold a re-genesis that adopts the office
  pallet as it stands, and the warehouse has neither its `served` mark nor its tombstone list,
  `forklift-server serve` told you to run `forklift-server tombstone repair`, but `heal` and every
  command that reads the trust file told you to restore from a backup or clone again. They now all
  name the repair, and those commands refuse with `tombstones_damaged` (exit 55); once it has run,
  `heal` finds nothing left to do with the trust file. An anchor that adopts the office but
  succeeds no earlier genesis is no server's re-genesis, so the first serve no longer names the
  repair for it, which would not have made it trusted.
- **`office accept-regenesis` no longer drops an office change made here and never lifted.** An
  office head of this warehouse that the remote's office history does not reach (an enrollment or
  admission made here and never lifted) was replaced with no warning, and after the reset it can no
  longer be lifted. Accepting now refuses with `confirmation_required` (exit 39), naming that head
  and changing nothing. The new `--drop-office <head>` accepts and drops it; naming any other head
  is refused, and with nothing to drop it goes unused. Under `--json` the result now reports
  `accepted` and `dropped_office_head` beside `message` (`--json` schema 62).
- **`office accept-regenesis` no longer says "nothing to accept" over an acceptance that stopped
  part way.** An acceptance writes the trust file before it moves the office. If it stopped
  between the two, the warehouse held the remote's new anchor beside the old office, and running
  `office accept-regenesis` again (with or without `--confirm`) said there was nothing to accept,
  though nothing had been. It now refuses unless the office verifies against the anchor held. Where
  the trust file's copy still holds the previous anchor, the next step is `forklift heal`, which puts
  the trust file back from its copy so the acceptance can run again. Any other office that does not
  verify is refused as every command refuses it, with its own next step.
- **Running `office accept-regenesis --confirm` again now writes the trust file's copy an
  acceptance left behind.** An acceptance that stopped after moving the office and before writing
  `.forklift/trust-copy` left the copy holding the previous anchor, or missing, and running it again
  said there was nothing to accept without writing the copy. Until `forklift heal` ran, losing the
  trust file then left the warehouse with no anchor to restore. Running it again now writes the
  copy wherever `forklift heal` would, and says so beside "nothing to accept". Where heal would
  not settle the two files that way, it writes nothing and names `forklift heal`.
- **A trust change run again no longer writes over a copy of the trust file that `forklift heal`
  would not choose over.** Where the change was already in place, running it again (another
  checkout's `office accept-regenesis`, or a server receiving the same anchor again) wrote
  `.forklift/trust-copy` from the trust file even when the copy held a different anchor that also
  verifies the office, the state heal refuses to settle. It now writes the copy only where heal
  would. It also no longer fails over a copy a newer Forklift wrote or one that is not a file: the
  change stands, the copy is left, and `office accept-regenesis` or the server's log names
  `forklift heal`. A trust change also first brings level a copy an earlier one left behind, so one
  that stops too no longer leaves `heal` without the anchor it needs, and it refuses, with nothing
  written, when the copy does not match the trust file and cannot be checked because a served
  warehouse's served mark or tombstone list is lost or damaged. `heal` now writes the copy a
  server's stopped re-genesis left behind even while the office's history does not read.
- **A server now writes the trust file's copy its own stopped re-genesis left behind.** When a
  server stopped after writing a re-genesis's trust file and before `.forklift/trust-copy`, running
  `lift` again did not mend it, since the anchor was already in place, and nothing said so; losing
  the trust file then left no anchor to restore. The server now writes the copy where `forklift heal`
  would when it starts serving the warehouse. Where the copy does not match and heal would not write
  it, or the warehouse's ref lock stays busy, the copy is left and the log names the warehouse and
  `forklift heal`.
- **A re-genesis that adopts no office head is refused by servers and never offered to clients.**
  Where a server held a trust anchor but no office yet (a first lift that stopped between the two),
  the AWS head took a trust reset that named no office head, which no checkout holding the previous
  anchor could ever accept, and `office accept-regenesis` still offered `--confirm` for it;
  `forklift-server` refused it with a `500`. Both heads now answer `422`, and a client refuses a
  remote that declares such an anchor as `trust_changed`, `malformed`.
- **`office enroll` and the commands that revoke a key no longer say a remote that answered must be
  reachable.** Any failed handshake, a refusal included, was followed by "retry when it is, or pass
  `--offline`", though `--offline` leaves the remote's pallet heads out of the boundary. A failed
  handshake now keeps its own message and next step, followed by one sentence: run the command again
  once the failure is resolved, or pass `--offline`. For `enroll` that is only for a remote that is
  gone for good, and a revocation names what it costs.
- **An office that does not verify against the trust file, with no copy to restore from, now names
  ways out.** `audit`, `stack`, `undo` of a pallet deletion, `office accept-regenesis` and the other
  commands that check the office against the trust file refused with only the chain's error (for
  example "The warehouse may have been tampered with."). Where `heal` finds no copy that verifies
  the office, the refusal now says that nothing tells whether the anchor or the office changed,
  and names what works for either: restore the warehouse from a backup, clone it again from a remote
  you trust, or start in another folder (on a served warehouse, a backup or another folder). `heal`
  says the same, and no longer suggests `forklift lower` there, which over an intact anchor and a
  changed office would replace a verified anchor with the remote's.
- **A lost or damaged trust file beside a copy that does not verify the office no longer suggests
  `forklift lower`.** Where the trust file is missing, does not parse or is not a file, and its copy
  holds an anchor that does not verify the office pallet, `heal` and every command that reads the
  trust file told you to move the copy aside and take the remote's anchor. If the office was what
  changed, that threw away the warehouse's own anchor. They now name what works whichever changed:
  a backup, cloning again from a remote you trust, or another folder. And where something other than
  a file stands at the trust file's path beside a copy that verifies, commands now say what `heal`
  says: move it aside, then run `forklift heal`, which restores the trust file from its copy. Two
  equal files holding an anchor that does not verify get the same ways out. Where `heal` could not
  judge the two files (the office chain could not be read, or the copy was written by a newer
  Forklift), commands no longer suggest `forklift lower`: they point at what `heal` says when it
  runs. And a server's first serve of a warehouse whose trust file verifies, beside a copy that is
  not a file, now says to move the copy aside before running `forklift heal`, which does not write
  over it.
- **`heal`'s way out for a folder at a checkout's pallet ref no longer risks the parcel it stands on.**
  When a folder stands at the ref of the pallet a checkout stands on, `heal` told you to shift the
  checkout to another pallet. Nothing else may hold the parcel the checkout stood on, so after that
  shift a collection could delete it and what only it reached. `heal` now names
  `forklift pallet create <new pallet>` in that checkout, which puts it on a new pallet at the same
  parcel and keeps that parcel held.
- **A revision whose `.forkliftignore` the current dialect refuses can be shifted away from.** An
  imported history whose ignore file holds a line from before ignore files spoke gitignore, such as
  `^target(/.*)?$`, could be shifted to, but then `shift`, `consolidate` and the other commands
  that check for local changes refused with the ignore file's error, and every way out led back to
  it. That check now reads no ignore file, since a rule from an ignore file never applies to a
  tracked file; it still refuses over any tracked change. `stocktake` and `load` still refuse such
  a file, naming the line and how to fix it.
- **`abort` puts back a consolidate or pick that conflicted on an ignore file.** A conflict on
  `.forkliftignore` or a `.gitignore` writes conflict markers into it, and `abort`, the way out the
  conflict report names, refused over them. `abort`, and a `lower` that does not merge, no longer
  read ignore files when they carry local changes across, so neither stops on a refused one.
  `abort` also refuses up front, naming the entry, when a local file stands where it must put back
  a folder, an empty folder stands inside one it must turn back into a file, or, on a volume that
  folds case, something keeps a folder the merge renamed by case only. A file or folder you
  renamed by case yourself is refused too, asking you to rename it back, since the head's files
  would otherwise land under your spelling. Before, it could stop part-way and leave the rest to
  `heal`, or write the head's files under the wrong spelling. It no longer refuses over a file the
  merge wrote in another case on a volume that folds case, or over a folder you made where the
  head has nothing, which it now leaves in place.
- **`forklift-server` no longer reports a lock file it cannot open as another process holding it.**
  When a warehouse served with `--warehouses` had a serve lock or store-access lock file in
  `.forklift` that could not be opened or locked (wrong permissions, a folder in its place, or one
  missing on a read-only volume), the server refused it with a `503` and told the client to wait,
  as if another server or maintenance were running. It now answers a `500` and logs the lock file
  and the error; the next request tries again. The same holds after the server deletes redacted
  content: while the warehouse cannot take its store back because that lock file cannot be opened
  or locked, it answers a `500`, not a `503` that would have told clients to wait for ever, and the
  log names the error, not another process. The server keeps trying, about once a second, and
  serves the warehouse again once it can take its store back.
- **`forklift-server` no longer blames its locks when a command is writing to a warehouse it
  serves for the first time.** Under `--warehouses`, a warehouse never served before, asked for
  while a command in it was writing its refs (or installing trust), was refused with a `503` saying
  the server could not take its locks. The `503` now says a command on the server is writing to it,
  and to try again once it finishes; the log says why.
- **A command in an unfinished clone no longer reads a lock file it cannot open as a running
  clone.** When `.forklift`'s lock file could not be opened or locked, the refusal said a forklift
  process that was still running held the lock and to let it finish, and dropped the advice to
  change the command when the last attempt fails the same way every time. It now names the lock
  file and the error, says a clone may still be running, and keeps the step the clone's last
  failure earned.
- **`heal` no longer reads a lock file it cannot open as a busy object store, nor a failed index
  rebuild as one that ran.** When the object store's lock file could not be opened or locked,
  `heal` skipped its pack-index rebuild as if another process held the store, and told you to run
  `heal` again, which met the same fault. When the rebuild failed outright, objects only a lost
  index reaches were reported lost (`objects_lost`, exit 58) with a backup as the way out. Now a
  failed rebuild's step names what stopped it, to fix before running `heal` again; a busy store
  still asks for another `heal` once the other process finishes.
- **`redact` no longer reads a lock file it cannot open as another process using the store.**
  When the deletion after `redact record`, `redact apply`, `lower` or `clone` met a store, serve or
  store-access lock file in `.forklift` that could not be opened or locked, it reported the
  deletion as owed and told you to run `redact apply` again once the other process finished,
  which met the same fault. It now fails the deletion, naming the lock file and the error (`lower`
  and `clone` warn), and `redact apply` finishes it once that is fixed. A lock another process
  holds still leaves the deletion owed. `forklift-server` logs such a fault in its own deletion of
  redacted content as an error naming the file, not as an owed deletion; it still tries again in
  a later round.
- **`forklift-server` no longer drains a warehouse for a deletion the object store's lock
  refuses.** Before each try at deleting redacted or withheld content, the server refused the
  warehouse's requests (`503`) for up to 30 seconds while they ended, and only then took the
  object store's lock. While a `forklift` command held that lock, or its file
  (`.forklift/store.lock`) could not be opened or locked, every retry refused requests for nothing,
  for as long as the warehouse was served. The server now takes the lock first, and such a try ends
  without refusing any request. A command that maintains the store in one of the root's bays is
  refused that lock while the server drains, not only while it deletes. A command that is only
  using the store still costs each try a drain, as before: the server can tell it is there only
  once drained.
- **A warehouse on a local volume mounted read-only can take its locks.** Forklift opens a lock
  file read-only when it may not write it, but did so only when the file's permissions refused
  the write, not when the volume did (except for the format lock), so a command or server taking
  any other lock in such a warehouse failed opening the lock file. It is now opened read-only
  there too. On a network volume (NFS on Linux) a lock taken exclusively may still fail there. A
  lock file that is missing on a read-only volume still fails, naming the file; for the format
  lock, the refusal (`warehouse_lease_missing`) now says the volume is read-only, and no longer
  asks for a user who can write there. When a lock file can be opened neither for writing nor
  read-only, the error names both reasons.
- **A pack whose index failed to publish is completed, not left unreadable or removed.** Writing a
  pack renames its data file into place and then its index. When the index rename failed, or a
  rename took effect while reporting an error, the data file was left with no index beside it, so
  no read reached its objects until `heal` ran. Installing a bundle also removed such a data file,
  or an index with no data beside it, before putting its own copy in place, which raced another
  process publishing the same pack at that moment. Nothing is removed from a pack's place now, a
  rename that took effect is recognised as done, and `store compact` gives each pack data file it
  finds with no index the index its records derive, the way `heal` rebuilds one.
- **A write that fails on a full disk no longer keeps the disk full.** When writing an object, a
  pack, a signature table or a warehouse record failed partway (for example, with no space left on
  the device), the partly written temporary file stayed in `.forklift`, so the retry the error
  asked for failed the same way. The temporary file is now removed whenever such a write fails.
- **`heal` rebuilds a pallet's lost ref from a copy no ref stands beside.** A pallet whose ref file
  was lost, with no checkout whose position heal could read standing on it at a head, was never
  judged, though the ref's copy in `.forklift/pallets-copy` may hold the only record of its head:
  `heal` left the copy as it was and said nothing. It now rebuilds the ref from such a copy as from
  any lost ref's evidence. Where it does not (for example, the copy names a parcel the store does
  not hold, or a tombstone of a served warehouse reserves the name), it leaves the copy with a note
  saying why and to move the copy out of the warehouse folder if the pallet is not wanted, and such
  a copy does not fail the run. Damaged tombstones leave every such copy unjudged, under one note
  naming the tombstone repair. A copy whose ref path cannot be read is left as it is with a note
  naming the error. A rebuild whose write failed and may have landed, its ref unreadable after it,
  is said in a note naming its head; it fails the run only when what the write left unsynced cannot
  be synced again and no taint records it. A copy beside a ref
  `heal --remove-ref` kept for the same name is never rebuilt from, since it may be what that
  removal left: the note names both, and moving the kept ref out of `.forklift/removed-refs` lets
  the next `heal` rebuild from the copy.
- **`gc` and the other collections keep what a lost pallet ref's copy names.** A copy in
  `.forklift/pallets-copy` whose ref file was lost can name a head no ref names, and `heal`
  rebuilds the lost ref from it. `gc`, `store compact --all`, `scope prune`, and the sweeps that
  drop an absent object's record or a redacted chunk did not count such a head, so they freed what
  it named and the rebuild then refused. They now keep it while the store holds it. A copy beside
  a ref that still reads is not kept, since `heal` sets it back to its ref. `scope prune` counts
  what such a copy's unlifted work would read under the pruned path in a new `kept_for_copies`
  field, since no ref names that history to lift, and points at `heal`. Each of them, and the
  checks that judge what history a warehouse has lost, now refuses while the copy folder, a
  folder or entry in it, a copy, or the path of a copy's ref cannot be read, or a link stands at
  any of them, naming the path, rather than free what an unread copy may name.
- **`heal` keeps a removed path's record when a folder above it cannot be examined.** When a
  recorded path is gone, `heal` syncs the nearest folder above it that still stands, then clears
  the record. A folder it could not examine (no permission, an I/O error, a path too long, or a
  link chain too deep or looping) was taken for absent, so only the folders above it were synced
  and the record was cleared, though the entry's own folder may have stood unsynced. `heal` now
  names that folder and keeps the record. Only a name that is absent, or that opens something
  other than a folder, is still passed over.
- **A pack index `heal` rebuilds is recorded when its folder cannot be synced.** If the pack
  folder's sync fails after the rebuilt index is put in place, a durability taint now records that
  index, so the store is not trusted as durable until `heal` settles it, and `heal` says the index
  is in place but its folder could not be synced. Before, nothing recorded it, `heal` did not say
  so, and a later round of the same rebuild could move the sound index aside as damaged.
- **`forklift-server` keeps a warehouse whose path is not valid UTF-8 inside it.** The server now
  reads and writes under the warehouse's own path. Before:
  - On Unix, for a path holding bytes that are not valid UTF-8, the object store and the parcel
    graph were read and written under a copy of the path with those bytes replaced, wherever in
    the path they were: a different folder from the warehouse's. Some writes went to the real one, so objects could be written
    where they were then not found, and writing a pack was refused. Move that copy's
    `.forklift/objects` and `.forklift/graph` into the warehouse.
  - On Windows, for a name that is not valid Unicode, the whole warehouse root was the replaced
    copy, so everything the server wrote is there. Move that copy's whole `.forklift` into the
    warehouse.

  On Windows, the command-line client wrote a configuration file reached through a symbolic link
  whose target's path is not valid Unicode to the path with the invalid parts replaced, or failed
  where no such folder existed. It now writes the link's target.
- **A stack no longer drops a merge an unfinished undo was putting back.** An undo of the `stack`
  that completed a consolidation or pick, stopped after it moved the bay back and before it put the
  merge back in progress, left a bay where the next `stack` recorded an ordinary parcel, losing the
  second parent or the picked parcel's author, and where `park` took the merge's output away. A
  `pallet create`, `deliver` or `lower` there moved the bay on, after which the undo could not
  finish at all and the next `stack` lost the merge the same way. All of them, and `shift`, now
  refuse as `undo_unfinished` (exit 72), naming `forklift undo`, which finishes the undo (`--json`
  schema 61), except where a pallet delete was journaled after the stopped undo.
- **A `heal` that refuses still says what it noted about the records it settled.** When one run
  settles some recorded paths and refuses over the rest, it drops the settled ones from the taint,
  so a later `heal` never mentions them again. Their notes, such as a lost signature, or a lost
  metadata ref and what to do if a write to it just failed, used to be dropped with them; the
  refusal now carries them as `Note:` lines. The same holds for what a torn taint's rescan notes
  before it refuses.
- **`heal` no longer clears a torn durability taint over a lost ref or record.** When a taint
  record was torn, `heal` rebuilt it from the object store alone and dropped every other path the
  record still named, such as a pallet ref, the trust anchor or the held-heads record, so the
  taint could clear while that loss stood. It now restages each such path that is still there and
  keeps the ones that are gone, so `heal` refuses and names them, and a second `heal` treats them
  as it treats any other taint. Paths in the part of a torn record that cannot be read are still
  not recoverable.
- **`heal` no longer judges a nested pallet ref such as `fe/add` corrupt.** A recorded path is read
  as a loose object only when its whole path has a loose object's shape, so a pallet whose last two
  names happened to look like an object's hash was refused as corrupt on every `heal` and left the
  taint standing. The same reading now decides which objects a taint may yet restore when `heal`
  judges a damaged ref's head. `heal` also never rewrites a recorded path that is not made only of
  plain names (a `..`, a leading `.`, a root or a drive prefix), since such a path could lead
  outside the warehouse.
- **`heal` no longer reads or rewrites a file outside the warehouse through a symbolic link.** A
  recorded path made of plain names could still leave the warehouse when one of its folders, or the
  file itself, was a link: `heal` followed it, read the file it led to and could rewrite it.
  When `heal` restages a recorded path, it now follows no link inside the warehouse: it refuses,
  names the link and keeps the taint, even for a link that points nowhere, which used to read as a
  file that is gone. Two folders may still be moved behind a link to another folder: a bay's
  inventory folder and the configuration folder.
- **An `undo` that stops after putting the pallets back can be retried.** An `undo` of a `stack`,
  `consolidate` or `pick` puts the bay's position and the pallets back first, then the
  consolidation or pick that was in progress before. When one of those later writes failed, or the
  undo stopped before taking the operation off the journal, every retry refused with "has moved
  since that operation", and the operation could be neither undone nor retried. An undo now marks
  the journal entry before it changes anything, and a retry of a marked entry resumes from where
  the last run stopped. An entry no undo has started is now refused when the bay only looks like an
  interrupted undo's, where before one such bay was accepted. `abort`, with or without
  `--keep-files`, clears the mark, so an undo after it never writes the aborted merge back, and so
  does a `stack` that finds a pick empty and clears it.
- **After a `stack` finds a pick empty, `undo` can reach the operation before the pick.** Clearing
  an empty pick now settles the undo journal as `abort` does: when nothing but pallet deletes was
  journaled after the pick, its entry comes off. Before, every `undo` after it refused, since the pick its entry
  recorded was no longer in progress.
- `heal` checks every pallet that `--ref` and `--remove-ref` name before it changes anything.
  Before, an invalid name, or `--ref` naming a metadata pallet (`@<name>`), was refused only after
  the specs before it had already been written.
- When a write fails in a way that records a durability taint, the command now still puts back
  what it had already changed. This covers four cases:
  - a trust install whose office write failed puts back the previous trust anchor;
  - a metadata pallet write whose ref write failed puts its copy back as it was;
  - a pallet removal that failed puts back the undo journal and the tombstone list;
  - an `undo` whose put-back of a pallet failed moves the current pallet back to where the undone
    operation left it.

  Before, the taint left by the failure refused each of these put-backs, and the trust anchor or
  the copy was left at the new value beside an unchanged office or ref. The taint still stands
  afterwards, and `heal` is still needed. When putting the trust anchor back lands but its folder
  sync fails, the install's error now says the previous anchor was put back, not that the new one
  stands; when the install had created the trust file and its removal fails to sync, the error
  says the file was removed again.

  A pallet removal whose own journal or tombstone write failed after landing now puts that record
  back too. Before, the undo journal kept an entry deleting the pallet although the pallet was
  still there, and the tombstone list kept the pallet's tombstone. The error now says which record
  was put back. When a put-back itself fails, it says what reading the record back shows: that it
  holds what it held before but may not be durable yet, that it could not be put back, or that
  whether it was is not known.

  Two put-backs that follow no failed write of their own now land under a taint recorded since
  their command wrote, by another process or another write: `git mirror`, refused just before a
  push for content redacted or withheld during the run, puts its record of mirrored roots back, and
  a `load` refused for redacted content withdraws its incomplete-load marker. Before, the taint
  refused both, leaving the record naming the refused head and the marker naming the load. The
  mirror's refusal now says the record was put back, or what reading it back shows; before, a
  failed put-back replaced the refusal with the write's error. The run's last write of that record
  is made only when it changes what the record holds, so a run that leaves the record as it
  already reads still reports each pallet under such a taint, rather than only the taint; and when
  putting the exported ref back fails too, the message keeps the refusal and what became of the
  record.

  When that last write of the record does fail, for example under a taint recorded during the
  run, `git mirror` still reports every pallet: it fails with `mirror_incomplete`, the write's
  failure one more line of the message and the run's report in its details. Before, the write's
  error replaced the report. A refusal whose put-back of the record did not land no longer says it
  could not be put back while that last write may still land it; it says what the write did.
  When that write fails without putting the record back, the put-back is now tried again on its
  own, and in a lift's mirror, which has no last write, it is the only retry: it lands under the
  taint as the first put-back does, changes only the refused pallets' entries, and the message
  says what reading the record back shows. Before, the retry was only the ordinary write, which a
  taint standing at the run's end refused, so the record kept naming the refused head as the
  pallet's root and gc kept the redacted or withheld history it reaches. A refusal whose first
  put-back lands but may not be on disk durably yet now says the record "reads as put back", in
  the words of the later writes, rather than that it "holds what it held before".

  An `undo` of a `stack`, `consolidate` or `pick` whose put-back of a pallet failed in this way
  could not be retried, even after `forklift heal`: the current pallet and the bay's position were
  both left put back while the journal still held the undone operation, so every retry refused
  with "has moved since that operation".
  Now the current pallet is moved back where the operation left it, and the retry runs once
  `forklift heal` has cleared the taint. The move still runs the redaction check, and in a served
  or sparse warehouse it still reads the pallet's history; a read the taint refuses leaves the
  pallet put back, and the error then says whether a retried undo resumes from there. The same holds
  when the fetch scope changed while the undo ran, or when the record of sealed or unavailable
  content lost an entry, as it does in a cache warehouse when sealed content is read back in
  meanwhile: the pallet is then moved back by an ordinary checked write, which the taint refuses.
- `heal` no longer refuses forever over a durability taint that records a lost metadata ref copy
  (`.forklift/meta-copy/<name>`), as a crash can leave one after a metadata pallet's first write.
  When the ref beside it is a file holding a parcel hash, that part of the taint is resolved, and
  the copy is then treated as a lost copy on a warehouse with no taint: `heal` sets it to the ref's
  bytes, or says why it could not. Before, the taint named the copy as a shape it did not
  recognize, and the copy was left until the taint cleared, so every run refused the same way. A
  copy lost beside a ref that is lost, damaged, unreadable or not a file still refuses, and says
  which.
- Under `--json`, a `heal` whose reachability check cannot finish, with no damaged ref or inventory
  refusing, now says what the run repaired in the error's `message`, after the failure. Before, that
  error carried only the failure, so the repairs went unreported though they had happened. A heal
  whose inventory step fails with an uncoded error (a shard store that cannot be listed, a rebuild
  write that fails) now says every repair the same way, where it said only the recovery of an interrupted
  operation. A failed reachability check after a run that did nothing no longer prints "Nothing to
  heal" before it.
- A `heal` that clears a durability taint and then stops, for damaged tombstones or another refusal
  later in the run, now says in its error the taint it cleared, with the paths it stored again or
  resolved and its notes, and every repair made after the taint in the order the run made it: a
  trust file restored only then, and, when a damaged merge record's repair fails after it, the
  recovery of an interrupted operation. Before, those stops left them out, and with the taint's
  files gone no later run reported them. A note quoting a refusal is said once, as prose.
- **`heal` restores a damaged record of a merge in progress from a copy kept beside it.** Every
  write of a consolidation's state, its out-of-scope skeleton or a pick's state now leaves a copy
  (`consolidation-copy`, `consolidation-skeleton-copy`, `cherry-pick-copy`), and `forklift heal`
  writes a damaged record back from it when the copy reads and agrees with where the bay stands,
  reporting it in `merge_state_restored` (`--json` schema 55). The refusal of a damaged record
  names `forklift heal` while that can run, and `abort --keep-files` (or `abort` for the skeleton)
  once no copy can be used. Under an interrupted merge or pick, heal removes a record no copy can
  restore, since finishing that operation drops it anyway. A consolidation records its skeleton's
  digest, so a skeleton left by another merge is refused as damaged. The consolidation state's
  format changes: a merge in progress written by an older Forklift is refused.
- **A merge no longer starts over one in progress.** `haul consolidate`, and the merge a `lower`
  makes, refuse while a consolidation or pick is in progress in the bay, and a `lift` there makes
  no merge of its own and stops as diverged; `haul consolidate` over a conflicted consolidation
  whose files were resolved used to write a second merge's record over the first one's.
- **A server's `500` no longer names its files.** A request that failed on a fault of
  `forklift-server`'s own answered with the failure's own message, which could carry the server's
  absolute paths, such as a pack index that does not parse or a damaged ref. A `500` now carries a
  fixed message and no code, and the cause goes to the server's log. A batch fetch that would have
  to carry an object over the ceiling is refused with a `422` and its code, not a `500`, so the
  client stops on it rather than retrying. A warehouse whose locks could not be taken is refused
  with a `503` that no longer names the lock file or the process holding it.
- **A damaged record of a merge in progress is refused with a command that ends it.** A garbled,
  cut or digest-mismatched consolidation or pick state file was refused in prose that said to
  remove the file by hand. Every reader now refuses it with `merge_state_damaged` (exit 68,
  `--json` schema 54) and names `forklift abort --keep-files`, a new form of `abort` that drops the
  record without reading it and leaves every file as it is, so the next `stack` records them as
  an ordinary parcel and `undo` reaches the operation before the merge. A damaged consolidation
  skeleton names the plain `forklift abort`. The abort's own refusals, for a pallet that moved or
  a source parcel it cannot read, name `abort --keep-files` too.
- **A lost or damaged checkout scope is refused with a remedy, and `heal` restores it.** The scope
  file of a sparse warehouse's working tree or of a scoped bay, deleted or garbled, was refused with
  only a way out that discarded the checkout: clone again, or remove the bay and add it again.
  Every reader now refuses it with `checkout_scope_damaged` (exit 67, `--json` schema 53). Every
  scope write leaves a copy (`scope-copy`) beside the scope file, and `forklift heal` in that
  checkout writes it back, unless the copy names a path the warehouse never fetched or would leave a
  committed or untracked file outside the checkout, where it could never be stacked again. Then it
  changes nothing and names the files, and `heal --scope <path>` sets the scope to the paths the
  checkout held, refused unless they match what is on disk and in the store.
- **A server's damage refusals no longer name the server's directories to clients.** The
  `tombstones_damaged` refusal a client got quoted the full path of the damaged tombstone list or
  served mark on the server's disk. The server now sends a fixed message for every damage code, as
  it already did for six of them, and keeps the reader's own message, path included, for its log.
  When only the mark was lost or damaged, `forklift-server tombstone repair` also reported "Kept 0
  entries of the old list" over a list it had left untouched. It now says the list read whole and
  was left as it was.
- **A damaged inventory metadata file is refused with a remedy, and `heal` rebuilds it.** The
  inventory's record of which folders hold staged content, cut short, zeroed or with a byte
  flipped, failed `load`, `unload` and `status` with an uncoded error, and `heal` found nothing to
  heal. Every reader now refuses it with `inventory_damaged` (exit 66, `--json` schema 52), and
  so does a deleted record while the staging area still holds staged content. `forklift heal`
  rebuilds the record from every folder it can find whose staging is on disk: the damaged file's
  lines that still read, the working tree, the tree the bay's files stand on, and the trees an
  interrupted operation names. It writes the record only when that accounts for all the staging on
  disk and it read every one of those trees. Otherwise it writes nothing, finishes its other
  repairs, and refuses naming what it could not account for. `heal --inventory` then writes the
  record anyway, and the staging no folder matched is no longer registered.
- **A damaged configuration file is refused with a remedy, and `heal` mends the warehouse's
  own.** A configuration file holding bytes that are not text, or zeroed, failed every command
  with a raw read error and no way out. Every reader now refuses it with `config_damaged` (exit
  65, `--json` schema 51), as it does a file cut short so that its last line no longer parses. In
  the warehouse's own file the next step is `forklift heal`, which rewrites the file when the
  damage provably cost no setting, for instance a garbled comment, and the rest of the file is
  valid, keeping its comments. Otherwise
  it changes nothing and names the entries the damage may have touched. `heal --config` then keeps
  only the entries the damage provably spared. A section that loses one entry loses all of them,
  so a remote's address is never kept without its token. The damaged bytes are set aside as
  `config/warehouse.toml.damaged`, with the file's own permissions. The report names what was
  dropped by line and key, and never prints a value. A file with a mistake made by hand keeps its
  "fix the file by hand" refusal and does not stop `heal`, which never writes over a file it
  cannot read.
- **A lost or damaged bay position is refused with a remedy, and `heal` rebuilds it.** A bay
  whose position file was deleted, cut short or garbled failed every command with a raw read
  error and no way out, and `prepare` over a deleted one silently put the bay on `main` with no
  parcel. Every reader now refuses with `bay_position_damaged` (exit 64, `--json` schema 50) and
  `forklift heal` as the next step, and `prepare` refuses the same way. Each position write also
  leaves a copy beside it, and `heal` rebuilds the position from that copy, or from an
  interrupted operation. With neither it lists the pallets, and `heal --position <pallet>` puts
  the bay on that pallet's head. A position or copy a newer version wrote is never written over.
- **A remote refuses history that names an object as a kind it is not.** A ref update whose new
  history named a folder's tree or a large file's piece at a file entry, or a plain file's
  content as a large file or one of its pieces, was taken, and the pallet then pointed at history
  nothing could read. Both servers refuse it with `object_kind_mismatch` (exit 63, `--json`
  schema 49), naming the object, the path and both kinds. The serverless server records each
  object's kind as it stores it, which is AWS format 3: a format 2 warehouse is refused and must
  be made again under a new id.
- **`heal` no longer sends you to a backup over a load you never stacked.** When the store lost the
  content of a staged file, `heal` refused with exit 58 (`objects_lost`), saying history still
  reached it and telling you to restore from a backup or clone afresh. Now `heal` stores lost
  content again from the working tree wherever a file there still holds it, staged or stacked, and
  lists the paths. When only staged content reaches what is still lost, the refusal says so, names
  the paths, and its next step is `forklift unload` on each; content another bay stages is named
  with the bay, whose own `heal` stores it again or names what to unload there. `--json` carries
  `restored_from_working_tree`, and `objects_lost` gains `staged_only`, `staged` and
  `staged_elsewhere`.

- **A refused `scope fetch` or `clone --only` of a file no longer stores it.** `scope fetch
  docs/guide.md`, naming a file rather than a directory, was refused as not a directory but had
  already downloaded the file across its history, so `show` then read it outside the fetch scope.
  `clone --only docs/guide.md` did the same, and a resume of that clone at a corrected scope kept
  the file. Both now check the path before storing anything, and the refusal stores nothing of it.

- **An object folder that cannot be listed is reported, not read as empty.** Matching a short hash
  or salvaging a damaged pallet ref skipped a folder of the object store it could not list, so a
  typed prefix was answered "No object with hash … exists", and `heal` could judge that a damaged
  ref's bytes named nothing and rebuild it from older evidence. Both now fail naming the folder,
  and `heal` leaves such a ref alone, saying its salvage is unknown. The store's other listings
  now name the folder too.

- **A power loss no longer drops a folder that was just written into.** The first object, ref or
  shard written into a new folder under `.forklift` synced the folder but not its own entry in the
  folder above, so a power loss soon after could drop the folder, and every file in it, while a
  pallet head written later still named what was in it. Clients and forklift-server alike now
  sync every folder from the one written into up to `.forklift`.

- **The AWS head no longer stores a file or a chunk under a second hash.** A client uploading
  straight to the AWS head's storage could respell a file's or a chunk's header, and the head
  stored it under the new hash, where a redaction of the file's own hash did not reach it. The head
  now refuses any upload that is not exactly the bytes Forklift writes, as forklift-server does;
  a batch fetch of such an object already in a bucket is refused with a `422` naming it, not an
  internal error.

- **On Windows, a delete no longer fails at once on a file another program is reading.** A search
  indexer, an antivirus scanner or an editor that opens a file without letting others delete it
  used to fail any Forklift command that removed that file or a folder holding it, such as a
  sweep, a repack or a bundle install. Deletes now wait up to a second for such a hold
  to lift, as renames already did, and fail with the same error only if it outlasts that.

- **A load, unload or remove next step for a path starting with `-` runs as printed in Windows
  PowerShell.** Such a path used to follow `--`, and Windows PowerShell 5.1 splits an unquoted
  argument that starts with `-` at its first dot, so `forklift unload -- -draft.txt` reached
  Forklift as two paths. These next steps now spell it `./-draft.txt` instead, on every platform.

- **Three more next steps quote the path they name.** The next step of an `incomplete_load`
  refusal, of `restore` on a file whose removal is staged, and of an inventory that cannot be read
  used to paste the path in bare, so a path with a space or a character a shell reads specially
  gave a command that did not run as printed. They now quote it for a POSIX shell and spell a path
  starting with `-` as `./<path>`. On Windows, where no quoting reads such a path as one argument,
  they print a placeholder instead and say to quote the path for your shell. All three now name
  the path relative to the working tree's root and say to run the step from there, and an
  `incomplete_load` over several paths names a command for every one of them, not only the first
  three.

- **The `restore --confirm`, `scope prune --confirm` and `bay remove` next steps run as printed on
  Windows.** They used to single-quote a name for a POSIX shell, which `cmd` reads literally, and
  to put a name starting with `-` after `--`, which Windows PowerShell 5.1 splits at its first dot.
  A path starting with `-` is now spelled `./<path>` on every platform. On Windows, a path is
  printed as typed when it holds only letters, digits, `.`, `_`, `-`, `/`, `\` and a drive's `:`;
  any other path becomes a `<path>` placeholder, and the message names the path to put in its
  place. A bay folder whose name holds anything else there, or starts with `-` and holds a dot,
  is left to be removed by hand, as one no shell can spell already was. The `staged_content_missing`
  next steps and the refusal for an unreadable chunked file's recipe now also say to run the
  command from the working tree's root.

- **A read from a remote no longer fails on a connection the remote had already closed.** When a
  remote or a gateway in front of it closed an idle connection the client was about to reuse, the
  `GET` of an object, a subtree, a signature, a bundle or the handshake failed the command with
  "connection closed before message completed". The client now sends such a `GET` again, up to
  three times in all, when its connection closed within a second of the request starting. A
  connection that closed later, after the remote had worked on the request, is not resent, nor is
  any other kind of request, or a `GET` that timed out or could not connect.

- **forklift-server writes plain-text logs when stderr is not a terminal.** Its logs used to carry
  colour escape sequences into a log file or a service manager's journal; they are now coloured
  only on a terminal.

- **`git export` and `git mirror` in a server's own root leave out content its host withholds.**
  Run in a forklift-server root, both used to write a file the host withholds into git while the
  server still held its copy, and to fail on the missing object once it had deleted it. They now
  leave the file out of each commit they write, as they do for an applied redaction, and name it
  with the host's statement (`withheld_here` in `--json`); a mirror's commits already in git, and
  a branch whose tip has not moved, keep it. A takedown or redaction recorded while either runs
  fails the export, or that run's mirror pallets, before git holds it; run it again. `--json` schema is now 41.
- Every parcel `stack` and `pick` record has a description. `stack` without `-m` refuses instead of
  recording a parcel with none, unless it completes a consolidation or pick in progress, which
  supplies one. `pick` of a parcel with no description needs `-m`. A blank `-m` on `stack`, `pick`
  or `deliver` is refused.
- `forklift-server` authenticates from a request's headers before reading its body, so an
  unauthenticated peer can no longer hold server memory by opening large uploads.
- A served root's meta pallets never move back to an ancestor.
- Every `.forklift` folder ignores itself for git, so `git add -A` in a colocated repository never
  stages a remote token.
- A read that overlapped a `store compact` in another process no longer refuses a healthy
  parcel's signature as unreadable. The compact had merged the signature table the read was about
  to open, and deleted it. The read now looks again and finds the signature in the merged table.
  A pack file that was replaced and deleted the same way is no longer read as a damaged pack.
  A pack folder that keeps changing under eight reads in a row is refused with "kept changing
  while it was read"; run the command again once the compact has finished.
- Many silent-loss, case-folding, durability and trust-verification fixes. Pull request titles from
  #152 to #343 have the detail.

## [0.3.1] - 2026-10-16

### Added

- `self-schema` describes the command surface as a Pult manifest.
- The `lonic_json` envelope; usage errors are documents under `--json`.
- Progress events and MCP progress notifications for long operations.

### Changed

- `trust_changed` refusals carry details, and `accept-regenesis --confirm` binds the value.

### Fixed

- Many fixes to `heal`, garbage collection and config writes.

## [0.3.0] - 2026-07-27

### Added

- An OpenTofu reference deployment for the AWS serverless head.
- `heal` recovers vanished objects from the remote and no longer wedges in sparse warehouses.

### Fixed

- `compact` verifies content on the way into a pack and skips corrupt objects instead of aborting.
- An orphaned pack index no longer wedges the warehouse.

## [0.2.1] - 2026-07-14

### Added

- A verified query engine over parcels.
- Reaching a remote over Tor, with per-remote SOCKS routing for `.onion` addresses.

## [0.2.0] - 2026-07-13

### Added

- Sparse warehouses: fetch only what a task needs, and forget what it no longer does.
- `show` prints one file's content at a revision.

### Changed

- The AWS head is locked by default.

## [0.1.7] - 2026-07-09

### Added

- The `fl` short alias.

## [0.1.6] - 2026-07-08

### Changed

- Repository history was restarted. Tags before this one are not ancestors of later ones.

## [0.1.5] - 2026-07-07

### Added

- `store`, an object-store health command.

### Changed

- Every object read verifies its Blake3 hash, and writes are durable before anything destructive
  across power loss.

## [0.1.4] - 2026-07-07

### Changed

- `compact`, `consolidate`, `diff` and `audit` run across all cores, and reads got a content-addressed
  cache.

## [0.1.3] - 2026-07-07

### Added

- The AWS serverless head.

### Fixed

- `import-git` no longer crashes on non-UTF-8 history.

## [0.1.2] - 2026-07-05

### Fixed

- Self-update pins the resolved version and no longer reports success it did not have.

## [0.1.1] - 2026-07-05

### Added

- Hauls: pull requests with signed reviews.
- Git-compatible command aliases, and a Dockerfile for `forklift-server`.

## [0.1.0] - 2026-07-05

First release: signed parcels, bays, journaled `undo`, `import-git` and `export-git`, optimistic lift
and self-update.
