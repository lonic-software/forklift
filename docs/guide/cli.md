# The forklift CLI — user guide

Every command forklift ships, organized by what you're trying to do. If you know
git, the [terminology map](README.md#the-warehouse-model-in-one-minute) will get
you oriented fast.

Conventions in this guide:
- `forklift <command>` — the everyday commands have a short alias, shown in the
  [command list](../generated/commands.md) and in each command's `forklift help <command>`,
  and any command can be typed by a unique prefix of its name
  ([Typing less](#typing-less-unique-prefixes)): `forklift ha rev` is `forklift haul review`.
- Four global flags apply to every command: `-v`/`--verbose` (more detail),
  `--json` (machine output — see [Machine & agent output](#8-machine--agent-output)),
  `--no-pager` (see [Paging](#paging) below) and `--color` (see [Color](#color)).
- `forklift help` lists everything; `forklift help <command>` explains one command
  (subcommands work too: `forklift help office admit`).

Contents:
1. [Getting started](#1-getting-started)
2. [Tracking changes](#2-tracking-changes)
3. [Inspecting history](#3-inspecting-history)
4. [Branching and merging](#4-branching-and-merging)
5. [Parking work in progress](#5-parking-work-in-progress)
6. [Working with remotes](#6-working-with-remotes)
7. [Identity, signing, and agents](#7-identity-signing-and-agents)
8. [Machine & agent output](#8-machine--agent-output)
9. [Configuration reference](#9-configuration-reference)
10. [Command & alias reference](#10-command--alias-reference)
11. [Exit codes](#11-exit-codes)

---

## 1. Getting started

### `prepare` — create a warehouse

```sh
forklift prepare
```

Creates `.forklift/` in the current directory: the object store, the inventory,
the config folder, the pallets folder, the default pallet `main` (unborn until
your first `stack`) and a warehouse config file. It also writes `.forklift/.gitignore`
holding `*`, so where the directory is a git working tree too, `git add -A` stages
nothing of `.forklift/`, the remote token in its config included; `clone` writes one too,
and `bay add` writes one into the bay's `.forklift/`. A `.forklift/.gitignore` already there is kept
as it is. It writes no `.forkliftignore`,
as `git init` writes no `.gitignore` — see [ignore rules](#ignore-rules--files-forklift-shouldnt-track).
Idempotent —
running it in an existing warehouse only creates what's missing. `-v` lists each
piece created.

The last thing `prepare` writes is `.forklift/warehouse`, a marker saying the folder
is a complete warehouse and what it holds: everything (`full`), or, for a clone
made with `--only` or `--cache`, only part of it (`sparse` or `cache`). Nothing changes
the mode afterwards. The marker is kept twice, beside `.forklift/warehouse-copy`, and
ends in a digest of its own bytes: a marker that is deleted or damaged is read from its
copy and rewritten by the next command. A marker written by an older Forklift, before
it carried a digest, is refused: make the warehouse again, by cloning it again or by
preparing a new one and lowering its history into it. Every command needs the marker:
a `.forklift/` with neither file is no warehouse, and commands run there refuse with
`not_a_warehouse` (exit 3) and a next step that names the folder; one whose marker is
damaged with no whole copy is refused as damaged, and never answered with `prepare`. An empty `.forklift/` is one `prepare` can take; when it
sits inside another warehouse, the next step says to remove it first, so the folder
uses that warehouse. `prepare` refuses a `.forklift/` with something in it but no
marker or its copy: move it aside, run `prepare`, then import the history again
(`git import <git-repository>`) or clone it again. It refuses a bay's folder too. A new `.forklift/` (or one that is there but empty) is built under the name
`.forklift.tmp~<pid>-<n>` and renamed into place when it is complete, so an interrupted
`prepare` leaves no half-built warehouse, only that folder. It is never tracked, and
the next `prepare` in the same directory removes it; one it cannot tell is abandoned
is left for you to delete.

### `upgrade` — move a warehouse to this version's format

```sh
forklift upgrade
```

The marker also records the warehouse's [format](../format/WAREHOUSE_FORMAT.md), and a
version of Forklift reads exactly one. Every other command refuses a warehouse in an older
format with `warehouse_format_older` (exit 40) and names this command, when this version can
upgrade that format. `upgrade` moves the
warehouse, with all its bays, one format at a time to the one this version reads, and
finishes an upgrade that was interrupted: run again, it resumes where it stopped. A warehouse
already in this version's format is left as it is ("Nothing to do.").

Run it in the warehouse's own working tree; in a bay it names the warehouse to run it in. It
needs the warehouse to itself, so it refuses at once with `warehouse_in_use` (exit 45) while
any other Forklift command, in the warehouse or a bay, or a server serving it has it open. A
format older than any this version upgrades is refused with the way to make the warehouse
again, and a newer one with the advice to update Forklift. Upgrades are one-way. Format 1 is
the first format, so there is nothing to upgrade yet.

### `git import` — migrate a git repository

```sh
cd my-git-repo
forklift prepare
forklift git import .
```

One-way migration of a git repo's history into the warehouse: git commits become
parcels, trees become trees, blobs become blobs, and each **local branch becomes a
pallet** (git's author/committer split maps onto forklift's author/stack). An author or committer
becomes the operator id of their git email; the git name is not kept, since forklift records no
names (so `git export` later writes that email as the author name). A branch's pallet
name is its name lowercased, with every character a pallet name does not allow replaced by `-`,
and any part that would then start with `-` prefixed with `branch` (`@wip` becomes `branch-wip`).
Before anything is converted, the import refuses, naming the branches, when a mapped name is
still not a valid pallet name (a branch `con`, or a part ending in `.`), when two branches map to
one name (`Feature` and `feature`), when one mapped name would be a folder of another (`a+b` and
`a-b/x`), or when the name is already a pallet here or nests with one. Git's HEAD
branch is checked out; git itself never stages `.forklift/`, which ignores itself (see
`prepare`), and forklift always ignores `.git`, so a colocated repo reads clean with no rule
written anywhere. The repo's `.gitignore` files are honoured as they stand. Requires `git` on your PATH. The imported history is **unsigned** (it
predates trust) — import into a fresh warehouse, then `office enroll` to anchor it as the
legacy boundary (a later `audit` then tolerates the imported parcels as legacy). Submodules
(gitlinks) are skipped with a warning. A file or directory name that is not valid UTF-8, or that
is not one path component (`..`, a name containing `/`), stops the import with an error naming it
and its directory, rather than being imported under a different path; so does an entry at any
depth that some file system opens as `.forklift` (`.Forklift`, `.forklift.`). For agents, this means a project can be moved onto
forklift with one command. [Switching from git](switching.md) walks through it end to end, with
what the import leaves behind.

Git's tags come along, unsigned like the history. An annotated tag keeps its tagger's email, its
date and its message, and a tag of a tag is followed to its commit. Git keeps a tag's signature
at the end of its message, and that signature signs git's object, so the import drops it and
says how many tags carried one. A lightweight tag has no tagger, date or message, so it is
recorded by your configured operator, dated by the import. The import leaves out, naming each
with why (`skipped_tags` under `--json`; the recorded names are `tags`): a tag Forklift cannot
name (a name with `/`, say), a tag over a tree or a blob, a tag over a commit on no local branch
(a tag never brings history of its own), a name a tag already here holds, since tag names are
immutable, and a tag that does not fit in the 512 KiB one metadata entry may take. `office enroll`
keeps the imported tags, as it keeps the history.

Forklift stores a file's bytes as they are and converts nothing on checkout, so the history
keeps the bytes git stored. Git rewrites some files as it checks them out: LF to CRLF under
`eol=crlf`, under `core.autocrlf=true` (Git for Windows' default, which converts every text
file), or under `text` with `core.eol=crlf`; an `ident` expansion; a smudge `filter` such as Git
LFS; a `working-tree-encoding`; and, under `core.symlinks=false`, a symlink written as a plain
file. Such a file does not hold its imported content. The import checks every working file
against the imported tree, so such a file reads `modified` from the first `stocktake`, the same
way an uncommitted edit does, and the import warns, naming the files (`--json` lists them all as
`unheld`). Like any unstaged change, it must be settled before a command that needs a clean
working tree, in one of two ways: `load` and stack it to track the file as checked out (under
`core.autocrlf=true` that stacks every text file with CRLF line endings), or, for a file you did
not edit, `restore --confirm` it to write the imported content back, discarding what the file holds (a
colocated git checkout may then list it as modified; a symlink is restored only where one can be
created). The import does not refuse such a repository: git.git itself converts its `.bat`
files.

A large history lands hundreds of thousands of objects at once — the case the loose store
is slowest and largest in — so the imported objects are written **straight into native
packs** ([`store compact`](#store-compact--pack-the-object-store)'s format, without the detour through
one loose file per object), delta-compressing successive versions of files and directory
trees on the way in. The store arrives dense and you never have to remember to `store compact`
it. Pass `--no-compact` to store loose objects instead (e.g. to inspect the raw store or
benchmark the loose baseline). Because that packing only ever sees one file's own history as
it streams in, `git import` tips a one-line suggestion (also visible from `store`) that a
one-shot `store compact --all --redelta` could shrink the result further by delta-compressing
across the whole store, including similarity a per-path pass cannot see.

Refuses in a scoped (sparse) bay (see `bay add --scope` below): importing builds
every pallet's history straight from the git tree, bypassing the sparse overlay entirely,
and materializes the whole imported HEAD — not a sensible operation to scope. Run it from
a full workspace.

### `git export` — migrate back to git

```sh
forklift git export ../my-repo-in-git
```

The reverse of `git import`, and the **escape hatch**: parcels become commits, trees become
trees, blobs become blobs, and each **user pallet becomes a branch** (git's HEAD is set to
the current pallet, and its working tree is checked out). The point is that trying forklift is
reversible — your code history is never trapped. Requires `git` on your PATH; the target path
must be empty or new. [Leaving Forklift](leaving.md) walks through it end to end. Author
identity round-trips as the on-chain **identifier** — forklift records no display names
(zero-PII by design), so the git author name is that identifier (or `forklift`, when
the identifier holds nothing git keeps in a name). Dates are written in UTC (`+0000`), and git has
no date before 1970, so a parcel stamped earlier exports as 1970-01-01.

**Lossy in this direction**, and it says what it drops. Git has no home for the meta pallets other
than `@tags`: the signed office (`@office`), approvals and provenance (`@manifest`), hauls and their
reviews (`@haul`) and custom metadata (`@kv`), nor for the signatures on parcels and tags. The
export's last line names each one the warehouse (or its remote) holds; `--json` lists them as
`not_exported`. Parked work (`park`) is on no pallet, so it is not exported either; a warning counts
it (`parked`). A file whose redaction this warehouse applied (`redact`) is left out
of each commit that carried it, with nothing in its place; the export names it with those parcels
(`redacted` in `--json`), and so does `git mirror`, under the first pallet whose export wrote
those commits. A commit a mirror wrote before the redaction applied keeps the file. A file whose
content this warehouse lacks because the host of a remote withholds it (`stocktake` lists it as not
checked out) is left out the same way, and named with the host's statement (`withheld` in `--json`);
`git mirror` takes the remote's history without such content, as `lower` does. Once the content
is back in the warehouse, the next commit a mirror writes holds the file again; the commits written
without it stay as they are. (The mirror keeps a log of the git folders it wrote without such a
file, `forklift-withheld-trees` in the git repository's folder, so it never reuses one.) Run in a
server's own root, an export or a mirror also leaves out a file whose content that server's host
withholds (`forklift-server withhold`), whether or not the server still holds a copy, and names it
with the host's statement (`withheld_here` in `--json`). A commit a mirror wrote before the
withholding began keeps the file. If content is withheld or a redaction applied while either runs,
an export fails and removes what it wrote, and a mirror fails each pallet it had not pushed yet;
run it again to leave that content out.

Only what this warehouse holds is exported, so with a remote configured, the export also asks the
remote for its pallets. Each one the export has no branch for as it stands there (none of that
name here, or one behind or apart from the remote's) gets a warning naming the `lower` that brings
it here (`remote_left_behind` in `--json`), and so does the remote's `@tags` when it has tags this
warehouse lacks. A fresh clone holds only the pallet it checked out, so
leaving from one without this would silently lose the others. A remote that cannot be reached does
not fail the export: one warning says the check could not be made (`remote_unchecked`).

Each tag on an exported parcel becomes an **annotated git tag** over that parcel's commit, with
the tag's message and date, and as tagger the operator the office binds its signing key to,
written as an author is. Git cannot check a Forklift signature, so the tag's last line names the
key that signed it. An unsigned tag (one recorded before the warehouse enrolled) is exported too,
with the operator it declares as tagger and a last line marking it unsigned instead of naming a
key, so it needs no office. A signed tag is left out, and named in a warning with the reason, when
this warehouse's office does not hold its key or cannot be read. Any tag is left out the same way
when its parcel is on no exported branch (a deleted pallet's), when git does not accept its name
(`a..b`, `v1.lock`), when the name of another tag that would be exported differs from it only in
case (`v1` and `V1` would share one file on macOS and Windows), or when this build cannot read it.
If the tags cannot be read at all, the branches are still exported, with one warning.

The export is deterministic: the same history exports to the same commit hashes on any
machine, whatever your own git configuration says (it is shut out of every object write).
Each commit message ends in a `Forklift-Parcel: <parcel> export/<N>` line naming the parcel
it came from and the export format it was written in, and each tag message in a
`Forklift-Tag-Signer: <key> export/<N>` line (`Forklift-Tag-Unsigned: export/<N>` for an unsigned
tag).

### `git mirror` — keep a git remote in step

```sh
forklift config set mirror.url git@github.com:me/project.git
forklift git mirror
```

A continuous, one-way `git export`: each pallet the Forklift remote holds becomes the git
branch of the same name at `mirror.url`, with the same commits `git export` writes. Only what
the Forklift remote holds is mirrored, never a parcel you stacked but did not lift. The
pallets are those in `mirror.pallets` (comma-separated), or every pallet the remote holds when
it is unset. Requires `remote.url` and `git` on your PATH.

The export is kept in the warehouse's own git repository, `.forklift/mirror.git`, and each run
exports only the parcels added since the last one. The first run in a warehouse exports each
pallet's whole history, and for a pallet you never lowered it first fetches that history from
the remote; the warehouse then keeps it, so the cost is paid once. Set `mirror.pallets` to
narrow it. Fetches and pushes run under your own git configuration, so your credential helper
and ssh keys work as they do for `git push`, but they run no git hooks. A relative `mirror.url`
is read from the warehouse's root folder, from every bay. A URL beginning with `-` is refused.

**Never by force.** Each pallet's git branch is fetched and compared with the export first:

- git's branch is missing or behind the export: it is pushed, as a fast-forward;
- git already holds the export: nothing to do;
- git is ahead, at a later lift another warehouse mirrored: nothing to do ("already ahead");
- git holds a commit that is not part of the export (someone pushed to the branch directly):
  the pallet is refused as **diverged**, naming the commit, and nothing is pushed. Return the
  branch to an ancestor of the export, then run `forklift git mirror` again;
- git's branch was written in another export format (a different Forklift version): refused as
  **layout skew**, naming both formats.

If git's branch moves while a push is in flight, the run fetches again and re-compares, up to
three times. A push git declines for any other reason (a protected branch, a hook) is reported
with git's own message.

After a successful `lift`, the lifted pallet is mirrored too when `mirror.url` is set and
`mirror.auto` is on (the default), and the outcome is a line of lift's report (the `mirror`
field under `--json`). A mirror failure never fails the lift: the lift has already landed, and
the next lift of that pallet or `forklift git mirror` catches git up. Inside a lift, git may not
prompt for credentials; one that would fails at once and is reported.

A pallet whose name git does not accept as a branch name (`feature.lock`, `a..b`) is skipped,
as is one in `mirror.pallets` the remote does not have; neither is a failure. `git mirror` fails
with `mirror_incomplete` (exit 33) when any pallet is refused or its push fails, or the run's last
write of its record of mirrored roots fails, after the others went through; under `--json` the error's `details` carry the whole run's report. The
signed office, the `@manifest` and signatures are not mirrored: git has no equivalent.

Tags follow the pallets. Each tag the remote holds, verified like its heads, whose parcel is on a
branch now in step with git is pushed as the annotated tag `git export` writes for it (`tags`
under `--json`; one git already holds is counted in `tags_in_step`). A tag never brings history
of its own: one on a parcel no in-step branch holds is left out, as is one git cannot keep (an
invalid ref name, or a name differing from another tag only in case), each named in
`skipped_tags` without failing anything. A tag git already holds as another object is never
forced: it is listed in `refused_tags` and fails the run with `mirror_incomplete`, until git's tag
is deleted or renamed. A lift pushes the tags on the pallet it mirrored, checked against the
local office, which a lift does not bring up to the remote's: while the remote's tags hold a key
admitted since, the lift mirrors no tag and says to run `git mirror`, which does. A refused tag
is only reported by a lift.

A head
is exported only once its history verifies against the trust anchor: with one held, against it
and the office, which first catches up with the remote's as a `lower` takes it; with none held,
against the anchor the remote serves, which a mirror never installs. A head that does not
verify is that pallet's failure (`history_unverified`), and a changed, stripped or diverged
trust refuses the run as it would a `lower`. Refuses
in a scoped bay or a clone made with `--only` or `--cache`, which may hold only part of
each tree. Two runs never share
the mirror: a run that finds another in progress reports it busy and stops.

If `git mirror` reports that `.forklift/mirror.git` holds something it did not write, delete that
folder and run `forklift git mirror` again: it exports everything once more, byte for byte the same,
so git receives nothing it already holds.

### `config` — who you are, and settings

Identity is zero-configuration: if you never set anything, an opaque operator id
(a UUID) is minted on first use and your history is pseudonymous. Forklift records
no names: `history`, `blame`, `tag` and `office list` show a name only when the
remote's directory supplies one for an id, and the id otherwise. To act under an id
of your choosing, set it:

```sh
forklift config set --global operator.identifier ada@example.com
```

`config` is a family of four operations:

```sh
forklift config                       # list every known key and its value (same as config list)
forklift config get <key>             # print one value
forklift config set <key> <value>     # set a value (warehouse scope)
forklift config unset <key>           # remove a value
```

- Add `--global` to any of them (`config list --global`, `config set --global <key> <value>`)
  to target your per-user config (`~/.forkliftconfig`) instead of the warehouse. Reads consult
  the warehouse first, then fall back to global. Outside a warehouse, only `--global` works.
- Unknown keys are rejected (a typo can't silently do nothing).
- The known keys are listed in [Configuration reference](#9-configuration-reference).

### Ignore rules — files forklift shouldn't track

Forklift reads ignore rules the way git does. Every `.gitignore` in the working tree applies to its
own folder and everything below it, a deeper one winning over a shallower one, and every line means
what it means to git: `build` hides a file or folder of that name at any depth (and not
`rebuild.rs`), `/build` only the one at the root, `build/` only folders, `*.log` any `.log` file, and
`!keep.log` brings one back. Nothing is brought back below a folder that is itself ignored. A
project arriving from git keeps its rules with no conversion.

A `.forkliftignore` at the warehouse root holds rules only forklift follows. Its lines are
gitignore lines too, matched from the root, and it is read after every `.gitignore`, so it wins
over them: `!.env.example` keeps a file a `.gitignore` hides. A line starting `re:` is a
**regular expression** matched against the whole `/`-separated path from the root, as if it began
with `^` and ended with `$`: `re:build` means the path `build` and nothing else, and
`re:src/.*\.gen` every `.gen` file under `src`. `!re:` brings paths back. To ignore a file whose
name begins with `re:`, write `\re:`.

```
# a folder called target at the root (not targets.txt)
/target/
# any .log file, at any depth
*.log
# generated sources, by regex
re:src/(api|model)/.*\.gen\.rs
```

Matching is case-sensitive on every system, so a rule hides the same paths on every machine; on a
volume that ignores case, git can disagree about a name that differs only in case. Forklift reads
no global ignore file (`core.excludesFile`) and not `.git/info/exclude`: rules outside the tree
would let two machines disagree about what is untracked.

Both files are **tracked content**: `load` and `stack` them, and their rules travel with the
history — a `clone` or `lower` brings the remote's rules along. Only `.forklift/` and the
`.forklift.tmp~<pid>-<n>` folders an interrupted `prepare` or `clone` leaves (at any depth) are
always ignored whatever the rules say; `.git`, a folder or a file, is ignored at any depth by a
rule no file can remove, but unlike those it ignores only untracked paths, as the next paragraph
describes. `.github` and `.gitignore` are ordinary content. The root `.forkliftignore` is in every
sparse scope, whatever its prefixes: a `clone --only` checkout fetches and materializes it, so its
rules apply there too and an edit to it stacks like any in-scope file.

`stocktake` lists an untracked folder as `folder/` only when `load .` would stage something in it:
a virtual environment whose `.gitignore` holds `*`, or a folder holding only ignored files or empty
folders, is not listed.

A `.gitignore` that is a symbolic link or a folder contributes no rules, as in git. Forklift
refuses to read `.forkliftignore`, and stops, when it is a symbolic link, when a line in it or in a
`.gitignore` is a leftover conflict marker (consolidating two edits of the file writes them, and the
lines between the markers would apply both sides' rules at once), or when a line of
`.forkliftignore` holds a control or invisible character (a tab, a carriage return, a zero-width
space, a soft hyphen, a bidirectional override; a joiner between two characters of an emoji or a
Persian or Indic name is fine, as is a flag emoji). A `re:` line is also refused when its regex
starts or ends with whitespace, which would be part of the regex (`re:build ` never matches
`build`; write a space the regex needs at its edge as `\x20`, and a tab as `\t`), or when it matches
the empty string (`re:.*`, `re:x*`), which is no path. The error names the character's code point
and its escape, so an invisible one can be found. A `.forkliftignore` line without `re:` that starts
with `^` or ends with `$` reads as a regex written before ignore files spoke gitignore, so it is
refused rather than matched as a name; write `re:` before it, or `\^` and `\$` for a name that holds
the character. A byte order mark at the start of either file is
skipped. The check that no tracked file has changed, which commands such as `shift`,
`consolidate`, `haul consolidate`, `pick`, `pallet create`, `lift` and a merging `lower` make
before they move the bay, reads neither file, since a rule from these files never
applies to a tracked file. Nor does the collection of local changes that `abort` and `lower` carry
across. So a revision whose `.forkliftignore` is refused, such as one imported from a history older
than the current dialect, can be shifted away from as well as to, and a consolidate that wrote
conflict markers into either file can be aborted.

As in git, a rule covers only **untracked** paths. A path inside a folder a rule
covers is covered too, even where no rule matches the path itself. A tracked path
stays tracked whatever the rules say, so its edits keep showing in `stocktake`, and
`shift` and the other pallet switches refuse to overwrite them. Because the rules
travel, this matters when someone else stacks a rule over files you track. To stop
tracking a path a rule now covers, `remove` it and stack: the file stays on disk and
is ignored from then on.

Naming a file in `load` tracks it despite a rule. Loading a folder (`load .`,
`load build`) never adds content the rules cover. It still refreshes tracked files
inside that folder. Nothing under `.forklift/` can be loaded at all.

### `self alias` — the `fl` short name

Forklift ships a short `fl` alias (`f` and `l` are both left-hand home row —
quicker to type than `git`). It is a **shell-agnostic symlink** next to the
`forklift` binary (a `.cmd` shim on Windows, where a symlink needs elevated
privilege), not a per-shell alias — it works from scripts and non-interactive
shells, not only the shell it was set up in, and one `ls`/`rm` finds or removes it. In PowerShell,
the built-in `fl` alias (`Format-List`) wins over any program named `fl`.

Every installer (the curl script, `pult install`, and `self update` — see
[`self update`](#self-update--check-for-and-apply-a-newer-release)) creates it
by default, calling the same command under the hood:

```sh
forklift self alias install       # create "fl" next to this binary
forklift self alias install fl2   # create a differently-named alias instead
forklift self alias uninstall     # remove it
forklift self alias               # (or "forklift self alias status") report whether it's installed, and where
```

`install` is idempotent (an alias that already points at this binary succeeds
without change) and refuses — deliberately, with no `--force` — to overwrite
anything it did not create: a real file already named `fl`, or a symlink
pointing somewhere else. `uninstall` is a no-op if nothing is installed, and
also refuses a foreign real file, though it does remove a symlink/shim
pointing elsewhere (deleting a symlink can never lose data). A file it does not
manage is never touched by any of the three: `status` names it (`"foreign": true`
in `--json`) and you remove it by hand. On Windows that includes a `fl.cmd` shim
written by a release before the `self` family, whose marker line this release no
longer recognizes. A path that cannot be read at all is reported as an error,
never guessed at. Set `FORKLIFT_NO_ALIAS=1` before installing to skip alias creation — there is no
interactive prompt (`curl … | sh` has no TTY to answer one).

---

## 2. Tracking changes

The cycle is: change files → **load** them into the inventory → **stack** a
parcel. `stocktake` shows you where you are; `diff` shows the actual lines;
`restore` throws changes away.

### `load` — stage changes (`l`)

```sh
forklift load .                # stage everything under the current directory
forklift load src/main.rs      # stage one file
forklift load src              # stage a directory
```

`load` reconciles each directory against its inventory shard: new files become
tracked, modified files are re-hashed, deleted files are staged as removals. It
is incremental — unchanged files are recognized by their stat data and never
re-read. Loading a file that replaced a folder of the same name also stages the removal of what the
folder held, and loading a folder, or anything in it, stages the removal of the file it replaced.
A path behind a symbolic link is refused: Forklift stores the link itself, never what is behind it.
`load` (like every mutating command) holds the warehouse lock while it
runs, so two forklift processes never interleave.

`load` records a small marker (beside the inventory) before it starts walking, and
clears it only once that walk finishes cleanly — so a load that fails partway (or is
interrupted outright, e.g. a crash) leaves it behind. Several independent failed loads
over different paths are all recorded at once — healing one never silently clears
another. `stack`, `park` and `lower` check for these markers and refuse while any is
present (see below), rather than silently commit whatever happened to make it into the
inventory. Two remedies clear an affected marker: re-running `load` over the same
path, or `unload` over a path that covers it — the second one
abandons the incomplete load instead of finishing it. An `unload` of a folder leaves the same marker
while it runs, so one that was cut off is refused and remedied the same way. Any command that resets the
whole staging area (`shift`, `park`'s own reset back to the pallet head, and the
like) clears every recorded marker at once, the same way. A directory that failed
before anything of its own ever got staged has nothing to reset — `unload`
over it still succeeds, as a no-op that just clears the marker.

A load refuses outright when a folder's stored inventory cannot be read (a truncated file
after a crash, say), rather than rebuilding it: the inventory is what says which files are
tracked, and a rebuild would quietly stop tracking any file an ignore rule covers.
`unload <folder>` resets the inventory of that folder and every folder below it to
the pallet head, unstaging everything staged there; the error names the exact command. Then
load the folder again, and load by name any file an ignore rule covers that you had loaded by
name: a folder load never adds those.

Forklift never makes a link inside the staging area (`.forklift/inventory` may itself be a link,
for an inventory moved elsewhere). A link found inside it, whether at a folder's stored inventory,
at any folder above that, or in place of the inventory metadata file, is treated as damage. It is
never followed, even when what it points at looks valid: following it would take another folder's
state, or another staging area's list of folders, for this one's, or write outside the staging
area. Every command that reads it refuses and names the link. Remove the link, then run
`unload .` to reset the staging area to the pallet head. When the refusal comes from
`gc` or `heal`, which read every bay's staging area, it names the checkout the staging area
belongs to; run the reset there.

The inventory folder itself is different. If `.forklift/inventory` is a link whose target is out of
reach, such as a drive that is not mounted, Forklift refuses rather than treat the staging area as
empty. The way out is to make the target available again, not to reset: a reset would abandon
everything staged there.

A folder below the warehouse root that holds its own `.forklift` (say you ran `prepare` in
`vendor/lib`) is another working tree: commands run inside it use that warehouse, not this one.
`load .` leaves it out entirely, `stocktake` lists it once as an untracked `vendor/lib/`, and
`load vendor/lib` or a path inside it refuses. If this warehouse already tracks that folder,
`load` and `stocktake` refuse and name the way out: `forklift remove vendor/lib`, which keeps the
files on disk, then `stack` (re-run the `load` first if a `load` was what refused). Or move the
inner `.forklift` out of the folder.

`load` never follows a symbolic link. A link is staged as a link, and a path that passes through one
(`load link/file`) refuses.

A path you name must be spelled the way its folder lists it, as it would on a case-sensitive file
system. On a case-insensitive one (the default on macOS and Windows), or one that ignores Unicode
normalization, `load readme` would otherwise open a file listed as `README` and stage a second
entry for it. `load` refuses such a path, names the spelling the file system opens instead, and
gives the one way to stage it. (Beneath a folder you may enter but not list, the spelling cannot be
checked, so the path is taken as typed.)

- For a typo, load the listed spelling (`forklift load README`).
- After a case-only rename you have not loaded yet (`README` renamed to `readme`), naming the old
  spelling offers `forklift remove README`, then `forklift load readme`. That stages just the
  rename and leaves your other changes as they were.
- When the renamed name is a folder (`Docs` to `docs`), it offers loading the nearest folder above
  it whose spelling is listed: `forklift load .` from the working tree's root for a top-level
  folder. That stages every change under that folder, unstaged edits and untracked files included,
  so check `stocktake` before you stack.

The inventory can still come to hold two spellings of one entry, for instance when a folder is
renamed again after its contents were loaded, or when both spellings are staged and the file is
then deleted. `stack` and `park` refuse it before recording anything, because no command could
write such a parcel back on this file system. The refusal names the pair nearest the root and the
same kind of way out: `forklift remove` for each spelling the folder does not list, then
`forklift load` of the one it does, or `forklift load .` in the nearest listed folder. Then run
the command again.

### `unload` — unstage (`ul`)

```sh
forklift unload src/main.rs
```

The inverse of `load`: resets the path's inventory entries to the pallet head,
so the next parcel won't record the staged change. The working directory is
**not** touched — your edits stay, they're just no longer staged. (git spells this
`restore --staged`.) To stage a removal instead, use `remove`. Where a file and a folder of one
name replaced each other, unloading that name resets both, and unloading the last path staged inside
the new folder brings the old file back.

### `remove` — stage a removal (`rm`)

```sh
forklift remove old.txt
```

Marks the path's inventory entries as deleted so the next parcel won't contain
them. The working directory is **not** touched (the file stays on disk). To
un-stage the removal, `load` the file again (if it's still there) or use
`unload`. A file that stays on disk after its removal is stacked is untracked, so
this is how a tracked path starts being covered by an ignore rule.

### `stocktake` — status (`st`)

```sh
forklift stocktake            # full report
forklift stocktake --summary  # just the counts (cheap; good for scripts/agents)
```

Reports the current pallet and its head, then two sets of changes:
- **Staged** — inventory vs the pallet head (what the next `stack` will record).
- **Not loaded** — working directory vs the inventory (what a `load` would stage).

Moves are detected and shown as `moved: old -> new` when a file's content is
unchanged but its path changed.

A change of kind is a change even when the bytes are the same: a `chmod +x` (or
`-x`) on a tracked file, or a file replaced by a symlink, reports as `modified` on
both sides, and `shift` refuses to reset it like any other edit. Where the file
system has no executable bit (Windows, and on Unix a volume such as exFAT, FAT, or
some network and FUSE mounts, which Forklift detects by trying a `chmod` in the
warehouse's metadata folder), a tracked file keeps the bit its entry records, a
new file is recorded without it, and `load` never clears it, not even over a
staged removal.

### `diff` — line-by-line changes (`d`)

```sh
forklift diff                       # working directory vs inventory (what load would stage)
forklift diff --staged              # inventory vs pallet head (what stack would record)
forklift diff main feature          # two revisions, tree vs tree
forklift diff main feature src/     # ...limited to a path
forklift diff --verbose             # include unchanged context lines
forklift diff :empty main           # main's root parcel vs nothing: every file is "added"
```

Binary files are reported, not printed. A file whose kind changed carries a
`(mode: normal -> executable)` line under its header, so a chmod alone shows up even
though no line differs. Whitespace-only changes are shown faint
(they're still real changes — the object store hashes them). With `--json`, diff
reports the changed-file set (path + kind) rather than every line.

A large file (stored in chunks — see below) is a binary as far as diff is concerned:
a changed one reports as `(binary contents; not shown line by line)`, never assembled
or line-diffed.

The two-revision form accepts anything `show` and `history` do — a pallet name, an
`@`-qualified meta pallet, or a parcel hash prefix — plus one reserved token,
`:empty`, meaning the empty tree. It exists for a root parcel, which has no real
"before": `diff :empty <revision>` compares it against a clean slate, so every file
it introduces lists as `Added` instead of `diff` refusing for want of a second
revision. `:empty` can never collide with a real revision — a pallet/meta name is
restricted to ASCII letters, digits, `.`, `_`, `-` and `/`, and a hash prefix is hex
digits only, so neither grammar can ever contain a `:`.

### `restore` — discard changes (`r`)

```sh
forklift restore path             # list the unstaged edits it would drop, change nothing
forklift restore --confirm path   # rewrite path from the inventory (drop unstaged edits)
```

`restore path` overwrites the working file(s) from what's staged — it throws away
unstaged edits. So when a file it would overwrite differs from what's staged, it lists those
files and changes nothing, refusing with `confirmation_required` (exit 39, the files in its
`details`) until you run it again with `--confirm`. Every file is judged before any is written,
so a refusal leaves the whole path as it was. Writing back a file that is missing loses nothing
and needs no `--confirm`. Outside a conflict, a file that already holds the
staged content is left alone, so its modification time does not change and build tools don't
see it as edited. To un-stage instead, leaving the working directory alone, use
[`unload`](#unload--unstage-ul). Files that already hold the pallet head's content usually keep counting
as unchanged without being re-read on the next `stocktake`; one edited moments before is
re-read once.

### `stack` — commit (`s`)

```sh
forklift stack -m "a clear description"
forklift stack                           # only to complete a consolidation or pick in progress
```

Builds tree objects from the inventory (bottom-up, staged removals excluded,
empty directories pruned), creates a parcel (recording you as the author with a
timestamp), advances the current pallet's head, and cleans up consumed staged
state. Every parcel `stack` records has a description, given with `-m`; a blank one is refused before
anything changes, as it is by `pick` and `deliver`. Without `-m`, `stack` refuses and records
nothing, unless it completes a merge or pick in progress that supplies the description. If a
consolidation is in progress, `stack` completes it, and without `-m` the parcel records the
description a clean consolidation would have recorded (`Consolidated "feature" into "main".`). A
pick in progress is completed the same way, with the description it carried over from the picked
parcel, or the one given to `pick -m`. A parcel with no description to carry over (a git commit
imported with an empty message, say) is picked only with `-m`. A pick whose changes the head
already has is empty: `stack` records nothing, clears the pick and says so. As after `abort`, when
nothing but pallet deletes was journaled after the pick, `undo` then reaches the operation before
it. On a warehouse
where trust is established, `stack` also signs the parcel (see
[Identity, signing, and agents](#7-identity-signing-and-agents)).

`stack` requires staged changes — it refuses to create an empty parcel. It refuses a
top-level entry that some file system opens as the warehouse's `.forklift` folder (`.Forklift`,
`.forklift.`, …), since no working directory there could check it out: rename it, or unload it
and add it to `.forkliftignore`. Below the top level it refuses the same spellings, since
checking one out would plant another working tree inside this one. It also
refuses if a previous `load` or `unload` over any recorded path never finished cleanly
(`incomplete_load`, exit 20) — see the note under `load` above; either re-run the
named `load`(s), or `unload` the affected path(s) to reset them to the pallet head, then
stack again. The same code covers a command that rewrites the whole staging area (a shift, park,
merge, pick, fast-forward, `lower`, `git import` or bay creation) and was interrupted
before it finished: then the message names that command, and `forklift heal` is the way out (see
`heal` below). And it refuses with `staged_content_missing` (exit 25), naming the path and the
hash, when the store no longer holds the content of a file staged since the head (for a large
file, its recipe or any of its chunks) — lost after the `load`, say to a crash or a manual
deletion. A parcel signed over it would pass `audit` and fail only at a later `restore`. Loading
the file again is not enough while it is unchanged on disk, because `load` then stores nothing:
run `unload` on it, then `load` it again from its working copy. Files the head already
holds unchanged are not checked here; a lost object of theirs surfaces at `restore` (or at
`audit --full`). The check is for presence, not integrity: content that is in the store but
damaged is not re-read, and surfaces the same way. Two kinds of damage do stop the stack, with an
error naming the object rather than `staged_content_missing`, since loading again cannot replace
an object already in the store: a head tree that cannot be read, and a staged large file's recipe
that cannot be read. For the recipe, `unload` on that file leaves it out so the rest
can be stacked.

### Large files

Large files are handled natively — no separate tool, no pointer files. A file at or above
8 MiB is split into content-defined chunks and stored as a small **recipe** (the ordered list
of chunk hashes) plus the chunks themselves; everything below stays a single object. This is
transparent: you `load`, `stack`, `shift`, `park` and `restore` large files exactly like any
other, and they round-trip byte-for-byte. The wins are streaming (a multi-GB file is never held
whole in memory), resumable transfer, and deduplication — an edit re-stores only the chunks it
actually touched, and two files (or two revisions) that share content share their chunks.

Chunking is content-addressed like everything else, so a chunked file's authorship is signed and
offline-verifiable down to every byte. Two commands treat a chunked file as the opaque binary it
is: [`diff`](#diff--line-by-line-changes-d) reports it changed without a line diff, and
[`blame`](#blame--who-wrote-each-line-git-annotate) refuses it (there are no lines to attribute).

Over the wire, chunked files travel **per object**: a `lift` uploads the recipe and every chunk
(re-uploading only the chunks that changed — an appended-to file re-sends its new chunks and
nothing else), and a `clone`/`lower`/`scope fetch` fetches each in-scope chunk it doesn't already
have. A lift only advances the remote's ref once every chunk is confirmed present, so a chunked
file is never left half-transferred. Two limits are worth knowing: a `bundle` never carries a
chunked file (its chunks are reachable only through the recipe, which a bundle doesn't descend —
move that history over the wire instead), and lifting a chunked file to a remote that predates
chunking support is refused up front, naming the file (`chunked_transport_unsupported`, exit 14) —
upgrade the remote, or keep the file under the 8 MiB threshold.

### `undo` — reverse the last operation

```sh
forklift undo
forklift undo --as rescued   # undo a pallet delete, bringing the pallet back as "rescued"
```

Reverses the **last state-changing operation**, using an undo journal — not just the
last `stack`. Each `stack`, `consolidate`, `pick`, `shift` and `pallet delete` records the state
before and after it (the current pallet, the pallet refs it moved, and any consolidation or
pick left in progress — all tiny, since the objects are content-addressed and already
stored), so `undo` can walk them back one at a time. Only the refs the command itself wrote are
recorded: a pallet another bay moved while it ran is never part of the entry, so `undo` never
reverts it.

- Reversing a **`consolidate`** or **`pick`** that stopped at conflicts **aborts** it, as
  `forklift abort` does: the files it touched go back to the head and nothing is left in
  progress. It refuses where that would throw away a change you made since; `abort --confirm`
  does it anyway. The next `undo` then reaches the operation before.
- Reversing a **`stack`**, **`consolidate`** or **`pick`** is a *soft reset*: the head moves back while
  the working directory and inventory are kept, so the undone changes are staged again
  (like git's `reset --soft HEAD~1`). This is how a **merge is reversed** too — merge
  parcels are no longer refused.
- Reversing a **`shift`** moves back to the previous pallet and re-materializes its tree (it
  refuses on a dirty working directory, just like a forward `shift`).
- Reversing a **`pallet delete`** recreates the pallet at the head it was deleted at, and
  touches nothing else — not the current pallet, not the working directory. If a pallet of that
  name exists again at another head, `undo` refuses rather than overwrite it, and keeps the entry:
  `undo --as <new-name>` brings the deleted pallet back under another name instead (`--as` is
  refused for any other operation). A pallet already back at exactly the deleted head counts as
  restored. It also refuses, keeping the entry, while a checkout stands on the name at another
  head (or at none) — the new ref would be out of step with its files; when the deleted history is
  no longer complete here (it names `lower <name>` to bring it back from a remote); and, in a
  warehouse with trust, when that history no longer passes the trust check as it stands now. After
  `undo --as`, older entries still name the old pallet: undoing them acts on whatever that name
  holds then.

Re-`stack` to redo (e.g. with a corrected message). An empty journal means there is nothing
to undo. Undoing a pallet's *very first* parcel, pure-staging (`load`/`remove`/`unload`)
and trust/remote commands are out of scope; `park` is reversed with `park pop`. Anything that
happened between the journaled operation and the `undo` but was never journaled itself stays
exactly as it is — trust operations such as a key retirement are preserved, never rolled back.

`undo` reverses only your *last* operation, never an older one behind it. Except for a delete,
which changed nothing in the bay, it refuses outright when the bay no longer matches what the
journaled operation left: the current
pallet was switched since (`pallet create` and `deliver` switch pallets without being
journaled), the current pallet's head moved (a merged haul, a fast-forwarding `lower`), or a
consolidation or pick was started or finished. It also refuses to undo the `stack` that
completed a pick once the picked parcel is gone from the warehouse (a `gc` can collect it
when no pallet reaches it), since the pick it would put back could never complete. Continue forward instead.
Once `scope narrow` has taken files out of the checkout, it refuses every operation from before
that but a `shift` or a pallet delete: those files could hold part of the change, which would be
lost.
In a warehouse that `forklift-server` has served, it refuses to undo a `stack`, `consolidate` or
`pick` that would move a pallet back off the head it left, keeping the entry: the remote's
clones may already rely on the parcel it would take off, and with no ref holding it the server's
`gc` could free their only copy (the wire is fast-forward-only for the same reason). A pallet
other than the current one that another bay has moved on since is left alone, so it does not
refuse the undo. Meta pallets count too: a clone still holding the head an undo would take a
meta pallet off lifts it straight back. Take a change out there by stacking a parcel that reverts
it, or for a meta pallet by making a new change that reverts it. An older entry stays out of `undo`'s reach behind it: a pallet deleted
since the warehouse was served comes back with `forklift pallet restore <name>`, and one
deleted before then with `forklift pallet create <name> <head>`, the head its delete printed, while
the warehouse still holds it. Undoing a delete or a `shift` is unaffected. Working-tree
commands in between — `load`, `remove`, `park` — change none of that and do not block it:
after a `park`, `undo` soft-resets beneath the parked work. `park pop` then re-applies it,
unless the parked work touches a path the undone parcel changed — it refuses that until the
undone changes are re-stacked.

Undoing a `consolidate` or `pick` that stopped at conflicts takes no parcel off the
pallet; it only abandons the merge in progress, leaving the working directory (markers
included) as it is. Undoing the `stack` that completed one puts it back in progress, so the
next `stack` completes it again.

An undo that stops part-way through (killed, or a write that fails) resumes when you run `undo`
again. While an undo of the `stack` that completed a consolidation or pick has put the bay back but
not yet the merge, `stack` and `park` refuse with `undo_unfinished` and name `forklift undo`: a
stack would record the merge's output as an ordinary parcel, losing the second parent or the picked
parcel's author, and a park would take that output away from the merge the undo puts back.
`pallet create`, `deliver`, `lower` and `shift` refuse the same way, since once the bay has moved
the undo can no longer finish. `scope narrow` refuses too, since the merge fits the scope it started
with. `consolidate` and `haul` refuse too, most often as a dirty bay, the merge's output being uncommitted; `lift` merges nothing over uncommitted files, and against a
diverged remote it refuses, as diverged or as `behind`. None of them refuse when the undo could not finish (the picked
parcel gone from the warehouse, or the pallet moved on by another bay), nor when a pallet delete
was journaled since: the next `undo` would bring that pallet back first, so only a second `undo`
after it finishes the stopped one. A `stack` there is not refused and records an ordinary parcel,
without the second parent or the picked parcel's author: run `forklift undo` twice first to keep
them.

A journal that cannot be read — corrupt, truncated, or written by a forklift with a
different journal format — makes `undo` fail naming the file, never "nothing to undo".
Remove the file to start a fresh journal; the undo history is lost, nothing else. Other
commands keep working meanwhile and leave the file alone.

### `store peek` — inspect an object

```sh
forklift store peek <object-hash>          # print a blob / tree / parcel
forklift store peek --inventory src        # print a folder's inventory entries
forklift store peek --inventory src -v     # ...with full stat detail
```

A debugging/inspection tool: it decodes any object by hash (a blob's text, a
tree's entries, a parcel's tree/parents/actions/description) or dumps a folder's
inventory shard. With `--json`, a binary blob (a NUL byte anywhere, or bytes that
are not valid UTF-8) reports `"binary": true` and omits `content` instead of
mangling raw bytes through a lossy text conversion.

### `show` — a file's content at a revision

```sh
forklift show main:src/app.rs               # the file as of main's head
forklift show a1b2c3:src/app.rs             # ...at a parcel hash prefix instead
forklift show main:logs/build:latest.txt    # a path may itself contain ":" — only
                                             # the first ":" splits revision from path
```

The one-invocation equivalent of resolving a revision, walking its tree to a path
and peeking the blob by hash yourself — a single call in and out for a caller like
an editor's review panel. The argument is `<revision>:<path>`, split on the *first*
`:` — a revision (a pallet name, an `@`-qualified meta pallet, or a hash prefix)
can never contain `:`, so the split is unambiguous even when the path does.

A large file (stored in chunks) reports its metadata — content hash, total size,
chunk count — instead of assembling it; non-text content (a NUL byte anywhere, or
bytes that are not valid UTF-8) reports binary. Either way `content` is absent and
`binary` is `true`. In human mode a short notice prints instead of raw bytes; in
`--json` mode see [`docs/MACHINE_INTERFACE.md`](../MACHINE_INTERFACE.md) for the
exact shape.

---

## 3. Inspecting history

### `history` — the log (`hi`)

```sh
forklift history                 # from the current pallet's head, newest first
forklift history feature         # from another pallet
forklift history 1a2b3c          # from a parcel (hash prefix, ≥ 4 chars)
forklift history @office          # the office's audit trail (users & keys — a meta pallet)
forklift history -n 20            # only the 20 newest parcels (bounded walk)
forklift history --oneline        # one terse line per parcel: abbreviated hash + subject
forklift history -n 20 --json                  # a page + a `next` cursor (for agents)
forklift history --after <cursor> -n 20 --json # the following page
```

Walks the parcel graph newest-first (ordered by the latest action timestamp, so
merged lines interleave sensibly). `-n`/`--limit` bounds the walk to the newest N
parcels — on a large history that loads only those N and their frontier, not the
whole graph. Shows each parcel's hash, the parents it
consolidates (for merge parcels), its actions (author/stack with operator and
time), and the description. `--oneline` prints just the abbreviated hash and the
description's first line (git's `log --oneline`) — and, since it shows no author or
class, it skips the office read and the display-name resolution the full form does,
so it is the fastest way to scan history. **Machine authorship is legible:** an author that is an
agent, bot or service is shown as `[agent, supervised by <human>]`, read from the
signed office record for the operator the parcel names. `history` does not filter by
class: "which parcels did agents write, under whose supervision" is `query --class`
(below), answered from the verified signer.

With `--json`, each entry also carries `parents` — every parent of that parcel, in
their stored (canonical) order — base-first for a consolidation — `[]` for a root —
which is what a caller building a graph (rather than just reading a log) walks:

```json
{ "parcel": "<hash>", "parents": ["<base>", "<other>"], "consolidates": ["<base>", "<other>"], "actions": [/* … */] }
```

`history` on a pallet with nothing stacked on it yet fails with the `empty_history`
error code (exit 19) rather than a generic one.

One trust note: the class `history` shows is the **recorded** (self-declared) identity —
each action in `--json` says so with `"trust": "recorded"`. `query --class` is the
verified reading.

### `query` — filter history on signed identity

```sh
forklift query --class agent                    # parcels verifiably signed by an agent
forklift query main --class agent --unsupervised # the compliance headline, one pallet
forklift query --supervisor alice@corp          # work supervised by one human
forklift query --signer 91ff02                  # parcels signed by one key (prefix)
forklift query --grep 'fix*walk' --no-merges    # parcel-local facts compose in
forklift query --from v1-parcel feature         # scope: feature's line since a base
forklift query --recorded --class agent         # the cheap, labeled, unverified read
forklift query --model 'claude-*'               # recorded machine-authorship model
forklift query --tag v1.2.0                     # carries this signed tag
forklift query --touches src                    # changed this path (or under it)
forklift query --where '{"any":[…]}' --json     # full or/not/nesting as a JSON tree
```

The compliance question `history` cannot answer: *"all parcels authored by an agent,
unsupervised"* — answered **verified**. Where `history` shows what the parcel records,
`query --class` checks the signature and joins the office off the *verified
signer*; a parcel that merely *claims* a human author but is signed with an agent's
key matches `--class agent`, and an unsigned parcel matches no identity predicate at
all (its class is unknowable, and a compliance filter must not guess). Answers carry a
trust label per match (`verified`, `signed-revoked`, `unsigned`, `unknown-key`, or
`recorded` under `--recorded`) and a `scope` block saying what the pass covered. A
`signed-revoked` match also carries `signer.boundary` — `"vouched"` when it sits inside
the revoking key's distrust boundary, or `"suspect"` when it sits outside it (a forged
backdate, or the key's holder kept signing after the revocation); `audit` refuses a
suspect parcel outright, but a read-only query labels it loudly instead. It can also
read `"unresolved"`, when this store cannot settle *this parcel's* place in the
boundary at all — the parcel is not reachable from any part of the boundary this
store actually holds, and the boundary walk also crossed a gap (an absent
boundary head, or an absent ancestor behind one) that could have been exactly
what would have vouched for it. A boundary can legitimately name a head for a
pallet this store never fetched at all; that alone never turns a parcel a
*present* boundary head already vouches for into `"unresolved"` — never treat
`"unresolved"` as `"suspect"` either way; query the origin, or fetch the full
history, for a definitive answer. Filter on it with
`--where '{"field":"signer.boundary","op":"eq","value":"suspect"}'`.

`--model`/`--tool` read recorded machine-authorship provenance (a `manifest provenance`
entry): a parcel with *no* provenance recorded at all never matches, in either
direction — absence is not a claim to negate, so `--where '{"not": {…matches…}}'`
still excludes it. `--tag` is plain membership: an untagged parcel simply does not
carry the tag (excluded, and included by its negation) — only a warehouse with no
`@tags` pallet at all reads every `--tag` predicate as unknowable. `--touches <path>`
tests whether the parcel's tree differs from its **first parent's** at that path (a
file or a directory prefix); a merge parcel is judged the same way `blame` already is
for line attribution — if the merge's own result at the path already matches what its
first parent had (e.g. both branches added the identical content), it does not match,
even though its other parent touched the path.

Flags AND together; `--where` takes a JSON predicate tree (`all`/`any`/`not` over
`{"field","op","value"}` leaves) for anything flags can't express. Match patterns are
globs (`*`, `?`) or plain substrings — never regex. Pagination works like history
(`-n`, `--after`, `--oneline`).

A predicate that could be read two ways is refused (`query_predicate_invalid`, exit 18)
rather than guessed at. That covers an object that names a key twice, an empty `matches`
pattern (use `*` to match any value), an empty `--touches` path (use `.`), and a
`--signer` or `parcel` prefix that is empty or not lower-case hex. A `--signer` typed in
capitals is lower-cased first. Flags given alongside `--where` sit beside its tree rather than
above it, so a tree at the depth limit stays within it.

The honest cost: `--limit` bounds *output*, not verification — a verified identity
query resolves every candidate its walk considers. Scope the walk (a pallet argument,
`--from`) to bound the work; unscoped over all of history costs about an `audit`.

### Paging

Forklift pages output the way git does. When stdout is a **terminal**, long human
output (`history`, a big `diff`, …) is piped through a pager so it is scrollable
instead of scrolling off the top:

- The pager is `$FORKLIFT_PAGER`, then `$PAGER`, then `less` (with git's `LESS=FRX`
  when unset: quit if it fits one screen, keep color, don't clear on exit).
- Short output that fits one screen prints inline; there is no pager to dismiss.
- `--no-pager` disables it, and `--json` or any **non-terminal** target (a pipe, a
  file) streams raw — never a pager. `history` streams as it walks, so
  `forklift history | head` (or quitting the pager early) stops the walk instead of
  reading the whole graph.

### Color

Like paging, color is for a terminal. By default (`--color auto`), `diff`, `history`,
`query`, `blame` and `haul show` color their output only when stdout is a terminal, the
`NO_COLOR` environment variable is unset or empty, and `TERM` is set and not `dumb` (on
Windows, an unset `TERM` is fine). Piped into a file or another program, the output is plain
text. Paged output keeps its color, and help and usage errors follow `--color` too. Without
the flag, help and usage errors also read `CLICOLOR_FORCE` and `CLICOLOR=0`, which the other
output ignores.

- `--color always` colors even into a pipe or a file (for `less -R`, say), whatever
  `NO_COLOR` and `TERM` say.
- `--color never` never colors.

**For agents**, page `--json` output with a cursor rather than a pager:
`forklift history -n 20 --json` returns 20 parcels plus a `next` cursor; pass it as
`forklift history --after <cursor> -n 20 --json` to read the following page, until
`next` is absent (the history is exhausted). The cursor is opaque — treat it as a
token to hand back, not something to construct.

### Record text is printed inert

Descriptions, titles, comments, operator names and the other free text in a record were
written by whoever authored the record — once it syncs, possibly another operator, and
nothing checks that text on the way in. Human output, error messages included, never lets
it drive your terminal: control characters (ANSI escapes, carriage returns) and invisible
bidirectional overrides print as spaces; tabs are kept. A multi-line text is printed line
by line, except in a listing that gives each record one row, where it is flattened onto
that row. `--json` is never touched — it carries the record's text exactly as stored.
File content (`show`, `store peek` of a blob, `blame`'s lines) prints as-is, the way `cat` and
git do. The hashes a parcel names are checked when it is read, and a parcel naming
anything that is not a hash is refused.

### `blame` — who wrote each line (git: `annotate`)

```sh
forklift blame src/main.rs            # each line, attributed to the parcel that introduced it
forklift blame src/main.rs --rev v1   # blame as of another revision (a pallet or parcel hash)
forklift blame src/main.rs --json     # structured: line → parcel, parcel → signed author
```

Attributes every line of a file to the parcel that last changed it — and, because
authorship is signed and classed, to the author's **identity class and
supervisor**. That is blame git structurally cannot express: *"was this line written by a
human or an agent, under whose supervision"*, offline and forge-proof. An agent-authored
line reads `[agent, supervised by <human>]` in the gutter, exactly like `history`. The walk
follows the first-parent chain from the revision (git's `blame --first-parent`); a line a
merge brought in from a side line is attributed to the merge parcel. On a long history the walk
uses the commit-graph's **changed-path filters** (built by [`store compact`](#store-compact--pack-the-object-store))
to skip the parcels that never touched the file, so it stays fast as history grows. Each
version is matched against the one before it the way `git diff` matches them, so where a
repeated line (a blank, a closing brace) could be credited to either of two parcels, blame
breaks the tie the way git's diff slides its hunks (without git's indentation heuristic, so
next to an indented block the two can still differ). A version whose matching would be
unusually expensive (a long file whose shared lines were reordered wholesale) is not matched
line by line: all of its lines are credited to the parcel that made it.

blame refuses a large binary file (one stored in chunks — see below): there are no lines to
attribute, so it fails with a clear message rather than assembling gigabytes to guess.

### `audit` — verify signed history offline

```sh
forklift audit          # verify the office chain, then the current pallet
forklift audit feature  # verify a specific pallet
forklift audit @office  # verify just the office chain (the office is a meta pallet)
forklift audit --full   # also re-read every chunk and re-verify each large file's content hash
```

Requires established trust. Verifies the office chain from genesis (each office
parcel signed by a key that was active in the previous state), then the pallet's
parcels (each signed by a tracked key; parcels stacked before trust was
established are tolerated as "legacy"). Any tampering — stripped or corrupted
signatures, an unknown key, a chain that doesn't reach genesis — fails with a
non-zero exit. See [`trust-and-identity.md`](trust-and-identity.md).

"Legacy" is decided by ancestry from the trust boundary the anchor pins, and the
same honesty rule applies there as to revocations below. This store can lack a
boundary head outright — `enroll` pins a remote's declared heads by hash without
fetching them, and `clone` copies the anchor verbatim while fetching only the
one pallet it clones — or can have genuinely lost one it once held, or lost
an ancestor behind one it does have. Any of those is a gap the boundary walk
cannot see past: `audit` refuses instead of concluding a parcel was stacked
after trust whenever it cannot otherwise place that parcel inside the boundary,
because there is no such thing as a boundary reference that is "unrelated" to a
given parcel — whether it would have vouched for the parcel is exactly the
question the walk cannot answer once it has met an absence. It names the
specific boundary parcel it could not find and says plainly that it cannot tell
whether the parcel predates trust or was stacked after it. Still fail-closed,
still a non-zero exit, but not an accusation. The walk covers the whole
boundary once per audit, not once per parcel, so the object it names is not
necessarily the one this specific parcel needed — supplying it does not
guarantee resolution, since another gap may surface behind it on a rerun.
Verify against a store with the full history for a definitive answer.

A parcel signed by a *revoked* key is checked against that revocation's distrust
boundary — exact ancestry, so a forged timestamp changes nothing. If the boundary
genuinely does not cover the parcel, that is real tampering and `audit` fails
saying so. A parcel a boundary head this store *does* hold already vouches for
passes as before, whatever else is missing — the check asks that first. It is
only when the parcel is not vouched **and** this store cannot resolve the
boundary — it is missing one of the boundary's heads, or an ancestor behind one
— that `audit` refuses instead, naming the specific missing boundary parcel and
saying plainly that it cannot tell whether the parcel predates the revocation or
the key kept signing after it: a real fail-closed refusal, but not a claim that
tampering occurred.
Verify against a store with the full history for a definitive answer.

A large file is stored as chunks indexed by a recipe. A normal audit **presence-checks**
those chunks (confirms each is present without re-reading its bytes) — bounded and fast.
`--full` is the stronger, slower level: it **re-reads every present chunk**, re-hashing it on
the content-addressed read (so on-disk bit-rot a presence check cannot see is caught), and
**re-assembles each fully-present chunked file** to confirm `Blake3(assembled) ==` the recipe's
recorded content hash. Streamed one chunk at a time — never the whole file in memory. On a
sparse warehouse, out-of-scope chunks stay sealed by hash under both levels; the output states
exactly what was re-hashed, presence-checked, and sealed.

A warehouse can also hold an object **by hash alone**, named in its sealed-object record, when a
parent that is present names it and the remote holds it. Audit tolerates such an object when it
is absent, checks nothing beneath it, and reports how many it held (`held_by_hash` under `--json`);
a recorded object that is present is checked like any other, but a recorded file or chunk held only
as a delta whose base is lost counts as absent. Audit also counts the objects
the record still names that are on disk again and can be read (`present_and_recorded`): that fails nothing, and
`forklift heal` removes the records it can. `--full` cannot re-assemble a large
file one of whose chunks is held this way, so it re-reads that file's present chunks instead. A
sealed-object record this version cannot read, or one with damage that an interrupted last write
could not have left, fails the audit rather than being taken as empty. The failure names the way
out: for damage, `forklift heal`, which rebuilds the record (see `heal`); for a record in another
version, that version of Forklift.

An absent object that a redaction applied in this warehouse names is not damage and fails
nothing: its content was removed on purpose, so an audit that finds it absent accounts for it,
checks nothing beneath it, and reports how many it found (`redacted` under `--json`). The same
holds for a file's content the host of a served root withholds (`forklift-server withhold`), counted
apart (`withheld` under `--json`), and for a file's content this warehouse's remote withholds, which
a fetch left out and recorded unavailable (`unavailable` under `--json`).

**A lift is not a check of the whole store.** The remote checks what the lift adds and trusts the
history behind the pallet's old head, so a lift still succeeds over an older file the remote has
lost. To check a store, run `forklift heal` in the warehouse, or in the folder a `forklift-server`
serves, from time to time: it reads every stored object, needs no office, and refuses when one the
history reaches is missing or damaged, listing up to 20 of them. `audit` does not replace it: without
`--full` it checks signatures only, except in a sparse warehouse or a cache, and with `--full` it
checks one pallet.

### `manifest` — signed post-metadata on parcels

```sh
forklift manifest approve 1a2b3c -m "LGTM"   # a signed sign-off on a parcel
forklift manifest note 1a2b3c -m "add a test" # a signed review note
forklift manifest provenance 1a2b3c \         # how an AI produced the parcel
    --model claude-opus-4-8 --tool claude-code --session sess-42
forklift manifest show 1a2b3c                 # the entries attached to a parcel
forklift manifest                             # the whole manifest
```

The manifest is Forklift's "GitHub layer" living inside the warehouse: approvals, review
notes, and machine-authorship **provenance** (which model/tool/session produced a parcel) — recorded as **signed tracked metadata** that *references* a parcel without ever
changing it. Because provenance is signed, paired with an agent-class identity (`office
admit --agent --supervisor …`) it answers *"which model produced this change, under whose
supervision"* forge-proof and offline — the AI-traceability question git cannot. Entries live on the
`@manifest` meta pallet, so they are forge-proof, portable, and offline-verifiable:
`forklift history @manifest` is their audit trail. **Authorship is the signature, not a
field you type** — you record as yourself, no one can attribute an entry to another operator
without their key, and only you can change or remove your own entries. Recording needs an
enrolled signing key and a writer or admin role — an approval is evidence, not an annotation.
The subject is any revision (a pallet name or a parcel hash). You hold one approval per parcel
(approving again replaces it); notes, provenance and deliveries accumulate, and recording the
same note twice changes nothing. Each entry can take at most 512 KiB as stored, and a longer one
is refused. An entry this forklift cannot read (a newer kind, say) is
listed as `unreadable` rather than hidden or failing the listing.

The manifest **syncs with the office and the working pallets**: `lift` pushes it, `lower`
and `clone` pull it (never into the working directory — it is metadata). If two people
record entries concurrently the manifest diverges, and `lower` **replays** your entries onto the
remote's. Entries from different operators never collide; only two copies of your own approval
written apart can, and `--keep` settles that (see `manifest set`).

### `manifest set` — keyed values on parcels

```sh
forklift manifest set main ci green        # set a key on a parcel (any revision)
forklift manifest get main ci              # its value
forklift manifest unset main ci            # remove it
forklift manifest keys main                # every key on a parcel; bare `manifest keys` for all
forklift manifest log main ci              # every change to a key, newest first
```

The rest of the `manifest` family: free-form text values, keyed by parcel and key, for whatever your tooling wants to record — a CI
result, a ticket, a review state. A key is one name of at most 128 bytes; a value is UTF-8 text of
at most 64 KiB. Values live on the `@kv` meta pallet and sync like the manifest, but **each value
is signed by whoever wrote it** once the warehouse has an office: every write is a parcel signed
with your key, and a remote refuses any value stamped by a key other than the one that signed it.
Writing then needs an enrolled signing key and a writer or admin role (a reader may only read). In
a warehouse that never enrolled, values are written unsigned and name your configured operator;
`office enroll` later keeps them as history from before trust. A value about a parcel this
warehouse does not hold stays readable and removable by its full hash.

If two people change `@kv` concurrently, `lower` replays your changes onto the remote's and
lifts them, as long as they touched different keys. When both changed the same key, `lower`
lifts nothing for `@kv`, lists each such key with both values, and exits 24 (`meta_conflict`);
choose a side per key and lower again:

```sh
forklift lower --keep @kv:<parcel-hash>/ci=theirs --confirm  # take the remote's value
forklift lower --keep @kv:<parcel-hash>/ci=ours              # keep yours, lifted over theirs
```

Taking `theirs` drops your local changes at or beneath the path, which nothing else holds, so it
needs `--confirm`: without it, `lower` lists what each `theirs` would drop and refuses with
`confirmation_required` (exit 39) before contacting the remote. Keeping `ours` loses nothing and
needs no `--confirm`.

`--keep` names the meta pallet with its `@`, as every command does, and the path as the conflict
names it: a parcel or haul by its full hash, a tag by its name. A bare `kv:` is refused, never
read as `@kv`. `theirs` on a bare `@kv:<parcel-hash>` takes the remote's side for every key on
that parcel.
`theirs` also discards a local change nobody else made, even when the remote never moved: that is
the way out when `lift` reports a change the remote refuses to admit. It needs the pallet on the
remote already, since a pallet never lifted has no remote side to keep.

### `tag` — signed tags / releases

```sh
forklift tag create v1.2.0 main -m "the second release"   # an admin-signed release tag
forklift tag                                              # list every tag
forklift tag show v1.2.0                                  # one tag in full
```

A tag is a named, signed pointer at a parcel — a release or a milestone. Like the manifest,
who cut it is its **signature**, not a self-declared field, so it is verifiable offline against
the office chain. The release convention: a tag is signed by an **admin** key, so creating one
requires an admin — an authoritative act, which the remote enforces too. Tag names are
**immutable**: a name already in use is refused, and no one, the remote included, can move or
delete a tag. A tag takes at most 512 KiB as stored, message included. Tags live on the `@tags`
meta pallet, reserving no user pallet name; without a revision, `tag create` tags the current
pallet's head. If two admins cut the same name
concurrently, `lower` reports the conflict: `--keep @tags:<name>=theirs --confirm` drops your tag, and
keeping yours is refused, since that would move theirs. An admin demoted before lifting a tag
they cut is left holding a tag the remote refuses; `lift` says so, and
`lower --keep @tags:<name>=theirs --confirm` drops it the same way, once `@tags` is on the remote.

`lift` sends `@tags` after the working pallet, and holds it back while a new tag points at a
parcel the remote is not known to hold, such as one on a pallet never lifted: lifting that pallet
sends it along, and one `lower` with a `--keep @tags:<name>=theirs` per held tag and `--confirm`
drops them instead, even while the remote has no `@tags` yet. A `lower` that replays a diverged
`@tags` holds it the same way.

A tag's subject is nothing more than a parcel hash: if the parcel was never fetched here,
or was collected because nothing else referenced it (e.g. after an `undo` moved the only
pallet head off it), the hash still exists in the record but the parcel is gone. Both
causes leave the identical local state, so nothing on disk can tell them apart — and a
sparse or cloned clone can hit the "never fetched" case in perfectly ordinary use
(cloning `--only` one pallet still adopts every tag, including ones cut on pallets it never
fetched).

Rather than refuse over a state that is often entirely healthy, both `tag show` and `tag
list` probe the subject and **mark**, not fail: `tag show` still renders the tag in full —
every field it prints comes from the tag record itself, never the subject — and adds a
`warning:` line naming the parcel; `tag list` marks the row with `(subject not in this store)`. Either way the exit code stays `0`.
Only a probe that genuinely could not determine presence (an I/O error, never a definite
answer either way) fails the command, and it names the affected tag when it does.

A tag's name and subject are checked on every write and every sync, so a tag never carries
a malformed one. Its message and tagger are another operator's text, so control characters
(including ANSI escapes) are neutralized before printing; `--json` always carries the raw
values. A tag this forklift cannot read (a newer schema, say) is listed as `unreadable`, and
`tag show` of it says why.

### `haul` — pull requests (reviewable merge proposals)

```sh
forklift haul open --target main --source feature --title "Add X" -m "why"
forklift haul list [--state open|merged|closed|all]
forklift haul show <id>
forklift haul update <id>                                          # propose the source's new head
forklift haul comment <id> -m "…"
forklift haul review <id> --approve | --request-changes | --comment -m "…"   # one verdict, always stated
forklift shift main && forklift haul consolidate <id>              # merge lands on the target
forklift haul close <id> | reopen <id>
```

A **haul** proposes merging one pallet into another, with discussion and reviews — forklift's
pull request. Like the manifest, it lives on a meta pallet (`@haul`), as signed cells: the
proposal, the proposed head, the status, one review per reviewer, and the comments. It
lifts/lowers/clones with your warehouse, and a diverged `@haul` replays your changes onto
the remote's like the other meta pallets. Because every cell is signed, authorship —
**including who approved** — is forge-proof and carries the reviewer's identity class, so a
human's approval is distinguishable from an agent's (`haul show` tags automated reviewers).
Each entry (a description, a comment, a review) can take at most 512 KiB as stored; a longer one
is refused and leaves the haul as it was.
Only the haul's opener runs `haul update`; a rewound or rebased source moves the haul with it. A
review records the head it reviewed: after `haul update` moves the haul to new work, an
earlier approval is still shown, marked with the head it was of, but no longer counts. A merged
haul stays merged — no one can reopen or close it, on any head. `haul consolidate` reuses
`consolidate` (a clean disjoint merge auto-stacks; a conflict leaves the consolidation in
progress — resolve, `stack`, then re-run `haul consolidate` to record it). A haul opened in another
warehouse can propose a head this one never fetched; `haul consolidate` then refuses, naming the source pallet
to `lower` first. The head an open or closed haul proposes is kept by `gc`, `store compact --all` and
`scope prune` even after its source pallet moves off it or is deleted. A haul id is
content-addressed; use any unique prefix.

Only an operator who may write the target records a merge: `haul consolidate` refuses anyone else
before merging anything, and every remote refuses such a record. `haul show` and `haul list`
judge a merged haul against this warehouse: `--json` carries `merge_proof` (`verdict`
`verified`, `refuted` or `unproven`, with a `reason` unless verified), and the human views
mark anything not verified — a warehouse behind its remote shows `unproven: not on target`
until it lowers the target. `lift` sends `@haul` after the working pallet, and holds back a
merge whose parcel the remote's target does not hold yet; lifting the target (lowering it
first if someone else moved it) lets it go. A `lower` that replays a diverged `@haul` holds it
the same way: once the target is lifted and lowered here, `lower` again. Either way, an
operator who cannot lift the target drops the records instead, with the one
`lower ... --confirm` the message names, which carries a `--keep` for each held record (and
repeats the lower's other resolutions of `@haul`):
`--keep @haul:<haul>/state=theirs` puts back the remote's state of the haul and keeps its reviews
and comments, or, for a haul the remote does not hold yet, `--keep @haul:<haul>=theirs` drops the
haul.

This release is **intra-warehouse** (pallet → pallet), and reviews are **recorded but not
enforced** — any writer of the target can merge (approval-gating is a later policy layer).
Cross-warehouse forks come later. Requires an enrolled signing key.

---

## 4. Branching and merging

### `pallet` — list, create, delete and restore pallets

```sh
forklift pallet                            # list pallets (the current one marked *)
forklift pallet list                       # the same
forklift pallet list --all                 # also list the meta pallets (@office, …) under a heading
forklift pallet create feature             # create "feature" at the current head and shift to it
forklift pallet create hotfix 1a2b3c       # create "hotfix" at a revision and shift to it
forklift pallet list --remote              # list the remote's pallets, against the ones here
forklift pallet list --remote --all        # also the remote's meta pallets
forklift pallet delete old                 # delete "old" (its parcels stay; `undo` brings it back)
forklift pallet delete old --force         # ...even when nothing else holds its work
forklift pallet restore old                # bring back "old", deleted in a served warehouse
forklift pallet delete old --remote        # delete "old" on the remote (it keeps the history)
forklift pallet restore old --remote       # bring "old" back on the remote
```

`pallet create` both creates the pallet and shifts to it, so there is no separate step to start
working on it. Git's `branch` is a hidden alias of `pallet`, for muscle memory: `branch` alone lists
the pallets, as git's does. `branch <name>` is refused rather than read as a subcommand prefix,
because git's `branch <name>` creates a branch *without* switching to it, and `pallet create`
switches; the refusal names `forklift pallet create <name>`. git's `branch -d` and `branch -m` are
refused as unknown flags; `pallet delete` deletes, and pallets are not renamed. The listing's flags
belong to `pallet list`: `pallet list --all`, not `pallet --all`.

The list shows user pallets only by default; `--all` adds the meta pallets (the office
and other tracked metadata), each in its `@`-qualified form — the address you reach it
with. Pallet names may contain `/` (mapped to subfolders). Each part is lowercase ASCII
letters, digits, `.`, `_` and `-`, does not start with `-` or end with `.`, and is not a Windows
device name such as `con` or `nul` (also with an extension, as in `con.txt`). So a name means
the same pallet on every file system: `Feature` is refused, with `feature` suggested, rather
than silently sharing a ref file with `feature` on macOS or Windows. Creating one at a revision
materializes that state (and refuses on a dirty warehouse); creating one at the
current head just moves refs.

With `--json`, each pallet in the list carries its `head` parcel hash (`null` for an
unborn one — the current pallet is listed even when unborn, so a caller never has to
special-case it):

```json
{ "current": "main", "current_unborn": false,
  "pallets": [
    { "name": "feature/x", "current": true, "head": "<hash>" },
    { "name": "main", "current": false, "head": "<hash>" }
  ] }
```

`--remote` asks the remote which pallets it holds and sets each beside this warehouse's: `absent`
(not here — `lower <name>` brings it in), `same`, `local_ahead` (this side holds everything the
remote has, and more — `lift` from it publishes it) or `differs` (anything else: the remote moved
on, or the two diverged — `lower <name>` fast-forwards it or reports the divergence). It fetches
nothing and writes nothing. With `--json`, each entry carries `name`, `remote_head`, `local_head`
(`null` when absent) and `relation`; with `--all` the meta pallets come under `meta`. A name the
remote lists that this version cannot read (a server with other naming rules) is not compared,
and is listed apart, under `unnamed`. Pallets deleted on the remote are listed apart too, under
`deleted`, each with the `head` the remote keeps and the `local_head` here. In a warehouse a
server has served, the plain list likewise carries its own deleted pallets under `deleted`.

A command naming a pallet this warehouse does not hold (`shift`, `consolidate`, `audit`,
`haul open`) refuses with `pallet_not_found` (exit 29), and names `lower <name>` when a remote is
configured, `pallet create <name>` otherwise. `lower <name>` for a pallet the remote does not have
refuses the same way, before it writes anything, naming `pallet list --remote`.

`pallet delete <name>` removes a pallet's ref and nothing else: its parcels stay, and the delete is
journaled, so [`undo`](#undo--reverse-the-last-operation) brings the pallet back at the head it
was deleted at. It refuses:

- a meta pallet (`@office`, the hauls, the tags) — those are never deleted;
- a pallet any checkout stands on — the main working tree or any bay; shift it elsewhere first;
- the source or target of an open haul, or any delete while a haul cannot be read (it might name
  the pallet). A *merged* haul whose target was the pallet does not refuse; the delete names it,
  since its proof then reads as unproven — no pallet holds the target any more;
- a pallet whose work nothing else holds, unless `--force`. "Held" means another local pallet
  reaches its head — that pallet must still be where it was when the delete writes, so two bays
  cannot each delete the other's only copy — or, when a remote is configured, one of the
  remote's heads reaches it (the delete asks the remote, after its usual trust check, and walks
  the history held here). The output says what holds it.

While the delete is in the bay's undo journal, its head is kept by `gc`, by automatic and manual
repacks and by `scope prune`, so its history stays here for `undo` to bring back — once the
delete is the last entry again, and subject to the checks under
[`undo`](#undo--reverse-the-last-operation). That window ends when the
delete is undone, when 100 later journaled operations in that bay push it out, or when the bay is
removed (`bay remove`); after that, work no other pallet holds is collectable. With `--json` the
delete reports `pallet`, `head`, `contained_by` (`pallet "<name>"`, `the remote`, or `null`
when forced) and, when any, `merged_hauls`.

In a warehouse a `forklift-server` has served, a delete also leaves a **tombstone**: the head the
pallet was at, kept by `gc`, repacks and `scope prune` for as long as the tombstone stands, since
clones may have freed that history because the server held it. The name stays reserved for that
history: creating a pallet of that name is refused unless it is a re-creation that acknowledges
the tombstone and descends from its head. `undo` of the delete is one, and so is
`pallet restore <name>`, which brings the pallet back at its tombstone's head and clears the
tombstone. It refuses, as `undo` does, while a checkout stands on the name at another head, and
when that history no longer passes the warehouse's trust check or is no longer complete. With
`--json` it reports `pallet` and `head`. Only the server's operator can free the name for
unrelated history (`forklift-server tombstone drop`).

With `--remote`, `pallet delete <name>` deletes the remote's pallet instead, at the head the remote
lists: the remote keeps that head under its tombstone, so nothing it held is lost, and no clone's
own pallet changes — this one's included. Its owner deletes it with a plain `pallet delete`, which counts
the remote's tombstone as holding its work. `pallet restore <name> --remote` brings the pallet back on
the remote at its tombstone's head; it needs none of that history here. Neither takes `--force`, and
a remote that cannot delete pallets (it lists no tombstones in its handshake) is refused before
anything is sent. The server refuses its default pallet, a pallet a checkout of its own warehouse
stands on, and one an open haul names, and authorizes either as a move of the pallet. A serverless
remote deletes and restores the same way, with the same refusals, except that it has no warehouse of
its own to stand a checkout on. It has no tombstone drop either, so a name it deleted comes back
only through a restore or a re-creation from its history. It runs no hooks, so its deletes emit no
`pallet_deleted` event. With `--json` the delete reports `remote`, `pallet`, `head`, `local_head`
and `already`, and the restore `pallet`, `head` and `remote`. A delete of a pallet the remote has
already deleted (as a rerun after a lost answer finds it) reports it done with `already` set, and
sends nothing. The head is always in view: the human `pallet list --remote` shows each live
pallet's head, a delete reports the head it deleted at, and one that fails after reading the remote
says which head it was for. A plain rerun deletes the pallet at the head the remote then holds,
which after a lost answer may be work someone lifted meanwhile; `--at <head>` pins the delete
instead (it takes `--remote`). It deletes only if the remote holds the pallet at that head, reports
it done if the pallet was deleted at that head (as a pinned rerun after a lost answer finds it),
and otherwise refuses without sending anything: `remote_ahead` (exit 28) when the pallet is at
another head, `pallet_deleted_on_remote` (exit 35) when it is deleted at another head, each naming
`pallet list --remote` to look first. An error that may leave the delete's fate unknown — a
timeout, a lost connection, a `5xx` — names that pinned rerun, and a refusal saying the pallet
moved since the command read it names the listing, never a bare rerun. A serverless remote whose
storage could not settle a delete answers with an error naming the head the delete was for, which
sends you to that listing before deleting again and also names the pinned rerun.

A pallet deleted on the remote is not lowered or lifted as if it had never existed.
`lower <name>` refuses with `pallet_not_found`, saying it was deleted and naming
`pallet restore <name> --remote`. A `lift` that would re-create it refuses with
`pallet_deleted_on_remote` (exit 35) before uploading anything, naming the step that fits the
work here: when it descends from the deleted head, `lift --recreate` re-creates the pallet with it,
acknowledging the deletion; otherwise `pallet restore <name> --remote`, then lower and
consolidate the remote's history into the work before lifting. To drop the work here instead,
shift to another pallet and `pallet delete` it.

A key revoked after a pallet was deleted on the remote does not vouch for what the tombstone
holds: the distrust boundary takes the remote's live pallets only, since deleting a pallet is how
a compromised key's work is taken down. A restore of work signed by that key outside the boundary
is refused by the audit like any other.

### `shift` — switch pallets (`sh`)

```sh
forklift shift main
```

Materializes the target pallet's head tree in the working directory, repopulates
the inventory from it, and makes it the current pallet. Refuses to run when you
have staged or unstaged changes (they'd be overwritten) — stack, restore, or park
them first — or while a consolidation or pick is in progress, which is
completed on the pallet it started on (`pallet create` and `deliver` refuse then too,
and `stack` refuses to complete it on any other pallet). Untracked files are left alone unless the
target needs to write over one.

`shift` to the pallet you are already on **catches up**: when another bay moved the pallet
since this bay's files were materialized (`stocktake` says so), it moves the files to the
pallet's head. With no local changes the files are moved; if they already match the head, only
the bay's record is updated. With local changes it refuses and names the way through: `park`,
`shift` again, `park pop`. A catch-up is not journaled, so `undo` never reverses it.

Every command that writes tracked files replaces each one in a single step, so a command that is
interrupted never leaves half a file, and a hard link to the old file keeps the old content. On Unix
the new file keeps the permission bits of the one it replaces, apart from the executable bits, which
follow what is tracked, and its group; if you are not a member of that group, the file gets another
one, which may then do no more than everyone may. Access control lists and extended attributes are
not carried over, and a file that was another user's becomes yours. A file that was not there before
gets what your umask allows. A file you made read-only is replaced too, and stays read-only. In a
folder you may not write to, nothing can be replaced: `shift`, `consolidate`, a folder's `restore`
and the others that change many files refuse before they change anything.

On a case-insensitive file system (the default on macOS and Windows), two names
that differ only in case, such as `README` and `readme`, are one file. Every
command that writes the working directory (`shift`, `consolidate`, `pick`,
`lower`, `clone`, `bay add`, `park` and `park pop`) asks the file system what
a new path lands on before it writes anything:

- A case-only rename (`foo` to `Foo`, or `Docs/` to `docs/`) just works. A
  directory rename is refused if anything the pallet does not track is left in the
  old directory, such as an untracked or ignored file or an empty folder, because
  the new spelling would land inside it.
- A tree that holds two spellings of one name is refused before anything is
  written, and the refusal names both entries. Rename one of them on a
  case-sensitive file system. The pair stays valid in the warehouse and
  materializes normally wherever the file system tells the names apart.
- Leaving such a tree for one that keeps only one spelling never loses the kept
  file: removing the other spelling deletes the one file both name, so it is
  written back from the target under the spelling the target keeps.
- An untracked file reached through another spelling is refused under its own
  name, like any other untracked collision.

`restore` likewise refuses a path that names the same file as another entry on
disk, instead of overwriting it.

The same commands refuse, before anything is written, a pallet that would write below a folder
holding its own `.forklift` (another working tree; see [`load`](#load--stage-changes-l)) or
that names a `.forklift` spelling at any depth. Where the target replaces a tracked folder with a
file, the folder must hold nothing but tracked files: an untracked or ignored file, an empty
folder or another working tree inside it refuses the command up front.

### `consolidate` — merge (`con`)

```sh
forklift consolidate feature
```

Merges another pallet's head into the current pallet:
- **Already up to date** when the current head already contains it — nothing happens.
- **Fast-forward** when the current head is an ancestor of the target — the ref just moves.
- Otherwise a **three-way merge** against the common ancestor. Clean merges stack
  a two-parent merge parcel immediately. Conflicts are written into the working
  files with diff3 markers, the entries enter a conflict state, and the
  consolidation stays in progress until you resolve, `load`, and `stack`, or until
  `forklift abort` abandons it.

The executable bit merges like content: the side that changed a file's bit from the
common ancestor wins, so a `chmod -x` on one side survives an edit on the other, for
binary and large files too.

A name that is a file on one side and a folder on the other, changed on both, is refused before
anything is written. Rename it on one side, stack that, and consolidate again.

Requires a clean warehouse before it starts.

### `deliver` — squash a draft onto a target, keeping the trail

```sh
forklift deliver main -m "add the feature"   # run from the draft pallet
```

The squash agents need without losing the trail. Agents checkpoint constantly;
humans want one reviewed parcel. `deliver` takes the current (draft) pallet's net change
and lands it on the target as a **single clean parcel** — the draft head's tree with the
target as its *only* parent, so the checkpoints stay out of the target's history. The full
trail is **kept** (the draft pallet is left intact, browsable with `history`) and recorded
as a **delivery** entry on the new parcel's manifest, so "what the agent tried, in what
order" stays discoverable (`manifest show <parcel>`). The delivered parcel preserves the
trail's authors; the deliverer is the stacker.

Once the warehouse is enrolled, the parcel and its delivery entry are signed with your key,
and a reader cannot deliver. In a warehouse that never enrolled, both are unsigned and name
your configured operator, and enrolling later keeps them valid; a warehouse whose trust
anchor was lost refuses. The current pallet becomes
the target, and because the delivered tree equals the draft's, the working directory does
not change. A second delivery of an already-delivered draft is refused.

The squash replaces the target's tree with the draft's, so `deliver` refuses a target that
moved after the draft forked from it: those changes would be silently undone
(`target_not_covered`, exit 27). Consolidate the target into the draft first, then deliver. A target whose head is an earlier
delivery of a state the draft has been through is fine, so a draft (or a pallet branched
from it) can keep working and deliver again.

### `pick` — apply one parcel's change onto the current pallet

```sh
forklift pick 1a2b3c            # apply that parcel's diff here, as a new parcel
forklift pick feature -m "..."  # pick a pallet's head, with a custom message
```

Applies a parcel's diff — its change against its first parent — onto the current pallet as
a new parcel. Unlike rebase, pick only **adds**: no rewrite, no
force-push, nothing an audit has to bless twice. The picked parcel's **authors are
preserved** and you are recorded as the stacker (the same author/stacker split as
`git import`/`git export` and `deliver`), and the new parcel is freshly signed. It is
applied by three-way merge, so a **clean** pick is stacked immediately as a single-parent
parcel; a **conflicting** one writes diff3 markers and leaves a pick in progress —
resolve, `load`, and `stack` to complete it (still single-parent, still author-preserving),
or run `forklift abort` to abandon it. A pick whose changes are already present is
refused. Requires a clean warehouse. git's `cherry-pick` still runs it, unlisted.

### `abort` — abandon a consolidation or pick in progress

```sh
forklift abort               # abandon the merge or pick that stopped at conflicts
forklift abort --confirm     # ...even where it would throw away what you changed since
forklift abort --keep-files  # drop the record of the merge, leave every file as it is
```

Abandons the consolidation or pick in progress in this bay, however it was started: a
`haul consolidate` or a `lift` auto-merge leaves an ordinary consolidation behind. Every file
the merge wrote or left conflicted goes back to the pallet head, in the working directory and
the inventory alike, and the files it added are deleted. Nothing about it is recorded: no
parcel, and nothing left in progress. Changes to any other file stay as they were, staged or
not, so an edit made while resolving is kept.

A file the merge touched that you changed since it stopped — a resolution, an edit, a `load`
— would be thrown away, so `abort` lists those files and refuses without `--confirm`
(`confirmation_required`, exit 39). It also refuses, touching nothing, where putting the head
back would delete something it does not account for: an untracked file or folder, even an empty
one, inside a folder the merge made out of one of the head's files, or a file standing where the
head has a folder the merge removed. On a volume that folds case, the same goes for anything
inside a folder the merge renamed by case only. Move it aside first. A file or folder you renamed
by case yourself is refused too, since the abort would otherwise write the head's files under
your spelling: rename it back first. A folder you made where the merge added a file and the head
has nothing is in the way of nothing, so `abort` leaves it, with what it holds, as untracked
content.

`abort` cannot run when the pallet has moved since the merge started (another bay stacked on
it), when the other side's parcel is no longer readable, or when the record of what is in
progress is damaged (`merge_state_damaged`, exit 68). Each of those refusals names
`forklift abort --keep-files` instead. It puts nothing back and never reads the record: it
removes it, leaves every file as it is in the working directory and the inventory, and reports
how many files are still in conflict. Resolve and load those, and the next `stack` records what
the files hold as an ordinary parcel, with no second parent. A consolidation whose skeleton (its
record of the out-of-scope entries it resolved) is damaged is refused naming the plain
`forklift abort`, which does not read the skeleton.

`undo` right after a consolidate or pick that stopped at conflicts runs the same abort, and
refuses where it would need `--confirm`.

### `conflicts` — list unresolved conflicts

```sh
forklift conflicts            # human list
forklift conflicts --json     # structured: each file's base/ours/theirs as content addresses
```

Lists the files a consolidation or pick left in conflict. With `--json`, each file's
three sides (base, ours, theirs) are reconstructed from the diff3 markers and
given as content-addressed blob hashes you can `store peek` — designed for agents,
which resolve merges well given structure instead of marker soup. An empty list
is a valid answer (nothing to resolve).

**Resolving a conflict:** edit each conflicted file to remove the markers,
`forklift load` it, then `forklift stack` to complete the consolidation or pick.

### `bay` — parallel working directories

```sh
forklift bay add feature ../myrepo.feature   # a new working dir on a new pallet "feature"
forklift bay                                 # list the bays
forklift bay remove feature                  # de-register a bay (its pallet + files are kept)
```

A bay is an additional working directory bound to this warehouse — git's worktrees,
designed in. It **shares** the object store, the refs (pallets/meta) and trust, but keeps
its **own** working tree, inventory, current pallet and lock. So several agents (or you and
an agent) work one machine without cloning the objects N times or serializing through one
lock: N bays, N pallets, one warehouse. `bay add <name>` checks out a new pallet named
after the bay (branched from the current head) into a fresh directory (default: a sibling
of the warehouse); `cd` into it and it behaves like any warehouse — `load`, `stack`, `lift`
all operate on the bay's pallet against the shared object store. The bay's directory holds
its own `.forklift` folder, whose `redirect` file names the warehouse back, and its local state
lives under the warehouse's `.forklift/bays/<name>/`. That folder sits on the bay's own volume,
so the probes that learn how a volume stamps file times and keeps the executable bit measure
the bay's volume even when the warehouse lives on another one. `prepare` in a bay's directory
refuses rather than turn it into a warehouse.

A command in a bay opens the warehouse its redirect names and nothing further: when that is not
a warehouse, the command refuses with `not_a_warehouse` before writing anything. A warehouse
that is gone is to be restored, or the bay's `.forklift` deleted. One with no marker is
re-created, and the bay then added to it again. A redirect that names another
bay (which `bay add` run inside a bay used to write) is refused with the way out: `bay remove`
the bay in its warehouse, delete its `.forklift`, and `bay add` it again under a new name. `bay
add` run inside a bay now adds a bay of the warehouse, so it no longer writes such a redirect.

A bay made by an older version of Forklift has a `.forklift` *file* instead, which is refused,
naming the conversion: create a new folder (the error names one nothing in the directory
holds, such as `.forklift.new`), move the `.forklift` file into it as `redirect`, then rename
the folder to `.forklift`. `bay remove` deletes only the bay's own `.forklift`, one whose
redirect names that bay of that warehouse (a link there is removed as a link, never followed);
anything that redirects elsewhere (another warehouse, another bay) is left in place and named,
and one it cannot read keeps the bay. It first moves the entry aside, which is the step that
ends the bay; if that fails, the bay is kept and the error says how to remove it by hand.

A bay name follows the pallet-name rules (see `pallet`) and is one folder, so it has no `/`.
`bay remove <name>` matches the
name exactly against the folders under `.forklift/bays/`, so it also removes a bay whose name
the rules refuse (one an older version created), and it never treats `.`, `..` or a path as a
bay. Listing the bays (`forklift bay`) refuses a bay folder whose name breaks the rules, and a
bay whose position cannot be read, naming it, instead of listing it; for a folder it gives the
`bay remove` command that removes it. A command run inside a bay whose redirect names a bay
outside the rules refuses too, naming the bay's `.forklift` folder: remove the bay from the
warehouse, or delete that folder.

Because the refs are shared, two bays can reach for the same pallet — say both are on `main`.
Each bay records the parcel its files stand on. When another bay stacks on the pallet, this bay
is **behind**: `stocktake` reports that the pallet moved on, and `stack`, `consolidate`,
`pick`, `haul consolidate`, `lower`, `deliver` and `lift`'s auto-merge refuse, naming both
parcels, rather than build on the old tree and revert the other bay's work. `shift <pallet>`
catches up (see `shift`), and shifting to another pallet works as usual. A merge or pick
started before the pallet moved cannot be completed or caught up past; abort it and redo it
after catching up.

Each command moves a pallet only from the head it started from: if another bay moved it in
the meantime, the command is refused with a message naming both heads, and whatever it had
already written to its own working tree is put back. A head another bay moved is never
silently overwritten.

That holds for merges too. A `consolidate`, `haul consolidate`, `lift` auto-merge or `pick`
that completes on its own is stacked on the head it merged against; if that head moved, the
merge is undone in the working tree and inventory and nothing is left in progress, so running
the command again is safe. A merge or pick you resolved by hand is stacked on the head it
started from too, but there a refused `stack` keeps it in progress, since putting the tree back
would throw your resolutions away. To redo it on the new head: abort it, `unload .`
then `restore --confirm .`, delete the files the merge added (they are left untracked), catch up with
`shift <pallet>`, and merge again. Stacking the merge output instead is refused while the bay is
behind. And `undo` only ever reverses refs your own command moved; a move another bay made in
the meantime is never undone.

### `bay add --scope` — a scoped (sparse) bay

```sh
forklift bay add api ../myrepo.api --scope src/api          # materialize only src/api
forklift bay add api ../myrepo.api --scope src/api --scope docs   # several subtrees
forklift scope                                              # show the current scope
```

A **scoped bay** materializes and operates on only the subtree(s) you name, instead of the
whole working tree — handy for a large monorepo, or to hand an agent exactly the corner it
should touch. Scoping a bay changes only what it materializes: nothing changes on the remote
and nothing is fetched differently, so in a full warehouse a scoped bay is a local view over a
store that holds everything. In a sparse (`clone --only`) warehouse every checkout is
scoped within the fetch scope, so `bay add` without `--scope` is refused there, before any bay
is made.

Every bay records its scope, an unscoped one's included, in `.forklift/bays/<name>/scope`. A
bay whose scope file is gone is refused by the commands that read it rather than read as
unscoped; the way out is to remove the bay and add a new one under another name. A sparse
warehouse's main tree records its scope the same way, and a full warehouse's main tree has
none: a scope file put there is refused, and deleting it is the way out.

Inside a scoped bay:

- `load`, `stack`, `stocktake`, `diff`, `shift`, `park` all work on the in-scope subtree(s).
  A `stack` rebuilds the root tree as *"the head with your in-scope subtree swapped in"* —
  every out-of-scope sibling is carried forward by the exact hash the signed head already
  commits, so the parcel you stack is **byte-identical** to what a full workspace stacking the
  same change would produce. Out-of-scope content is cryptographically pinned, never guessed.
- `stocktake`/`diff` report only in-scope changes; an out-of-scope path that only exists in
  history is *sealed by hash*, not shown as removed.
- A path argument outside the scope (`load src/web`, `blame src/web/x.rs`, `diff a b src/web`)
  refuses with the `out_of_scope` code rather than doing something surprising.
- `consolidate` merges in a scoped bay. In-scope content merges normally; an out-of-scope
  sibling (a subtree, file or symlink) that changed on only one side is adopted **by hash** —
  never materialized, never fetched — so the merge parcel is byte-identical to what a full
  workspace merging the same two heads would commit. An out-of-scope entry that changed on
  **both** sides has no content here to reconcile, so the merge refuses with
  `out_of_scope_conflict`; widen the scope to include that path and retry, or resolve the merge
  in a full workspace.
- `git export`, `git import` and `pick` refuse in a scoped bay (`sparse_workspace`): the
  first two bypass the sparse overlay and would export/import a truncated or scope-inconsistent
  view, and a pick materializes a diff that may touch paths this bay never fetched. Run
  them from a full workspace.
- `park` produces a parcel that stacks over the head's spine exactly like `stack`, so a parked
  parcel from a scoped bay is byte-identical to what parking the same work in progress in a
  full workspace would commit.
- If a subtree you scoped to has since been replaced by a file (or vice versa) at the revision
  you move onto, the operation refuses with `scope_path_type_changed` rather than guess — the
  scope is no longer valid there, so re-scope or resolve in a full workspace.

Scope is a property of **this checkout**, not the project: it is recorded bay-locally and is
**never tracked**, so it is never pushed to the remote or imposed on collaborators.

Bay creation is exposed over MCP (`bay_add`, with the same `scope` argument), so an
orchestrator agent can open task-scoped sandboxes for its sub-agents directly, without
shelling out. The scope it sets is advisory local setup, not a security boundary — see
**[`../MACHINE_INTERFACE.md`](../MACHINE_INTERFACE.md)**.

### `scope` — the checkout scope and the fetch scope

```sh
forklift scope            # this checkout's scope + the warehouse fetch scope
forklift scope status     # the same
forklift scope --json     # the same, as a machine envelope
```

There are two scopes. The **checkout scope** is what one checkout (a bay, or the main tree)
writes to disk, and the **fetch scope** is what the warehouse's store holds, shared by every
checkout. A checkout scope never reaches outside the fetch scope. Each `scope` subcommand changes
exactly one of them: `scope narrow` shrinks this checkout's scope, and `scope fetch` and `scope prune`
widen and shrink the fetch scope. Bare `scope` (or `scope status`) shows both.

The report is read-only. In a plain bay or the main tree it reports the full tree; in a scoped bay it lists
the in-scope subtree prefixes. The warehouse fetch scope is reported too — *full* for an
ordinary warehouse (the store holds everything), or the fetched prefixes for a sparse
(`clone --only`) one. A scoped checkout and a sparse fetch scope also hold the ignore files that apply
to what they hold, without those being prefixes: the root `.forkliftignore` and `.gitignore`, and the
`.gitignore` of each folder above a prefix (`src/.gitignore` for `src/api`). The report lists them as
always in scope (`implicit_scope` and `implicit_fetch_scope` in `--json`). Widen the fetch scope with `scope fetch`; shrink a checkout's
scope with `scope narrow`.

A scope recorded by a Forklift older than the one that put the ignore file in every
scope is refused by every command that reads it. For a sparse warehouse, clone the
remote again, into a new directory; for a scoped bay, remove the bay and add a new one
under another name. The same holds for a scope file whose format header names no
prefix.

---

## 5. Parking work in progress

### `park` — stash (`pa`)

```sh
forklift park                 # park tracked changes and reset to the pallet head
forklift park --name wip      # the same, under the name "wip"
forklift park src/api a.txt   # park only the changes at or under these paths
forklift park list            # list parked work by name, newest first
forklift park show [<name>]   # the park's parcel, base, time and the files it changes
forklift park apply [<name>]  # re-apply the park (staged) and keep it parked
forklift park pop [<name>]    # re-apply the park (staged) and take it off the list
forklift park drop [<name>]   # discard the park without applying it
```

`park` saves your staged and unstaged changes to **tracked** files as a parked
parcel and resets the warehouse to the pallet head (untracked files are left
alone). Given paths, `park` parks and resets only the changes at or under them: every other
file keeps its working content and its staging, and the parked parcel holds the pallet head
everywhere else. A path where no tracked file or folder is, in the head or in the work in progress,
refuses (an untracked file is never parked), and so does one outside a scoped bay's scope. A path spelled like a
subcommand is written `./list`. `park apply` and `park pop` re-apply a park's changes as a clean re-apply
— it must be applied onto the head it was parked on, or it reports a conflict. A file you changed
again since the park, staged or not, is never overwritten: the command names it and applies nothing.
Stack that change and `forklift pick <parcel>` (in a full bay) merges the parked work into it. What
an earlier run already applied is skipped, so an un-park that was interrupted can be run again. If
staging the re-applied changes fails, the parcel stays parked, and the error says that the
working directory already holds the changes. Without a name, `show`, `apply`, `pop` and `drop`
take the newest park. `drop` leaves the working files alone; until gc frees the parked parcel,
`forklift pick <parcel>` stacks its changes onto the current pallet.

Parked work belongs to the warehouse, not to a bay: every bay lists and pops the same parks. Each
park has a name, the pallet it was parked on and the time (`main 2026-11-15T15:50:16Z`), with
` (2)` added when two would share one. The record of what is parked carries a digest, so damage
to it is never read as "nothing is parked": a missing or damaged record refuses every command that
reads it, naming `forklift heal`, which rebuilds it from the entries that still read and the parked
parcels the object store holds. A park the store scan brought back is listed as recovered by heal;
it may be work that was popped or dropped before the record was lost, so applying or popping it says
so, and `park drop` discards it. Two bays never both pop one park: a pop applies the changes while
holding the lock over the record, and a pop whose park another bay took first applies nothing. A
scoped bay applies only the part of a park inside its scope, so there `pop` refuses a park that also
changes files outside it, `apply` applies the part inside and keeps it parked, and `show` lists
every file, marking those outside the scope.

`park`'s push durably commits the staged inventory into a parked parcel, exactly
like `stack` commits into a stacked one — so it refuses under the same
`incomplete_load` guard (see the note under `load` above) if a previous `load`
never finished cleanly, and under the same `staged_content_missing` refusal (exit 25, see
`stack`) if the store lost a staged file's content. Here it matters more: the push resets the
working copy, so a parked parcel naming lost content could never be popped back.

A `park` that refuses, or is stopped before it saved your work, leaves what is staged as it was.

---

## 6. Working with remotes

Forklift's remote is untrusted storage plus thin verifiers: bytes move in
parallel, and anything you download is verified locally by hash. Set a remote
once, then push and pull.

A remote also cannot make the client hold more memory than an answer can legitimately need. Every
answer has a size limit: small for an error or a signature, 64 MiB for one object or for the
handshake, and one that scales with the request for negotiation answers. An answer over its limit
is refused with a message naming what was refused and the limit. Bundles (clone, pull, sparse
fetches) are written to disk or imported as they arrive rather than held whole, so they have no
memory limit. What they write is bounded instead: a pull or sparse fetch stores only the objects
the client asked for, each once and each within the 64 MiB object limit. A clone is different
in kind, since the remote decides how much history there is: its bundle stores no more than the
downloaded file holds, and the file is kept afterwards, so a clone can briefly need about twice the
history's size. The client accepts gzip-compressed answers only, and a zstd frame received from a
remote may use at most an 8 MiB window; a frame asking for more is refused.

### `clone` — clone a remote warehouse

```sh
forklift clone http://forklift.example.com:9418 my-project
forklift clone <url> <dir> --pallet main --token <secret>
forklift clone <url> <dir> --only src/api            # sparse: fetch one subtree
forklift clone <url> <dir> --only src/api --only docs # several subtrees
forklift clone <url> <dir> --expect <genesis>          # pin the remote's trust anchor
forklift clone <url> <dir> --cache                     # a cache (see below)
forklift clone <url> <dir> --repair                    # check out a repair of a head no client can (see lower)
```

Prepares a fresh warehouse in the target directory, remembers the remote, adopts
its trust anchor, downloads the history (using the remote's bundle when it has
one, then loose objects for the rest), and materializes the chosen pallet
(default: the remote's default pallet). The directory must be new or empty, or hold an unfinished
clone of the same remote, which is then resumed.

Adopting a trust anchor is announced, never silent: a warning names the remote and the adopted
genesis, and the report records it (`adopted_genesis`). Verify it out of band — or pin it in advance
with `--expect <genesis>`, which is checked against the remote's first response before anything is
downloaded or created; a mismatch refuses with `trust_changed` (exit 22). See
[trust-and-identity.md](trust-and-identity.md).

The remote is contacted before anything is written, and a `--pallet` typo is checked against the
handshake's own answer before anything is fetched, so a bad URL, a bad token, an unreachable
host, or a pallet that does not exist all leave the target exactly as it was found. So does a
pallet name this version cannot check out: the remote's default may follow other naming rules.
The refusal names every pallet request this version can check out from the remote: any pallet on
a remote with nothing stacked yet, the pallets it lists that this version can check out, or
leaving out `--pallet` when the remote's default can be checked out. It says this version cannot
clone the remote only when none of these exists. A `--pallet` naming the remote's own default is
checked out like a clone without one, unborn if nothing is stacked on it yet.

**A clone that fails partway keeps what it fetched.** Once clone has claimed the target
directory (created it, or found it empty, and put its `.forklift` folder there), the directory
holds a clone record until the clone finishes. A failure after that point — a dropped
connection, a full disk, an `--only` path that is not a directory in the pallet, a path the
working tree cannot hold — or a kill keeps the directory with every verified object it fetched,
and exits `clone_incomplete` (exit 30) naming the cause and the command to run next. Every
other command run in that directory refuses with the same code until the clone finishes.

To finish it, run `clone` again with the same URL and directory. The fetched objects are kept
and everything else is rebuilt, so `--pallet` and `--only` may change — a typo'd `--only` is
corrected without fetching the history again. An omitted `--token` reuses the one given before,
and the trust anchor the first attempt saw (or its `--expect` pin) stays enforced: a remote that
changed its anchor in between is refused with `trust_changed`, never adopted. A resume of another
URL is refused before anything is contacted. The `retry` field of the error's `details` says
whether running the same command again can help (`same`, `unknown`) or whether it fails the same
way (`change`), and `next_step` spells out the command. To give up instead, delete the directory.
Until the clone finishes the directory belongs to it: a resume deletes everything in it but the
fetched objects and the bundle download, files added there since the failure included.

A download of the remote's bundle cut off partway is kept too: what had arrived is synced and
recorded as it lands, and the resume asks the remote only for the rest. A remote whose bundle has
been rebuilt since sends the new one whole, and a remote that cannot resume a download (no tag or
no length on its answer) has the bundle downloaded in full each time. A resumed bundle is checked
against its digest before any of it is stored; one that does not check out is downloaded once more
in full.

Any *parent* directories needed for a nested target path (e.g. `some/new/path`) are created the
ordinary way and left standing. Claiming the target directory is exclusive: clone builds
`.forklift` under a temporary name with the record already inside and moves it into place only if
none exists, so two concurrent `clone` runs into the same directory cannot both claim it, and a
directory with a `.forklift` folder is never left without the record that says what it is. A
directory that holds anything clone did not put there is refused as "not empty".

**Sparse clone (`--only`).** With one or more `--only <path>`, clone fetches the
whole signed history — every parcel, signature and the tree spine — but only the **content**
under the named subtree(s). Out-of-scope subtrees and files are never downloaded; they stay
pinned by the exact hash a signed parcel already commits, so nothing can be forged, it is
simply not fetched. The working tree materializes only the in-scope subtree(s), and the
remote's whole-store bundle is skipped. History, `audit`, `blame` and `diff` on in-scope paths
all work; office and every meta pallet are always fetched in full, so a sparse clone of a
trusted warehouse still audits offline exactly as a full clone does. Widen later with `scope fetch`.
A sparse clone records its origin — see the origin-only lift rule under `lift`.

**Cache clone (`--cache`).** Marks the warehouse as a cache: one that may lack content its
history reaches, whose remote holds the rest. Like a sparse clone, it skips the bundle,
records its origin (see the origin-only lift rule under `lift`), is never served, and refuses
`git mirror`; `scope fetch` refuses too, since its scope is already the whole tree. `audit` checks the
content it holds and says the pass is a cache's. Commands that act on a sparse clone's
*scope* (scoped bays, `query`'s scope report) do not apply to a cache. It cannot be combined with `--only`.
A cache fetches every parcel and signature of the history, so ancestry and signatures check
offline as in a full clone, but content only for the head a bay checks out: `clone`,
a `lower` of the bay's own pallet and a `lift` that merges a diverged remote fetch that head's
files whole. Every other file stays with the remote, recorded by hash (`audit` counts them as
held by hash): an older parcel's, and the head's of a pallet `lower <pallet>` moves without
checking it out. A command that reads content the cache lacks (`show` or `diff` of an older
parcel, `shift` to a pallet lowered that way) fetches each object it meets from the origin as it
reads it, and keeps it. A command that writes the bay's files (`clone`, `shift`,
`consolidate`, `pick`, `park`, `lower`, `restore`, `bay add`) fetches every file it is
about to write in one batch first, before it changes anything. When a new pallet branched off a
pallet the origin has, or the work merged in another pallet's head as the origin has it, a `lift`
reads only the work being lifted and the parent parcel's version of each directory it changed,
fetching that version if the cache lacks it. The configured remote must be the origin. When
the origin cannot be reached, answers that it is unavailable (`502`–`504`), or keeps throttling,
the command refuses with exit 36 (`cache_miss`) and names the origin: run it again once the
origin is back. Some commands report it as a plain error that names the origin instead. What a
command fetched before refusing stays in the cache; a read-only command changes nothing else, and
those listed above refuse before their first change to the bay, leaving it as it was.
[A cache warehouse](cache.md) walks through one from clone to `store evict`.

When the remote's bundle installs native packs straight into the new warehouse, `clone`
tips the same densify suggestion `git import` does: those packs are the far end's own bulk
ingest, unseen by a cross-store `store compact --all --redelta` pass.

### Configuring a remote on an existing warehouse

```sh
forklift config set remote.url http://forklift.example.com:9418
forklift config set remote.token <secret>  # only if the server requires one
```

### `lift` — push (`li`)

```sh
forklift lift
forklift lift --recreate   # re-create a pallet deleted on the remote, from work that descends from it
```

Uploads the current pallet's new parcels to the remote and moves the remote's ref
with a compare-and-swap. A pallet the remote deleted is re-created only with `--recreate`; see
[`pallet`](#pallet--list-create-delete-and-restore-pallets). When trust is established, the office pallet and trust
anchor are lifted first (the server verifies every signature before accepting).
The remote only accepts **fast-forward** updates — no force push. A lift that fails after it put
something on the remote says what that was, since it stays there: the trust anchor it sent (a
first one, or a re-genesis that replaced the remote's), the office and meta pallets it lifted, and
the working pallet when only a meta pallet failed. So does a lift from a pallet with nothing stacked
yet, which still sends the anchor, the office and the meta pallets and then exits 1. A lift that
auto-merged names what each of its attempts put there, not only the last one's. A lift that goes
through names the anchor it sent in its human report.

**Content the remote withholds** (a legal takedown its host recorded) is not uploaded: the remote
takes history naming it without it. That covers a withheld chunked file's own chunks; a chunk
another file shares is still sent, unless the host withholds that chunk too. The lift lists what
it left out, each hash with the host's statement (`withheld` under `--json`). A lift to another
remote of history naming content this warehouse never received, because its own remote withholds
it, refuses with `content_withheld` (exit 51): there are no bytes here to upload.

**Optimistic lift:** if the remote moved and the two changes merge without
conflicts (different files, or edits to the same file that a three-way merge combines),
`lift` **auto-lowers, consolidates and retries** on its own — so a fleet of agents
stacking to one pallet stops serializing through a human. It reports how many times it
auto-merged. Its fetch takes the remote's history without content the remote's host
withholds, as `lower` does, and the merge leaves such a file not checked out. A merge
that would have to read such a file refuses with `content_withheld` (exit 51) before it
changes any file, rather than with the diverged error below: lowering would make the
same merge and meet the same refusal. A name that is a file on one side and a folder on the
other, changed on both, stops the lift with the merge's own message (exit 1) for the same reason.
Only a clean warehouse qualifies (the merge materializes), and a
**conflicting overlap** (changes the three-way merge cannot combine) still stops with
the diverged error (`diverged`, exit 5), leaving
the warehouse untouched: `lower` merges the remote head in, and a `lift` publishes the merge. A remote holding parcels you have not lowered yet — its head unknown here, or moved
since you read it — is a different refusal, `remote_ahead` (exit 28): `lower` first, which
fast-forwards, or merges if you moved too. A bay another bay left behind
its pallet is refused with `behind` (exit 26) by `stack`, `deliver` and this auto-merge alike:
`shift` to the pallet to catch up.

**A partial warehouse talks only to its origin.** A sparse (`clone --only`) or cache
(`clone --cache`) warehouse only ever proved the content it does not hold present on the
remote it was cloned from — its origin, which the clone records in `.forklift/origin`
before it fetches anything. Talking to a *different* remote could lift onto one that lacks what
this warehouse never verified there, fetch another history into what this warehouse records, or
free content by heads the origin does not have. So every command that dials the remote from a
partial warehouse — `lift`, `lower`, `scope fetch`, `scope prune`, `store evict`, `pallet` with `--remote`
(`list`, `delete` and `restore`), `office enroll`, `rotate`, `retire` and
`accept-regenesis`, and a cache's fetch of content it lacks — refuses with the
`non_origin_remote` code (exit 11) when `remote.url` is not the origin, naming both and changing
nothing. `heal` asks no such remote either: it does its local repair and, for what only a remote
could restore, carries that refusal's message in its own report. In a cache, `heal` asks its
origin which history it still holds, and records again as held by hash each lost absent object
that history reaches, so a read fetches it again. Point `remote.url` back at the
origin, clone the other remote into a new directory, or move the origin to it with
`forklift remote move <url>` (below), which first checks that it holds what this warehouse lacks.
The origin record is not configuration: no `config` key reaches it. A partial
warehouse whose record is missing or damaged (only a damaged `.forklift` can be) is refused with
the same code, and so is `heal` there when nothing else is wrong; the next step names
`forklift remote move` with the configured remote, which records it again once its check passes,
or clone the remote again. A full warehouse records
no origin, holds the whole closure and can talk to any remote.

**While a move of the origin stands.** Moving a partial warehouse to another origin first records
that a move has begun, and it is not finished until the origin and `remote.url` both name the new
server. Until then, every command above refuses up front, and so do the local commands that would
change what the move checks: an `undo` that moves a pallet back in a sparse warehouse, and deleting
a pallet. Each refuses with the `origin_move_pending` code (exit 37), changing nothing. The refusal
names the server the move was going to: `forklift remote move <url>` finishes the move; while it is
still checking the new server, and has not started rewriting the origin, `forklift remote abort`
abandons it instead. A record of a move that cannot be read is taken as one that may have
started rewriting, so only finishing the move clears it; such a refusal cannot name the server, so
finish the move naming one that holds this warehouse's content. Stacking and local reads still run,
and so does `heal`, except that it does not rebuild a damaged record of the content held by hash
alone until the move finishes.

**Very large lifts and old remotes.** A lift touching more objects than fit in one commit batch
(tens of thousands of distinct objects — realistic for a single maximal chunked file, or simply a
lot of small tracked files at once) needs a remote that understands paginated commits. Against a
remote that doesn't, `lift` refuses up front, before uploading anything
(`commit_pagination_unsupported`, exit 16) — upgrade the remote, or lift in smaller stages.

**Lifting to a serverless remote.** There, uploads go straight to storage and the remote checks
them before the lift may move the pallet. A remote that has not finished checking an upload is
waited for, up to about two minutes (for each batch of the commit, when a very large lift sends
several); past that, the lift fails without moving the remote's
pallet, and running it again is safe. An upload the remote rejected or never received fails the
lift at once (`staged_upload_discarded`, exit 32), again without moving anything: run the lift
again, which uploads it afresh.

### `lower` — pull (`lo`)

```sh
forklift lower
forklift lower feature              # bring in, or fast-forward, another pallet; this bay stays put
forklift lower --expect <genesis>   # refuse unless the remote's trust anchor is this one
forklift lower --keep @kv:<hash>/<key>=theirs --confirm  # resolve a custom-metadata conflict
forklift lower --repair             # stack a repair on a head no client can check out
```

Fetches the remote's new parcels for the current pallet and fast-forwards to them
— working directory and inventory included. On first contact with a trusted
remote, its trust anchor is adopted (a one-way door, like enrolling) and announced with a
warning naming its genesis. `--expect <genesis>` pins the anchor before anything is fetched, as
for `clone`. A remote whose anchor changed from the one held is refused with `trust_changed`
(exit 22) — after a legitimate re-genesis, accept it with
`office accept-regenesis --confirm <genesis>`. A remote still at an anchor that a trust
reset held here replaced is refused as behind, with no next step. A remote that holds an office
but declares no anchor had it stripped, and is refused the same way, by `clone` and `lift` too.
When the pallet has diverged from the remote, `lower` merges the remote's head in, as
`consolidate` would, and stacks the merge (outcome `merged`); `lift` then publishes it. A merge that conflicts stops
with `merge_conflicts` (exit 47), its paths in `details.paths`, and leaves the consolidation in
progress: resolve, `load` and `stack` to complete it, or `abort` to put the pallet back. Changes to
tracked files refuse the merge before it starts, with `conflict` (exit 4). Local changes, staged or not,
come through the lower as they were, as long as the remote's new parcels leave them alone; a
lower that would write, remove or replace a path holding one (or a folder above or below it)
refuses, names those paths and changes nothing. During a consolidation or pick in progress, a
lower is refused unless the bay is already up to date. In a sparse warehouse, `lower` stays pruned — it fetches new in-scope
content and leaves out-of-scope changes sealed by hash, exactly as the clone did.

**A slow or busy remote.** Objects normally arrive in a few large batches. A remote that takes
longer than about 45 seconds to start answering a batch does not fail the command: the rest of
that command fetches one object at a time, which is slower but still finishes, and the command
says so in one closing line (`batch_lane: "degraded"` under `--json`). A remote that serves no
batch downloads gets the same line, worded for that (`batch_lane: "endpoint_absent"`), and so
does one that runs out of time partway through a batch (`batch_lane: "out_of_time"`): what it
sent is kept. A remote that sends only part of a batch because the objects asked for are too
large for one answer is simply asked again for the rest. A remote
that rate-limits its fetches is waited out, for up to 30 seconds at a stretch, and so is one
that is unavailable for a moment and says when to try again (a `503` with `Retry-After`, such as
a server deleting redacted content), for up to 2 minutes at a stretch; a request that meets both
in turn waits 2½ minutes at most in all. `lift` waits both out on its uploads and on moving the
remote's pallet as well. The same holds
for every command that fetches (`clone`, `lower`, `scope fetch`, and `lift` when it auto-merges);
`office accept-regenesis` adds the line to its message instead of a `batch_lane` field. A fetch
that fails reports only its own failure, not whether the batch download had stopped first.

`lower <pallet>` names a pallet other than the current one (`pallet list --remote` lists the
remote's). It fetches that pallet's history, then creates the pallet here at the remote's head,
fast-forwards it, or reports it ahead or diverged, exactly as for the current pallet, but nothing
else moves: this bay's pallet, files and inventory stay where they are, so it needs no clean
warehouse. `shift <pallet>` then moves the bay onto it. A bay already standing on that pallet is
left behind it and catches up with `shift`. The pallet is created or moved only once its history
is fully fetched, so a lower that fails part-way leaves it as it was. Naming the current pallet is
the same as a bare `lower`.

**A pallet never points at history this warehouse lacks.** Every command that moves a pallet to a
parcel it does not already stand on (`stack`, `lower`, `consolidate`, `pallet create`, `undo`, and the
rest) first checks that the parcel's history is completely present, back to what some pallet
already holds. In a sparse warehouse it checks only what the fetch scope holds. An object the
warehouse holds by hash alone (see `audit`) is accepted while it is absent, with nothing beneath
it checked; once it is present again, what it names is checked as usual. When something
is missing, for instance after a fetch that stopped part-way, the command refuses, names the
missing object, and writes nothing; running that fetch again completes the history.

The same check refuses a history in which a parcel it newly reaches has a folder or file named
`.forklift` at its root. Only metadata history takes that shape, and `heal` and scope pruning walk
such a tree in full whatever the fetch scope. The command names the parcel and writes nothing, and
no fetch mends it.

**A head no client can check out.** A remote refuses a lift whose new head holds, at any depth, an
entry named like the warehouse's metadata folder (`.forklift` in any case, and the names some file
systems open as it), and names the first such path. Only what the lift changes is judged, so a
name the remote's head already held is refused once a lift changes its directory or anything
below it, and lifts that leave that directory alone pass. A remote can still hold such a head from
before it checked. A `lower` of the current pallet and a `clone` refuse it before anything changes,
with `head_not_materializable` (exit 46), and `lower` does so even when the bay has diverged from
it. `lower <pallet>` checks nothing out, so it still moves that pallet onto such a head, and a
`shift` to it, a `consolidate` of it, and a `lift` that would merge it are refused with the same
code, naming the repair. A sparse warehouse is refused
only for a name its scope would check out, or one at the root. A refused clone keeps what it fetched
(`clone_incomplete`, with `head_not_materializable` as its cause), and resuming it with another
`--pallet`, or an `--only` that leaves the path out, finishes it.

**Repairing such a head (`--repair`).** `lower --repair` (or `lower <pallet> --repair`) stacks a
parcel on the remote's head that removes every such entry, and every directory left empty by the
removals, and stands it where the lower would have stood the head; `forklift lift` then publishes
it, and the remote takes it as a fast-forward. The parcel is signed as `stack` would sign it. What
happens depends on the pallet here:

- **At the remote's head, behind it, or not here yet:** the pallet moves onto the repair (outcome
  `repaired`), and for the current pallet so does the bay. A bay behind its own pallet is moved
  from where it stands, so its files are right; one beside it is refused as `behind`.
- **Holding parcels the remote's head lacks:** they are kept. For the current pallet, from a bay at
  its head, the repair is merged in as a diverged lower merges the remote's head (outcome
  `merged`, with `repair` and `merged` both reported). A named pallet is refused as `diverged`,
  naming the shift onto it and `forklift lower --repair`.
- **Ahead of the remote, or the head holds nothing to repair:** it lowers as usual.

A sparse warehouse cannot build the repair, which reads the whole tree, so its `lower --repair` is
refused (`sparse_workspace`) and names `forklift clone <url> <directory> --repair` instead. That
clone, and a resume of a refused one with `--repair` (the next step a refused clone names), checks
out the repair rather than the head; `--repair` cannot be combined with `--only`.

The meta pallets sync first, each on its own: one that fails or conflicts is reported, and the
working pallet still lowers. A diverged `@kv`, `@manifest`, `@tags` or `@haul`
replays your changes onto the remote's, and `--keep` resolves the paths both sides changed (see
`manifest set`).

### `scope fetch` — widen a sparse warehouse's fetch scope

```sh
forklift scope fetch src/web            # fetch a subtree the sparse clone left sealed
forklift scope fetch src/web docs       # several at once
```

Adds subtree path(s) to what the warehouse has fetched, and downloads their content across the
whole history from the remote. Incremental and precise — only the newly in-scope objects are
fetched; what is already present is skipped, and the content is hash-verified against the seals
the history commits. Like every remote command in a partial warehouse, it talks only to the
origin (`non_origin_remote`). A path that is not a directory at the checkout's base is refused,
and the warehouse stores nothing of it.
Every checkout's scope stays as it is: after fetching, a bay can be scoped to the new path
(`bay add --scope`). A full warehouse already holds everything, so there is nothing to fetch.

Reading a path the fetch scope leaves out (`show main:docs/guide.md`, `redact record`) is refused
with `out_of_scope`, and the refusal names the `scope fetch` that brings it in. A file at the root,
or a directory that only an older revision has, cannot be fetched this way, since `scope fetch` takes
a directory at the checkout's base. Read those in a full clone.

Every history the warehouse holds is widened, not just the current pallet's: every pallet, and
every remote head a `lower` or `lift` fetched without a pallet yet (such as the head of a
diverged `lower`, which you may make a pallet of later), and every head a pallet moved off that `undo`
could bring back. If the remote can no longer serve one of those heads no pallet holds, `scope fetch`
still succeeds, and that head is refused as a pallet head (its history "is not completely
present") until a `lower` from a remote that has it fetches it in full. If it
cannot serve a pallet's history, `scope fetch` refuses and names the pallet. When another command
changes the warehouse while `scope fetch` runs, it walks the change and tries again, and after three
tries it asks you to run it again.

### `scope narrow` — shrink this checkout's scope

```sh
forklift scope narrow docs               # stop materializing a subtree here
```

Drops subtree path(s) from what **this** checkout (a bay, or a sparse main tree) materializes,
and removes those files from the working directory. This **frees nothing** in the shared object
store — the dropped content is ordinary reachable history, not garbage — it only shrinks what
this checkout shows. A checkout must keep at least one in-scope path; to stop scoping entirely,
open a fresh full checkout. `scope narrow` is the counterpart of a bay's `--scope`, not of `scope fetch`:
`scope fetch` widens the *fetch scope* (what the warehouse fetched), `scope narrow` shrinks the
*checkout scope* (what this checkout writes to disk), and the fetch scope stays as it is.
It also removes each `.gitignore` the checkout held only for a dropped path: narrowing `src/api` away
removes `src/.gitignore` unless another kept path is under `src`. That folder stays, with anything
else in it, and files that `.gitignore` ignored there show as untracked once it is gone.
It refuses (`narrow_unclean`) a subtree or such a `.gitignore` holding uncommitted work (staged or
unstaged changes, or untracked files), and one holding another working
tree (a folder with its own `.forklift`) at any depth, whatever the ignore rules say. Ignored files
under a dropped path are not uncommitted work: they are removed with it.
While a merge is in progress it is refused too: the merge fits the scope it started with, so
complete it or run `forklift abort` first. Once files have left the
checkout, `undo` cannot reach a `stack`, `consolidate` or `pick` from before that.

### `scope prune` — reclaim disk from a sparse warehouse

```sh
forklift scope prune docs            # show what it would free, change nothing
forklift scope prune --confirm docs  # forget a fetched path and free its content
```

The deliberate, **destructive** counterpart of `scope narrow`. Where `scope narrow` is bay-local and frees
nothing, `scope prune` forgets a path **warehouse-wide**: it drops the path from the shared
warehouse fetch scope and deletes the objects under it from the object store, reclaiming disk
reachability-`gc` never could (narrowed-away content is still reachable history, so `gc`
correctly keeps it). It is **multi-bay-aware** — it refuses (`scope_prune_blocked`, exit 13) to
free a path any checkout (the main tree or a bay) still materializes, so narrow that path away
everywhere first. The pruned history is sealed by hash and re-fetchable from the origin with
`scope fetch`, so the prune frees only history the origin holds. It asks the remote for its pallet
heads first, and which earlier heads recorded here it still holds (see below), and refuses,
changing nothing, if the remote cannot be reached or is not trusted. History none of those heads
reach (stacks never lifted, or lifted to a head the remote no longer confirms) keeps whatever
lifting it would read under the path. The report counts what was kept
(`kept_unlifted`), names the pallets (`unlifted_pallets`), and asks you to lift (or lower) and
then run the same `scope prune --confirm` again, which frees the rest. Other work that exists only here is
never freed either, whatever its path: content loaded but not yet stacked, parked parcels, an
unfinished consolidation, the head a haul not yet merged proposes, history the git mirror's
roots record holds, history only the copy of a pallet's ref names where the ref itself is missing
(`heal` rebuilds a lost ref from that copy), and the history of a deleted pallet while `undo` can
still bring it back, in any bay. The report counts those last four keeps apart
(`kept_for_hauls`, `kept_for_mirror`, `kept_for_copies`, `kept_for_deleted`), since lifting
cannot free them; a haul's goes once it is merged and its target lifted (a closed haul keeps it,
since reopening proposes the same head), the mirror's once the remote holds it again, a deleted
pallet's once the delete leaves the undo journal. No ref names a copy's history, so there is
nothing to lift: run `forklift heal`, which rebuilds such a pallet from its copy or says why it
cannot. History a copy and a deleted pallet both hold counts as the copy's. Content the remote's host withholds, or
that the remote redacted or is still deciding whether to redact, is never freed either, nor the
folders above it under the path (`kept_withheld`), since the remote may not serve it again.
To delete redacted copies no pallet head or checkout here still names, run `lower`, then
`redact apply`, which also names what still
holds one; the next prune frees the folders. Before it frees anything, and for the preview too, the
prune asks the remote to read back the objects under the path that are stored here, and refuses if the
remote does not answer or is too old to know the question. The remote reads and hashes each one, so
the time this takes grows with the size of what is under the path. A request a busy remote refuses
is sent again for up to two minutes, or for 30 seconds when the remote says you ask too often. What the remote does not confirm is kept with the folders above it
(`kept_unconfirmed`). It may have lost its copy, its copy may be damaged, or reading it failed this
once: run the prune again, and if the same content stays, your copy may be the last one, so tell
whoever runs the remote. A chunk shared with a redacted or withheld file is kept the same way while
the remote withholds it. An object kept for another reason is counted under that one, and the remote's
answer about it is not reported. So you can park edits under the path,
narrow and prune; the parked edits survive,
and `park pop` re-applies them once `scope fetch` has brought the path back. If any of that state
cannot be read, the prune refuses before changing anything; so does a sealed-object record that
cannot be read. The prune reads nothing beneath an object the warehouse holds by hash alone (see
`audit`). A full (non-sparse) warehouse has nothing to prune. Without `--confirm` the prune only
shows what it would free and leaves the fetch scope as it was, refusing with `confirmation_required`
(exit 39, the preview in its `details`); with nothing to free it runs without `--confirm`. A
confirmed run plans again, so if the remote moved in between it may free slightly more or less than
the preview showed. (Objects already inside a pack are reported but not reclaimed yet — a
scope-aware repack is future work.) A loose object that packed content is stored as a delta against
is kept too, since that content would no longer read without it; the report counts it in
`kept_for_deltas`, and a later prune does not reclaim it. A pack that cannot be read refuses a prune
that would free anything, before anything changes: `store compact --all` salvages a damaged pack,
and one it cannot salvage must be restored, or moved aside only if it holds nothing this warehouse
needs. A prune, preview included, is **refused while a mutating command runs in another bay**, since
that writer could reuse an object the prune is about to free; run it again once the other command
finishes. It tries this before it asks the remote anything. (A `forklift-server` never serves a sparse warehouse, a cache, or a root whose
sealed-object record holds anything, so no server is in the way.)

Pruning a **large (chunked) file** frees its recipe **and every chunk** it names, not just the
recipe — chunks are content-addressed objects reachable only through the recipe, so a
recipe-only delete would orphan them. A chunk the pruned file shares with a still-fetched file
elsewhere is **kept** (freeing it would break that file), exactly as a shared blob is. The chunks
are freed before their recipe, so a killed prune resumes cleanly on the next run.

If a prune gets interrupted (killed, crashed) before it finishes freeing everything, the fetch
scope has already narrowed but some objects are left behind. Running `scope prune` again on the
*same* path resumes rather than refusing "not a fetched path" — it finishes freeing whatever is
left, or reports there is nothing left to free.

`lift`, `lower` and `clone` keep a small record of the remote heads they landed or were served
(`.forklift/held-heads`, at most 16 per pallet). A prune asks the remote whether it still holds
each recorded head its current heads have moved past, and frees the history of the heads it
confirms, so another warehouse lifting ahead does not keep your history pinned until you lower.
A head the remote does not confirm frees nothing, such as one the remote's ref has left (a pallet
re-created there after `forklift-server tombstone drop`, or a ref edited on the server's disk).
When the remote cannot answer (a server too old to know the check, or one too busy to finish it),
the prune prints a `holds_unanswered` warning naming the pallet and frees only what the remote's
current heads allow; a `lower` of that pallet lets a later prune free what the remote's current
head reaches. A `lift`, `lower` or `clone` that cannot write the record prints a
`held_head_unrecorded` warning and keeps its result and exit code. A record that does not parse
makes a prune refuse, changing nothing; it can be removed, since it only names heads to ask the
remote about, and the next `lift`, `lower` or `clone` starts a new one.

### `store evict` — free disk in a cache warehouse

```sh
forklift store evict            # free cached content the origin holds
forklift store evict --dry-run  # show what it would free, change nothing
```

Frees disk in a cache warehouse (`clone --cache`): it deletes content the origin holds and
nothing here needs, and records each object it frees as held by hash, so a later read fetches it
again from the origin as a cache miss does (see the cache clone under `clone`). Parcels and
signatures always stay, so ancestry and signatures still check offline. A warehouse that is not a
cache has nothing to evict and is refused.

Like `scope prune`, it asks the remote which history it holds first: the remote's pallet heads,
the heads its tombstones keep, and the earlier heads recorded here that it confirms (the
held-heads record above; a `holds_unanswered` warning works the same way). It refuses, changing
nothing, if the remote cannot be reached or is not trusted, and if the configured remote is not
the origin (`non_origin_remote`, as for `lift`, including when the origin is not recorded). Only
content that history reaches is freed; content only local history reaches (stacks not lifted yet,
a haul, a deleted pallet) stays, and the report counts it (`not_held`): lift that work and run
`store evict` again. An origin head this warehouse has not lowered yet frees nothing
(`heads_not_lowered`).

It keeps every checkout's files (the base tree of the main checkout and of each bay,
`kept_for_checkouts`), every meta pallet in full, the trust records, staged work, and what a parked
stash, an unfinished consolidation or pick needs (`kept_local`). Content the origin's host withholds
(the server lists it when asked, as for a legal takedown) stays too, since the origin may not serve
it again: a withheld file's content, a withheld chunked file's chunks, and the folders above them
(`kept_withheld`). Content the origin redacted, or is still deciding whether to redact, stays
and is counted the same way. To delete redacted copies no pallet head or checkout here still names,
run `lower`, then `redact apply`, which also names
what still holds one; the next eviction frees the folders. The eviction, dry run included, then asks the
origin to read back the content stored here that its history reaches, and refuses if the origin does
not answer or is too old to know the question. The origin reads and hashes each object, so a large
cache takes time. A request a busy origin refuses is sent again for up to two minutes, or for 30
seconds when the origin says you ask too often. What the origin does not
confirm is kept, with the folders above it (`kept_unconfirmed`). It may have lost its copy, its copy
may be damaged, or reading it failed this once: run `store evict` again, and if the same content
stays, the copy here may be the last one, so tell whoever runs the origin. A chunk shared with a
redacted or withheld file is kept the same way while the origin withholds it. Content kept for a
checkout or for local work is counted there, and the origin's answer about it is not reported. A kept
object that an earlier eviction
recorded as held by hash and a later read fetched again has that record removed (`unsealed`). An
object the origin's history reaches that is missing here without a record is damage, not an
eviction: `store evict` refuses, changing nothing, and names it; run `heal`, then `store evict`
again.

Every object is recorded before it is deleted, and an object's children go before it, so an
interrupted eviction leaves a readable warehouse, and running `store evict` again finishes the job.
Loose copies are deleted; objects inside a pack are dropped by rewriting the packs without them,
as `store compact --all` does (`would_drop` counts them; `repack` says whether the packs are rewritten,
which also happens when packed content stands on a loose copy being freed), and the report says how
many bytes that freed (`bytes_freed`). A damaged pack refuses the eviction before anything changes:
run `store compact --all` to salvage it, then `store evict` again. An eviction, dry run included, is refused while the
warehouse root is being served, and while another command in another bay uses the object store,
since either could rely on an object the eviction is about to free; run it again once the other
command finishes. It tries this before it asks the origin anything. Nothing frees content on its own yet: `store evict` runs only when you run it.

Last, `store evict` shrinks the record of what it freed, so it does not grow with every run: an evicted
object nothing present here names any more, such as a file under an evicted directory, loses its
record (`record_dropped`), since it is reached only through that directory, whose record stays.
Reading the directory again fetches it and records its contents again, so reads by path work as
before; asking for such an object by its hash alone reads it as missing, not as a cache miss. If the
run meets an object missing here that the record does not hold, nothing is dropped and the report
says why (`record_bound_skipped`); if it cannot finish this step, it reports that the same way,
though the record may still have shrunk. Either way the eviction itself still stands. A missing
object here is one only local history names (the origin's history was checked before anything was
freed), so the record keeps everything until that content is back, for example by restoring it from
a copy that has it.

### `redact` — remove leaked content for good

```sh
forklift redact record <revision>:<path> -m "leaked token"   # admin only; permanent
forklift redact list                                          # every redaction and its state
forklift redact apply                                         # apply and delete what can be now
```

A redaction is for content that must never be stored again: a leaked secret, an oversized file, a
legal takedown. It is recorded on the `@redactions` meta pallet and cannot be undone. Once it
applies, every copy of the content in this warehouse is deleted, packed or loose, together with a
large file's chunks that no other file shares, except a copy that a checkout's base, parked work, a
consolidation or pick in progress, or staged work still names. Those copies are listed with what
holds them, and kept until the file is taken out of that state and `forklift redact apply` runs
again. The deletion needs the object store to itself: while a command in another bay or a server is
using it, the deletion is reported as owed, and `forklift redact apply` finishes it later. A lock
file in `.forklift` that cannot be opened or locked fails the deletion instead, naming the file.

In a warehouse with a remote, a redaction applies here only once the remote has applied it too:
until then it lists as waiting for the remote, so the warehouse can still lift history its remote
serves. `lower` and `clone` read the remote's report as they take what it serves, apply every
redaction it lists applied that nothing here names any more, and delete the copies; `redact apply`
asks the remote for its report first, and says so when it cannot reach it. A git mirror
(`.forklift/mirror.git`) may still hold a copy exported before the redaction: nothing here deletes
it, and the command that applied the redaction names it. If the record of which redactions this
warehouse applied is lost or damaged, `forklift heal` rebuilds it, keeping a copy, and applies again
each redaction whose content is gone. Neither
`redact record` nor `redact apply` is an agent tool under `forklift mcp`. For a leaked secret,
[`leaked-secret.md`](leaked-secret.md) walks through the whole response, rotation first.

### `remote` — the remote and the origin

```sh
forklift remote
```

Shows the configured remote (`remote.url`) and, for a sparse or cache warehouse, its origin: the
one server this warehouse talks to (below). A full warehouse holds its whole history and has no
origin, so it may talk to any remote. When something would stop a command that dials the remote
from here, it says what and how to clear it: a remote that is not the origin
(`non_origin_remote`), or a move of the origin that has not finished (`origin_move_pending`). With
`--json`, `blocked` carries that refusal's `code`, `message` and `next_step`, and is null when
nothing stops it. It only reads, so it runs while a move stands.

### `remote move` and `remote abort` — move a partial warehouse to another origin

```sh
forklift remote move https://new.example.com                  # check the new server, then move
forklift remote move https://new.example.com --token <token>  # and set remote.token with it
forklift remote abort                                         # abandon a move that stopped while checking
```

A sparse or cache warehouse talks only to its origin (above), because it never verified the content
it lacks anywhere else. `remote move` is the one way to change that origin, for example when a
warehouse has been copied to a new server: it checks that the new server holds every tree, file and
chunk that something here references and this warehouse does not hold, or has recorded as held by
its origin and holds only as a delta whose base is lost, and only then rewrites the
origin record and `remote.url` (and `remote.token`, given `--token`; without it the new server is dialed with
`FORKLIFT_REMOTE_TOKEN`, else the current `remote.token`). The URL is recorded as given, less a trailing `/`. A full warehouse
has no origin to move and is refused: point it at another remote with
`forklift config set remote.url <url>`.

The check judges the new server's trust as `lower` does, without adopting anything, fetches the
parcels and signatures of its pallets' and tombstones' history that are missing here (no content),
and walks the trees that history names until it has met every object this warehouse lacks; the
trees and recipes it must read from the new server for that are hash-checked in memory and not
stored. The report counts what it fetched (`fetched_objects`, `fetched_signatures`), what it found
(`absent_objects`) and what it read (`read_objects`). If the new server's history does not reach
something this warehouse lacks, the move is refused with the `origin_move_incomplete` code (exit
38), naming up to ten of the missing objects (`details.missing` lists up to a thousand,
`details.missing_count` counts them all), and the origin is
left where it was: copy the old origin's warehouse to the new server on the server's side, then run
the move again. The heads recorded from earlier lowers (the fetched-heads ledger and the held-heads
record above) are not checked: `scope fetch` and `scope prune` already ask the origin about each of them
rather than trust it.

Content the new server's host withholds (a legal takedown) is not held there, though its history
names it. When this warehouse lacks such content and relies on its origin for it, the move asks the
previous origin, dialed with the configured `remote.token` (never with `FORKLIFT_REMOTE_TOKEN`,
which goes only to the new server). While that origin answers and does not
withhold the content, the move is refused with `origin_move_incomplete`, naming it in
`details.withheld` (each `hash` with the host's `statement`). When the previous origin withholds it
too, no previous origin is recorded (or the record already names the new server, as after a move
that stopped partway), or it does not answer for any reason, the move goes ahead, since it deletes
nothing and a dead origin would otherwise hold the warehouse for good. The report then lists the
content in `withheld`, which the new origin will not supply, says why in
`previous_origin_withheld` (`withholds`, `unrecorded` or `unreachable`), and gives the previous
origin's error in `previous_origin_unreachable`.

While the move runs, everything else that talks to the remote or changes what it checks refuses
with `origin_move_pending` (above), and a second `remote move` refuses the same way. A move that fails
before it starts rewriting the origin leaves the origin as it was and no record of the move; the parcels and
signatures it fetched stay, unreferenced, until `gc`. One that is killed partway leaves its
record: if it was still checking, `remote abort` abandons it, as does any later failed move;
if it had started rewriting, only a completed move clears it, so run `remote move` again, naming a
server that holds this warehouse's content (`finished_stopped_move` says a run did so). `remote
abort` refuses a move that had started rewriting, and reports `abandoned` as the server an abandoned move
was going to, or none when no move had stopped.

---

## 7. Identity, signing, and agents

The `office` command manages who may contribute and how contributions are signed
— users, keys, roles, agents, and trust resets. This is a big topic with its own
guide: **[`trust-and-identity.md`](trust-and-identity.md)**. In brief:

```sh
forklift office enroll            # establish trust (one-way; every parcel is signed after this)
forklift office admit <id> <pub> <pop>   # an admin admits a newcomer (or an agent/bot)
forklift office list              # who's enrolled, their roles, keys, and classes
forklift office rotate            # replace your key
forklift office retire <key>      # revoke a key
```

`profile` lets one machine act as different operators in different warehouses:

```sh
forklift profile list
forklift profile create work
forklift profile use work
forklift profile keygen           # generate a key and print your enrollment line
forklift profile keygen work      # the same, for the work profile's operator id
```

`profile keygen` runs anywhere, inside a warehouse or not, and records nothing in one. Without a
name, the key belongs to the identity the current directory acts as: the profile the enclosing
warehouse selects, else the globally selected profile, else the warehouse's `operator.identifier`,
else the global one (your default identity). It says which one it used.

---

## 8. Machine & agent output

Every command takes `--json` and emits one structured envelope instead of prose;
errors carry a stable code and a deterministic exit code. Forklift also ships an
MCP server (`forklift mcp`) that exposes the command surface as native tools for
AI agents. Full details — the envelope schema, the error/exit-code taxonomy, the
`conflicts` content addresses, and wiring `forklift mcp` into a client — are in
**[`../MACHINE_INTERFACE.md`](../MACHINE_INTERFACE.md)**.

A program running `store compact`, `lift`, `lower` or `git import` can follow its progress
without parsing stdout: set `PULT_EVENTS` to the number of an inherited pipe's write end
(above 2), and Forklift writes `status <phase>` and `progress <0-100|?> [text]` lines to
it. An fd that is not a pipe, FIFO or socket is ignored. See
[Progress events](../MACHINE_INTERFACE.md#progress-events).

```sh
forklift stocktake --json
forklift stack -m "x" --json
forklift mcp --root /path/to/warehouse    # run the MCP server against a warehouse
```

### `self update` — check for and apply a newer release

```sh
forklift self update            # update in place if you installed via the script
forklift self update --check    # only report; change nothing
```

Compares this binary against the latest published release. If you installed via the
install script (or a manual copy), it updates in place by re-running that verified script.
If you installed via a **package manager**, it never overwrites the binary — it prints the
right upgrade command instead (`cargo install … --force`, `brew upgrade forklift`), so it
can't fight your package manager. `--check` (and `--json`) just reports `{current, latest,
update_available, install_method, update_command}`. There is **no server self-update** by
design: a server is redeployed (new container / Lambda version / package), never
self-mutated. If the [`fl` alias](#self-alias--the-fl-short-name) was already installed, `self update`
keeps it working — the binary is replaced at the same path, and `self update` also restores the
alias if it ever goes missing.

### `self schema` — describe the command surface for Pult

```sh
forklift self schema           # the document, pretty-printed
forklift self schema --json    # the same document as the envelope's data
```

Prints Forklift's command surface in [Pult](https://github.com/lonic-software/pult)'s
manifest vocabulary, generated from this binary's own argument definitions, so it always
matches the binary that prints it. Each runnable command path (`office admit`, and a group
such as `office` that runs on its own) becomes one command with an id (`office-admit`), a
title, its params and a `run`: the argument tail after the program name, with options and
switches before a literal `--` and positionals after it, so a value is never mistaken for a
flag. A text option's value that looks like a flag (`-x`, `--json`) has to ride inside its
option as one word, `--grep=-x`, which is how `pult tool` passes it; written as two words, it
is refused rather than read as a value. Each param carries its argument's help text as its
`description`, which Pult shows beside the prompt and in its own `--help`; when a command's
optional positionals collapse into one param, each part is labelled with its name. `pult tool`
reads it and prefixes the path of the binary it found; the document is not a runnable
`pult.yaml` on its own.

The global `--json`, `--verbose`, `--no-pager` and `--color` are not params: they are the caller's
choice of rendering. `help`, `mcp` and `self schema` itself are left out. The bearer token
of `clone --token` and a `config` value are marked secret. An argument shape the
document cannot express exactly is refused with an error naming the command and argument,
never dropped: you get the whole surface or none of it.

### `store compact` — pack the object store

```sh
forklift store compact
```

Forklift stores every object as its own compressed file. That is simple and safe, but at
scale (say after importing a large git history) it becomes hundreds of thousands of tiny
files: each pays filesystem slack, and a full-history walk pays an open per object. `store compact`
sweeps the loose objects into a few dense **pack** files — an append-only data file plus a
sorted index — so the store is a handful of large files and a read is a binary search plus one
seek. Each file's successive versions are stored as **deltas** — the change from the previous
version of the *same file* rather than a whole new copy — which is git's biggest space win.
`store compact` finds that previous version the way git does, by walking history to associate each
blob with its path, so the deltas are as tight as git's: **git.git packs to 261 MB, smaller
than git's own 310 MB pack.** A loose object is removed only after the pack that holds it is
durably written, and a delta is content-verified on read, so compacting can never lose or
corrupt an object (interrupt it freely). Packs roll over at a size/count threshold, so no
single pack grows unbounded. `--json` reports
`{objects_packed, packs_written, loose_removed, deltas, bytes_packed, corrupt_skipped,
over_ceiling_skipped}`.
If a loose object's bytes do not decode, or decode but do not hash to the address its filename
promises, `store compact` skips it and leaves it in place rather than packing or removing it;
`corrupt_skipped` counts those. A nonzero count is worth investigating — run `forklift heal`
to check the store. A loose object larger than the 64 MiB object ceiling is skipped the same
way, but it is not corrupt — it predates the ceiling — so it is counted separately as
`over_ceiling_skipped` and left loose, fully readable, forever.
A pack data file with no index beside it, which a pack write that failed or was killed between
its data and index renames leaves, is given its index first, rebuilt the way `heal` rebuilds a lost
one; a data file whose records do not decode or do not re-derive its name is left as it is, for
`heal` to report.

A signed warehouse writes one small signature file per parcel it signs (a clone or `lower`
writes the signatures it fetches straight into tables). `store compact` moves those into
**signature tables** (`.forklift/objects/pack/<id>.sigs`, up to 100,000 signatures each),
merging small tables as it goes, and removes a signature file only once a durably written table
holds the same signature. `signature_tables_written` and `signatures_moved` count that;
`signature_leftovers_removed` counts leftover signature files removed because a table already held
the same signature.
A signature file that differs from the signature a table already holds for its parcel, or that
is malformed, is left loose and listed under `signature_conflicts` (`[{parcel, sidecar_path,
reason}]`): the tabled signature is the one every read returns. `store compact --all` also drops the
signatures of parcels no longer in the store (`signatures_dropped`). A table that cannot be read
is left as found and listed under `signature_tables_unreadable`, with what to do about it; a
full repack refuses until it is dealt with.

`store compact` also **builds the commit-graph** (`.forklift/graph/`) while it is here: a sharded,
self-healing cache that gives each parcel a generation number — so ancestry checks
(`consolidate`, `haul`) find a merge base without walking history to the roots — and a
changed-path filter — so `blame` skips parcels that did not touch the file. It is derived and
repairs itself, so you never manage it; building it during `store compact` just means it is warm the
first time you need it.

**You rarely need to run this by hand.** `git import` writes packs directly on the way in
(unless you pass `--no-compact`), and afterwards forklift **compacts automatically** in the background of a
mutating command once the store has accumulated enough loose objects or packs to warrant it
(git's `gc --auto`). It runs synchronously, under that command's lock, so it is correct and
never races — which means it can add a brief pause when it fires (rarely). Turn it off with
`config set maintenance.auto false`, or tune the thresholds (`maintenance.loose`, `maintenance.packs`,
`maintenance.signatureTables`).

Compaction also takes a **shared object-store lock** (separate from the per-bay lock ordinary
commands hold), so two bays or two processes never compact the same store at once. If another
compaction is already running, an explicit `forklift store compact` reports it and stops; the
automatic background compaction simply skips (the other run is doing the same work). An
incremental compaction never blocks ordinary mutating commands; a full repack does, briefly (see
below). Compaction of either kind is refused while a `scope prune` or `forklift-server gc` runs
on the warehouse.

Plain `store compact` is **incremental**: it packs the loose objects into a *new* pack and leaves
existing packs alone (cheap, but packs accumulate over time). `store compact --all` is a **full
repack**: it rewrites every pack too, **dropping unreachable objects** that were stuck in
packs (garbage from undone stacks, abandoned pushes) and **consolidating many packs into
few**. Content you have loaded but not yet stacked is never garbage: every bay's staged files
are kept, alongside everything reachable from a pallet, from the head the copy of a pallet's
ref names where the ref itself is missing (which `heal` rebuilds a lost ref from), or from the
head an open or closed haul proposes (so a
haul still merges after its source pallet moved off that head). It **reuses** each object's existing
delta (a byte-copy, not a re-compress), so it is
fast and never balloons the store — but heavier than incremental; run it occasionally (auto
does when packs pile up). Because it drops unreachable packed objects with no grace period,
`store compact --all` is **refused while a `forklift-server` is serving that root** (or a
`forklift-server gc` is running against it): a lift in flight would lose objects it had already
uploaded. Stop the server, repack, then restart. Plain `store compact` drops nothing and stays
allowed; the automatic repack simply waits until the root is no longer served. A server that was
killed holds nothing: its lock is released when its process ends.

A full repack checks each pack's whole index before copying anything out of it. A pack whose
index fails that check (a **damaged** pack, as `store` lists it) is **salvaged** instead of copied:
before anything else, the repack reads the pack's data file record by record without trusting the
index, and stores every object it can decode as an ordinary loose object, so an object only a
damaged part of the index named reads again. Nothing is copied out of a damaged pack verbatim; each
live object it serves is read and verified first. The pack is then **removed** only when every live
object it might hold reads from another copy (`Salvaged and removed the damaged pack …`; `--json`:
`damaged_packs_dropped`, the index paths). Otherwise it is **kept**, and the note names the live
objects no other copy serves (`--json`: `damaged_packs_kept`, `[{index_path, error, unaccounted}]`):
this store cannot recover those (a good copy of the pack's files, or of the objects from
elsewhere, can). Salvage writes every object it decodes, garbage included; the garbage is collected
later by `gc`, and until then it can need up to the pack's decompressed size in free space. Only an
explicit `store compact --all` salvages: the automatic repack leaves a damaged pack exactly as it found it.
Ordinary commands never pay that whole-index check: they verify only the slice of an index they
actually read.

Telling garbage from live content means reading every parcel, tree and large-file recipe still
in use. If one of those is missing but a broken pack might hold it (a damaged part of a pack, a
pack whose data file is missing, or a pack index that cannot be read at all), the full repack
**refuses and deletes nothing**, naming the object: what it refers to cannot be told apart from
garbage. `scope prune` and `forklift-server gc` refuse the same way. Both also refuse to delete anything
while any pack cannot be read, needed or not, since it could hold a delta stored against what
they would delete; a pack another forklift version wrote needs a build that reads it. `gc` keeps a
garbage object a readable pack's delta stands on until a full repack has re-encoded or dropped that
delta. `forklift store` lists the
pack under `quarantined_packs`, `damaged_packs`, `unenumerable_indexes` or
`foreign_version_indexes`; once the pack is restored, or moved aside if it holds nothing this
warehouse needs (a sweep reads what only it holds as absent, and everything beneath as garbage), the
sweep can run. Do not bring a pack back once a sweep has run past it: its deltas may stand on what
the sweep deleted. A full
repack salvages a damaged pack before this walk, so it refuses only on what salvage could not
recover, and then says that the pack could not be completely salvaged: nothing was deleted, but an
object read through the pack's damaged part may be held nowhere else, and this store cannot recover
it. A damaged pack it salvaged completely (every record of its data file decoded and readable
again) no longer blocks the walk on an object its index never named.

For the same reason a full repack is **refused while a mutating command is running in another
bay** of the same warehouse: that command may have just decided to reuse an object the repack
was about to drop. Run it again once the other command finishes. The opposite case waits
instead of failing. A mutating command that starts while a full repack, a `scope prune` or a
`forklift-server gc` runs on the warehouse prints `Waiting for object-store maintenance in
another process…` and carries on once it finishes. The coordination is a kernel lock on
`.forklift/store-access.lock`, so a process that dies releases it and leaves nothing to clean
up.

```sh
forklift store compact          # incremental: pack the loose objects
forklift store compact --all    # full repack: drop garbage, consolidate every pack
```

`store compact --all --redelta` goes further: instead of reusing each object's existing delta, it
re-reads and re-compresses **every** live object (packed or loose, files and directories alike)
and re-runs delta selection on the whole store together. That matters because a repack's
copy-fast-path can only keep whatever delta an object was *originally* given — and an object
packed in isolation (say, on import, or by an earlier incremental compact whose delta window
only ever saw a few neighbors) has no way to know a much better match (a rename, a moved file,
anything similar outside its own path) sits elsewhere in the store. `--redelta` gives every
object one more shot at the best base across the *entire* live set. It costs a full re-encode —
one-shot and CPU-bound, not something to run routinely — and it is only valid together with
`--all`. Safe to repeat any number of times on the same store. `store` (and `git import`'s and
`clone`'s own output) suggest running it when the store was bulk-ingested and has not been
through a redelta pass yet; a successful run clears that suggestion.

> This step removes per-file slack and the open-per-object read cost. Delta compression
> between similar versions (the rest of the size gap vs git) is additional work on top —
> see [`../OBJECT_STORE_SCALING.md`](../OBJECT_STORE_SCALING.md).

### `store status` — object-store health

```sh
forklift store status
forklift store            # the same
```

The read-only counterpart of `store compact` (and the object-store analog of `stocktake`, which
reports the working tree). It takes an **exact** census of `.forklift/objects`: how many
objects are **loose** (unpacked) versus **packed**, how many pack files there are and how
**delta-dense** they are, the on-disk sizes, and — against the `maintenance.loose` /
`maintenance.packs` thresholds — whether an incremental compaction or a consolidating repack
is currently **due**. It answers "how much of the store is packed, and does it need
maintenance?" without doing any work.

```
Object store
  loose:   12 objects   (48.0 KiB)
  packed:  402118 objects in 1 pack   (236.0 MiB, 261000 deltas)   99% packed
  total:   236.0 MiB on disk

  maintenance: auto on
    compaction  not due — 12 / 6700 loose objects
    repack      not due — 1 / 20 packs
```

`--json` reports `{loose_objects, loose_bytes, packed_objects, pack_files, deltas, pack_bytes,
total_bytes, packs:[{id, objects, deltas, bytes}], maintenance:{auto, loose_threshold,
pack_threshold, compaction_due, repack_due}, densify_suggested, quarantined_packs, damaged_packs,
unenumerable_indexes, foreign_version_indexes}`
— every size an exact byte count. Nothing is written; run `store compact` to act on what it reports.
`densify_suggested` (and, in the human view, a one-line tip) appears once the store was
bulk-ingested (`git import` or a clone's bundle install) and clears once a `store compact --all
--redelta` pass has run (see [`--redelta`](#store-compact--pack-the-object-store)).

The four problem lists are ordinarily all empty. A pack pair loses its
data file only in unusual circumstances (a file removed by hand, a partial restore); when that
happens, `store` lists it under `quarantined_packs` — `[{index_path, error}]` — rather than
failing the census: the objects it named are not lost, only unreachable through that copy, and
`heal` can refetch from a configured remote any of them still under a durability taint (for the
rest, restore the pack's data file or clone afresh). `store` checks every index in full: a pack whose
index is damaged in places is listed under `damaged_packs` (same shape) and left out of the counts.
Ordinary reads keep using its sound parts; a read of an object in a damaged part refuses as
`object_unreadable` (exit 57), and `forklift heal` rebuilds the index from the pack's data file.
`unenumerable_indexes` — the same `[{index_path, error}]` shape — lists any `.idx` file that could
not even be parsed (its own magic/version/shape is wrong); `heal` rebuilds it the same way.
`foreign_version_indexes` (same shape) lists an index written by a build with a
different pack format, naming its version. Every read it might answer fails with that error rather
than reporting the object missing, so re-create the warehouse with this build — do not move the
file aside, which would make its objects read as missing. In the human view all four appear as a `pack problems:` section, only when non-empty.

Signatures get their own counts: `signature_tables`, `partial_signature_tables` (tables below the
size bound, which the next compaction merges), `loose_signatures` (signature files the next
compaction moves into a table) and `maintenance.signature_table_threshold`
(`maintenance.signatureTables`). Two more lists are ordinarily empty.
`unreadable_signature_tables` (`[{index_path, error}]`) names a table that cannot be read: a
signature lookup it might answer fails rather than reporting the parcel unsigned. If the table
was written by a build with another table format, use that build and do not move the file aside;
if it is corrupt, move it out of the pack folder, accepting that the signatures only it held are
lost from this store until it is cloned again. `signature_conflicts` (`[{parcel,
sidecar_path, reason}]`) names a signature file that a compaction leaves loose, as described
under [`store compact`](#store-compact--pack-the-object-store).

### `heal` — resolve a durability taint, a damaged ref or an interrupted operation

```sh
forklift heal
forklift heal --ref <pallet>=<parcel>
forklift heal --remove-ref <pallet>
forklift heal --fetch-scope <path>
forklift heal --scope <path>
```

You will rarely see this: after certain rare write failures (a directory-sync error right
after every file in a batch was already renamed into place — the one window a crash could
still lose a dentry a durable reference points at), the affected paths are recorded and every
command refuses with a machine-coded `durability_taint` error (exit 21) until it is resolved.
Before you ever need `heal` by hand, the very next command usually resolves it silently on its
own — an automatic check at the start of every command restages whatever it can prove is
still good.

Run `forklift heal` when a command keeps refusing with `durability_taint`. It repeats that
same restage pass and, for whatever it still cannot resolve on its own, walks every pallet
head, parked change, staged file, and trust pin (the office histories from before a trust
reset, the anchor's boundary, and every revoked key's own distrust boundary) to work out whether the affected object is still
needed by anything. If a remote is configured, `heal` also tries fetching from it itself, right
here, before giving up on anything — you never need to run `lower` by hand for this (and it
would not help: `lower` is subject to the very same taint check, so it would just hit the same
refusal before ever reaching its own fetch). It does not ask for content the remote's host
withholds, which the remote refuses: a lost object whose content is withheld is named with the
host's statement, and no re-run brings it back. Heal never records an object a taint names as
unavailable, so the loss stays reported until the object is restored:

- **Nothing was actually lost, or what vanished is not needed by anything anymore** — `heal`
  clears the taint and reports what it restaged or dropped. Exit 0; go on with what you were
  doing. Tags are not part of that walk, so a tag never holds a heal up, and neither does
  anything only a tag reaches. A tagged parcel may never
  have been fetched (a clone with `--only` still copies every tag) or may have been collected
  after an `undo` moved the history off it, and nothing could bring it back. `heal` names such a
  tag in a `Note:` line and clears, or notes that the tags could not be read at all. The same goes for a trust boundary naming a head this store
  never fetched. A lost parcel that a pallet's history still needs is reported as below, even if
  a tag also names it.
- **Something is genuinely gone, and something still needs it** — `heal` reports exactly what,
  with the remedies left once its own fetch attempt has already run: clone afresh
  from a configured remote if one might still have it, or reproduce it by re-running whatever
  created it if the content still exists in your working tree (`load` then `stack`). The taint
  stays standing on exactly that remainder, and every other command keeps refusing (exit 21)
  until it is dealt with.
- **The record of what was affected is itself incomplete** (a crash cut off the record before
  it named everything) — this is rare; it needs a second, unrelated crash on top of the original
  failure. `heal` no longer treats this as a dead end: it re-derives the full scope itself by
  checking every object actually present in the warehouse and re-walking every pallet head,
  parked change, staged file, and trust pin to see what is still needed, then records
  exactly what came out dangling. In a clone made with `--only`, pallet content outside the
  clone's paths was never fetched, so its absence is not reported; if the file recording those
  paths cannot be read, the incomplete record is left standing and `heal` says so. Likewise a
  tree or file the warehouse holds by hash alone (see `audit`) is not reported when absent (a
  staged file still is: it is this checkout's own work); if the sealed-object record cannot be
  read, the incomplete record of what was affected is left standing and `heal` says so. This can
  take noticeably longer than the ordinary case (it is checking the whole object store, not just
  the affected paths), and it prints progress as it goes.
  If nothing turns out to be missing, the taint clears — exit 0, same as any other clean
  heal. If something is genuinely gone and still needed, the taint stays standing on exactly
  that (no longer incomplete) remainder; running `heal` again resolves it exactly like the
  "something is genuinely gone" case above, including trying a configured remote.
- **A source `heal` itself needs could not be read** — a bay's own saved state, or the office
  record behind a revoked key's distrust boundary. When this run actually needs that source,
  `heal` refuses rather than guess, naming what was unreadable and the actual remedy: a bay names
  the in-tool cleanup route; the office record gets the remedy that fits what went wrong — an
  object that was never written durably says to roll the office pallet back to a head you
  actually hold, or fetch the missing object from a configured remote; a record that loaded fine
  but does not parse says to fix (or restore a good copy of) that record, since running `heal`
  again alone does not change its bytes; anything else names the underlying error to resolve.
  Re-run once the named source is fixed. A run that has nothing to look up — every recorded entry
  resolved on its own, so no reachability question was ever asked — clears without consulting
  these sources at all, and so never reports on them.
- **An object the check walks through could not be read** — one that only a damaged pack index
  might hold (its data file missing, a corrupt part of the index, another format version, or an
  index that does not parse). What that object references is unknown, so `heal` clears no vanished
  object on that run: every one it could not confirm is safe to drop keeps its taint, not only those
  beneath the object (paths it restaged or read back verified still clear). The note names the
  objects and the index. A lost or damaged index whose data file is sound never gets this far:
  `heal` rebuilds it first (see below). What is left is a missing or damaged data file, which
  `heal` cannot rebuild, so restore the pack files from a good copy; or, for an index of another
  format version, re-create the warehouse — never move that one aside, which would make its objects
  read as missing. Then re-run `heal`. A torn record is likewise left standing.

Last, once every repair has run, `heal` walks what pallets, parked changes, bays and trust pins
still reach and checks the store gives each object back, reading every loose file and decoding every
pack record to do so. An absent object that a file in this checkout's working tree still holds, at a
path its inventory lists with that content, is stored again from the file, and the report lists the
path; content a redaction names never is. When one is absent, held only in a corrupt loose file or
pack record, or sits in a pack file the run could not repair, `heal` refuses with `objects_lost`
(exit 58), after printing its report: it counts the objects, lists up to 20 hashes with the reason
for each, and names the pallets whose history reaches them. Every repair before it still landed.
When only staged content reaches them, a load never stacked, the report names the staged paths, and
the next step is `forklift unload` on each: it unstages the path and leaves its file as it is, to be
loaded again if you mean to stage it. Content another bay or the main working tree stages is named
there, and `heal` run in that checkout stores it again or names what to unload there. Otherwise the
next step is to restore the warehouse from a backup or clone it afresh, to re-create it when the
pack folder holds another build's index, or to run `heal` again when the store lock was busy or
the origin did not answer. When the index rebuild could not run at all (the store's lock file
could not be opened or locked, or the pack folder could not be listed), the step names that
failure, to fix before running `heal` again. A walk that cannot finish (an unreadable staged shard,
say) exits non-zero saying it could not finish its reachability check, and claims nothing lost.
When nothing else refuses, under `--json` that error carries no report, so its `message` says,
after the failure, what the run repaired.

`heal` and the read-only `audit` are the only two commands that run while a taint is standing —
every other command refuses first, precisely so nothing durable is ever recorded on top of
unproven state.

Before anything else, every `heal` run syncs every folder of the pallet refs and of their copies,
and the folders of the metadata refs and their copies, so a ref or copy an earlier `heal` wrote with
its folder sync failing, and no taint recording that, is synced again by running `heal` again. A
folder that cannot be synced stops the run with nothing changed, naming the folder; with fsync turned off this step does nothing.

Every `heal` run also rebuilds each lost, unparseable or damaged pack index whose data file is
sound, from that data file: it checks the file's records parse end to end, decodes each object
(a delta's base from the same file first, then the store), and publishes the index only when it
re-derives the pack's name. A replaced index is kept beside it as `<name>.idx.damaged-<time>`;
a lost index is put back only where no other index has appeared in the meantime.
Packs whose delta bases sit in another rebuilt pack are rebuilt in a later round of the same run.
The rebuild takes the store lock; when another process holds it, `heal` skips the rebuild, says
so, and asks to be re-run once that process finishes.

It then checks the pack folder for the same problem indexes `store` reports (see
above) and prints a warning line for each one it finds — unconditionally, whether or not anything
else was tainted this run, and whether or not that index is what caused the taint. A quarantined
index's objects are left recoverable (`heal` refetches those under a durability taint, and
restoring the pack's data file recovers the rest); a damaged or unenumerable index that is still
listed is one the rebuild could not restore, and its line says why; a pack data file with no index
is named too, since no read reaches what it holds; an index of another format means re-creating
the warehouse. This appears even when `heal` still has to refuse — as a
clearly-separated "Pack index problems in this store (clear each as its line says)" section. An
index the refusal itself names (see the bullet above) is part of its cause; the time one coincides
with a refusal is exactly when an operator most needs to be told about it.

Before anything else, `heal` rebuilds a damaged sealed-object record (one whose damage an
interrupted last write could not have left, which a crash with fsync turned off can) as the part
before the damage, and reports where the damage started and how many bytes it dropped
(`record_rebuilt` under `--json`; a refusal's message says it too). Everything from the damage on
is dropped, intact records after it included, since their order against what the damage hid is
unknown: an absent object whose record was among them reads as missing afterwards. A record
missing its header is rebuilt empty. A record in another version, or one whose first problem is an
intact entry this version cannot read, is never rewritten; the note names the way out. A rebuild
that fails stops `heal` before it does anything else; when the rewrite itself fails, the message
says what it drops, since it may have landed. Running `heal` again retries. A record that cannot be read at all is not
known to be damaged, so `heal` carries on and notes it.

An absent object that a redaction applied in this warehouse names was removed on purpose, so a
rescan after an interrupted write counts none of them as lost, and `heal` notes how many there
are.

A damaged record of content this warehouse cannot get (`.forklift/unavailable`, what a fetch left
out because the remote's host withholds it) is rebuilt next, from the entries that still read
whole, and a copy of the damaged record is kept beside it (`unavailable_rebuilt` under `--json`,
naming the copy and how many entries were kept and lines dropped). A record a newer Forklift wrote
is left as it is. Last, each absent file content that user history still reaches, that no record
holds and that the configured remote's host still withholds, is recorded unavailable again, as a
fetch records it, so a checkout or a `git export` leaves it out rather than failing on it
(`recorded_unavailable`). Nothing is recorded, and a `Note:` line says why, when the check for
lost objects could not read every source, or whether this is a partial warehouse, or its origin
record, could not be read. Outside a taint, `heal` cannot tell an entry the record lost from a copy
this warehouse held and lost; either way the remote will not send it, and once the content is
restored the entry is dropped. When the remote does not answer, nothing is recorded and a `Note:`
line says so; run `heal` again once it does.

Once nothing is left to resolve, `heal` also removes from the sealed-object record every object
that is on disk again and can be read, such as one fetched back by a refill whose own removal was interrupted. An
object on disk that is still recorded fails nothing, but were it lost later it would read as held
by hash rather than as lost. Before removing an object's record, `heal` records every absent
object beneath it, since the remote that held the object holds those too, so nothing the object
held by hash is reported missing afterwards. The report lists both (`unsealed` and
`newly_held_by_hash` under `--json`). An object whose content cannot be walked stays recorded,
with a `Note:` line naming why, and so does one on disk only as a delta whose base is lost; a parcel keeps its record too, and so does every object when the
record cannot be read. A failure to write the record is reported (`unseal_failed`), and running
`heal` again retries.

#### Damaged pallet refs

A pallet's ref can be lost or damaged: its file is gone although a checkout stands on the pallet,
or it no longer holds a parcel hash (a crash with fsync turned off, a disk fault, a hand edit).
Commands that need it refuse with `ref_damaged` (exit 53). `heal` rebuilds such a ref from what
the warehouse still records about it: the parcel each checkout's files stand on, the head the
checkout's journal last recorded for it, the parcels an interrupted operation started from or was
completing, and the parcel the damaged file's remaining bytes still name (a hash cut short of at
least 8 characters, or one with a single damaged character, if exactly one parcel matches; bytes
matching several parcels name a head without saying which, so the ref is refused), and the head
the ref's copy (`.forklift/pallets-copy/<name>`) names. It rebuilds at the one parcel that holds a
complete history and that every other head it found leads up to. It does not rebuild below a head
a checkout or the damaged bytes stand on, or a head the copy names that the store holds, and such
a head whose history is incomplete keeps the ref from being rebuilt at all. A copy that cannot be
read keeps the ref from being rebuilt until it can be; a copy naming a parcel the store has decided
is gone is no head, and only names that parcel when nothing else names a head. In a warehouse with
an office, that parcel's history must also pass the trust check, as an
undone delete's does. A pallet whose latest journal entry deletes it is never brought back, unless a
checkout stands on it: it was then made again since, or a shift raced the delete, and the rebuild
keeps what that checkout stands on (run the delete again if it was meant). Journals are not ordered
across checkouts, so a head one checkout's journal recorded can win over a later rewind in another;
rewind again if so.

`heal` looks before resolving a durability taint and again after: a head whose objects the taint
names as lost waits until the taint's own refetch brings them back. An interrupted operation on a
pallet whose ref is still damaged is left for the next run, with a `Note:` line saying so.

A damaged user pallet ref that cannot be read can itself keep a durability taint standing: the
taint's recovery cannot check what the ref reaches, so `heal` judges the ref again only once the
taint is resolved. The `durability_taint` refusal says so for that ref and names
`forklift heal --ref <pallet>=<parcel>` first. `heal`'s own writes go through under the taint, so
given a parcel the store still has that passes the checks below, this sets the ref and goes on to
the taint's recovery. If you cannot name one, restore the warehouse from a backup, or clone it
afresh, then run `forklift heal` again. `--ref` never sets a metadata ref.

When the heads disagree, none of them holds a complete history, or nothing names one, `heal`
changes nothing on that ref, lists every head it found, and refuses with `ref_damaged` (the heads
are in `details` under `--json`). It refuses the same way, naming the parcel, when the ref's
damaged bytes name in full a parcel the store has decided is gone, and no parcel one character
from that hash is in the store either: no other head is taken in its place. If the parcel was
lost, restore it from a backup or from a remote that holds it and run `heal` again; otherwise
choose a head yourself:

- `forklift heal --ref <pallet>=<parcel>` sets the ref to that parcel (any revision `history`
  accepts, but not a meta pallet's history), once its history checks out as complete and passes
  the trust check. In a served warehouse it must also lead up from every parcel the warehouse still
  records a checkout or the ref's own bytes standing on (at least one of them, when the bytes match
  several), and from the head the ref's copy names unless the bytes name one parcel the store
  holds. The head the damage hid cannot be checked, and what cannot be read is skipped with a
  `Note:`, as are a parcel the bytes name that the store does not hold and a meta pallet whose
  history cannot be read, so choose a parcel at or above what clones fetched. Served or not, a
  `Note:` names a parcel the bytes name that the store does not hold, since setting the ref
  replaces those bytes without keeping them. Repeatable.
- `forklift heal --remove-ref <pallet>` drops a damaged ref that nothing names a head the store
  holds for, its bytes and its copy included, and no checkout stands on, once the ref's copy and
  every checkout's saved state could be read and no durability taint stands (while one does, it is
  refused naming `forklift heal` first; while the copy cannot be read, it is refused naming why). Its bytes are kept under `.forklift/removed-refs`, and whatever only that ref reached is
  no longer kept by any pallet. Repeatable.
- `--ref` and `--remove-ref` take a user pallet only: `heal` never sets or removes a metadata
  pallet's ref (`@<name>`) by hand, and refuses either option for one, or for an invalid pallet name,
  before it changes anything. Where `heal` has no head it can
  rebuild a metadata ref at (nothing names one, or what does is several parcels, one possibly lost,
  a copy and bytes that diverge, or a head whose history does not verify), it names restoring the
  ref and its copy from a backup; where its damaged bytes name a parcel the store has decided is
  gone, restoring that parcel, or the ref and its copy. Where its refusal is no verdict on the ref, it names the step
  that lets a later `heal` judge it: for a ref that waits on the office's or `@redactions`' refusal,
  or on an unborn office, that step; for what heal could not read, that read's own step, else
  settling it; for a rebuild heal could not write or read back, the write's own step, else
  settling why; for a format this Forklift does not know, upgrading; and for a trust state that
  refuses, `forklift heal` where heal restores the trust file from its copy, else a way out of that
  refusal (a lost anchor's, or one the trust file's own refusal names) or settling why the office
  does not verify against the anchor. A command that reads a damaged metadata ref names
  `forklift heal`, since only `heal` judges whose a refusal is, or, where `heal` would not judge the
  ref (its copy cannot be read, or something that is not a file stands at the ref's or the copy's
  path), the step that lets it.

Both refuse a ref that is readable. A refusal also lists any ref the same run already set or
removed. The report lists `refs_rebuilt`, `refs_removed` and
`refs_refused` under `--json`.

In a served warehouse whose tombstone list or `served` mark is lost or damaged, `heal` does not
rebuild a ref: the list may record the pallet's deletion. It refuses with `tombstones_damaged`
(exit 55) and names `forklift-server tombstone repair`, which the server's operator runs; heal the
refs after that. Heal then writes no user pallet ref: the refusal names each ref it would have rebuilt,
each other it refused with why and the heads found for it, and each damaged ref the run stopped
before judging. A copy whose pallet has no ref is the exception: it is not judged then, and,
unless a damaged ref has already stopped the run, one note says why for all such copies, naming
the tombstone repair; such a copy is not refused, and alone it does not stop the run.

Every write of a pallet's ref also writes a copy of it at `.forklift/pallets-copy/<name>`. `heal`
sets a copy that differs from an intact ref to the ref's bytes, with a note, as the
[recovery guide](recovery.md) describes; from a copy whose pallet has no ref, and no checkout
whose position heal can read standing on it at a head, `heal` rebuilds the ref, or leaves the copy
with a note saying why; a copy it judged and refused, or one beside a ref `heal --remove-ref` kept
for the same name, gets a note naming the way out. A copy whose ref path holds a folder is left as
it is, and one whose ref path cannot be read is left with a note naming the error. Beside a
damaged ref, the copy is one more piece of the evidence heal rebuilds the ref from. Any command
that moves a pallet refuses, writing nothing, when a link stands at the copy's path or one of its
folders, a file where one of its folders belongs, or a
folder holding anything but empty folders at the copy's path; the message names what stands there.
Move it out of `.forklift/pallets-copy` and run the command again, except a link to a folder at one
of the folders (`.forklift/pallets-copy` itself included): put a folder in its place, with what the link
points to copied into it, since that may hold the only record of a head. The same holds for a metadata
pallet's copy in `.forklift/meta-copy`. Deleting a pallet removes its copy before its ref, and
refuses on the same shapes at the copy's path.

#### Damaged metadata pallet refs

A metadata pallet's ref (`.forklift/meta/<name>`, such as `@tags`'s) has a copy at
`.forklift/meta-copy/<name>`. `heal` rebuilds a lost or damaged one from that copy or, with no copy,
from the parcel the damaged file's remaining bytes still name, as for a pallet's ref. When both
name a head and they differ, the copy is taken when it descends from the other along first
parents, which is where a write interrupted moving the pallet forward leaves it, and the head the
damaged file names is taken when it descends from the copy, which is where a copy left behind
leaves it; otherwise `heal` changes nothing and refuses with `ref_damaged`, naming both. The head chosen must verify as that
pallet's history, against the office, before it is written. A copy that is lost or names another
head beside a ref that reads is set to the ref's head, with a `Note:`, but only when the store
holds that head; otherwise both files are left as they are, and the note says what the store said
of the ref's head.

Until then, every other command that reads a lost or damaged ref refuses with `ref_damaged` (exit 53) rather
than read it as a pallet never written, and names `forklift heal`, which judges it, except beside a copy that
cannot be read, or something not a file at the ref's or the copy's path, where it names that. A ref lost together with its copy leaves
nothing to tell it from one never written, and reads as empty. A link at any pallet's ref path is
never followed: the read refuses it as blocked, naming moving it aside, and `heal` leaves it with
a `Note:` naming the same. Nor is a link at a folder on the way to a ref, `.forklift/pallets`
itself included: the read of a ref behind it refuses with `ref_damaged`, naming the link and,
for a link to a folder, putting a folder in its place with what it points to, and a link at `.forklift/pallets` stops any listing of the
pallets the same way. A ref whose path cannot be read is refused, never read as a pallet never
written, naming making the ref's file and the folders on the way to it readable.

A ref whose bytes name in full a head the store has decided it does not hold, whether they read as
that head or are damaged after it, beside a copy naming another head the store does hold, is rebuilt
at the copy's head, even where that is the older of the two,
with a `Note:` naming the head the ref named. `heal` makes that note before it writes, so it is
reported whatever the write's outcome. A meta ref's rebuild that the pass before the taint recovery
wrote or tried to write, and left for the pass after it, gets a `Note:` saying so and why; a refusal
says each note once. The store has not decided while something could yet account for the missing head,
such as a refill from the origin, a redaction or a withholding, a pack or record it cannot read in
full, or the durability taint; `heal` then leaves the ref as it is. The office's ref is never
rebuilt this way: it is left as it is, with its copy. A damaged ref whose bytes name such a head
and that is not rebuilt at its copy (it has none, its copy names no head or that same head, or it
is the office's) is refused, naming the head, and the step is to restore that parcel from a backup
of the warehouse or a fresh clone of a remote that holds it, or the ref and its copy from a backup;
while a link, or anything else that is neither a file nor a folder, stands at the copy's path, replacing
it comes first. Beside a
copy whose own head the store does not hold either, the ref waits on that head as any rebuild at
its copy does. Other commands do not judge such a ref: they
read it like any ref whose head is missing, and refuse on the missing object, not with
`ref_damaged`.

The office's ref (`@office`) is rebuilt first, and its head must verify against the anchor of the
trust file or, when that file is lost, is not a file, does not read as an anchor or does not
verify it, of the trust file's copy. `heal` does not rebuild it while either file was written by a
newer version of Forklift, or while the office's history cannot be read from the store. Then `heal`
restores a lost trust file from its copy, as it does beside an intact office, and only then
rebuilds the other metadata refs, which are verified against both. The redactions' ref
(`@redactions`) comes first among them, since every other metadata pallet is checked against it.
Its ref holds no head to check against while it is damaged, so a rebuild beside it is checked
against the head `heal` chose for it instead. That covers `@redactions`' own rebuild, and the
office's when both are damaged: the head chosen for `@redactions` must then verify against the
office's rebuilt head before the office is written. If `@redactions`' ref or its copy changes while
`heal` runs, the write is refused, not checked again. While either ref is damaged and was not
rebuilt, `heal` refuses every damaged metadata ref, listing the head each copy names. Write the
head into the file by hand.

`heal` judges the damaged metadata refs twice: before its taint recovery, rebuilding those it can
settle, and again after it, once what a durability taint records has been checked or fetched again.
One it cannot settle the first time, for example because its remaining bytes name an object a taint
records, is left for the second. A refusal that stops the run before the second pass, such as a
`durability_taint` refusal for a taint that still stands, names each metadata ref left that way,
with the heads found for it, beside those already rebuilt; one after it names those it refused. A
refusal that stops either pass before it has judged every damaged metadata ref names the rest as
not yet judged. A later `heal` judges them again.

Beside a taint whose record is torn, every object counts as one the taint may have lost. A
metadata ref whose remaining bytes still name an object is then left each time, and the taint's
rescan, which reads every ref, cannot finish past it, so running `heal` again resolves neither; the
refusal says so. Check that a head named for the ref is one this store holds, then write it into
the ref's file by hand; `heal` does not verify a head written that way.

#### A damaged fetch scope

In a sparse warehouse, a fetch scope (`.forklift/config/fetch-scope`) that is lost or cannot be read
makes every command refuse and name `heal`. `heal` rebuilds it as the union of the checkouts' scopes
(the warehouse's own working tree and every bay), once it has checked that the history at those
paths is all present: the fetch scope is what says which content the store must hold, so it is
never rebuilt over a loss. Paths fetched beyond the checkouts' scopes are no longer checked for
loss; the report says so, and `forklift scope fetch` adds one back.

When the rebuild cannot be trusted, `heal` changes nothing and refuses with `fetch_scope_damaged`
(exit 54), naming a whole `heal --fetch-scope` command as the next step. That happens when history
is missing at those paths, when no checkout's scope can be read, or when a readable fetch scope does
not hold a checkout's scope (one of the two files is damaged; the message gives the way out for
each).

- `forklift heal --fetch-scope <path>` sets the fetch scope to the paths given, one per
  `--fetch-scope`. They must hold
  every checkout's scope and cannot be the warehouse root, and the fetch scope must be damaged or
  not hold a checkout. It walks each head from the origin under the new scope first, fetching what
  the history lacks, so it needs the origin; offline, it changes nothing. `--json` reports
  `fetch_scope_rebuilt`, with `chosen` true and the objects fetched.

A checkout's own scope file (in a sparse warehouse, or a scoped bay) that is missing or damaged
makes every command there refuse with `checkout_scope_damaged` (exit 67), naming `forklift heal`.
Every scope write leaves a copy beside the scope file, and `heal` run in that checkout writes the
copy back, before it looks at the fetch scope. It does not use a copy that names a path the
warehouse never fetched or the whole tree, nor one that would leave a committed file, or an
untracked file under a fetched path, outside the checkout; then it changes nothing and names the
files. `--json` reports `checkout_scope_restored`: `checkout`, `scope`, `was` and `chosen`.

- `forklift heal --scope <path>` sets that checkout's scope to the paths given, one per `--scope`,
  when its scope file cannot be used. They must be what the checkout held: folders of the tree it
  stands on and within the fetch scope, with every committed file under them on disk, every folder
  under them in the store, and no file left stranded outside them. `chosen` is then true.

#### Interrupted operations

Every command that rewrites the whole staging area — `shift`, `park`, `consolidate` (a merge or a
fast-forward, and the merges `haul` and `lift` run for you), `pick`, `lower`, `git import`,
and creating a bay — first records that it has begun, and clears the record once it is done. If
one is killed or fails part-way (a crash, a full disk, a power cut), the record stays, and every
command that changes the bay or commits staged content (`stack`, `load`, `shift`, `park`, `lift`,
`haul`, and the rest) refuses with `incomplete_load` (exit 20), naming the command that was
interrupted. Committing then could record a half-written staging area — at worst, the removal
of every tracked file.

`forklift heal` finishes or undoes the operation, whichever the bay's state says it reached:

- **It had already finished its work** (its new head is recorded, even if later work was stacked
  on top) — the record is cleared and nothing else is touched.
- **It can be finished** — a shift (always: the tree it was moving to is already stored), a
  fast-forward or merge whose head landed, a park whose work is already in the parked list, an
  `git import` or a bay creation — the files it had not written yet are written, staging is
  rebuilt from the tree it was moving to, and the bay is put at that position. For a park, that
  means the working files are reset to the head, as the park would have left them.
- **It did not get that far** — the head it was moving to never landed, or another bay moved the
  pallet meanwhile — the operation is undone: for a merge, pick, fast-forward or `lower`,
  the files it wrote are put back to the tree it started from, and staging and the position
  follow. A park that was interrupted before its work reached the parked list leaves that work
  where it was.

Either way, heal only rewrites a file that still holds one of the two trees' content, or is
missing. A file at anything else — an edit you made after the crash, or a file a merge combined
from both sides — is left as it is and reported as a local change (`unheld` in `--json`), never
staged: check it with `stocktake`, and `restore` it if it is not yours.

An interrupted `clone` is not recovered by `heal`, which refuses there like every other
command: run the same `clone` again to resume it (see `clone`). `heal` reports what it did as an `operation` entry (`finished`,
`rolled_forward`, `rolled_back` or `cleared`) beside its taint report. A `load` run meanwhile does
not clear the record: only `heal` does.

---

## 9. Configuration reference

Two scopes: **warehouse** (`.forklift/config/warehouse.toml`, default) and
**global** (`~/.forkliftconfig`, with `--global`). Reads prefer the warehouse
value. Known keys:

| Key | Meaning |
|-----|---------|
| `operator.identifier` | Your on-chain operator id (opaque; a UUID is minted if unset). |
| `operator.profile` | The named profile this warehouse acts under (see `profile`). |
| `remote.url` | The remote warehouse URL (for `lift`/`lower`). Can be a Tor `.onion` — see [Reaching a remote over Tor](#reaching-a-remote-over-tor). |
| `remote.token` | The bearer token, when the remote requires one. `FORKLIFT_REMOTE_TOKEN` outranks it (see below). |
| `remote.tor` | Reach the remote over Tor: `auto` (default — only `.onion` remotes), `on` (every remote), `off` (never). |
| `remote.torProxy` | The Tor SOCKS proxy (default `socks5h://127.0.0.1:9050`). |
| `maintenance.auto` | Auto-compact after mutating commands: `true`/`1`/`on`/`yes` or `false`/`0`/`off`/`no` (default on). |
| `maintenance.loose` | Loose-object count that triggers an auto incremental compact (default 6700). |
| `maintenance.packs` | Pack count that triggers an auto consolidating repack (default 20). |
| `maintenance.signatureTables` | Count of signature tables below their 100,000-entry bound that triggers an auto incremental compact to merge them (default 20). |
| `mirror.url` | The git remote `git mirror` pushes to (see [`git mirror`](#git-mirror--keep-a-git-remote-in-step)). |
| `mirror.pallets` | The pallets to mirror, comma-separated (default: every pallet the remote holds). The first mirror fetches the history of each one you never lowered, and the warehouse keeps it. |
| `mirror.auto` | Mirror the lifted pallet after each `lift`, spelled as `maintenance.auto` (default on). The mirror runs inside the lift, so the warehouse stays locked until git has answered. |

**A configuration file either parses completely, or the command that needed it refuses**, naming
the file and the offending key. There is no partial read. That matters because "unset" is not
inert — an unset `operator.identifier` mints a fresh id and writes it back, so a key that read as
absent because it was damaged would quietly replace the identity you configured.

One consumer warns instead of refusing, and only one: **background auto-compaction**, which runs
after a mutating command's own work has already succeeded. It cannot refuse without taking back
a result the command already reported, so it prints a `maintenance_unavailable` warning on
stderr and leaves the exit code alone. A command that reads no configuration of its own — `load`,
say — therefore still exits 0 on a broken file, with that warning. Every other command refuses,
whichever key it wanted: what is refused is the **file**, not the damaged key, so a typo in
`maintenance.auto` in the global file stops a command that only needed your identity from it.

A configuration file that is there but cannot be read is not "absent". That includes a symbolic
link to a path that does not exist — a dotfiles link whose target you have not created yet — so
create the target, or remove the link, before the first command that needs it.

**Every write replaces the file whole, and edits to one file take turns.** A command writes the new
configuration to a temporary file beside the old one and renames it into place, so a reader sees
either the old file or the new one — never a half-written file — and a crash mid-write leaves the
old file intact. Commands that edit the same file at once wait for each other on a lock held on a
`<file>.lock` sidecar beside it (`warehouse.toml.lock`, `.forkliftconfig.lock`); each re-reads the
file once its turn comes, so concurrent edits do not lose one another, and two first commands that
both need an `operator.identifier` agree on one instead of each minting its own. The sidecar is
empty and is left in place; deleting it while no command is running is harmless. Reads take no
lock. A configuration file that is a symbolic link is written *through* the link: the link stays,
its target is replaced, and the lock is taken beside the target. A link whose target does not
exist — to the file, or to a folder above it — is refused, rather than replaced with a plain file.
On Unix the replacement keeps the old file's permission bits, so a `chmod 600` survives every
edit; its owner, extended attributes and any hard links do not, since the file is replaced rather
than rewritten. A write that leaves `remote.token` in the file also clears its group and other
bits, and a new file holding one is created `0600`, so a file holding the token is readable by its
owner alone whatever the umask; a file that already holds one keeps its mode until Forklift next
writes it. The same holds for an unfinished clone's record holding a
`--token`, and for the damaged copy `heal --config` sets aside. On Windows no permission is set:
the file takes its folder's inherited access, so keep a token-holding configuration in a folder
only you can read, or use `FORKLIFT_REMOTE_TOKEN`.

Refused, in either file:

| Written | Why |
|---------|-----|
| `[opperator]`, or any other unknown section | a mistyped section header hides every key inside it |
| `identifer = "ada"` | an unknown key inside a known section — the typo that mints over your identity |
| `name = "Ada"` in `[operator]` | Forklift records no names, so there is no such key — delete the line. Names come only from a remote's directory |
| `[[operator]]`, `[[profile.work]]` | an array-of-tables where a table is expected |
| `operator = 5` | a section that is not a table at all |
| `loose = 6700`, `tor = true` | every value is a **string on disk**, including the numeric and boolean ones — write `"6700"` and `"on"` |
| `torProxy` spelled `torproxy` | keys are case-sensitive |
| `tor = "onn"` | `remote.tor` accepts only `auto`, `on` or `off`. A typo here used to mean `auto` silently, un-proxying every non-onion remote |
| `auto = "flase"`, `loose = "10k"` | `maintenance.auto` accepts only the spellings listed above, and `maintenance.loose`/`maintenance.packs`/`maintenance.signatureTables` only a whole number. A typo here used to leave maintenance on, or fall back to the default threshold, without a word |
| an unknown field in a `[profile.<name>]` section | profiles hold only `identifier` |
| any key set to `""` (or to whitespace) | a key holds a value or is absent, there is no third state — an empty `identifier` was read as an identity by one path and as "fill this in" by the other, which minted a new id *over* your entry. Remove a section key with `forklift config unset <key>` (add `--global` for the global file); a `[profile.<name>]` field the command cannot address, so remove that one in an editor |

**A write is refused unless the file it would leave on disk parses completely.** The check is on
the result, not on what was there before — so `forklift config` *can* repair a broken entry it is
able to express: with `tor = "onn"` in the file, `forklift config set remote.tor on` and `forklift
config unset remote.tor` both succeed, because neither leaves the bad value standing. What is
refused is a write that would preserve it: setting `remote.url` while `tor = "onn"` is still
there fails, naming the `tor` entry rather than the key you were setting. A fault the command
cannot express — `operator = 5`, an unknown section, a mistyped key — still needs a text editor;
the refusal names the file and the key either way. Values set *through* `forklift config` are
quoted and range-checked for you, which is why none of the above can bite a file you have only
ever edited with the command.

Set / read / remove:

```sh
forklift config set remote.url https://forklift.example.com
forklift config set --global operator.identifier ada@example.com
forklift config get remote.token
forklift config unset remote.token
```

The `FORKLIFT_GLOBAL_CONFIG` and `FORKLIFT_KEYS_DIR` environment variables
relocate the global config file and the private-key directory (used by tests and
for isolating identities). `FORKLIFT_KEY_PASSPHRASE` supplies a protected key's
passphrase non-interactively (an automation escape hatch — see
[`trust-and-identity.md`](trust-and-identity.md#6-passphrase-protected-keys)).

`FORKLIFT_REMOTE_TOKEN` supplies the remote's bearer token, so a CI job or a script can
authenticate without the token on a command line, in shell history or in a file. It outranks
`remote.token` in either configuration file, and a `--token` given to `clone` or `remote move`
outranks it. It is never written anywhere: `clone` and `remote move` remember only a `--token`,
and `config get remote.token` still shows only what the files hold. `remote move` dials only the new
server with it; the previous origin gets the configured `remote.token`. Set but empty, holding a
control character (a trailing newline from a secret file, say), or not valid Unicode, it is refused
by name rather than read as unset or sent, so a missing CI secret is not quietly replaced by a
configured token. With a `--token` given to `clone` or `remote move`, the variable is not read
at all.

`FORKLIFT_FSYNC` controls write durability. By default every object, ref and pack
write is fsynced (file **and** its directory) so an interruption — including power
loss — can never lose or truncate committed data. Set it to `0`, `off`, `false`,
or `no` to skip all fsyncing: markedly faster for **bulk, disposable** work (large
imports, CI, throwaway fixtures) where a mid-run crash just means re-running the
whole operation. Leave it on for any warehouse whose history you intend to keep.

### Reaching a remote over Tor

Forklift can reach a remote through Tor — the payoff is **NAT traversal**: collaborate with a
remote that has **no fixed IP and no port-forwarding**, because a Tor `.onion` address is
reachable from anywhere on the Tor network. Tor is the mechanism, not the point.

By default (`remote.tor = auto`) this is invisible and opt-in per remote: a `.onion` remote is
routed through your local Tor SOCKS proxy automatically, and every other remote is dialed
directly and unchanged. So an onion URL Just Works while a plain `http(s)` remote behaves
exactly as before.

```sh
forklift config set remote.torProxy socks5h://127.0.0.1:9150   # Tor Browser's bundled SOCKS port
forklift config set --global remote.tor on                     # route every remote through Tor
```

- `remote.tor` — `auto` (default, onion-only), `on` (every remote — e.g. reach a clearnet
  remote anonymously), or `off` (never, even a `.onion`).
- `remote.torProxy` — where your local `tor` listens; default `socks5h://127.0.0.1:9050`. The
  `socks5h` scheme resolves the host **at the proxy**, which is what lets an opaque `.onion`
  name (it has no DNS record) resolve inside the Tor network.

> **With `on`, use `https://` for any non-onion remote that carries a token.** Routing a plain
> `http://` clearnet remote through Tor sends its bearer token out through a Tor **exit relay** —
> a *worse* position than the direct network path, since hostile exits harvest plaintext
> credentials. Onion remotes are unaffected: traffic is end-to-end encrypted to the onion key, so
> `http://…​.onion` is fine.

You need a local `tor` daemon for this. The default `9050` is a stock system `tor`; the `9150`
example above is **Tor Browser's** bundled daemon — convenient, but it only listens while the
browser is open. Either way, nothing here needs the Tor Browser *UI*. The transport adds **no new
dependency** — it flips on the SOCKS5 client already vendored in the HTTP stack.

---

## 10. Command & alias reference

Every command and subcommand, with its one-line description and, for the daily loop's commands,
its short alias, is listed in
**[`../generated/commands.md`](../generated/commands.md)**. That page is generated from the
command definition the binary parses its arguments with, and CI fails when the committed
copy falls behind a new command or alias.

### Typing less: unique prefixes

At every level, a command can be typed by the start of its name, as long as no other command at
that level starts the same way: `forklift ha` is `forklift haul`, `forklift haul rev` is
`forklift haul review`, and `forklift help off adm` explains `office admit`.

- An exact name or alias always wins. `s` starts stack, stocktake, store, show, shift and more,
  but it is stack's alias, so `forklift s` stacks.
- A prefix that starts more than one name is a usage error (exit code 2) naming every one of
  them, never a guess: `forklift he` could be `heal` or `help`.
- Only the daily loop's commands (load, stack, diff, lift and the rest) have a short alias,
  at most one each; prefixes shorten everything else (`forklift q` is `forklift query`).
- Only command names are matched. Aliases are typed whole (`con`, not `co`), flags are always
  typed in full, and so are the hidden git words below: `forklift commit` works, `forklift comm`
  does not.
- Where a command takes paths besides its subcommands (`park`), its subcommands are typed in full:
  `forklift park a` parks `a`, and `forklift park apply` applies.

**Prefixes are for typing, not for scripts.** A prefix that works today stops working the day a
command starting with the same letters is added. Scripts, aliases in your shell configuration,
and anything that calls forklift from another program spell every command name in full, as
forklift's own hints, docs and agent tools do.

### Coming from git?

Forklift accepts git's names for its everyday commands as hidden aliases, so `forklift commit`
runs `stack` and `forklift push` runs `lift`. They work but are left out of `--help`, which
shows forklift's own names; the generated page lists each one in its "Hidden alias" column.

The mapping isn't always one-to-one in *behavior*: `commit` runs `stack`, which commits what
you've `load`ed; it doesn't stage for you. `diff`, `restore`, `tag`, `show` and `clone` keep
their git names outright, and git's `cherry-pick` runs `pick`. git's `restore --staged` is
`unload`, and git's `rm --cached` is `remove`, which takes no `--cached` flag
because it only ever stages the removal. For the review workflow, git's "pull request" is
[`haul`](#haul--pull-requests-reviewable-merge-proposals). The
[glossary](glossary.md) maps the concepts behind the names, and [Switching from
git](switching.md) lists the habits that change.

---

## 11. Exit codes

Errors set a deterministic exit code so scripts branch without parsing prose. `0`
(success), `1` (unclassified failure), `2` (usage error), `130` (cancelled by the user) and
`128`+n (killed by signal n) mean the same for every Lonic tool; every other code is one of
forklift's own classified failures.

The full, always-current table — generated from the same enum the binary itself
branches on, so it can never fall behind — is
[`../generated/errors.md`](../generated/errors.md). What to do about each one is in
[`recovery.md`](recovery.md).

With `--json`, the same classification appears as `error.code` in the output
envelope, usage errors included. See [`../MACHINE_INTERFACE.md`](../MACHINE_INTERFACE.md).
