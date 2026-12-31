# Working on Forklift

Claude Code loads this file into every session. It has two parts: the code rules, which stay, and
[the pre-1.0 licence to change anything](#pre-10-no-backward-compatibility), which is deleted at v1.0.

## Code rules

All new and changed code follows these rules. The full text, with examples and valid exceptions, is
in [`docs/guide/code-rules.md`](docs/guide/code-rules.md): **read it before writing or reviewing
code.** Durability, verification and crash order come before the P and S rules. Apart from the "Fine
when" cases listed there, break a rule only with a note beside the code: `// EXCEPTION P1: <reason>`. A small fix does not
have to split a file or function that was already too long, only not make it longer; leave the rest
of the file alone.

When reviewing, also ask: is there a second way to do this, and does it give the same result?

**Data**: the user's files and history come first.

- **D1. Replace a user's file, never write into it.** Temporary file, then rename; keep the
  permissions the user chose.
- **D2. Check everything that can refuse before the first change.** A check made during a write has
  a twin before the first write.
- **D3. Keep the old state until the new one is safe.** Or let a marker say that the operation is
  unfinished.
- **D4. Only "not found" means gone.** Any other error stops the operation and changes nothing.
- **D5. Never write what the reader refuses.** "This cannot happen" is a check in the code, not a
  comment, where data would be lost.

**Performance**, in this order: avoid work, do it once, in bulk, cheaply, and only then in parallel.

- **P1. Work on what changed, not on the whole repository.** Cost grows with the size of the
  change; if it must grow with the repository, the comment says so.
- **P2. Read or compute each thing once.** One command or request reads each record once and
  passes it on.
- **P3. Ask and save in bulk.** No network call, flush or durable write per item in a loop, unless
  each item must be durable before the next; use the batch helpers.
- **P4. Keep the repeated step cheap.** In a loop, no new process, repeated folder check,
  current-directory lookup or text built only as a key.
- **P5. A retry continues, it does not start over.** Interrupted work skips what is done, found
  out in bulk; every attempt makes progress.
- **P6. Wait only for what you need.** No blocking file work on an async thread. No file or network
  work under a lock that other requests wait on, unless the lock exists to protect that work. No
  flush for disposable data.
- **P7. Run in parallel last, through the shared helpers.** Only after P1 to P6. File and
  processor work goes through `fanout_map`, `prefetch_in_order` or `TaskExecutor`; network requests
  run as async tasks with a limit on how many at once.
- **P8. Limit memory in bytes.** Stream instead of collecting; every cache states its limit;
  server limits count bytes.

**Style**

- **S1. One topic per file, at most 1,000 lines of code.** Split by topic. Comments, blank lines
  and tests do not count.
- **S2. Long tests get their own file.** Over about 300 lines, move them to `foo/tests.rs`.
- **S3. A file starts with what it is for.** A few `//!` lines: its purpose, and what does not
  belong in it.
- **S4. One job per function, at most 100 lines of code.** Over 60, look for a split.
- **S5. Command files read input, call core and show the result.** Decisions live in
  `forklift-core`; a command never calls another command's module.
- **S6. More than seven parameters become a struct.** With named fields.
- **S7. One implementation per job.** Look for an existing helper first; both server heads share
  decisions through core.
- **S8. One verb, one meaning.** `read_` disk or a body, `load_` object store, `fetch_` network,
  `parse_` bytes to value, `check_` returns an error, `is_` changes nothing.
- **S9. An error the caller reacts to has a type or a code.** Never decide by searching message
  text.
- **S10. No `unwrap()` outside tests.** Return the error, or `expect("why it cannot fail")`.
- **S11. Comments say why, and stay short.** Aim for 4 lines inside a function, 8 above one; CI
  fails on a new one over 20. Do not restate the code, or list arguments and results that need no
  explaining. Between the aim and the limit: ordering, safety, caller contracts, outside surprises
  and rejected alternatives, each written once.
- **S12. Comments describe the code as it is now.** No review rounds, pull request numbers or
  accounts of what the code used to do.
- **S13. Code that does the same thing looks the same.** Imports at the top, one `use` per module,
  no long paths inside functions.
- **S14. A test's name says what must hold.** `a_link_to_a_missing_page_is_broken`, not
  `test_links_2`.
- **S15. No warnings.** CI fails on any compiler or Clippy warning, so one you see is yours: fix
  the cause, do not silence it or call it older than your change.

Before opening a pull request, run `bin/comment-report` and shorten the comments it lists, unless
they earn their length.

## Pre-1.0: no backward compatibility

**Forklift is pre-1.0 with no users. Do not design around backward compatibility — there is nothing
behind it, and pretending otherwise has already produced worse work than the breaking change would
have.** Reinvent what needs reinventing.

> **Temporary section — delete it when v1.0 ships.** Everything below follows from that status and
> stops being true the moment Forklift has an installed base.

### There is no installed base to protect

The only warehouses that exist are the maintainer's own test and dogfood repositories, and they are
expendable. Nobody is running a version we owe compatibility to.

Treat that as a standing licence to **get things right**, not merely as permission to break things:

- **Anything can change.** On-disk formats, record shapes, the command surface, the wire protocol,
  public signatures — none of it is frozen, and none of it needs a migration path, a compatibility
  shim, or a grandfather clause.
- **Replace rather than patch around.** If something is wrong, awkward, or just worse than an obvious
  alternative, fix the thing itself. Bolting a workaround onto a bad design to avoid disturbing it is
  the wrong trade: the disturbance is free today and will not be later.
- **Scale is not an objection.** "That would be a big change" is not a reason to prefer a small wrong
  one. Propose the substantial version — a large refactor costs less now than it ever will again.
- **Compatibility is not an argument.** Reasoning that begins "but existing warehouses or clients
  would break" is inadmissible until v1. If you find yourself designing compatibility machinery,
  stop and ask who it is for; the answer is usually nobody.

### What the anxiety actually costs — a worked example

This is not hypothetical. A permissions design was drafted in one session under an unexamined
assumption that a shipped record shape had to be preserved. What that single assumption produced:

- a **permanent two-surface split** in the data model, accepted in writing as a cost worth paying;
- an entire hazard section about older binaries silently discarding records, plus a heuristic to tell
  those accidents apart from deliberate edits, plus a split enforcement posture to handle them;
- a **load-bearing claim that was entirely about how already-shipped binaries behave** — so when the
  assumption was dropped, the design was left with no keystone at all;
- a filed ticket to *harden* a field that fails open, when the field could simply be deleted.

None of it was needed. The revision was shorter, and it could express something the compatible
version structurally could not — the very property the feature existed for.

**The tell is worth learning, because it does not look like caution.** Nobody writes "I am adding a
compatibility shim." It shows up as an *accepted cost* — a slightly worse shape, a second code path,
an extra invariant to police — introduced with a reasonable-sounding tradeoff sentence. When you
notice yourself justifying a design as the price of not disturbing something, stop and ask who is
actually behind that thing. Right now, the answer is nobody.

### What this does *not* relax

The freedom is from **backward** compatibility, and from nothing else. The rest matters more while
the design is still moving, not less:

- **Forward-facing contracts still bind.** Rules that constrain clients and warehouses which do not
  exist yet — read semantics, dispatch and tolerance rules, what a verdict is allowed to claim — are
  untouched by "no users". Zero users retires arguments about protecting an installed base; it
  retires nothing about future readers.
- **The evidence bar is unchanged.** A change being free to make is not a change being free to make
  badly. Grounded claims, falsifying tests in both directions, and per-class sweeps are still the
  standard.
- **Silent breakage is still a bug.** Formats may change without migrations; they may not change in
  ways that make old data quietly *misread*. Fail loudly on anything no longer understood — a
  version that cannot be parsed should say so, never guess, and never fall back to a permissive
  default.

### When this expires

Delete this section at **v1.0**, or earlier if Forklift gains a real user or an external deployment —
whichever comes first. From that point the ordinary compatibility rules apply, and any design written
under this licence should be re-read knowing it assumed a freedom that no longer exists.
