# Code rules

These rules hold for all new and changed code in Forklift, whoever or whatever writes it. The
data rules are numbered D1 to D5, the performance rules P1 to P8 and the style rules S1 to S15, so a
review can point to one. [`CLAUDE.md`](../../CLAUDE.md) repeats each title with a one-line summary,
because Claude Code loads that file into every session; this page is the full text.

Contents:
- [How they apply](#how-they-apply)
- [Data rules](#data-rules)
- [Performance rules](#performance-rules)
- [Style rules](#style-rules)
- [Exceptions](#exceptions)
- [What checks them](#what-checks-them)

## How they apply

- **New code** meets every rule, or carries an [exception](#exceptions).
- **A function you change** meets them too. A small fix does not have to split a function or file
  that was already over a size limit, but it does not make it longer either.
- **The rest of the file** can wait. Do not clean it up in the same pull request.
- **A design** names the D and P rules it touches and says how the cost of the operation grows.
- **A review** also asks what no single function shows: is there a second way to do this, and does it
  give the same result? `load <path>` and `load .`, a full and a scoped checkout, and a command and
  its undo are such pairs.

When rules conflict, safety comes first (the D rules), then readability, then speed. Speed goes ahead of
readability only where a measurement shows that it matters.

## Data rules

These protect the user's files and history. Breaking one can lose work, so an exception needs a
reason why it cannot.

### D1. Replace a user's file, never write into it

Write the new content to a temporary file and rename it into place. Keep the permissions the user
chose: change only the executable bit, and give a new file what the user's umask allows.

- **Example:** writing into the file also changes every hard link to it, fails on a read-only file,
  and leaves half a file after a crash.
- **Fine when:** the file was just created by the same step and nothing else can see it yet.

### D2. Check everything that can refuse before the first change

An operation that touches many files finds every reason to stop first: names the platform cannot
hold, links, missing objects, collisions. A check that also runs during a write has a twin before the
first write, or a comment that says why it cannot.

- **Example:** a bad file name found halfway through a `shift` leaves the working folder half moved.
- **Fine when:** only the write itself can tell, as with a full disk. Then a marker lets `heal` finish
  or undo the operation.

### D3. Keep the old state until the new one is safe

Remove or replace a record only after what takes its place is durable, or while a marker says that the
operation is unfinished.

- **Example:** if the staging data of a folder is deleted before its replacement is written, a crash in
  between reads as an empty folder, and the next `stack` records the folder as deleted.
- **Fine when:** the data can be rebuilt and its absence is noticed, as with a cache.

### D4. Only "not found" means gone

When a failed read decides something, name the errors that mean absent. Any other error stops the
operation and changes nothing.

- **Example:** a folder without read permission is not a folder whose files were deleted.
- **Fine when:** a wrong answer costs only time, as when a cache is skipped.

### D5. Never write what the reader refuses

A writer checks what the reader of the same record checks, before anything points to the record. Where
a comment says that a state cannot happen, and data would be lost if it did, the code refuses that
state.

- **Example:** the tree reader refuses two entries with one name, so the tree writer must
  refuse them too.

## Performance rules

The order matters: first avoid work, then do it once, then in bulk, then cheaply, and only then in
parallel. Speed never weakens durability or verification without a separate, explicit decision. A
claim that something is faster comes with a measurement from before and after.

### P1. Work on what changed, not on the whole repository

The cost of an operation grows with the size of the change. If it has to grow with the repository
or its history, the function's comment says so.

- **Example:** rebuilding the staging data of every folder took about 144 ms of a 269 ms `shift`;
  applying the change itself took 7 ms.
- **Use:** `ShardMutationBatch` and `shift_utils::reset_staging_under` for staging data.
- **Fine when:** the job is the whole repository, as in `audit`, `compact` and `gc`.

### P2. Read or compute each thing once

One command, or one server request, reads each record once and passes it on. A cached value is
kept with the file or head it was read from, and is not used when that cannot be checked.

- **Example:** reading the office again in each step of one command verifies the same chain again.
- **Use:** `object_utils::load_tree_shared` for trees the command visits again, and
  `audit_utils::verify_office_chain_memoized`.
- **Fine when:** something else may have changed the record in between and the decision depends on
  it, such as checking again under a lock.

### P3. Ask and save in bulk

No network call, disk flush or durable write per item inside a loop. Collect the items, then send
or save them together. If a store has no bulk method for what you need, add one. Its default may
loop only for stores where a single call is cheap; a store behind a network overrides it.

- **Example:** a clone that saved 39,494 objects one by one took over five minutes on a Mac. The
  same clone from a bundle took 1.8 seconds.
- **Use:** `WriteBatch` with `store_deferred` for local objects, or `StoreIngest` for a bulk
  import that reads nothing back before `finish`;
  `objects_missing`, `kinds` and `get_within` on the serverless head's object store.
  `BulkStoreSession` is only for a command that is the one writer in its process, never for a
  server.
- **Fine when:** the number of items is small and fixed, or each item must be durable before the
  next one starts.

### P4. Keep the repeated step cheap

Inside a loop over files or objects, do not start a process, check a folder again, resolve the
current directory, or build text that is only used as a lookup key. Do it once, before the loop.

- **Example:** a clone from a bundle spent 78% of its processor time checking, for each object,
  that the pack folder had not changed.
- **Fine when:** the loop is always short.

### P5. A retry continues, it does not start over

Work that can be interrupted skips what is already done, and finds that out in bulk. Every attempt
makes progress, however little time it gets.

- **Example:** if each attempt sends the full list again and has a time limit, a long enough list
  never finishes.
- **Fine when:** the whole operation is one short step.

### P6. Wait only for what you need

No blocking file work on an async thread, and no file or network work while holding a lock that
other requests wait on. Wait only for work that was already pending when you arrived. Do not flush data that
can be thrown away.

- **Example:** a gate that waits until nothing at all is pending can stay shut for as long as new
  work keeps arriving.
- **Use:** `spawn_blocking` for file work, and locks that guard only a map in memory.
- **Fine when:** the lock exists to protect that file work, as the warehouse lock does.

### P7. Run in parallel last, through the shared helpers

Once P1 to P6 hold, run the independent work that is left in parallel. File and processor work goes
through the shared helpers; no other code in the product asks for the number of cores or starts a
group of threads of its own. Network requests run as async tasks (`JoinSet`, `buffer_unordered`)
with a limit on how many run at once.

- **Use:** `fanout_utils::fanout_map` for lists, `fanout_utils::prefetch_in_order` for reads that
  feed one writer, and `TaskExecutor` for folder trees. `fanout_utils` says when each one fits.
- **Fine when:** each step depends on the one before, the list is short, or a measurement shows
  that parallel is slower. Writing out working files is such a case: 391 ms in parallel against
  341 ms in order ([the plan](../PARALLELIZATION_PLAN.md) has the details).

### P8. Limit memory in bytes

Memory use does not grow with the size of the repository: whole-repository operations stream the
staging shards instead of collecting them. Every cache states its limit. A server limit counts
bytes, and holds until those bytes are freed.

- **Example:** a limit on how many requests run at once says nothing about how much memory they
  hold together.
- **Use:** `body_utils::read_body_capped` and the bounded decoders ([the
  conventions](contributing.md#3-conventions) name them).
- **Fine when:** the whole set is small by design, such as the list of pallets. The comment says
  why.

## Style rules

The aim is that a reader can find the right file, understand a function without scrolling, and
trust that similar code looks similar. Line limits count code: no comments, blank lines or tests.

### S1. One topic per file, at most 1,000 lines of code

Split by topic, never into "part 1" and "part 2".

- **Fine when:** the file is one long table or list, such as the command definitions in `cli.rs`.

### S2. Long tests get their own file

Unit tests longer than about 300 lines move into a child module in its own file: `mod tests;` in
`foo.rs`, and the tests in `foo/tests.rs`.

### S3. A file starts with what it is for

A few `//!` lines say what the file is for and what does not belong in it.

- **Fine when:** the file holds one small type whose own comment says it all.

### S4. One job per function, at most 100 lines of code

Over 60 lines, look for a split. A function either makes a decision or carries out steps, and its
steps are at one level of detail.

- **Fine when:** it is a flat `match` with one simple line per case.

### S5. Command files read input, call core and show the result

Decisions live in `forklift-core`, where every head can use them and a unit test can reach them. A
command never calls another command's module: logic that two commands share is in core, and shared
display code is in a module of the CLI that is not a command.

- **Fine when:** the decision is only about how to show something.

### S6. More than seven parameters become a struct

Its fields have names at the call site, which a row of arguments does not.

### S7. One implementation per job

Look for an existing helper before writing one. The self-hosted server and the serverless head
share their decisions through core, and each passes in how it loads the data, as
`merge_utils::holds` does. Do not write another walk over history or trees by hand when an
existing one fits.

- **Fine when:** two pieces of code only look alike and will change for different reasons.

### S8. One verb, one meaning

Use Forklift's own words for its concepts, and whole words instead of abbreviations.

| Verb | Meaning |
|---|---|
| `read_` | Reads a file or record from disk, or the body of a request or response |
| `load_` | Reads an object from the store |
| `fetch_` | Gets something over the network |
| `parse_` | Turns bytes or text into a value, with no file access |
| `build_` | Makes a value in memory |
| `write_`, `store_` | Saves a file; saves an object |
| `check_` | Returns an error if something is not allowed |
| `is_`, `has_` | Returns yes or no and changes nothing |

- **Fine when:** none of these describes it. Do not bend a verb to fit.

### S9. An error the caller reacts to has a type or a code

Use `CoreError` with a `RefusalCode`, or a small enum of your own. Never decide by searching the
message text. An error that is only shown to the user may stay a `String`.

- **Fine when:** a test checks the message a user will read.

### S10. No `unwrap()` outside tests

Return the error. Where it truly cannot happen, use `expect("why it cannot")`.

### S11. Comments say why, and stay short

Aim for 4 lines inside a function and 8 above one. Leave out what the names, types and the lines
below already say. A `# Arguments` or `# Returns` list holds only the entries that say something the
name and type do not, and is left out when there are none. A comment may be longer than the aim, up to
the limit below, when it explains

- why steps must happen in this order for safety, security or crash recovery;
- what callers must do or may rely on, when the types cannot show it;
- surprising behaviour of something outside our control, such as Windows, a file system or AWS;
- an obvious alternative that was tried and measured worse, so nobody tries it again;
- a small example or table that is clearer than a sentence.

**20 lines is the limit, whatever the reason.** CI fails on a new comment that is longer, and
on one that new lines take past it. The rest of the explanation goes to the top of the file or into
`docs/`, with a one-line pointer to it. An argument about order or safety is written once, where the
order is enforced, and other places point to it.
`//!` comments at the top of a file have no length limit.

### S12. Comments describe the code as it is now

No review rounds, pull request numbers, private notes or accounts of what the code used to do. A
ticket number may support a reason that is written out, but not replace it.

### S13. Code that does the same thing looks the same

Follow [Formatting](contributing.md#formatting). Imports go at the top, one block each for the
standard library, other packages and our own code, and one `use` per module. Do not spell out
long paths inside functions.

- **Fine when:** two items share a name and the path tells them apart.

### S14. A test's name says what must hold

`a_link_to_a_missing_page_is_broken`, not `test_links_2`. Tests also follow
[Keeping tests fast](contributing.md#keeping-tests-fast).

### S15. No warnings

The compiler and Clippy report nothing: on Linux, macOS and Windows with the default features, and on
Linux with every feature. CI fails on the first warning there, so `main` has none and a warning you
see comes from your change. "It was there before" is never the answer: one that CI does not cover
gets fixed too.

- **Do:** fix what it points at. Code only one platform uses gets that platform's `#[cfg]`.
- **Not:** `#[allow]`, a `_` in front of the name, or a call that only makes the item look used.
- **Fine when:** the lint is wrong about this code. Use `#[expect]` with a reason, on the smallest
  item that covers it.

`rust-toolchain.toml` pins the Rust version, so a new release of Rust cannot add warnings to a
change that has nothing to do with them. [Moving to a newer
Rust](contributing.md#moving-to-a-newer-rust) is a pull request of its own.

## Exceptions

A rule may be broken when following it would make the code worse. Write the exception next to the
code, with the rule's number and the reason, so nobody has to work it out again:

```rust
// EXCEPTION P7: this thread watches the deadline while the shared helper's workers are all busy.

#[expect(clippy::too_many_lines, reason = "S4: one line per operation, no logic")]
```

Use `#[expect]` for a rule Clippy can check: it warns once the exception is no longer needed. The
calls `clippy.toml` bans are the one case that keeps `#[allow]`, as [the
conventions](contributing.md#3-conventions) say.

A rule's "Fine when" cases do not break it, so they need no note, unless the rule asks for a
comment. Nor does a comment over the aim of S11; its limit has no exceptions.

- **Good reasons:** a measurement shows that the rule makes it slower; safety, crash order or a
  file format demands it.
- **Not good reasons:** it was already like this; it would be a large change; it is only a small
  case; a comment explains the problem instead of fixing it.

If one rule keeps collecting exceptions, the rule is wrong. Propose a change to it.

## What checks them

Most rules are checked in review for now. These parts are automatic:

- CI fails on any compiler or Clippy warning (S15).
- `clippy.toml` bans calls that have a safer shared helper, and says which one to use.
- `proof load perf` compares Forklift with git, on pull requests that change the code and more
  widely once a week.
- `bin/comment-report` lists the comments that are mostly new on a branch and longer than S11 aims
  for, holding every `//` comment to 4 lines, and the new `# Arguments` and `# Returns` lists. With
  `--check`, as CI runs it, it fails on a comment over 20 lines that is mostly new or that the new
  lines take past the limit. A comment moved to another file, or only indented differently, counts as
  new.
  `bin/comment-report --history 20` shows the same numbers for the last 20 commits on `main`.
- The `code_rules` test in `crates/forklift/tests/integration/` fails when this page and
  `CLAUDE.md` do not list the same rules.
