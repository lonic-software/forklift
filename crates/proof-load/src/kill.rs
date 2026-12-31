//! Kill points (Linux): the faulted command killed at each mutating or syncing call it makes, on a
//! fresh copy of the scenario's scratch area, then graded like any other fault.
//!
//! A counting run traces the faulted command once, unfaulted, on its own copy, and every mutating
//! or syncing call the tool's own process makes there is a kill point. A point on a path fixed in
//! advance is aimed with `-P` at the path exactly as the trace shows it, an absolute one rebased
//! onto the injected run's root, and counted among the calls `-P` selects in its thread. A point on
//! a temp name, whose pid and counter differ per run, is counted among every call of its name in
//! its thread. strace's `when=` counter runs per thread, so another thread can reach its own count
//! first: every injected run is traced too, and a kill that did not land on its target is "not
//! reached" and grades nothing. A point some other thread or process could have stolen, though it
//! landed, is "sampled". This stays a limit of the lane: strace selects injections by call, path
//! and count, never by thread, and forklift has no setting that runs it on one thread, so a point
//! another thread keeps reaching first stays not reached after its attempts.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::corpus::Corpus;
use crate::damage::Warehouse;
use crate::faulted::{self, Context, Graded, Programs};
use crate::report::{Category, Cell, Completeness, FaultLane, Pairing, Row, Target};
use crate::runner::{self, RunError};
use crate::scenario::{Scenario, Tool};
use crate::scrub::{Environment, Scratch};
use crate::tool::Outcome;
use crate::trace::{self, Argument, Call, Class, Operand, Returned, Root};

/// How a kill point is addressed.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "by", rename_all = "kebab-case")]
pub enum Aim {
    /// `-P` with this path, in the counting run's coordinates: as traced when relative, under the
    /// counting run's root when absolute.
    Path { path: String },
    /// No filter: counted among every call of the name in its thread.
    Position,
}

/// What a call is, in terms that survive a move to another root and another process: its flags,
/// and each path it names with the root replaced by `<root>` and a temp name's pid and counter
/// normalised away. A relative path stays relative, since both runs start in the same folder.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct Identity {
    pub detail: String,
    pub paths: Vec<String>,
}

/// One kill point.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Point {
    /// The index of the faulted command's line the point is in.
    pub line: usize,
    /// The index of its call in that line's counting trace.
    pub call: usize,
    /// The command id: the line's subcommand.
    pub command: String,
    /// The operation of the scenario whose bound lines hold the point's line, as the data plate
    /// pairs kill rows of every subject: empty for a served point.
    pub op: String,
    pub name: String,
    pub aim: Aim,
    /// strace's `when=`: the call's 1-based position among those its counter counts in its thread.
    pub when: usize,
    pub target: Identity,
    /// The unit's path base: the first path, resolved, root-relative, with temps and hashes
    /// normalised.
    pub base: String,
    /// Another thread or process makes a call this point's counter counts.
    pub sampled: bool,
}

impl Point {
    pub fn unit(&self) -> (String, String, String) {
        (self.command.clone(), self.name.clone(), self.base.clone())
    }
}

/// The kill points of one traced command line, and what its children did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Enumerated {
    pub points: Vec<Point>,
    /// Mutating or syncing calls of child processes, by name and path base: classified, listed,
    /// never targeted.
    pub children: BTreeSet<String>,
}

/// The working directory each process is in as the trace goes, for calls relative to it.
pub(crate) struct Directories {
    groups: BTreeMap<u32, u32>,
    cwd: BTreeMap<u32, String>,
    start: String,
}

impl Directories {
    pub(crate) fn new(groups: BTreeMap<u32, u32>, start: &str) -> Directories {
        Directories { groups, cwd: BTreeMap::new(), start: start.to_string() }
    }

    pub(crate) fn group(&self, tid: u32) -> u32 {
        self.groups.get(&tid).copied().unwrap_or(tid)
    }

    pub(crate) fn of(&self, tid: u32) -> String {
        self.cwd.get(&self.group(tid)).cloned().unwrap_or_else(|| self.start.clone())
    }

    /// Follows a call that changes a working directory or starts a process.
    pub(crate) fn follow(&mut self, call: &Call) {
        let group = self.group(call.tid);
        match (call.name.as_str(), &call.returned) {
            ("chdir", Returned::Value(_)) => {
                if let Some(Argument::Text(path)) =
                    call.arguments.first().map(|text| trace::argument(text))
                {
                    let next = trace::resolve(&path, &self.of(call.tid));
                    self.cwd.insert(group, next);
                }
            }
            ("fchdir", Returned::Value(_)) => {
                if let Some(Argument::Descriptor { target, .. }) =
                    call.arguments.first().map(|text| trace::argument(text))
                {
                    self.cwd.insert(group, target);
                }
            }
            ("clone" | "clone3" | "fork" | "vfork", Returned::Value(child)) => {
                if let Ok(child) = child.parse::<u32>() {
                    let child_group = self.group(child);
                    if child_group != group && !self.cwd.contains_key(&child_group) {
                        let inherited = self.of(call.tid);
                        self.cwd.insert(child_group, inherited);
                    }
                }
            }
            _ => {}
        }
    }

    /// Where an operand points, absolute.
    pub(crate) fn resolved(&self, operand: &Operand, tid: u32) -> String {
        match operand {
            Operand::Named { traced, base } => {
                trace::resolve(traced, base.as_deref().unwrap_or(&self.of(tid)))
            }
            Operand::Held { target } => target.clone(),
        }
    }
}

/// Every path a successful mutating call in `calls` named, absolute, from every thread and process
/// the trace holds: the write-op check's evidence. `start` is the folder the line ran in. A call
/// that failed, never returned, or the table cannot classify or place names nothing here: the
/// write-op coverage it feeds reports a command only when no traced run of it reaches a placed
/// write.
pub fn written(calls: &[Call], start: &str) -> Vec<String> {
    writes(calls, start).0.into_iter().map(|write| write.path).collect()
}

/// One path a successful mutating call named: what it did there, and when the call was entered.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Write {
    /// Absolute.
    pub path: String,
    pub kind: trace::Kind,
    /// The call's `-ttt` stamp, in microseconds since the Unix epoch, when it has one.
    pub when: Option<u64>,
    /// The call as strace named it, for a refusal to quote.
    pub call: String,
}

/// [`written`], each path with its kind and stamp, in trace order, and what the table refused:
/// each call it cannot classify or place, which names nothing among the writes. A caller that
/// must see every write refuses on the second; [`written`] needs only some.
pub fn writes(calls: &[Call], start: &str) -> (Vec<Write>, Vec<String>) {
    let mut directories = Directories::new(trace::thread_groups(calls), start);
    let mut writes = Vec::new();
    let mut refused = Vec::new();
    for call in calls {
        match trace::touch(call) {
            Ok(touched)
                if touched.class == Class::Mutating
                    && matches!(call.returned, Returned::Value(_)) =>
            {
                // touch refuses a mutating call that has no kind.
                let kind = trace::kind(&call.name).expect("touch gives every mutating call a kind");
                writes.extend(touched.operands.iter().map(|operand| Write {
                    path: directories.resolved(operand, call.tid),
                    kind,
                    when: call.when,
                    call: call.name.clone(),
                }));
            }
            Ok(_) => {}
            Err(unsound) => refused.push(unsound.to_string()),
        }
        directories.follow(call);
    }
    (writes, refused)
}

/// `call`'s identity: see [`Identity`].
pub fn identity(operands: &[Operand], detail: &str, root: &Root, pid: u32) -> Identity {
    let paths = operands
        .iter()
        .map(|operand| {
            let path = match operand {
                Operand::Named { traced, .. } => traced.clone(),
                Operand::Held { target } => target.clone(),
            };
            trace::without_temp(&root.tokenized(&path), pid).0
        })
        .collect();
    Identity { detail: detail.to_string(), paths }
}

/// Whether strace's `-P` with the paths in `aims` selects `call`: a path argument passed as one of
/// them, or a descriptor or directory descriptor `-y` resolves to one.
fn selected(call: &Call, aims: &BTreeSet<String>) -> bool {
    call.arguments.iter().any(|text| match trace::argument(text) {
        Argument::Text(path) => aims.contains(&path),
        Argument::Descriptor { target, .. } => aims.contains(&target),
        _ => false,
    })
}

/// Whose processes a trace's kill points are: a process belongs to the subject when it descends
/// from the traced command and what it last executed is the subject's binary or lies inside its
/// exec path (git's `--exec-path`, where git keeps the programs it runs as its own). Any other
/// program it starts, a shell, a hook, an editor or forklift's git, is listed and never targeted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// Canonical.
    pub binary: String,
    /// Canonical; forklift has none.
    pub exec_path: Option<String>,
}

impl Subject {
    /// The subject whose binary is `binary`, with `exec_path` its folder of programs, each
    /// resolved through the file system where it can be.
    pub fn new(binary: &Path, exec_path: Option<&Path>) -> Subject {
        let canonical = |path: &Path| trace::canonical(&path.to_string_lossy());
        Subject { binary: canonical(binary), exec_path: exec_path.map(canonical) }
    }

    /// Whether the program at canonical `path` is the subject's.
    pub fn owns(&self, path: &str) -> bool {
        path == self.binary
            || self.exec_path.as_ref().is_some_and(|folder| {
                path.strip_prefix(folder.as_str()).is_some_and(|rest| rest.starts_with('/'))
            })
    }

    /// For each call of `calls`, whether the subject's program made it.
    fn calls(&self, calls: &[Call], groups: &BTreeMap<u32, u32>) -> Vec<bool> {
        trace::owned_calls(calls, groups, &|path| self.owns(path))
    }
}

/// The kill points of one command line's counting trace, for `subject`'s processes. `root` is the
/// counting run's, `start` the folder the line ran in, and `existed` says whether an absolute path
/// (in the counting run's coordinates) existed when the line started, since strace's `-P` adds the
/// resolved form of a path that exists then. A call the table cannot classify, or a write outside
/// the root, refuses, whichever process made it.
#[allow(clippy::too_many_arguments)]
pub fn enumerate(
    calls: &[Call],
    line: usize,
    command: &str,
    subject: &Subject,
    root: &Root,
    start: &str,
    existed: impl Fn(&str) -> bool,
) -> Result<Enumerated, Vec<String>> {
    let groups = trace::thread_groups(calls);
    let owned = subject.calls(calls, &groups);
    enumerate_in(
        calls,
        groups,
        &owned,
        line,
        &|_| (command.to_string(), 0),
        root,
        start,
        Some(&existed),
    )
}

/// The kill points of a trace attached to the running server `pid`: [`enumerate`], every thread
/// the server already had counted as its own. `unit` names each call's unit, the point's command,
/// and the moment its position is counted from: the injecting trace is attached then, so only the
/// calls from that moment on count toward `when`, and only those can steal it. Since that moment
/// is not the counting trace's start, what existed when strace resolves a -P path is unknown: a
/// path whose lexical resolution under the root's canonical form is not the path itself, such as
/// a relative one, is counted by position instead. A symlink below the root would still differ
/// unseen; the server's warehouse layout makes none.
pub fn enumerate_served(
    calls: &[Call],
    pid: u32,
    unit: &dyn Fn(&Call) -> (String, u64),
    root: &Root,
    start: &str,
) -> Result<Enumerated, Vec<String>> {
    let groups = trace::attached_groups(calls, pid);
    let owned: Vec<bool> = calls
        .iter()
        .map(|call| groups.get(&call.tid).copied().unwrap_or(call.tid) == pid)
        .collect();
    enumerate_in(calls, groups, &owned, 0, unit, root, start, None)
}

/// The resolved form strace adds to a -P `path` that exists when it starts, from its working
/// directory `start`: under the root's canonical form.
fn resolved_aim(start: &str, path: &str, root: &Root) -> (String, Option<String>) {
    let literal = lexical_join(start, path);
    let canonical = root.rebase(
        &literal,
        &Root { given: root.canonical.clone(), canonical: root.canonical.clone() },
    );
    (literal, canonical)
}

#[allow(clippy::too_many_arguments)]
fn enumerate_in(
    calls: &[Call],
    groups: BTreeMap<u32, u32>,
    owned: &[bool],
    line: usize,
    command: &dyn Fn(&Call) -> (String, u64),
    root: &Root,
    start: &str,
    existed: Option<&dyn Fn(&str) -> bool>,
) -> Result<Enumerated, Vec<String>> {
    let mut directories = Directories::new(groups, start);
    let mut refusals = Vec::new();
    let mut enumerated = Enumerated::default();
    // Each candidate: (index into calls, aim set in counting coordinates, aim, identity, base).
    let mut candidates = Vec::new();

    for (index, call) in calls.iter().enumerate() {
        let touched = match trace::touch(call) {
            Ok(touched) => touched,
            Err(unsound) => {
                refusals.push(format!("{}: {}", command(call).0, unsound));
                continue;
            }
        };
        let resolved: Vec<String> = touched
            .operands
            .iter()
            .map(|operand| directories.resolved(operand, call.tid))
            .collect();
        directories.follow(call);
        if touched.class == Class::Inert || call.returned == Returned::Restarted {
            continue;
        }
        // A descriptor that is no file (a pipe, a socket, anonymous memory), or a device, is not state.
        let files: Vec<usize> = (0..resolved.len())
            .filter(|at| {
                resolved[*at].starts_with('/')
                    && !resolved[*at].starts_with("/dev/")
                    && !resolved[*at].starts_with("/memfd:")
            })
            .collect();
        if files.is_empty() && !touched.operands.is_empty() {
            continue;
        }
        if let Some(outside) = files.iter().map(|at| &resolved[*at]).find(|path| !root.holds(path))
        {
            refusals.push(format!(
                "{}: {} writes outside its scratch area: {}",
                command(call).0,
                call.name,
                outside
            ));
            continue;
        }
        let group = directories.group(call.tid);
        let base = resolved
            .first()
            .map(|path| trace::base(&trace::without_temp(&root.tokenized(path), group).0))
            .unwrap_or_default();
        if !owned[index] {
            enumerated.children.insert(format!("{} {}", call.name, base));
            continue;
        }
        let target = identity(&touched.operands, &touched.detail, root, group);
        // Judged below the root, so digits in the scratch area's own name are never taken for a temp.
        let temp = resolved.iter().any(|path| trace::without_temp(&root.tokenized(path), group).1);
        let path = touched.operands.first().filter(|_| !temp).map(|first| match first {
            Operand::Named { traced, .. } => traced.clone(),
            Operand::Held { target } => target.clone(),
        });
        // strace adds realpath() of the -P string when it starts: resolved from strace's own
        // working directory, the line's start folder, whatever the call's dirfd.
        let (aim, aims) = match (path, existed) {
            (Some(path), Some(existed)) => {
                let mut aims = BTreeSet::from([path.clone()]);
                let (literal, canonical) = resolved_aim(start, &path, root);
                if let Some(canonical) = canonical.filter(|_| existed(&literal)) {
                    aims.insert(canonical);
                }
                (Aim::Path { path }, Some(aims))
            }
            (Some(path), None)
                if resolved_aim(start, &path, root).1.as_deref() == Some(path.as_str()) =>
            {
                (Aim::Path { path: path.clone() }, Some(BTreeSet::from([path])))
            }
            _ => (Aim::Position, None),
        };
        candidates.push((index, aims, aim, target, base));
    }
    if !refusals.is_empty() {
        return Err(refusals);
    }

    for (index, aims, aim, target, base) in candidates {
        let call = &calls[index];
        let (command, origin) = command(call);
        let counts = |other: &Call| {
            other.name == call.name
                && other.when.is_none_or(|when| when >= origin)
                && aims.as_ref().is_none_or(|aims| selected(other, aims))
        };
        let when =
            calls[..=index].iter().filter(|other| other.tid == call.tid && counts(other)).count();
        let sampled = calls.iter().any(|other| other.tid != call.tid && counts(other));
        enumerated.points.push(Point {
            line,
            call: index,
            command,
            op: String::new(),
            name: call.name.clone(),
            aim,
            when,
            target,
            base,
            sampled,
        });
    }
    Ok(enumerated)
}

/// `path` resolved against the folder `start` as a path, without the file system: `.` and `..`
/// folded, an absolute `path` kept.
fn lexical_join(start: &str, path: &str) -> String {
    let mut parts: Vec<&str> = if path.starts_with('/') {
        Vec::new()
    } else {
        start.split('/').filter(|part| !part.is_empty()).collect()
    };
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Whether an injected run's kill landed on `point`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Landing {
    Landed,
    NotReached { why: String },
}

/// Judges an injected run's trace, traced with `-e trace=<name>` (plus the process calls, for a
/// positional point): the kill landed when the call that never returned is, in its thread, the
/// `when`-th call the counter counts, and is the point's target; a positional point's, in one of
/// `subject`'s processes, which its trace's execve and clone calls name. `root` is the injected
/// run's.
pub fn landing(
    calls: &[Call],
    point: &Point,
    root: &Root,
    exit: Option<i32>,
    subject: &Subject,
) -> Landing {
    if exit == Some(0) {
        return Landing::NotReached {
            why: "the injection never fired: the command finished".to_string(),
        };
    }
    // Under -P the trace holds only selected calls and no execve, and the target is a path the
    // subject's processes alone name; a positional point's trace holds every process call.
    let groups = trace::thread_groups(calls);
    let owned = match point.aim {
        Aim::Position => subject.calls(calls, &groups),
        Aim::Path { .. } => vec![true; calls.len()],
    };
    landing_in(calls, point, root, &groups, &owned)
}

/// [`landing`] in a trace attached to the running server `pid`, which the caller saw killed.
pub fn landing_served(calls: &[Call], point: &Point, root: &Root, pid: u32) -> Landing {
    let groups = trace::attached_groups(calls, pid);
    let owned: Vec<bool> = calls
        .iter()
        .map(|call| groups.get(&call.tid).copied().unwrap_or(call.tid) == pid)
        .collect();
    landing_in(calls, point, root, &groups, &owned)
}

fn landing_in(
    calls: &[Call],
    point: &Point,
    root: &Root,
    groups: &BTreeMap<u32, u32>,
    owned: &[bool],
) -> Landing {
    let mut seen = Vec::new();
    for (index, call) in calls.iter().enumerate() {
        if call.name != point.name || call.returned != Returned::Unknown {
            continue;
        }
        let position = calls[..=index]
            .iter()
            .filter(|other| other.tid == call.tid && other.name == point.name)
            .count();
        let touched = match trace::touch(call) {
            Ok(touched) => touched,
            Err(unsound) => {
                seen.push(format!("{}#{} {}", call.name, position, unsound));
                continue;
            }
        };
        let group = groups.get(&call.tid).copied().unwrap_or(call.tid);
        let found = identity(&touched.operands, &touched.detail, root, group);
        if position == point.when
            && stands_for(&found, &point.target, point.aim == Aim::Position)
            && (point.aim != Aim::Position || owned[index])
        {
            // strace counts each process's calls apart, so another process's call at the same
            // count is killed too: such a run is two kills, not the point's.
            let also = calls.iter().find(|other| {
                other.name == point.name
                    && other.returned == Returned::Unknown
                    && groups.get(&other.tid).copied().unwrap_or(other.tid) != group
            });
            return match also {
                Some(other) => Landing::NotReached {
                    why: format!("the kill also landed on process {}'s {}", other.tid, other.name),
                },
                None => Landing::Landed,
            };
        }
        seen.push(format!("{}#{} {}", call.name, position, found.paths.join(" ")));
    }
    Landing::NotReached {
        why: if seen.is_empty() {
            "no call of the name was killed".to_string()
        } else {
            format!("the kill landed on {}", seen.join("; "))
        },
    }
}

/// Whether a killed call stands for the targeted one: the same flags and paths, or, for a temp,
/// whose name differs per run, the same flags and the same path bases, since where several threads
/// stage beside one target, which of them stages which object is the scheduler's choice.
fn stands_for(found: &Identity, target: &Identity, temp: bool) -> bool {
    let bases = |identity: &Identity| {
        identity.paths.iter().map(|path| trace::base(path)).collect::<Vec<_>>()
    };
    found == target || (temp && found.detail == target.detail && bases(found) == bases(target))
}

/// Whether any file under `root` holds one of `needles` at a path-component boundary: a recorded
/// path that would tie a copy to the area it was copied from. The first such file, root-relative.
pub fn recorded_root(root: &Path, needles: &[&str]) -> std::io::Result<Option<String>> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            for entry in std::fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
            continue;
        }
        let bytes = if metadata.file_type().is_symlink() {
            std::fs::read_link(&path)?.to_string_lossy().into_owned().into_bytes()
        } else {
            std::fs::read(&path)?
        };
        let relative = path.strip_prefix(root).unwrap_or(&path);
        let parts: Vec<String> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        let relative = parts.join("/");
        if records_root(&relative, &bytes, needles) {
            return Ok(Some(relative));
        }
    }
    Ok(None)
}

/// Whether the file at root-relative `path` records in its `bytes` one of `needles` that a copy
/// would be tied to. A git index's untracked cache names its work tree in its ident, `Location
/// <work tree>, system <name>`, which git checks on every read and rebuilds the cache over when
/// it differs: a copy is not tied to it. Only git's own index files are read so, the lock it
/// writes a new index into among them, since a crash can leave that lock behind.
pub(crate) fn records_root(path: &str, bytes: &[u8], needles: &[&str]) -> bool {
    let mut bytes = std::borrow::Cow::Borrowed(bytes);
    let name = path.rsplit('/').next().unwrap_or(path);
    let index = path.split('/').rev().nth(1) == Some(".git")
        && (matches!(name, "index" | "index.lock") || name.starts_with("sharedindex."));
    if let Some(ident) = untracked_ident(&bytes).filter(|_| index) {
        bytes.to_mut()[ident].fill(0);
    }
    needles.iter().any(|needle| holds_root(&bytes, needle.as_bytes()))
}

/// Where a git index's untracked-cache ident stands in `bytes`: after the `UNTR` extension's
/// name, its size and the ident's length as git's offset varint. A tracked path can spell `UNTR`
/// too, so each occurrence is tried for an ident of git's shape.
fn untracked_ident(bytes: &[u8]) -> Option<std::ops::Range<usize>> {
    if !bytes.starts_with(b"DIRC") {
        return None;
    }
    bytes
        .windows(4)
        .enumerate()
        .filter(|(_, window)| *window == b"UNTR")
        .find_map(|(at, _)| ident_at(bytes, at + 8))
}

/// The `Location ` ident whose varint length starts at `at`, if one does.
fn ident_at(bytes: &[u8], at: usize) -> Option<std::ops::Range<usize>> {
    let mut next = at;
    let mut byte = *bytes.get(next)?;
    next += 1;
    let mut length = usize::from(byte & 127);
    while byte & 128 != 0 {
        byte = *bytes.get(next)?;
        next += 1;
        length = length.checked_add(1)?.checked_mul(128)? + usize::from(byte & 127);
    }
    let ident = next..next.checked_add(length)?;
    bytes.get(ident.clone())?.starts_with(b"Location ").then_some(ident)
}

/// `needle` in `bytes`, not followed by a byte that would continue its last component.
pub(crate) fn holds_root(bytes: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    (0..=bytes.len() - needle.len()).any(|at| {
        bytes[at..].starts_with(needle)
            && bytes.get(at + needle.len()).is_none_or(|next| {
                !(next.is_ascii_alphanumeric() || matches!(next, b'-' | b'_' | b'.'))
            })
    })
}

/// The paths under `root`, absolute, as they stand.
fn listing(root: &Path) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        paths.insert(path.to_string_lossy().into_owned());
        if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
            for entry in std::fs::read_dir(&path).into_iter().flatten().flatten() {
                stack.push(entry.path());
            }
        }
    }
    paths
}

/// What one kill point's injected run did.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Killed {
    pub point: Point,
    pub landing: Landing,
    /// The grade, when the kill landed.
    pub graded: Option<Graded>,
    /// The injected runs it took, each on a fresh copy: a kill another thread stole is tried again,
    /// up to [`ATTEMPTS`].
    pub attempts: usize,
}

/// Every kill point of one scenario's faulted command.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ScenarioKills {
    pub scenario: String,
    /// The subject the faulted command ran as.
    pub subject: Tool,
    /// Whether more than one subject runs the scenario, so its rows pair on the data plate.
    pub paired: bool,
    /// Why the scenario's kill points were not run, when they were not.
    pub not_run: Option<String>,
    /// What refused the scenario's traces: unclassified calls, unseen writes, writes outside the
    /// scratch area.
    pub refusals: Vec<String>,
    /// Points whose run failed to happen at all, with why.
    pub errors: Vec<String>,
    pub killed: Vec<Killed>,
    pub children: BTreeSet<String>,
}

/// What the kill-point runner needs beyond a faulted run's programs.
pub struct Settings<'a> {
    /// strace, by absolute path.
    pub strace: &'a Path,
    pub search_path: Option<OsString>,
    pub limit: Duration,
    pub jobs: usize,
    /// Where traces go: outside every scratch area, so no scan reads them.
    pub traces: &'a Path,
    /// The version under test's schema, which names the command a faulted line runs.
    pub schema: &'a crate::writeops::Schema,
}

/// The command id of a forklift line, as the schema names it. A line the schema has no command
/// for refuses the scenario's points rather than naming them by a guess.
pub fn command_id(
    schema: &crate::writeops::Schema,
    arguments: &[String],
) -> Result<String, String> {
    schema
        .id_of(arguments)
        .ok_or_else(|| format!("the schema has no command for `{}`", arguments.join(" ")))
}

/// Why a scenario's kill points cannot run in this build of the harness, if they cannot.
pub fn not_run(scenario: &Scenario) -> Option<String> {
    if scenario.hosts() {
        return Some("hosted: every copy would share one server and its warehouse, and the copy's work tree names that server's URL".to_string());
    }
    None
}

/// strace's command line tracing `program` with `arguments`, its trace written to `trace`.
pub fn strace_line(
    trace: &Path,
    filter: &[String],
    program: &Path,
    arguments: &[String],
) -> Vec<String> {
    let mut line: Vec<String> =
        vec!["-f".into(), "-qq".into(), "-y".into(), "-o".into(), trace.display().to_string()];
    line.extend(filter.iter().cloned());
    line.push("--".into());
    line.push(program.display().to_string());
    line.extend(arguments.iter().cloned());
    line
}

/// One line of the faulted command as the counting run ran it.
pub struct CountedLine {
    pub(crate) arguments: Vec<String>,
    /// The operation whose bound lines hold this one ([`Context::line_ops`]).
    pub(crate) op: String,
    pub(crate) outcome: Outcome,
    pub(crate) calls: Vec<Call>,
    /// The paths under the counting copy, absolute, as they stood when the line started.
    pub(crate) before: BTreeSet<String>,
    /// The counting copy whole as it stood when the line started, read only when the writes were
    /// dumped and only for a line after the first, which starts from the fixture, and why it could
    /// not be read.
    pub(crate) start: Option<Result<crate::power::Image, String>>,
}

/// A scenario's faulted command traced once, unfaulted, with every write's bytes dumped.
pub struct Counted {
    /// The subject the faulted command ran as.
    pub(crate) tool: Tool,
    /// Whose processes the traces' points are.
    pub(crate) subject: Subject,
    /// The scenario's own corpus.
    pub(crate) corpus: Corpus,
    pub(crate) expected: faulted::Expected,
    pub(crate) faulted: usize,
    /// The template's folder name, which every trace and copy of it is named after.
    pub(crate) label: String,
    pub(crate) counting: Scratch,
    pub(crate) counting_root: Root,
    /// The template's root, which a record copied from it may name.
    pub(crate) original_root: Root,
    /// The counting copy as it stood once the faulted record's files were written, before any
    /// line: scanned only when the writes were dumped, since only the power loss reads it, and why
    /// it could not be read, which fails that lane alone.
    pub(crate) fixture: Option<Result<crate::power::Image, String>>,
    pub(crate) lines: Vec<CountedLine>,
    /// The file the faulted command recorded the scratch area's root in, when it did: the copies
    /// cannot stand for the run then. Reported only once the trace's own refusals are clear.
    pub(crate) path_bound: Option<String>,
    /// What the power loss's scans of the counting copy leave out: [`daemon_owned`] where a daemon
    /// ran.
    pub(crate) unscanned: Vec<String>,
}

/// What counting found: the counted run, or why the scenario's faults cannot run.
pub enum Counting {
    Counted(Box<Counted>),
    NotRun(String),
}

/// Builds `scenario`'s history as `tool` in `template`, then runs its faulted command once on a
/// copy beside it, `<template>-count`, every line traced, with its writes dumped when `dumps` asks
/// (the power loss needs them; the kill points do not). The kill points and the power loss both
/// start from here, from one count.
#[allow(clippy::too_many_arguments)]
pub fn count(
    scenario: &Scenario,
    corpus: &Corpus,
    programs: &Programs,
    settings: &Settings,
    template: &Scratch,
    dumps: bool,
    tool: Tool,
) -> Result<Counting, RunError> {
    if let Some(reason) = not_run(scenario) {
        return Ok(Counting::NotRun(reason));
    }
    if scenario.then.iter().any(|op| crate::scenario::bind(tool, op).is_none()) {
        return Ok(Counting::NotRun(format!(
            "no {} binding for the faulted command",
            tool.label()
        )));
    }
    let io = |error: std::io::Error| RunError::Io(error.to_string());
    let environment = environment_of(settings, template)?;
    let mut built = runner::build(
        scenario,
        corpus,
        tool,
        programs.of(tool),
        programs.server.as_deref(),
        template,
        &environment,
        settings.limit,
        None,
    )?;
    let corpus = scenario.corpus(corpus);
    let (expected, faulted) = faulted::expected(scenario, &corpus, &built, Warehouse::Client)?;
    // The build's fsmonitor daemon stops before the template is copied: each copy runs its own.
    drop(built.daemon.take());
    let original = Root::of(template.root()).map_err(io)?;
    // Each copy starts byte-identical to the template, so scanning the template once scans every
    // copy before it is used.
    if let Some(file) =
        recorded_root(template.root(), &[&original.given, &original.canonical]).map_err(io)?
    {
        return Ok(Counting::NotRun(format!(
            "path-bound: {} records the scratch area's root",
            file
        )));
    }

    let label = template
        .root()
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let counting = template
        .copy_to(Path::new(&format!("{}-count", template.root().display())))
        .map_err(|error| RunError::Io(error.to_string()))?;
    let counting_environment = environment_of(settings, &counting)?;
    let counting_context =
        context_of(scenario, &corpus, programs, settings, &counting, &counting_environment, tool);
    let counting_root = Root::of(counting.root()).map_err(io)?;
    let subject = subject_of(&counting_context)?;
    let daemon = daemon_of(&counting_context)?;
    let unscanned = if daemon.is_some() { daemon_owned(&counting) } else { Vec::new() };
    counting_context.write_snapshot(faulted)?;
    // Only the power loss reads the fixture, so a tree it cannot hold fails that lane alone.
    let fixture = dumps.then(|| {
        crate::power::scan_except(counting.root(), &unscanned).map_err(|error| error.to_string())
    });
    let mut lines = Vec::new();
    let ops = counting_context.line_ops(faulted)?;
    for (index, (arguments, op)) in
        counting_context.lines(faulted)?.into_iter().zip(ops).enumerate()
    {
        let before = listing(counting.root());
        let start = (dumps && index > 0).then(|| {
            crate::power::scan_except(counting.root(), &unscanned)
                .map_err(|error| error.to_string())
        });
        let trace_path = settings.traces.join(format!("{}-count-{}.trace", label, index));
        let extra =
            if dumps { vec!["-e".to_string(), "write=all".to_string()] } else { Vec::new() };
        let line = strace_line(&trace_path, &extra, counting_context.program(), &arguments);
        let mut outcome = counting_context.run(settings.strace, line, counting.work())?;
        outcome.arguments = arguments.clone();
        if !outcome.succeeded() {
            return Err(RunError::BuildFailed {
                arguments,
                exit: outcome.exit,
                stderr: String::from_utf8_lossy(&outcome.stderr).into_owned(),
                stdout: String::from_utf8_lossy(&outcome.stdout).into_owned(),
            });
        }
        let text = std::fs::read_to_string(&trace_path).map_err(io)?;
        let calls = trace::parse(&text).map_err(RunError::Io)?;
        if let Some(reason) = background(&calls, &counting, tool, &arguments) {
            // Git's own maintenance is git's design; forklift leaving work behind is a finding,
            // so it fails the lane rather than skipping it.
            if tool == Tool::Forklift {
                return Err(RunError::Io(reason));
            }
            return Ok(Counting::NotRun(reason));
        }
        lines.push(CountedLine { arguments, op, outcome, calls, before, start });
    }
    drop(daemon);
    let path_bound = recorded_root(
        counting.root(),
        &[&original.given, &original.canonical, &counting_root.given, &counting_root.canonical],
    )
    .map_err(io)?
    .map(|file| {
        format!("path-bound: the faulted command recorded the scratch area's root in {}", file)
    });
    Ok(Counting::Counted(Box::new(Counted {
        tool,
        subject,
        corpus,
        expected,
        faulted,
        label,
        counting,
        counting_root,
        original_root: original,
        fixture,
        lines,
        path_bound,
        unscanned,
    })))
}

/// Why a counted line's faults cannot be graded because it left work running behind it, if it
/// did: a git gc that wrote its pid file, or a traced process that went on after the line's own
/// process exited. What such work does after the line is no fault's doing.
fn background(
    calls: &[Call],
    counting: &Scratch,
    tool: Tool,
    arguments: &[String],
) -> Option<String> {
    if tool != Tool::Forklift && counting.work().join(".git").join("gc.pid").exists() {
        return Some(format!("background maintenance: `{}` left .git/gc.pid", arguments.join(" ")));
    }
    trace::outlived(calls).then(|| {
        format!(
            "background maintenance: a process of `{}` ran on after it exited",
            arguments.join(" ")
        )
    })
}

/// Whether a scenario's kill rows pair on the data plate: git runs both its history and its
/// faulted command, so a git subject's rows stand beside forklift's.
pub(crate) fn paired(scenario: &Scenario) -> bool {
    scenario.tools().len() > 1
        && scenario.then.iter().all(|op| crate::scenario::bind(Tool::Git, op).is_some())
}

/// Whose processes a faulted command's points are, as `context` runs it: forklift's binary, or
/// git's binary and the folder `git --exec-path` names.
fn subject_of(context: &Context) -> Result<Subject, RunError> {
    let program = context.program();
    if context.tool == Tool::Forklift {
        return Ok(Subject::new(program, None));
    }
    let outcome = context.run(program, vec!["--exec-path".to_string()], context.scratch.work())?;
    if !outcome.succeeded() {
        return Err(RunError::Io(format!(
            "asking git for its exec path exited {:?}: {}",
            outcome.exit,
            String::from_utf8_lossy(&outcome.stderr)
        )));
    }
    let folder = String::from_utf8_lossy(&outcome.stdout).trim().to_string();
    Ok(Subject::new(program, Some(Path::new(&folder))))
}

/// The fsmonitor daemon a tuned git copy runs, where this git has one: started by the harness
/// outside every trace, since a command that finds none starts a detached one inside its own. The
/// build turned the fsmonitor on, so a copy's config is left as the copy holds it.
pub(crate) fn daemon_of(context: &Context) -> Result<Option<runner::FsmonitorDaemon>, RunError> {
    daemon_over(context)?
        .map_err(|why| RunError::Io(format!("{}: {}", context.scratch.work().display(), why)))
}

/// [`daemon_of`], with a daemon that exited before it watched told apart from what failed the
/// harness: why it exited, for a copy whose state git may refuse.
pub(crate) fn daemon_over(
    context: &Context,
) -> Result<Result<Option<runner::FsmonitorDaemon>, String>, RunError> {
    if context.tool != Tool::GitTuned || !runner::has_fsmonitor_daemon(context.program()) {
        return Ok(Ok(None));
    }
    match runner::FsmonitorDaemon::watch_or_exit(
        context.program(),
        &context.scratch.work(),
        context.scratch,
        context.environment,
        context.limit,
    ) {
        Ok((daemon, _)) => Ok(Ok(Some(daemon))),
        Err(runner::Unwatched::Exited(why)) => Ok(Err(why)),
        Err(runner::Unwatched::Harness(error)) => Err(error),
    }
}

/// What a running fsmonitor daemon keeps in the work tree of `scratch`, as paths relative to its
/// root: the socket a command connects to and the folder its cookies go in. The daemon writes
/// them outside every trace, and a traced command only connects to the socket, so the power loss
/// neither scans nor models them, and each graded copy's own daemon makes its own.
pub(crate) fn daemon_owned(scratch: &Scratch) -> Vec<String> {
    let work = scratch.work();
    let Ok(relative) = work.strip_prefix(scratch.root()) else { return Vec::new() };
    let parts: Vec<String> =
        relative.components().map(|part| part.as_os_str().to_string_lossy().into_owned()).collect();
    let git = parts.iter().map(String::as_str).chain([".git"]).collect::<Vec<_>>().join("/");
    vec![format!("{}/fsmonitor--daemon", git), format!("{}/fsmonitor--daemon.ipc", git)]
}

/// The command id of a line `tool` runs: forklift's as the schema names it, git's its subcommand,
/// after any `-c` pairs.
pub(crate) fn command_of(
    tool: Tool,
    schema: &crate::writeops::Schema,
    arguments: &[String],
) -> Result<String, String> {
    if tool == Tool::Forklift {
        return command_id(schema, arguments);
    }
    let mut at = 0;
    while arguments.get(at).map(String::as_str) == Some("-c") {
        at += 2;
    }
    arguments
        .get(at)
        .cloned()
        .ok_or_else(|| format!("the git line {:?} names no subcommand", arguments))
}

/// Whether scenario `id` runs its kill points and its power loss, given the scenarios named for
/// each (`--kill`, `--power`): naming either lane's scenarios picks them for that lane alone, and
/// naming neither runs both over every scenario.
pub fn lanes(kill: &[String], power: &[String], id: &str) -> (bool, bool) {
    let named = !kill.is_empty() || !power.is_empty();
    let picked = |ids: &[String]| !named || ids.iter().any(|named| named == id);
    (picked(kill), picked(power))
}

/// What stops a counted scenario before its faults run, as (refusals, not run): the trace's own
/// refusals come first, since they fail the report, and only a sound trace that is path-bound is
/// set aside as not run, which fails nothing.
pub(crate) fn stopped(
    refusals: Vec<String>,
    path_bound: Option<&String>,
) -> Option<(Vec<String>, Option<String>)> {
    if !refusals.is_empty() {
        Some((refusals, None))
    } else {
        path_bound.map(|reason| (Vec::new(), Some(reason.clone())))
    }
}

/// The kill points of every counted line, or what refused them.
pub(crate) fn points_of(
    counted: &Counted,
    schema: &crate::writeops::Schema,
) -> (Vec<Point>, BTreeSet<String>, Vec<String>) {
    let (mut points, mut children, mut refusals) = (Vec::new(), BTreeSet::new(), Vec::new());
    let counting_root = &counted.counting_root;
    let start = counted.counting.work().to_string_lossy().into_owned();
    for (index, line) in counted.lines.iter().enumerate() {
        let existed = |path: &str| {
            line.before.contains(path)
                || counting_root
                    .rebase(
                        path,
                        &Root {
                            given: counting_root.given.clone(),
                            canonical: counting_root.given.clone(),
                        },
                    )
                    .is_some_and(|given| line.before.contains(&given))
        };
        let command = match command_of(counted.tool, schema, &line.arguments) {
            Ok(command) => command,
            Err(refusal) => {
                refusals.push(refusal);
                continue;
            }
        };
        match enumerate(
            &line.calls,
            index,
            &command,
            &counted.subject,
            counting_root,
            &start,
            existed,
        ) {
            Ok(enumerated) => {
                points.extend(
                    enumerated
                        .points
                        .into_iter()
                        .map(|point| Point { op: line.op.clone(), ..point }),
                );
                children.extend(enumerated.children);
            }
            Err(found) => refusals.extend(found),
        }
    }
    (points, children, refusals)
}

/// Runs every kill point of `scenario`'s faulted command, counted by [`count`] in `template`; every
/// injected run works on a copy of the template beside it.
/// `tool` is the subject `counting` ran as.
pub fn run(
    scenario: &Scenario,
    programs: &Programs,
    settings: &Settings,
    template: &Scratch,
    counting: &Counting,
    tool: Tool,
) -> Result<ScenarioKills, RunError> {
    let mut kills = ScenarioKills {
        scenario: scenario.id.clone(),
        subject: tool,
        paired: paired(scenario),
        ..Default::default()
    };
    let counted = match counting {
        Counting::Counted(counted) => counted,
        Counting::NotRun(reason) => {
            kills.not_run = Some(reason.clone());
            return Ok(kills);
        }
    };
    let (points, children, refusals) = points_of(counted, settings.schema);
    kills.children = children;
    if let Some((refusals, not_run)) = stopped(refusals, counted.path_bound.as_ref()) {
        (kills.refusals, kills.not_run) = (refusals, not_run);
        return Ok(kills);
    }
    let lines: Vec<Vec<String>> = counted.lines.iter().map(|line| line.arguments.clone()).collect();
    let (corpus, expected, faulted, label, counting_root) = (
        &counted.corpus,
        &counted.expected,
        counted.faulted,
        &counted.label,
        &counted.counting_root,
    );

    // The injected runs, in parallel, each on its own copy.
    let shared = Shared {
        scenario,
        corpus,
        programs,
        settings,
        template,
        label,
        lines: &lines,
        expected,
        faulted,
        counting_root,
        tool: counted.tool,
        subject: &counted.subject,
    };
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, Result<Killed, String>)>> = Mutex::new(Vec::new());
    let workers = settings.jobs.clamp(1, points.len().max(1));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let at = next.fetch_add(1, Ordering::SeqCst);
                    let Some(point) = points.get(at) else { break };
                    let result = attempt(&shared, point, at).map_err(|error| {
                        format!("{} {}#{}: {}", point.command, point.name, point.when, error)
                    });
                    results.lock().expect("no worker panics holding the lock").push((at, result));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("no worker panics holding the lock");
    results.sort_by_key(|(at, _)| *at);
    for (_, result) in results {
        match result {
            Ok(killed) => kills.killed.push(killed),
            Err(error) => kills.errors.push(error),
        }
    }
    Ok(kills)
}

/// What every injected run of one scenario shares.
#[derive(Clone, Copy)]
struct Shared<'a> {
    scenario: &'a Scenario,
    corpus: &'a Corpus,
    programs: &'a Programs,
    settings: &'a Settings<'a>,
    template: &'a Scratch,
    label: &'a str,
    lines: &'a [Vec<String>],
    expected: &'a faulted::Expected,
    faulted: usize,
    counting_root: &'a Root,
    tool: Tool,
    subject: &'a Subject,
}

pub(crate) fn environment_of(
    settings: &Settings,
    scratch: &Scratch,
) -> Result<Environment, RunError> {
    Environment::scrubbed(scratch, settings.search_path.clone(), &BTreeMap::new())
        .map_err(|error| RunError::Io(error.to_string()))
}

pub(crate) fn context_of<'a>(
    scenario: &'a Scenario,
    corpus: &'a Corpus,
    programs: &'a Programs,
    settings: &Settings,
    scratch: &'a Scratch,
    environment: &'a Environment,
    tool: Tool,
) -> Context<'a> {
    Context {
        tool,
        corpus,
        programs,
        scratch,
        environment,
        limit: settings.limit,
        then: &scenario.then,
        url: None,
        host: None,
        scope: scenario.scope(),
        via_host: false,
        history: None,
    }
}

/// One injected run: a fresh copy, the lines before the point's run plainly, the point's line run
/// under strace with the kill injected, the landing judged, and a landed kill graded.
/// How many injected runs a kill point gets before it is reported not reached.
pub const ATTEMPTS: usize = 3;

/// A kill point's injected runs: the first that lands, or the last that did not.
fn attempt(shared: &Shared, point: &Point, at: usize) -> Result<Killed, RunError> {
    let mut attempts = 0;
    loop {
        attempts += 1;
        let mut killed = inject(shared, point, &format!("{}-{}", at, attempts))?;
        killed.attempts = attempts;
        if killed.landing == Landing::Landed || attempts == ATTEMPTS {
            return Ok(killed);
        }
    }
}

fn inject(shared: &Shared, point: &Point, at: &str) -> Result<Killed, RunError> {
    let Shared {
        scenario,
        corpus,
        programs,
        settings,
        template,
        label,
        lines,
        expected,
        faulted,
        counting_root,
        tool,
        subject,
    } = *shared;
    let io = |error: std::io::Error| RunError::Io(error.to_string());
    let copy = template
        .copy_to(Path::new(&format!("{}-kill-{}", template.root().display(), at)))
        .map_err(|error| RunError::Io(error.to_string()))?;
    let environment = environment_of(settings, &copy)?;
    let context = context_of(scenario, corpus, programs, settings, &copy, &environment, tool);
    let root = Root::of(copy.root()).map_err(io)?;
    let daemon = daemon_of(&context)?;

    let mut steps: Vec<Outcome> = Vec::new();
    context.write_snapshot(faulted)?;
    for arguments in &lines[..point.line] {
        let outcome = context.run(context.program(), arguments.clone(), copy.work())?;
        let succeeded = outcome.succeeded();
        steps.push(outcome);
        if !succeeded {
            return Err(RunError::Io(format!(
                "`{}` refused on a fresh copy, though it succeeded when counted",
                arguments.join(" ")
            )));
        }
    }
    let mut filter = Vec::new();
    match &point.aim {
        Aim::Path { path } => {
            let aimed = if path.starts_with('/') {
                counting_root.rebase(path, &root).ok_or_else(|| {
                    RunError::Io(format!("the aim {} is outside the counting run's root", path))
                })?
            } else {
                path.clone()
            };
            filter.extend([
                "-P".to_string(),
                aimed,
                "-e".to_string(),
                format!("trace={}", point.name),
            ]);
        }
        Aim::Position => filter.extend([
            "-e".to_string(),
            format!("trace={},execve,clone,clone3,fork,vfork", point.name),
        ]),
    }
    filter.extend([
        "-e".to_string(),
        format!("inject={}:signal=KILL:when={}", point.name, point.when),
    ]);
    let trace_path = settings.traces.join(format!("{}-kill-{}.trace", label, at));
    let arguments = &lines[point.line];
    let mut outcome = context.run(
        settings.strace,
        strace_line(&trace_path, &filter, context.program(), arguments),
        copy.work(),
    )?;
    outcome.arguments = arguments.clone();
    let text = std::fs::read_to_string(&trace_path).map_err(io)?;
    let calls = trace::parse(&text).map_err(RunError::Io)?;
    let landing = landing(&calls, point, &root, outcome.exit, subject);
    steps.push(outcome);

    let graded = match landing {
        Landing::Landed => Some(faulted::grade_after(&context, expected, faulted, |_, first| {
            first.append(&mut steps);
            Ok(())
        })?),
        Landing::NotReached { .. } => None,
    };
    drop(daemon);
    // A copy that graded well holds nothing to look at; one that did not is kept for diagnosis.
    if graded.as_ref().is_none_or(|graded| !graded.grade.is_failure()) {
        #[allow(
            clippy::disallowed_methods,
            reason = "a scratch copy the harness made itself, under its own output directory"
        )]
        let _ = std::fs::remove_dir_all(copy.root());
    }
    Ok(Killed { point: point.clone(), landing, graded, attempts: 1 })
}

/// What the kill points of a run add to its report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Run, or sampled once any landed point was.
    pub cell: Cell,
    pub rows: Vec<Row>,
    pub completeness: Vec<Completeness>,
    pub not_reached: u64,
}

/// The report's share of every scenario's kill points. A unit, a command's calls of one name on
/// one path base, is covered when any of its points landed; one with none landed is missing, as is
/// a scenario whose faulted command made no call to kill. A scenario reported not run is listed,
/// and fails nothing.
pub fn summarize(kills: &[ScenarioKills]) -> Summary {
    summarize_as(kills, Side::Client)
}

/// Whose kill points a summary reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The faulted command's own process.
    Client,
    /// The host's server, while the faulted command runs: a hosted scenario whose command only
    /// reads from it makes no call to kill there, which is owed nothing.
    Server,
}

/// The file in the output directory that holds one scenario's kill points of `side`, as `run`
/// writes it and as each row's detail names it.
pub fn details_file(side: Side, scenario: &str) -> String {
    details_file_of(side, Tool::Forklift, scenario)
}

/// [`details_file`] for `subject`'s kill points: forklift's keep the plain names.
pub fn details_file_of(side: Side, subject: Tool, scenario: &str) -> String {
    let file = match side {
        Side::Client => format!("kills-{}.json", scenario),
        Side::Server => format!("server-kills-{}.json", scenario),
    };
    match subject {
        Tool::Forklift => file,
        other => format!("{}-{}", other.label(), file),
    }
}

/// [`summarize`] for `side`'s kill points, each subject's apart: a git subject's rows, uncovered
/// units and unrun scenarios are its own, never forklift's, while what refused or failed its
/// traces is the run's, since the harness, not git, failed to look. The lane's cell is forklift's.
pub fn summarize_as(kills: &[ScenarioKills], side: Side) -> Summary {
    // Forklift's checks stand even over no scenario, so an empty lane reads as unmeasured.
    let mut subjects: Vec<Tool> = std::iter::once(Tool::Forklift)
        .chain(kills.iter().map(|scenario| scenario.subject))
        .collect();
    subjects.sort();
    subjects.dedup();
    let mut summary = Summary {
        cell: Cell::not_run("no kill point was graded"),
        rows: Vec::new(),
        completeness: Vec::new(),
        not_reached: 0,
    };
    for subject in subjects {
        let of: Vec<&ScenarioKills> =
            kills.iter().filter(|scenario| scenario.subject == subject).collect();
        let one = summarize_subject(&of, side, subject);
        // The lane's cell and its count of unreached points are forklift's; git's gaps are its
        // units check's.
        if subject == Tool::Forklift {
            summary.cell = one.cell;
            summary.not_reached = one.not_reached;
        }
        summary.rows.extend(one.rows);
        summary.completeness.extend(one.completeness);
    }
    summary
}

fn summarize_subject(kills: &[&ScenarioKills], side: Side, subject: Tool) -> Summary {
    let (category, binding, prefix) = match side {
        Side::Client => (Category::KillPointsClient, subject.label(), "kill"),
        Side::Server => (Category::KillPointsServer, "forklift-server", "server kill"),
    };
    // Forklift's checks keep their names; another subject's name it.
    let named = |check: String| match subject {
        Tool::Forklift => check,
        other => format!("{}, {}", check, other.label()),
    };
    // What failed the harness's own look at a git subject is the run's, not git's.
    let harness = match subject {
        Tool::Forklift => Some(Tool::Forklift),
        _ => None,
    };
    let mut rows = Vec::new();
    let mut units: BTreeMap<(String, String, String, String), bool> = BTreeMap::new();
    let (mut refusals, mut errors, mut empty, mut not_run) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut not_reached = 0;
    let mut sampled = false;
    for scenario in kills {
        if let Some(reason) = &scenario.not_run {
            not_run.push(Completeness {
                subject: Some(subject),
                check: named(format!("{} points of {}", prefix, scenario.scenario)),
                cell: Cell::not_run(reason),
                missing: vec![],
            });
            continue;
        }
        refusals.extend(
            scenario.refusals.iter().map(|refusal| format!("{}: {}", scenario.scenario, refusal)),
        );
        errors.extend(
            scenario.errors.iter().map(|error| format!("{}: {}", scenario.scenario, error)),
        );
        if side == Side::Client
            && scenario.refusals.is_empty()
            && scenario.killed.is_empty()
            && scenario.errors.is_empty()
        {
            empty.push(format!("{}: the faulted command made no call to kill", scenario.scenario));
        }
        for (index, killed) in scenario.killed.iter().enumerate() {
            let (command, name, base) = killed.point.unit();
            let covered =
                units.entry((scenario.scenario.clone(), command, name, base)).or_default();
            let Some(graded) = &killed.graded else {
                not_reached += 1;
                continue;
            };
            *covered = true;
            sampled |= killed.point.sampled;
            let mut notes = Vec::new();
            if killed.point.sampled {
                notes.push("sampled".to_string());
            }
            if !graded.unextractable.is_empty() {
                notes.push(format!("unextractable remedies: {}", graded.unextractable.join("; ")));
            }
            let point = &killed.point;
            let pairing = (scenario.paired && side == Side::Client).then(|| Pairing {
                scenario: scenario.scenario.clone(),
                target: Target::Fault { lane: FaultLane::Kill, op: point.op.clone() },
                directions: Vec::new(),
            });
            rows.push(Row {
                subject,
                scenario: format!(
                    "{} {} {}#{} {}",
                    scenario.scenario, point.command, point.name, point.when, point.base
                ),
                category,
                binding: binding.to_string(),
                grade: graded.grade,
                recoverability: graded.recoverability.clone(),
                note: (!notes.is_empty()).then(|| notes.join("; ")),
                detail: Some(format!(
                    "{}#/killed/{}/graded",
                    details_file_of(side, subject, &scenario.scenario),
                    index
                )),
                pairing,
            });
        }
    }
    let mut missing: Vec<String> = units
        .into_iter()
        .filter(|(_, covered)| !covered)
        .map(|((scenario, command, name, base), _)| {
            format!("{}: {} {} {}: no kill landed", scenario, command, name, base)
        })
        .collect();
    missing.extend(empty);
    if kills.iter().all(|scenario| scenario.not_run.is_some()) {
        missing.push(format!("no scenario's {} points ran", prefix));
    }
    let mut completeness = vec![
        Completeness {
            subject: Some(subject),
            check: named(format!("{}-point units", prefix)),
            cell: Cell::Run,
            missing,
        },
        Completeness {
            subject: harness,
            check: named(format!("{}-point soundness", prefix)),
            cell: Cell::Run,
            missing: refusals,
        },
        Completeness {
            subject: harness,
            check: named(format!("{} points ran", prefix)),
            cell: Cell::Run,
            missing: errors,
        },
    ];
    completeness.extend(not_run);
    let cell = if rows.is_empty() {
        Cell::not_run("no kill point was graded")
    } else if sampled {
        Cell::Sampled
    } else {
        Cell::Run
    };
    Summary { cell, rows, completeness, not_reached }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> Root {
        Root { given: "/o/s/0001-h-count".into(), canonical: "/o/s/0001-h-count".into() }
    }

    fn subject() -> Subject {
        Subject { binary: "/b/forklift".into(), exec_path: None }
    }

    /// A mutating call the table cannot place is refused aloud, never dropped: the server route
    /// write check must see every write or say why it cannot.
    ///
    /// Revert: skip a call `touch` refuses → the unplaced unlink vanishes and nothing is refused.
    #[test]
    fn an_unplaced_write_is_refused_not_dropped() {
        let calls = trace::parse("7 1731542400.000100 unlinkat(5, \"x\", 0) = 0\n7 1731542400.000200 unlinkat(AT_FDCWD</s>, \"y\", 0) = 0\n").unwrap();
        let (writes, refused) = writes(&calls, "/s");
        assert_eq!(
            writes.iter().map(|write| write.path.as_str()).collect::<Vec<_>>(),
            vec!["/s/y"]
        );
        assert_eq!(refused.len(), 1, "{:?}", refused);
        assert!(refused[0].contains("unlinkat"), "{:?}", refused);
    }

    /// A counting trace yields one kill point per mutating or syncing call of the tool's process:
    /// a fixed path aimed with -P as traced and counted among the calls -P selects in its thread,
    /// a temp counted among every call of its name in its thread, a pipe write and a read-only
    /// open none, a child's write listed and not targeted, and a point other threads could steal
    /// sampled.
    ///
    /// Revert: count positions across threads → the worker's temp open is #3, not #1; aim the temp
    /// with -P → its pid-bearing path never fires; target the child → git's write is a point.
    #[test]
    fn a_counting_trace_yields_its_kill_points() {
        let text = "\
50 execve(\"/b/forklift\", [\"forklift\", \"--json\"], 0x1 /* 3 vars */) = 0
50 chdir(\"/o/s/0001-h-count/work\") = 0
50 clone(child_stack=0x1, flags=CLONE_VM|CLONE_THREAD) = 51
51 openat(AT_FDCWD</o/s/0001-h-count/work>, \".forklift/pallets/main\", O_RDONLY|O_CLOEXEC) = 3</o/s/0001-h-count/work/.forklift/pallets/main>
51 openat(AT_FDCWD</o/s/0001-h-count/work>, \".forklift/pallets/main.tmp~50-0\", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = 4</o/s/0001-h-count/work/.forklift/pallets/main.tmp~50-0>
51 write(4</o/s/0001-h-count/work/.forklift/pallets/main.tmp~50-0>, \"abc\", 3) = 3
51 write(1<pipe:[9]>, \"{}\", 2) = 2
51 fsync(4</o/s/0001-h-count/work/.forklift/pallets/main.tmp~50-0>) = 0
51 renameat(AT_FDCWD</o/s/0001-h-count/work>, \".forklift/pallets/main.tmp~50-0\", AT_FDCWD</o/s/0001-h-count/work>, \".forklift/pallets/main\") = 0
51 openat(AT_FDCWD</o/s/0001-h-count/work>, \".forklift/pallets\", O_RDONLY|O_DIRECTORY|O_CLOEXEC) = 5</o/s/0001-h-count/work/.forklift/pallets>
51 fsync(5</o/s/0001-h-count/work/.forklift/pallets>) = 0
50 clone(child_stack=0x1, flags=CLONE_VM|CLONE_THREAD) = 52
52 openat(AT_FDCWD</o/s/0001-h-count/work>, \".forklift/objects/ab/0123456789abcdef0123.tmp~50-1\", O_WRONLY|O_CREAT, 0666) = 6</o/s/0001-h-count/work/.forklift/objects/ab/0123456789abcdef0123.tmp~50-1>
50 clone(child_stack=NULL, flags=SIGCHLD) = 60
60 execve(\"/usr/bin/git\", [], 0x1 /* 3 vars */) = 0
60 write(3</o/s/0001-h-count/tmp/x>, \"abc\", 3) = 3
";
        let calls = trace::parse(text).unwrap();
        let enumerated =
            enumerate(&calls, 1, "stack", &subject(), &root(), "/o/s/0001-h-count/work", |_| false)
                .unwrap();
        let points: Vec<(&str, &Aim, usize, &str, bool)> = enumerated
            .points
            .iter()
            .map(|point| {
                (point.name.as_str(), &point.aim, point.when, point.base.as_str(), point.sampled)
            })
            .collect();
        let pallets = Aim::Path { path: "/o/s/0001-h-count/work/.forklift/pallets".into() };
        assert_eq!(
            points,
            vec![
                (
                    "openat",
                    &Aim::Position,
                    2,
                    "<root>/work/.forklift/pallets/main.tmp~<pid>-<n>",
                    true
                ),
                (
                    "write",
                    &Aim::Position,
                    1,
                    "<root>/work/.forklift/pallets/main.tmp~<pid>-<n>",
                    true
                ),
                (
                    "fsync",
                    &Aim::Position,
                    1,
                    "<root>/work/.forklift/pallets/main.tmp~<pid>-<n>",
                    false
                ),
                (
                    "renameat",
                    &Aim::Position,
                    1,
                    "<root>/work/.forklift/pallets/main.tmp~<pid>-<n>",
                    false
                ),
                ("fsync", &pallets, 1, "<root>/work/.forklift/pallets", false),
                (
                    "openat",
                    &Aim::Position,
                    1,
                    "<root>/work/.forklift/objects/<hex>/<hex>.tmp~<pid>-<n>",
                    true
                ),
            ]
        );
        assert_eq!(
            enumerated.points[0].target,
            Identity {
                detail: "O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC".into(),
                paths: vec![".forklift/pallets/main.tmp~<pid>-<n>".into()],
            }
        );
        assert_eq!(enumerated.children, BTreeSet::from(["write <root>/tmp/x".to_string()]));
        assert!(enumerated.points.iter().all(|point| point.line == 1 && point.command == "stack"));
    }

    /// A process is the subject's when what it last executed is the subject's binary or lies in
    /// its exec path, or, never executing, when its parent's is: for git, the program git runs
    /// from its exec path and a fork of git are git's points, and the hook it runs, the shell
    /// beneath that and a fork of the hook are listed, never targeted. For forklift, the same
    /// trace's git is all children.
    ///
    /// Revert: own every descendant → the hook's write is a point; own the exec path's folder by
    /// prefix alone → `/usr/lib/git-core-x/hook` is git's; drop the parent's verdict → the fork of
    /// git is listed; judge a process by its last execve alone → its write as git before it ran
    /// a shell is listed.
    #[test]
    fn a_process_is_the_subjects_by_what_it_last_executed() {
        let text = "\
70 execve(\"/usr/bin/git\", [], 0x1 /* 3 vars */) = 0
70 clone(child_stack=NULL, flags=SIGCHLD) = 71
71 execve(\"/usr/lib/git-core/git-gc\", [\"git-gc\"], 0x1 /* 3 vars */) = 0
71 write(3</o/s/0001-h-count/work/.git/gc.log>, \"a\", 1) = 1
70 clone(child_stack=NULL, flags=SIGCHLD) = 72
72 write(3</o/s/0001-h-count/work/.git/fork>, \"a\", 1) = 1
70 clone(child_stack=NULL, flags=SIGCHLD) = 73
73 execve(\"/usr/lib/git-core-x/hook\", [\"hook\"], 0x1 /* 3 vars */) = 0
73 write(3</o/s/0001-h-count/work/hook>, \"a\", 1) = 1
73 clone(child_stack=NULL, flags=SIGCHLD) = 74
74 write(3</o/s/0001-h-count/work/hook-fork>, \"a\", 1) = 1
70 clone(child_stack=NULL, flags=SIGCHLD) = 75
75 write(3</o/s/0001-h-count/work/.git/before-exec>, \"a\", 1) = 1
75 execve(\"/bin/sh\", [], 0x1 /* 3 vars */) = 0
75 write(3</o/s/0001-h-count/work/after-exec>, \"a\", 1) = 1
";
        let calls = trace::parse(text).unwrap();
        let git =
            Subject { binary: "/usr/bin/git".into(), exec_path: Some("/usr/lib/git-core".into()) };
        let enumerated =
            enumerate(&calls, 0, "commit", &git, &root(), "/o/s/0001-h-count/work", |_| false)
                .unwrap();
        let bases: Vec<&str> = enumerated.points.iter().map(|point| point.base.as_str()).collect();
        assert_eq!(
            bases,
            ["<root>/work/.git/gc.log", "<root>/work/.git/fork", "<root>/work/.git/before-exec"]
        );
        assert_eq!(
            enumerated.children,
            BTreeSet::from(
                [
                    "write <root>/work/hook",
                    "write <root>/work/hook-fork",
                    "write <root>/work/after-exec"
                ]
                .map(str::to_string)
            )
        );
        let forklift =
            enumerate(&calls, 0, "commit", &subject(), &root(), "/o/s/0001-h-count/work", |_| {
                false
            })
            .unwrap();
        assert!(forklift.points.is_empty(), "{:?}", forklift.points);
        assert_eq!(forklift.children.len(), 6);
    }

    /// A served trace counts every thread the server already had as its own, and a point's
    /// position from its unit's start: the injecting trace is attached then, so an earlier call of
    /// the name neither moves it nor steals it.
    ///
    /// Revert: drop the origin from the counter → the first request's thread steals the second's
    /// point; count only traced clones → the pooled thread's calls vanish.
    #[test]
    fn a_served_point_counts_from_its_unit_start() {
        let text = "\
70 1731542400.000100 openat(AT_FDCWD</o/s/0001-h-count>, \"wh/pallets/main.tmp~70-0\", O_WRONLY|O_CREAT, 0666) = 4</o/s/0001-h-count/wh/pallets/main.tmp~70-0>
71 1731542400.000300 openat(AT_FDCWD</o/s/0001-h-count>, \"wh/pallets/main.tmp~70-1\", O_WRONLY|O_CREAT, 0666) = 5</o/s/0001-h-count/wh/pallets/main.tmp~70-1>
";
        let calls = trace::parse(text).unwrap();
        let unit = |call: &Call| match call.when {
            Some(when) if when >= 1731542400000200 => {
                ("serve second".to_string(), 1731542400000200)
            }
            _ => ("serve first".to_string(), 0),
        };
        let enumerated = enumerate_served(&calls, 70, &unit, &root(), "/o/s/0001-h-count").unwrap();
        let points: Vec<(&str, usize, bool)> = enumerated
            .points
            .iter()
            .map(|point| (point.command.as_str(), point.when, point.sampled))
            .collect();
        assert_eq!(points, vec![("serve first", 1, true), ("serve second", 1, false)]);
        assert!(enumerated.children.is_empty(), "{:?}", enumerated.children);
    }

    /// A served point keeps its -P aim only where strace's resolved form of it is the path itself:
    /// a relative path, whose resolved form depends on what existed when the injecting trace was
    /// attached, is counted by position.
    ///
    /// Revert: aim every served path as a client's → the relative mkdir is aimed by path.
    #[test]
    fn a_served_aim_is_kept_only_when_it_resolves_to_itself() {
        let text = "\
70 1731542400.000100 mkdirat(AT_FDCWD</o/s/0001-h-count>, \"/o/s/0001-h-count/wh/a\", 0777) = 0
70 1731542400.000200 mkdirat(AT_FDCWD</o/s/0001-h-count>, \"wh/b\", 0777) = 0
";
        let calls = trace::parse(text).unwrap();
        let enumerated = enumerate_served(
            &calls,
            70,
            &|_| ("serve".to_string(), 0),
            &root(),
            "/o/s/0001-h-count",
        )
        .unwrap();
        let aims: Vec<&Aim> = enumerated.points.iter().map(|point| &point.aim).collect();
        assert_eq!(
            aims,
            vec![&Aim::Path { path: "/o/s/0001-h-count/wh/a".into() }, &Aim::Position]
        );
    }

    /// A fixed path counts only the calls -P would select, including a descriptor on the path's
    /// resolved form once the path existed when the line started; a write outside the root and an
    /// unclassified call refuse.
    ///
    /// Revert: drop the resolved form → the fsync on the existing file is counted #1 though -P
    /// counts the earlier open of it as well; resolve against the dirfd → the mkdir of "d" under
    /// "src" counts the earlier call under src/d, which -P never selects.
    #[test]
    fn a_fixed_path_counts_what_its_filter_selects() {
        let text = "\
50 execve(\"/b/forklift\", [], 0x1) = 0
50 openat(AT_FDCWD</o/s/0001-h-count/work>, \"a\", O_WRONLY|O_TRUNC) = 3</o/s/0001-h-count/work/a>
50 fsync(3</o/s/0001-h-count/work/a>) = 0
50 unlinkat(AT_FDCWD</o/s/0001-h-count/work>, \"b\", 0) = -1 ENOENT (No such file or directory)
50 unlinkat(AT_FDCWD</o/s/0001-h-count/work>, \"b\", 0) = 0
";
        let calls = trace::parse(text).unwrap();
        let existed = |path: &str| path == "/o/s/0001-h-count/work/a";
        let enumerated =
            enumerate(&calls, 0, "load", &subject(), &root(), "/o/s/0001-h-count/work", existed)
                .unwrap();
        let whens: Vec<(&str, usize)> =
            enumerated.points.iter().map(|point| (point.name.as_str(), point.when)).collect();
        assert_eq!(whens, vec![("openat", 1), ("fsync", 1), ("unlinkat", 1), ("unlinkat", 2)]);
        // A directory that existed: -P on "d" also selects a call whose directory descriptor is it.
        let under = trace::parse(
            "\
50 execve(\"/b/forklift\", [], 0x1) = 0
50 mkdirat(4</o/s/0001-h-count/work/d>, \"e\", 0777) = 0
50 mkdirat(AT_FDCWD</o/s/0001-h-count/work>, \"d\", 0777) = -1 EEXIST (File exists)
",
        )
        .unwrap();
        let existed = |path: &str| path == "/o/s/0001-h-count/work/d";
        let points =
            enumerate(&under, 0, "load", &subject(), &root(), "/o/s/0001-h-count/work", existed)
                .unwrap()
                .points;
        assert_eq!((&points[1].aim, points[1].when), (&Aim::Path { path: "d".into() }, 2));
        // strace resolves the -P string from its own folder, not the call's dirfd: "d" under the
        // descriptor of "src" adds the start folder's "d", so the call under src/d is not selected.
        let dirfd = trace::parse(
            "\
50 execve(\"/b/forklift\", [], 0x1) = 0
50 mkdirat(4</o/s/0001-h-count/work/src/d>, \"e\", 0777) = 0
50 mkdirat(4</o/s/0001-h-count/work/src>, \"d\", 0777) = -1 EEXIST (File exists)
",
        )
        .unwrap();
        let existed = |path: &str| path == "/o/s/0001-h-count/work/src/d";
        let points =
            enumerate(&dirfd, 0, "load", &subject(), &root(), "/o/s/0001-h-count/work", existed)
                .unwrap()
                .points;
        assert_eq!((&points[1].aim, points[1].when), (&Aim::Path { path: "d".into() }, 1));
        assert_eq!(lexical_join("/w/x", "../y/./z"), "/w/y/z");
        assert_eq!(lexical_join("/w", "/abs"), "/abs");

        let outside = trace::parse("50 execve(\"/b/forklift\", [], 0x1) = 0\n50 mkdirat(AT_FDCWD</o/s/0001-h-count/work>, \"/etc/x\", 0777) = 0\n").unwrap();
        let refused =
            enumerate(&outside, 0, "load", &subject(), &root(), "/o/s/0001-h-count/work", |_| {
                false
            })
            .unwrap_err();
        assert!(refused[0].contains("outside its scratch area: /etc/x"), "{:?}", refused);
        let unknown =
            trace::parse("50 execve(\"/b/forklift\", [], 0x1) = 0\n51 frobnicate(1) = 0\n")
                .unwrap();
        assert!(
            enumerate(&unknown, 0, "load", &subject(), &root(), "/w", |_| false).unwrap_err()[0]
                .contains("unclassified syscall frobnicate")
        );
        // A legacy call relative to the working directory resolves through chdir.
        let legacy = trace::parse("50 execve(\"/b/forklift\", [], 0x1) = 0\n50 chdir(\"work\") = 0\n50 rename(\"x.tmp~50-0\", \"x\") = 0\n").unwrap();
        let points =
            enumerate(&legacy, 0, "stack", &subject(), &root(), "/o/s/0001-h-count", |_| false)
                .unwrap()
                .points;
        assert_eq!(points[0].base, "<root>/work/x.tmp~<pid>-<n>");
    }

    fn point(name: &str, aim: Aim, when: usize, paths: &[&str], detail: &str) -> Point {
        Point {
            line: 0,
            call: 0,
            command: "stack".into(),
            op: String::new(),
            name: name.into(),
            aim,
            when,
            base: String::new(),
            sampled: false,
            target: Identity {
                detail: detail.into(),
                paths: paths.iter().map(|path| path.to_string()).collect(),
            },
        }
    }

    /// A kill lands only on the call that is, in its thread, the counted position and the target,
    /// with the root rebased and the temp's pid normalised; a kill on another thread's call, on a
    /// child that runs another program, or none at all is not reached, while a fork of a git
    /// subject is its own; a sibling temp of the same base stands for a temp target, and never for
    /// a fixed path.
    ///
    /// Revert: accept any killed call of the name → the worker's object open, killed in place of
    /// the head's temp, counts as landed; compare temps exactly → the sibling object is not reached;
    /// compare fixed paths by base → the other object lands on a fixed target; pass over a call
    /// that cannot be placed → its kill reads as no call killed.
    #[test]
    fn a_kill_lands_only_on_its_target() {
        let injected =
            Root { given: "/o/s/0001-h-kill-4".into(), canonical: "/o/s/0001-h-kill-4".into() };
        let target = point(
            "openat",
            Aim::Position,
            2,
            &[".forklift/pallets/main.tmp~<pid>-<n>"],
            "O_WRONLY|O_CREAT",
        );
        let landed = trace::parse("\
70 execve(\"/b/forklift\", [], 0x1) = 0
70 clone(child_stack=0x1, flags=CLONE_VM|CLONE_THREAD) = 71
71 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \"a\", O_RDONLY) = 3</o/s/0001-h-kill-4/work/a>
71 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \".forklift/pallets/main.tmp~70-0\", O_WRONLY|O_CREAT <unfinished ...>
71 <... openat resumed>) = ?
").unwrap();
        assert_eq!(landing(&landed, &target, &injected, None, &subject()), Landing::Landed);
        let stolen = trace::parse("\
70 execve(\"/b/forklift\", [], 0x1) = 0
70 clone(child_stack=0x1, flags=CLONE_VM|CLONE_THREAD) = 72
72 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \"b\", O_RDONLY) = 3</o/s/0001-h-kill-4/work/b>
72 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \".forklift/objects/ab/cd.tmp~70-3\", O_WRONLY|O_CREAT) = ?
").unwrap();
        assert!(
            matches!(landing(&stolen, &target, &injected, None, &subject()), Landing::NotReached { why } if why.contains("objects/ab/cd.tmp~<pid>-<n>"))
        );
        assert!(matches!(
            landing(&landed, &target, &injected, Some(0), &subject()),
            Landing::NotReached { .. }
        ));
        let child = trace::parse("\
70 execve(\"/b/forklift\", [], 0x1) = 0
70 clone(child_stack=NULL, flags=SIGCHLD) = 80
80 execve(\"/usr/bin/git\", [], 0x1) = 0
80 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \"x\", O_RDONLY) = 3</o/s/0001-h-kill-4/work/x>
80 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \".forklift/pallets/main.tmp~80-0\", O_WRONLY|O_CREAT) = ?
").unwrap();
        assert!(
            matches!(
                landing(&child, &target, &injected, None, &subject()),
                Landing::NotReached { .. }
            ),
            "a child's call is never the target"
        );
        // The same call by a git subject's process is its target.
        let git = Subject { binary: "/usr/bin/git".into(), exec_path: None };
        let forked = trace::parse("\
70 execve(\"/usr/bin/git\", [], 0x1) = 0
70 clone(child_stack=NULL, flags=SIGCHLD) = 80
80 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \"x\", O_RDONLY) = 3</o/s/0001-h-kill-4/work/x>
80 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \".forklift/pallets/main.tmp~80-0\", O_WRONLY|O_CREAT) = ?
").unwrap();
        assert_eq!(
            landing(&forked, &target, &injected, None, &git),
            Landing::Landed,
            "a fork of git is git"
        );
        // strace counts every process apart, so a kill that also stopped another's call at the
        // same count is two kills, not the point's.
        let twice = trace::parse("\
70 execve(\"/usr/bin/git\", [], 0x1) = 0
70 clone(child_stack=NULL, flags=SIGCHLD) = 81
70 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \"x\", O_RDONLY) = 3</o/s/0001-h-kill-4/work/x>
70 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \".forklift/pallets/main.tmp~70-0\", O_WRONLY|O_CREAT) = ?
81 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \"y\", O_RDONLY) = ?
").unwrap();
        assert!(
            matches!(landing(&twice, &target, &injected, None, &git), Landing::NotReached { why } if why.contains("process 81"))
        );
        // A killed call whose place strace could not name is reported, not passed over.
        let unplaced = trace::parse(
            "70 openat(9, \".forklift/pallets/main.tmp~70-0\", O_WRONLY|O_CREAT) = ?\n",
        )
        .unwrap();
        assert!(
            matches!(landing(&unplaced, &target, &injected, None, &subject()), Landing::NotReached { why } if why.contains("openat#1 openat of \".forklift/pallets/main.tmp~70-0\" is relative to a folder strace could not name"))
        );

        // Another worker staging a sibling object of the same base stands for the targeted temp.
        let object = point(
            "openat",
            Aim::Position,
            1,
            &[".forklift/objects/ab/0123456789abcdef0123.tmp~<pid>-<n>"],
            "O_WRONLY|O_CREAT",
        );
        let sibling = trace::parse("\
70 execve(\"/b/forklift\", [], 0x1) = 0
70 clone(child_stack=0x1, flags=CLONE_VM|CLONE_THREAD) = 73
73 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \".forklift/objects/cd/fedcba9876543210fedc.tmp~70-5\", O_WRONLY|O_CREAT) = ?
").unwrap();
        assert_eq!(landing(&sibling, &object, &injected, None, &subject()), Landing::Landed);
        let fixed = point(
            "openat",
            Aim::Path { path: ".forklift/objects/ab/0123456789abcdef0123".into() },
            1,
            &[".forklift/objects/ab/0123456789abcdef0123"],
            "O_WRONLY|O_CREAT",
        );
        let other = trace::parse("73 openat(AT_FDCWD</o/s/0001-h-kill-4/work>, \".forklift/objects/cd/fedcba9876543210fedc\", O_WRONLY|O_CREAT) = ?\n").unwrap();
        assert!(
            matches!(
                landing(&other, &fixed, &injected, None, &subject()),
                Landing::NotReached { .. }
            ),
            "a fixed path is its own target"
        );

        let rebased = point(
            "fsync",
            Aim::Path { path: "/o/s/0001-h-count/work/.forklift/pallets".into() },
            1,
            &["<root>/work/.forklift/pallets"],
            "",
        );
        let aimed =
            trace::parse("71 fsync(5</o/s/0001-h-kill-4/work/.forklift/pallets>) = ?\n").unwrap();
        assert_eq!(landing(&aimed, &rebased, &injected, Some(137), &subject()), Landing::Landed);
        assert!(
            matches!(landing(&[], &rebased, &injected, Some(137), &subject()), Landing::NotReached { why } if why == "no call of the name was killed")
        );
    }

    /// Naming one lane's scenarios leaves the other lane off; naming neither runs both everywhere.
    ///
    /// Revert: read an empty list as every scenario per lane → `--kill h` alone runs every power loss.
    #[test]
    fn naming_one_lane_leaves_the_other_off() {
        let ids = |list: &[&str]| list.iter().map(|id| id.to_string()).collect::<Vec<_>>();
        assert_eq!(lanes(&[], &[], "h"), (true, true));
        assert_eq!(lanes(&ids(&["h"]), &[], "h"), (true, false));
        assert_eq!(lanes(&ids(&["h"]), &[], "g"), (false, false));
        assert_eq!(lanes(&[], &ids(&["g"]), "g"), (false, true));
        assert_eq!(lanes(&ids(&["h"]), &ids(&["g"]), "h"), (true, false));
    }

    /// A git index's untracked-cache ident names the work tree, which git checks on each read, so
    /// it ties no copy; the same root anywhere else in the index does.
    ///
    /// Revert: scan the index whole → tuned git's history reads as path-bound.
    #[test]
    fn an_untracked_cache_ident_ties_no_copy() {
        let ident = b"Location /s/0001-h/work, system Linux";
        let mut index = b"DIRC\0\0\0\x02\0\0\0\0UNTR\0\0\0\x40".to_vec();
        index.push(ident.len() as u8);
        index.extend_from_slice(ident);
        index.extend_from_slice(b"\0\x01");
        let at = ".git/index";
        assert!(!records_root(at, &index, &["/s/0001-h"]));
        assert!(!records_root("work/.git/sharedindex.ab12", &index, &["/s/0001-h"]));
        // A crash can leave the lock git writes the next index into.
        assert!(!records_root("work/.git/index.lock", &index, &["/s/0001-h"]));
        assert!(
            records_root("work/.forklift/index", &index, &["/s/0001-h"]),
            "only git's own index is git's to check"
        );
        assert!(
            records_root("work/.git/other.lock", &index, &["/s/0001-h"]),
            "only git's own index is git's to check"
        );
        let mut elsewhere = index.clone();
        elsewhere.extend_from_slice(b"/s/0001-h/x");
        assert!(records_root(at, &elsewhere, &["/s/0001-h"]));
        assert!(
            records_root(at, &index[4..], &["/s/0001-h"]),
            "only an index's ident is git's to check"
        );
        let other: Vec<u8> =
            index.iter().map(|byte| if *byte == b'L' { b'l' } else { *byte }).collect();
        assert!(
            records_root(at, &other, &["/s/0001-h"]),
            "only an ident of git's shape is skipped"
        );
        // A tracked path that spells the extension's name comes first.
        let mut named = b"DIRC\0\0\0\x02docs/UNTRUSTED.txt\0".to_vec();
        named.extend_from_slice(&index[12..]);
        assert!(!records_root(at, &named, &["/s/0001-h"]));
        // A long ident's length takes git's offset varint: 128 is 0x80 0x00.
        let long = format!("Location /s/0001-h/{}, system Linux", "w".repeat(128 - 33));
        assert_eq!(long.len(), 128);
        let mut wide = b"DIRCUNTR\0\0\0\0\x80\0".to_vec();
        wide.extend_from_slice(long.as_bytes());
        assert!(!records_root(at, &wide, &["/s/0001-h"]));
    }

    /// An unsound trace is reported as refused even when it is also path-bound; only a sound one
    /// is set aside as not run.
    ///
    /// Revert: check the path-bound record first → the refusals are hidden behind a not-run.
    #[test]
    fn refusals_outrank_a_path_bound_copy() {
        let bound = "path-bound: x".to_string();
        assert_eq!(
            stopped(vec!["unsound".into()], Some(&bound)),
            Some((vec!["unsound".to_string()], None))
        );
        assert_eq!(stopped(Vec::new(), Some(&bound)), Some((Vec::new(), Some(bound.clone()))));
        assert_eq!(stopped(Vec::new(), None), None);
    }

    /// A file names the root only where the root ends a path component, so a sibling copy whose
    /// name extends the root is no hit.
    ///
    /// Revert: match a plain substring → every copy's own `…-kill-3` name reads as path-bound.
    #[test]
    fn a_recorded_root_is_found_at_component_boundaries() {
        assert!(holds_root(b"path = \"/o/s/0001-h/work\"", b"/o/s/0001-h"));
        assert!(holds_root(b"/o/s/0001-h", b"/o/s/0001-h"));
        assert!(!holds_root(b"/o/s/0001-h-kill-3/work", b"/o/s/0001-h"));
        assert!(!holds_root(b"/o/s/0001-hx", b"/o/s/0001-h"));
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "proof-load-kill-scan-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("a/b/bay"), b"root=/o/s/0001-h/work\n").unwrap();
        std::fs::write(dir.join("a/other"), b"/o/s/0001-h-count").unwrap();
        assert_eq!(recorded_root(&dir, &["/o/s/0001-h"]).unwrap().as_deref(), Some("a/b/bay"));
        assert_eq!(recorded_root(&dir, &["/nowhere"]).unwrap(), None);
    }

    fn killed(name: &str, base: &str, landed: bool, sampled: bool) -> Killed {
        let mut point = point(name, Aim::Position, 1, &[], "");
        point.base = base.into();
        point.sampled = sampled;
        let graded = Graded {
            grade: crate::oracle::Grade::Healed,
            evidence: Default::default(),
            recoverability: Default::default(),
            steps: vec![],
            readbacks: vec![],
            probes: vec![],
            unextractable: vec![],
        };
        Killed {
            point,
            landing: if landed {
                Landing::Landed
            } else {
                Landing::NotReached { why: "stolen".into() }
            },
            graded: landed.then_some(graded),
            attempts: 1,
        }
    }

    /// Each subject's kills summarize apart: a git subject's rows are its own and pair by
    /// scenario, lane and operation; its uncovered units and unrun scenarios are its own checks,
    /// named for it; what refused or failed its traces is the run's own; and the lane's cell is
    /// forklift's, though git's alone was sampled. A scenario only one subject runs does not pair.
    ///
    /// Revert: credit git's refusals to git → their check's subject is git; pair unpaired
    /// scenarios → forklift's lone row is on the plate; take the cell from the last subject →
    /// the lane reads not run.
    #[test]
    fn each_subjects_kills_summarize_apart() {
        let landed = |op: &str| Killed {
            point: Point { op: op.into(), ..killed("fsync", "<root>/b", true, false).point },
            ..killed("fsync", "<root>/b", true, false)
        };
        let kills = vec![
            ScenarioKills {
                scenario: "history".into(),
                paired: true,
                killed: vec![landed("record")],
                ..Default::default()
            },
            ScenarioKills {
                scenario: "solo".into(),
                killed: vec![landed("record")],
                ..Default::default()
            },
            ScenarioKills {
                scenario: "history".into(),
                subject: Tool::Git,
                paired: true,
                killed: vec![
                    Killed {
                        point: Point { sampled: true, ..landed("park").point },
                        ..landed("park")
                    },
                    killed("write", "<root>/c", false, false),
                ],
                refusals: vec!["unclassified syscall frobnicate".into()],
                ..Default::default()
            },
            ScenarioKills {
                scenario: "compacted".into(),
                subject: Tool::Git,
                not_run: Some("no git binding for the faulted command".into()),
                ..Default::default()
            },
        ];
        let summary = summarize(&kills);
        assert_eq!(summary.cell, Cell::Run);
        let rows: Vec<(Tool, &str, Option<&Pairing>)> = summary
            .rows
            .iter()
            .map(|row| (row.subject, row.binding.as_str(), row.pairing.as_ref()))
            .collect();
        let fault = |op: &str| Pairing {
            scenario: "history".into(),
            target: Target::Fault { lane: FaultLane::Kill, op: op.into() },
            directions: vec![],
        };
        assert_eq!(
            rows,
            [
                (Tool::Forklift, "forklift", Some(&fault("record"))),
                (Tool::Forklift, "forklift", None),
                (Tool::Git, "git", Some(&fault("park")))
            ]
        );
        assert_eq!(
            summary.rows[2].detail.as_deref(),
            Some("git-kills-history.json#/killed/0/graded")
        );
        let checks: Vec<(Option<Tool>, &str, usize)> = summary
            .completeness
            .iter()
            .map(|check| (check.subject, check.check.as_str(), check.missing.len()))
            .collect();
        assert_eq!(
            checks,
            [
                (Some(Tool::Forklift), "kill-point units", 0),
                (Some(Tool::Forklift), "kill-point soundness", 0),
                (Some(Tool::Forklift), "kill points ran", 0),
                (Some(Tool::Git), "kill-point units, git", 1),
                (None, "kill-point soundness, git", 1),
                (None, "kill points ran, git", 0),
                (Some(Tool::Git), "kill points of compacted, git", 0),
            ]
        );
        assert_eq!(summary.not_reached, 0, "git's unreached point is its units check's");
    }

    /// A scenario's kill rows pair only where git binds its faulted command too.
    ///
    /// Revert: pair on the history's binding alone → compacted, whose faulted command git cannot
    /// run, pairs.
    #[test]
    fn kill_rows_pair_only_where_git_runs_the_faulted_command() {
        let scenarios = crate::scenario::catalog();
        let of = |id: &str| {
            scenarios
                .iter()
                .find(|scenario| scenario.id == id)
                .unwrap_or_else(|| panic!("{} is in the catalog", id))
        };
        assert!(paired(of("history")));
        assert!(of("compacted").tools().len() > 1, "the history git binds");
        assert!(!paired(of("compacted")));
    }

    /// A git line's command id is its subcommand after any `-c` pairs; forklift's is the schema's.
    ///
    /// Revert: take git's first argument → the tuned line's id is `-c`.
    #[test]
    fn a_git_lines_command_id_is_its_subcommand() {
        let schema = crate::writeops::Schema::default();
        let line = |text: &str| text.split(' ').map(str::to_string).collect::<Vec<_>>();
        assert_eq!(
            command_of(
                Tool::GitTuned,
                &schema,
                &line("-c core.fsync=all -c fetch.fsckObjects=true commit -q -m r1")
            ),
            Ok("commit".to_string())
        );
        assert_eq!(command_of(Tool::Git, &schema, &line("gc -q")), Ok("gc".to_string()));
        assert!(command_of(Tool::Git, &schema, &line("-c a=b")).is_err());
    }

    /// A unit is covered by any landed point of it; one whose every point went unreached is
    /// missing, a scenario with no point at all is missing, a not-run scenario fails nothing, and a
    /// landed sampled point makes the cell sampled and notes its row.
    ///
    /// Revert: cover a unit by any point, landed or not → the unreached fsync unit goes unreported.
    #[test]
    fn a_unit_no_kill_landed_on_is_missing() {
        let kills = vec![
            ScenarioKills {
                scenario: "history".into(),
                killed: vec![
                    killed("openat", "<root>/a", false, false),
                    killed("openat", "<root>/a", true, true),
                    killed("fsync", "<root>/b", false, false),
                ],
                ..Default::default()
            },
            ScenarioKills { scenario: "quiet".into(), ..Default::default() },
            ScenarioKills {
                scenario: "lifted".into(),
                not_run: Some("hosted".into()),
                ..Default::default()
            },
        ];
        let summary = summarize(&kills);
        assert_eq!(summary.cell, Cell::Sampled);
        assert_eq!(summary.not_reached, 2);
        assert_eq!(summary.rows.len(), 1);
        assert_eq!(summary.rows[0].note.as_deref(), Some("sampled"));
        let units = &summary.completeness[0];
        assert_eq!(
            units.missing,
            vec![
                "history: stack fsync <root>/b: no kill landed".to_string(),
                "quiet: the faulted command made no call to kill".to_string(),
            ]
        );
        let lifted = summary
            .completeness
            .iter()
            .find(|check| check.check == "kill points of lifted")
            .unwrap();
        assert!(lifted.missing.is_empty() && matches!(lifted.cell, Cell::NotRun { .. }));
    }

    /// A write to anonymous memory is no state and refuses nothing, and a scratch area whose own
    /// name looks like a temp's pid and count leaves a fixed path aimed by path.
    ///
    /// Revert: count /memfd: as a file → the scenario refuses as writing outside its area; judge
    /// temps on the full path → the fixed path is aimed by position.
    #[test]
    fn neither_anonymous_memory_nor_the_root_name_misleads() {
        let memfd = trace::parse(
            "50 execve(\"/b/forklift\", [], 0x1) = 0\n50 write(3</memfd:x>, \"a\", 1) = 1\n",
        )
        .unwrap();
        assert!(
            enumerate(&memfd, 0, "load", &subject(), &root(), "/o/s/0001-h-count/work", |_| false)
                .unwrap()
                .points
                .is_empty()
        );
        let named = Root { given: "/o/run-50-1".into(), canonical: "/o/run-50-1".into() };
        let fixed = trace::parse("50 execve(\"/b/forklift\", [], 0x1) = 0\n50 openat(AT_FDCWD</o/run-50-1/work>, \"/o/run-50-1/work/a\", O_WRONLY) = 3</o/run-50-1/work/a>\n").unwrap();
        let points =
            enumerate(&fixed, 0, "load", &subject(), &named, "/o/run-50-1/work", |_| false)
                .unwrap()
                .points;
        assert!(matches!(points[0].aim, Aim::Path { .. }), "{:?}", points[0].aim);
    }

    /// A summary with no graded kill never reads as run: no scenario, every scenario not run, or
    /// every point unreached leaves the cell not run, and with nothing run the units check misses.
    ///
    /// Revert: keep the cell Run whatever ran → each case below reads as run.
    #[test]
    fn a_summary_with_no_graded_kill_is_not_run() {
        for kills in [
            vec![],
            vec![ScenarioKills {
                scenario: "lifted".into(),
                not_run: Some("hosted".into()),
                ..Default::default()
            }],
            vec![ScenarioKills {
                scenario: "history".into(),
                killed: vec![killed("fsync", "<root>/b", false, false)],
                ..Default::default()
            }],
        ] {
            let summary = summarize(&kills);
            assert!(matches!(summary.cell, Cell::NotRun { .. }), "{:?}", summary.cell);
            assert!(!summary.completeness[0].missing.is_empty());
        }
    }
}
