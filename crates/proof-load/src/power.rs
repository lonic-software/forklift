//! Power loss (Linux): what a machine could hold after losing power at any moment of the faulted
//! command, rebuilt from the counting run's trace and graded like a kill.
//!
//! The fixture, the scratch area as it stands once the faulted record's files are written, is taken
//! as written and synced whole. The traced calls of every line of the faulted command are then
//! replayed in order, children's included, over a model of the area that carries two states across
//! lines: the volatile one, what the calls produced, and the durable one, keyed by inode: each
//! file's last synced contents and each directory's last synced entries. A file fsync promotes that
//! file's contents and mode, an fdatasync its contents only; a directory fsync promotes its whole entry set, entries an earlier line left
//! unsynced included; `sync`, and `syncfs` through a descriptor into the area, promote
//! everything. Files and folders are made under the umask in force. A rename is durable once its
//! parent is synced, and an entry survives only if its own directory does by the same rule, since
//! the durable tree is walked from the root: a new directory whose entry was never synced vanishes
//! with everything synced inside it.
//!
//! A crash lands at every kill point of every line, before the call, before every other sync,
//! children's included, after each line's last call before it exits, and after each line exits;
//! every state once the lines that acknowledge the record have exited is graded as owing it (see
//! [`faulted::acknowledging`]): the record's own lines, before any the scenario runs after them.
//! A crash state that records the counting area's root stops the scenario as path-bound, as the
//! run's final tree would. These are POSIX-minimal semantics. A real ext4 in data=ordered mode
//! keeps more than this, so a loss graded here may survive on a real machine; every row says so.
//!
//! Between the durable state and the volatile one, each moment also leaves two deterministic
//! kinds of state. One has the namespace the calls left, every name, folder, mode and link, with
//! each file's synced bytes, cut where a truncate since its sync cut it: metadata committed in
//! order, data not yet allocated. The other has one file of the durable tree torn, under every
//! durable name of its inode: cut where a truncate cut it, zeros past its synced bytes, or half of
//! what followed them, or half overwritten in place, but never cut below the bytes the file
//! synced, so a synced file never comes back empty. A file's torn forms are kept once per durable version and
//! step trail, from that span's last moment, rather than once per write. A state two kinds leave
//! is reported as the more realistic: durable, then ordered, then torn, then a seeded variant.
//! Each scenario that graded states says in its report how many of each kind were asked for and
//! how many distinct ones were graded.
//!
//! Each state is written out afresh, so no file keeps the inode or times it had: a stat cache that
//! trusts an unchanged file finds every entry changed, and a state where it would trust a file
//! whose object was lost is not exercised. Every row says that too.
//!
//! The replay is checked against the run it models: at each line's start and once every line is
//! replayed, the volatile model must match the counting copy on disk as it stood then, path by
//! path, or the scenario's power loss is refused. A call the model does not understand refuses too, never skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::corpus::Rng;
use crate::faulted::{self, Graded, Programs};
use crate::kill::{self, Counting, Directories, Point, Settings};
use crate::report::{Category, Cell, Completeness, FaultLane, Pairing, Row, Target};
use crate::runner::RunError;
use crate::scenario::{Scenario, Tool};
use crate::scrub::Scratch;
use crate::tool::Outcome;
use crate::trace::{self, Argument, Call, Class, Returned, Root};

/// What every power-loss row says beside its grade.
pub const CAVEAT: &str = "POSIX-minimal model: a real ext4 (data=ordered) keeps more, so a loss here may survive on a real machine";

/// What every power-loss row says of what it cannot grade.
pub const REWRITTEN: &str = "each state is written out afresh: no file keeps its inode or times, so a stat cache trusting a file whose object was lost is not exercised";

/// A model inode.
type Ino = usize;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    File { data: Vec<u8>, mode: u32 },
    Dir { entries: BTreeMap<String, Ino>, mode: u32 },
    Link { target: String },
}

impl Node {
    /// What a node holds durably the moment it is made: its kind and mode, no contents, no entries.
    fn born(&self) -> Node {
        match self {
            Node::File { mode, .. } => Node::File { data: Vec::new(), mode: *mode },
            Node::Dir { mode, .. } => Node::Dir { entries: BTreeMap::new(), mode: *mode },
            Node::Link { target } => Node::Link { target: target.clone() },
        }
    }
}

/// One path's entry in a tree.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Entry {
    File { data: Vec<u8>, mode: u32 },
    Dir { mode: u32 },
    Link { target: String },
}

/// A tree by root-relative, `/`-separated path; the root itself is `""`. Hard links read as
/// separate files.
pub type Image = BTreeMap<String, Entry>;

/// A digest of a tree, for telling states apart.
fn digest(image: &Image) -> String {
    let mut hasher = blake3::Hasher::new();
    for (path, entry) in image {
        hasher.update(path.as_bytes());
        hasher.update(&[0]);
        match entry {
            Entry::File { data, mode } => {
                hasher.update(b"f");
                hasher.update(&mode.to_le_bytes());
                hasher.update(&(data.len() as u64).to_le_bytes());
                hasher.update(data);
            }
            Entry::Dir { mode } => {
                hasher.update(b"d");
                hasher.update(&mode.to_le_bytes());
            }
            Entry::Link { target } => {
                hasher.update(b"l");
                hasher.update(target.as_bytes());
                hasher.update(&[0]);
            }
        }
    }
    hasher.finalize().to_hex().to_string()
}

/// The two states of the modelled area.
#[derive(Clone, Debug)]
pub struct Model {
    volatile: BTreeMap<Ino, Node>,
    durable: BTreeMap<Ino, Node>,
    root: Ino,
    next: Ino,
    /// Bumped by every promotion, so an unchanged durable state is not walked again.
    version: u64,
    /// The index of the call being replayed in its line.
    now: usize,
    /// Per node, the last call in this line that changed it.
    changed: BTreeMap<Ino, usize>,
    /// Files cut shorter since their last sync, and the shortest length each was cut to: a crash
    /// may keep the cut and lose what followed, but never a synced byte below it.
    truncated: BTreeMap<Ino, usize>,
}

impl Model {
    /// A model of `image`, all of it durable: the fixture, written and synced whole.
    pub fn of(image: &Image) -> Result<Model, String> {
        let Some(Entry::Dir { mode }) = image.get("") else {
            return Err("the fixture has no root folder".to_string());
        };
        let mut model = Model {
            volatile: BTreeMap::new(),
            durable: BTreeMap::new(),
            root: 0,
            next: 1,
            version: 0,
            now: 0,
            changed: BTreeMap::new(),
            truncated: BTreeMap::new(),
        };
        model.volatile.insert(0, Node::Dir { entries: BTreeMap::new(), mode: *mode });
        // A parent sorts before everything below it, so it is always made first.
        for (path, entry) in image.iter().filter(|(path, _)| !path.is_empty()) {
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
            let parent = model
                .lookup(parent)
                .ok_or_else(|| format!("the fixture lists {} without its folder", path))?;
            let node = match entry {
                Entry::File { data, mode } => Node::File { data: data.clone(), mode: *mode },
                Entry::Dir { mode } => Node::Dir { entries: BTreeMap::new(), mode: *mode },
                Entry::Link { target } => Node::Link { target: target.clone() },
            };
            model.create(parent, name, node)?;
        }
        model.durable = model.volatile.clone();
        Ok(model)
    }

    /// The node at a root-relative path in the volatile state, no link followed.
    fn lookup(&self, path: &str) -> Option<Ino> {
        let mut at = self.root;
        for part in path.split('/').filter(|part| !part.is_empty()) {
            at = *self.entries(at)?.get(part)?;
        }
        Some(at)
    }

    fn entries(&self, ino: Ino) -> Option<&BTreeMap<String, Ino>> {
        match self.volatile.get(&ino)? {
            Node::Dir { entries, .. } => Some(entries),
            _ => None,
        }
    }

    /// Marks `ino` changed by the call being replayed.
    fn touch(&mut self, ino: Ino) {
        self.changed.insert(ino, self.now);
    }

    /// Refuses a sync of `ino` (every node when `None`) entered at `entered` when a call that
    /// finished while it ran changed what it syncs: whether the kernel's sync covered that change
    /// is not known, and promoting it would claim a durability nobody promised.
    fn overlapped(&self, ino: Option<Ino>, entered: usize) -> Result<(), String> {
        let late = |at: &usize| *at >= entered && *at < self.now;
        let overlapping = match ino {
            Some(ino) => self.changed.get(&ino).is_some_and(late),
            None => self.changed.values().any(late),
        };
        if overlapping {
            return Err(
                "a sync overlapped a change to what it syncs, which the model does not decide"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn entries_mut(&mut self, ino: Ino) -> Result<&mut BTreeMap<String, Ino>, String> {
        self.touch(ino);
        match self.volatile.get_mut(&ino) {
            Some(Node::Dir { entries, .. }) => Ok(entries),
            _ => Err("the replay reached a folder it holds as no folder".to_string()),
        }
    }

    fn create(&mut self, parent: Ino, name: &str, node: Node) -> Result<Ino, String> {
        let ino = self.next;
        self.next += 1;
        self.durable.insert(ino, node.born());
        self.volatile.insert(ino, node);
        self.entries_mut(parent)?.insert(name.to_string(), ino);
        Ok(ino)
    }

    /// An fsync of `ino`: a file's contents, or a folder's entries, become durable; with
    /// `data_only` (fdatasync) a file's mode keeps its durable value, since retrieving the data
    /// does not need it.
    fn sync(&mut self, ino: Ino, data_only: bool) {
        if let Some(node) = self.volatile.get(&ino) {
            if !matches!(node, Node::Link { .. }) {
                let mut node = node.clone();
                if let (true, Node::File { mode, .. }, Some(Node::File { mode: kept, .. })) =
                    (data_only, &mut node, self.durable.get(&ino))
                {
                    *mode = *kept;
                }
                self.truncated.remove(&ino);
                // A sync that changes nothing durable leaves the version, so no tree is rebuilt.
                if self.durable.get(&ino) != Some(&node) {
                    self.durable.insert(ino, node);
                    self.version += 1;
                }
            }
        }
    }

    fn sync_all(&mut self) {
        self.durable = self.volatile.clone();
        self.truncated.clear();
        self.version += 1;
    }

    /// What survives a crash now: the durable state, walked from the root.
    pub fn durable_image(&self) -> Image {
        image(&self.durable, self.root)
    }

    /// What the calls produced.
    pub fn volatile_image(&self) -> Image {
        image(&self.volatile, self.root)
    }

    /// A seeded state between the durable and the volatile one: each folder entry the two disagree
    /// on is taken from either, each file's and folder's mode likewise, and each file whose contents they disagree on keeps its durable
    /// contents, takes its volatile ones, or is torn: a file cut shorter since its sync comes back
    /// as a prefix of its volatile contents no shorter than the synced bytes below the cut, any other grows past its synced size
    /// with a zero-filled or torn tail or is torn in place.
    ///
    /// Entries are drawn one by one, so an unsynced rename can come back under neither name. That
    /// is deliberate: POSIX promises nothing of an unsynced rename across a crash, and the durable
    /// state already drops one whose folders were synced apart; a journalled file system keeps
    /// one name, which is what the caveat on every row says.
    pub fn variant(&self, rng: &mut Rng) -> Image {
        let mut out = Image::new();
        let mut seen = BTreeSet::new();
        // A file's draw, so each of its hard links comes back the same: one inode, one state.
        let mut files: BTreeMap<Ino, (Vec<u8>, u32)> = BTreeMap::new();
        let mut stack = vec![(String::new(), self.root)];
        while let Some((path, ino)) = stack.pop() {
            let (durable, volatile) = (self.durable.get(&ino), self.volatile.get(&ino));
            match (durable, volatile) {
                (
                    Some(Node::Dir { entries: kept, mode: synced }),
                    Some(Node::Dir { entries: made, mode: changed }),
                ) => {
                    if !seen.insert(ino) {
                        continue;
                    }
                    let mode =
                        if synced == changed || rng.below(2) == 0 { synced } else { changed };
                    out.insert(path.clone(), Entry::Dir { mode: *mode });
                    let names: BTreeSet<&String> = kept.keys().chain(made.keys()).collect();
                    for name in names {
                        let (kept, made) = (kept.get(name), made.get(name));
                        let chosen = if kept == made || rng.below(2) == 0 { kept } else { made };
                        if let Some(child) = chosen {
                            stack.push((join(&path, name), *child));
                        }
                    }
                }
                (
                    Some(Node::File { data: kept, mode: synced }),
                    Some(Node::File { data: made, mode: changed }),
                ) => {
                    if let Some((data, mode)) = files.get(&ino) {
                        out.insert(path, Entry::File { data: data.clone(), mode: *mode });
                        continue;
                    }
                    let mode =
                        if synced == changed || rng.below(2) == 0 { synced } else { changed };
                    let data = if kept == made {
                        kept.clone()
                    } else {
                        match rng.below(3) {
                            0 => kept.clone(),
                            1 => made.clone(),
                            _ if self.truncated.contains_key(&ino) => {
                                // What lay below the cut was synced only up to the synced length.
                                let floor = self.truncated[&ino].min(kept.len()).min(made.len());
                                made[..floor + rng.below((made.len() - floor) as u64 + 1) as usize]
                                    .to_vec()
                            }
                            _ => grown(kept, made, rng),
                        }
                    };
                    files.insert(ino, (data.clone(), *mode));
                    out.insert(path, Entry::File { data, mode: *mode });
                }
                (Some(Node::Link { target }), _) => {
                    out.insert(path, Entry::Link { target: target.clone() });
                }
                _ => {}
            }
        }
        out
    }

    /// The namespace as the calls left it, every file at its durable contents: what a file system
    /// that commits metadata in order but allocates data late leaves. Every name, folder, mode and
    /// link target comes from the volatile state, each file's bytes from its last sync, cut where
    /// a truncate since that sync cut it, since the cut is metadata too.
    pub fn ordered_image(&self) -> Image {
        let mut out = Image::new();
        let mut seen = BTreeSet::new();
        let mut stack = vec![(String::new(), self.root)];
        while let Some((path, ino)) = stack.pop() {
            match self.volatile.get(&ino) {
                Some(Node::File { mode, .. }) => {
                    let mut data = match self.durable.get(&ino) {
                        Some(Node::File { data, .. }) => data.clone(),
                        _ => Vec::new(),
                    };
                    if let Some(cut) = self.truncated.get(&ino) {
                        data.truncate(*cut);
                    }
                    out.insert(path, Entry::File { data, mode: *mode });
                }
                Some(Node::Link { target }) => {
                    out.insert(path, Entry::Link { target: target.clone() });
                }
                Some(Node::Dir { entries, mode }) => {
                    if !seen.insert(ino) {
                        continue;
                    }
                    out.insert(path.clone(), Entry::Dir { mode: *mode });
                    for (name, child) in entries {
                        stack.push((join(&path, name), *child));
                    }
                }
                None => {}
            }
        }
        out
    }

    /// Every file the durable tree names whose contents the calls changed since its last sync,
    /// with each way it can come back torn: one inode, under every durable name it has, whatever
    /// the volatile namespace now calls it.
    /// `files` is [`Model::durable_files`] of this durable version.
    fn torn(&self, files: &Names) -> Vec<(Ino, Vec<Torn>)> {
        let mut out = Vec::new();
        for &ino in files.keys() {
            if let (Some(Node::File { data: kept, .. }), Some(Node::File { data: made, .. })) =
                (self.durable.get(&ino), self.volatile.get(&ino))
            {
                // A file cut and written back to its synced bytes still tears at the cut.
                if kept != made || self.truncated.contains_key(&ino) {
                    let forms = torn_forms(kept, made, self.truncated.get(&ino).copied());
                    if !forms.is_empty() {
                        out.push((ino, forms));
                    }
                }
            }
        }
        out
    }

    /// Each file of the durable tree, walked from the root as [`Model::durable_image`] walks it,
    /// with every path it is reached at.
    fn durable_files(&self) -> BTreeMap<Ino, Vec<String>> {
        let mut out: BTreeMap<Ino, Vec<String>> = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut stack = vec![(String::new(), self.root)];
        while let Some((path, ino)) = stack.pop() {
            match self.durable.get(&ino) {
                Some(Node::File { .. }) => out.entry(ino).or_default().push(path),
                Some(Node::Dir { entries, .. }) => {
                    if !seen.insert(ino) {
                        continue;
                    }
                    for (name, child) in entries {
                        stack.push((join(&path, name), *child));
                    }
                }
                _ => {}
            }
        }
        out
    }
}

/// A torn form of one file, with the contents it comes back with.
type Torn = (Form, Vec<u8>);

/// Each file's paths, by inode.
type Names = BTreeMap<Ino, Vec<String>>;

/// How one file comes back torn, never cut below its synced bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Form {
    /// Cut where a truncate since its sync cut it, nothing written after landing.
    Cut,
    /// At its full new length, everything past the synced bytes zeros: the size landed, the data
    /// blocks did not.
    ZeroTail,
    /// The synced bytes and the first half of what followed them.
    HalfTail,
    /// Overwritten in place at its synced length, or cut where a truncate cut it, the first half
    /// of the changed synced bytes new and the rest as synced.
    HalfOverwritten,
}

impl Form {
    fn label(self) -> &'static str {
        match self {
            Form::Cut => "cut, nothing after the cut landed",
            Form::ZeroTail => "zeros past the synced bytes",
            Form::HalfTail => "half of what followed the synced bytes",
            Form::HalfOverwritten => "half overwritten in place",
        }
    }
}

/// The torn forms of a file synced as `kept` and since written to `made`, `truncated` the shortest
/// length a truncate since the sync cut it to. No form is shorter than the floor, the synced
/// length or that cut, and below it every form holds the synced bytes but those a half overwrite
/// in place rewrote; a form equal to `kept`, the durable state itself, is left out.
fn torn_forms(kept: &[u8], made: &[u8], truncated: Option<usize>) -> Vec<Torn> {
    let floor = match truncated {
        Some(cut) => cut.min(kept.len()).min(made.len()),
        None => kept.len().min(made.len()),
    };
    let base = &kept[..floor];
    let mut forms = Vec::new();
    if truncated.is_some() {
        forms.push((Form::Cut, base.to_vec()));
    }
    if made.len() > floor {
        let mut zeros = base.to_vec();
        zeros.resize(made.len(), 0);
        forms.push((Form::ZeroTail, zeros));
        let half = (made.len() - floor) / 2;
        if half > 0 {
            let mut prefix = base.to_vec();
            prefix.extend_from_slice(&made[floor..floor + half]);
            forms.push((Form::HalfTail, prefix));
        }
    }
    // The first half of the synced bytes the writes changed, from the first that differs to the
    // last, over the synced length, or a truncate's cut on its cut base, whether or not the file
    // grew too; a change of one byte has no half and does not tear.
    let mut overwritten = if truncated.is_some() { base.to_vec() } else { kept.to_vec() };
    let differs = |at: &usize| kept[*at] != made[*at];
    if let (Some(first), Some(last)) = ((0..floor).find(differs), (0..floor).rev().find(differs)) {
        let end = first + (last + 1 - first) / 2;
        if end > first {
            overwritten[first..end].copy_from_slice(&made[first..end]);
            forms.push((Form::HalfOverwritten, overwritten));
        }
    }
    let mut out: Vec<Torn> = Vec::new();
    for (form, data) in forms {
        if data != kept && out.iter().all(|(_, other)| *other != data) {
            out.push((form, data));
        }
    }
    out
}

/// `kept` grown toward `made`'s size: a length past the synced one, its tail zeros or `made`'s
/// bytes. A file the volatile state did not grow is torn in place instead: a prefix of `made` over
/// the synced bytes.
fn grown(kept: &[u8], made: &[u8], rng: &mut Rng) -> Vec<u8> {
    // Not grown: overwritten in place, and torn there, the first bytes new and the rest synced.
    if made.len() <= kept.len() {
        let mut out = kept.to_vec();
        let landed = rng.below(made.len() as u64 + 1) as usize;
        out[..landed].copy_from_slice(&made[..landed]);
        return out;
    }
    let length = kept.len() + 1 + rng.below((made.len() - kept.len()) as u64) as usize;
    let mut out = kept.to_vec();
    if rng.below(2) == 0 {
        out.resize(length, 0);
    } else {
        out.extend_from_slice(&made[kept.len()..length]);
    }
    out
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() { name.to_string() } else { format!("{}/{}", path, name) }
}

/// The tree `nodes` hold, walked from `root`, each folder once: a folder an unsynced rename left
/// under two durable names is kept under the one walked first, which is a state a file-system
/// check could leave as well as the other.
fn image(nodes: &BTreeMap<Ino, Node>, root: Ino) -> Image {
    let mut out = Image::new();
    let mut seen = BTreeSet::new();
    let mut stack = vec![(String::new(), root)];
    while let Some((path, ino)) = stack.pop() {
        match nodes.get(&ino) {
            Some(Node::File { data, mode }) => {
                out.insert(path, Entry::File { data: data.clone(), mode: *mode });
            }
            Some(Node::Link { target }) => {
                out.insert(path, Entry::Link { target: target.clone() });
            }
            Some(Node::Dir { entries, mode }) => {
                if !seen.insert(ino) {
                    continue;
                }
                out.insert(path.clone(), Entry::Dir { mode: *mode });
                for (name, child) in entries {
                    stack.push((join(&path, name), *child));
                }
            }
            None => {}
        }
    }
    out
}

/// Where a path lands in the volatile model.
#[derive(Debug, PartialEq, Eq)]
enum Located {
    /// Outside the scratch area: not modelled.
    Outside,
    /// The root itself.
    Root,
    /// A name in a folder, and what it names there, if anything.
    At { parent: Ino, name: String, ino: Option<Ino> },
    /// A folder on the way is missing, or is no folder.
    Missing,
}

/// An open file description.
#[derive(Clone, Debug)]
struct Description {
    /// The file, or None for what lies outside the area (a pipe, a terminal, another file system).
    ino: Option<Ino>,
    offset: u64,
    append: bool,
}

/// The replay of traced calls over a model.
pub struct Replay {
    pub model: Model,
    root: Root,
    descriptions: Vec<Description>,
    /// Descriptor tables by id, each descriptor's description with the index of the call that
    /// installed it, and the table each thread group uses.
    tables: BTreeMap<u32, BTreeMap<i64, (usize, usize)>>,
    table_of: BTreeMap<u32, u32>,
    /// The umask the traced command started under, and each thread group's as it stands.
    umask: u32,
    umasks: BTreeMap<u32, u32>,
    /// The processes of this line with more than one thread.
    threaded: BTreeSet<u32>,
    /// Whether a file in the area was mapped shared: a later mprotect could make the mapping
    /// writable, and writes through it are no calls.
    mapped: bool,
}

/// Calls that make something durable.
pub(crate) const SYNCS: &[&str] = &["fsync", "fdatasync", "sync", "syncfs"];

/// Calls that change only what the model does not hold: times, owners, extended attributes, and a
/// range writeback that promises nothing durable.
const IGNORED: &[&str] = &[
    "utimensat",
    "utimes",
    "futimesat",
    "utime",
    "fchownat",
    "chown",
    "lchown",
    "fchown",
    "setxattr",
    "lsetxattr",
    "removexattr",
    "lremovexattr",
    "fsetxattr",
    "fremovexattr",
    "sync_file_range",
];

impl Replay {
    /// A replay over `model` of commands started under `umask`.
    pub fn new(model: Model, root: Root, umask: u32) -> Replay {
        Replay {
            model,
            root,
            descriptions: Vec::new(),
            tables: BTreeMap::new(),
            table_of: BTreeMap::new(),
            umask,
            umasks: BTreeMap::new(),
            threaded: BTreeSet::new(),
            mapped: false,
        }
    }

    /// Replays one traced line, run in the folder `start`. `before` sees the model before each
    /// call, by the call's index.
    pub fn line(
        &mut self,
        calls: &[Call],
        start: &str,
        before: impl FnMut(usize, &Model),
    ) -> Result<(), String> {
        self.grouped(calls, trace::thread_groups(calls), start, before)
    }

    /// [`Replay::line`] of a trace attached to the running process `pid`: every thread the trace
    /// shows that no traced clone made is one of that process's own, sharing its descriptors.
    pub fn attached(
        &mut self,
        calls: &[Call],
        pid: u32,
        start: &str,
        before: impl FnMut(usize, &Model),
    ) -> Result<(), String> {
        self.grouped(calls, trace::attached_groups(calls, pid), start, before)
    }

    fn grouped(
        &mut self,
        calls: &[Call],
        groups: BTreeMap<u32, u32>,
        start: &str,
        mut before: impl FnMut(usize, &Model),
    ) -> Result<(), String> {
        // Every line is a new set of processes.
        self.descriptions.clear();
        self.tables.clear();
        self.table_of.clear();
        self.umasks.clear();
        self.model.changed.clear();
        let mut threads: BTreeMap<u32, usize> = BTreeMap::new();
        for (tid, group) in &groups {
            if tid != group {
                *threads.entry(*group).or_default() += 1;
            }
        }
        self.threaded = threads.into_keys().collect();
        let mut parents: BTreeMap<u32, (u32, bool)> = BTreeMap::new();
        for call in calls
            .iter()
            .filter(|call| matches!(call.name.as_str(), "clone" | "clone3" | "fork" | "vfork"))
        {
            let Returned::Value(child) = &call.returned else { continue };
            let Ok(child) = child.parse::<u32>() else { continue };
            if child == 0 || call.arguments.iter().any(|argument| argument.contains("CLONE_THREAD"))
            {
                continue;
            }
            let parent = groups.get(&call.tid).copied().unwrap_or(call.tid);
            let shares = call.arguments.iter().any(|argument| argument.contains("CLONE_FILES"));
            parents.entry(groups.get(&child).copied().unwrap_or(child)).or_insert((parent, shares));
        }
        let mut directories = Directories::new(groups, start);
        for (index, call) in calls.iter().enumerate() {
            self.model.now = index;
            before(index, &self.model);
            let group = directories.group(call.tid);
            self.ensure(group, &parents, 0);
            // A close frees its number even when it fails (EINTR, EIO).
            if matches!(call.returned, Returned::Value(_))
                || (call.name == "close" && matches!(call.returned, Returned::Failed(_)))
            {
                self.apply(call, group, &directories, &parents).map_err(|why| {
                    format!("{}({}): {}", call.name, call.arguments.join(", "), why)
                })?;
            }
            directories.follow(call);
        }
        Ok(())
    }

    /// Gives `group` its descriptor table: its parent's own when the clone shared it, a copy of
    /// its parent's as it stands otherwise, an empty one for the traced command itself; and its
    /// parent's umask, or the one the command started under.
    fn ensure(&mut self, group: u32, parents: &BTreeMap<u32, (u32, bool)>, depth: usize) {
        if self.table_of.contains_key(&group) {
            return;
        }
        match parents.get(&group).copied() {
            Some((parent, shares)) if parent != group && depth < 64 => {
                self.ensure(parent, parents, depth + 1);
                let inherited = self.umasks[&parent];
                self.umasks.insert(group, inherited);
                let table = self.table_of[&parent];
                if shares {
                    self.table_of.insert(group, table);
                } else {
                    let copy = self.tables[&table].clone();
                    self.tables.insert(group, copy);
                    self.table_of.insert(group, group);
                }
            }
            _ => {
                self.tables.insert(group, BTreeMap::new());
                self.table_of.insert(group, group);
                self.umasks.insert(group, self.umask);
            }
        }
    }

    fn table(&mut self, group: u32) -> &mut BTreeMap<i64, (usize, usize)> {
        let id = self.table_of[&group];
        self.tables.get_mut(&id).expect("every table id names a table")
    }

    /// The description `fd` names in `group`'s table, judged by the `-y` path strace printed for
    /// it: None for what lies outside the area, an error for a descriptor into the area the replay
    /// never saw opened, since its writes would go nowhere.
    fn held(&mut self, group: u32, text: Option<&String>) -> Result<Option<usize>, String> {
        let Some(text) = text else { return Err("no descriptor".to_string()) };
        let (fd, target) = match trace::argument(text) {
            Argument::Descriptor { fd, target } => (fd, Some(target)),
            Argument::Other(number) => {
                (number.parse().map_err(|_| format!("no descriptor in {}", text))?, None)
            }
            _ => return Err(format!("no descriptor in {}", text)),
        };
        let into_area = target.as_deref().map(|target| self.root.holds(target));
        match self.table(group).get(&fd).map(|(description, _)| *description) {
            // strace names what the number is now: one it shows outside the area was reused for
            // something the table never saw opened (a pipe, a socket, a descriptor an exec
            // closed), so the table's entry is stale.
            Some(_) if into_area == Some(false) => {
                self.table(group).remove(&fd);
                Ok(None)
            }
            // One strace shows naming another file than the table's was reused through a route the
            // replay did not see; which file a write through it reaches is not known.
            Some(description) if self.descriptions[description].ino.is_some() => {
                // An unlinked file is no longer at its path: what is there now, a file renamed
                // over it, is another, and the table's is the one held.
                let named = match target.as_deref() {
                    Some(target) if into_area == Some(true) && !text.contains(" (deleted)>") => {
                        match self.locate(target, true)? {
                            Located::At { ino: Some(ino), .. } => Some(ino),
                            Located::Root => Some(self.model.root),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                match named {
                    Some(ino) if Some(ino) != self.descriptions[description].ino => Err(format!(
                        "descriptor {} names {}, which is not the file the replay saw opened under it",
                        fd,
                        self.root.tokenized(target.as_deref().unwrap_or_default())
                    )),
                    _ => Ok(Some(description)),
                }
            }
            Some(_) if into_area == Some(true) => Err(format!(
                "descriptor {} names {}, which is not the file the replay saw opened under it",
                fd,
                self.root.tokenized(target.as_deref().unwrap_or_default())
            )),
            _ if into_area == Some(true) => {
                Err(format!("descriptor {} into the area was never seen opened", fd))
            }
            // A descriptor strace could not name and the replay never saw opened may be a file in
            // the area.
            None if target.is_none() && fd >= 0 => Err(format!(
                "descriptor {} strace could not name, which the replay never saw opened",
                fd
            )),
            _ => Ok(None),
        }
    }

    /// Where `absolute` lands in the volatile model, links on the way followed (the last one too
    /// when `follow`), up to the kernel's 40.
    fn locate(&self, absolute: &str, follow: bool) -> Result<Located, String> {
        let mut pending = absolute.to_string();
        let mut hops = 0;
        'path: loop {
            let tokenized = self.root.tokenized(&pending);
            let Some(rest) = tokenized.strip_prefix("<root>") else { return Ok(Located::Outside) };
            let parts: Vec<&str> = rest.split('/').filter(|part| !part.is_empty()).collect();
            if parts.is_empty() {
                return Ok(Located::Root);
            }
            let mut at = self.model.root;
            for (index, part) in parts.iter().enumerate() {
                let last = index + 1 == parts.len();
                let Some(entries) = self.model.entries(at) else { return Ok(Located::Missing) };
                let Some(&child) = entries.get(*part) else {
                    return Ok(if last {
                        Located::At { parent: at, name: part.to_string(), ino: None }
                    } else {
                        Located::Missing
                    });
                };
                match self.model.volatile.get(&child) {
                    Some(Node::Link { target }) if !last || follow => {
                        hops += 1;
                        if hops > 40 {
                            return Err(format!("too many links resolving {}", absolute));
                        }
                        let folder = format!("{}/{}", self.root.given, parts[..index].join("/"));
                        let mut next = trace::resolve(target, &folder);
                        for part in &parts[index + 1..] {
                            next = format!("{}/{}", next, part);
                        }
                        pending = next;
                        continue 'path;
                    }
                    _ if last => {
                        return Ok(Located::At {
                            parent: at,
                            name: part.to_string(),
                            ino: Some(child),
                        });
                    }
                    Some(Node::Dir { .. }) => at = child,
                    _ => return Ok(Located::Missing),
                }
            }
            unreachable!("the last part returns");
        }
    }

    /// The node `absolute` names, which the call's success says exists.
    fn existing(&self, absolute: &str, follow: bool) -> Result<Option<Ino>, String> {
        match self.locate(absolute, follow)? {
            Located::Outside => Ok(None),
            Located::Root => Ok(Some(self.model.root)),
            Located::At { ino: Some(ino), .. } => Ok(Some(ino)),
            _ => Err(format!("the replay holds nothing at {}", self.root.tokenized(absolute))),
        }
    }

    /// The free name `absolute` names, which the call's success says it could make.
    fn free(&self, absolute: &str) -> Result<Option<(Ino, String)>, String> {
        match self.locate(absolute, false)? {
            Located::Outside => Ok(None),
            Located::At { parent, name, ino: None } => Ok(Some((parent, name))),
            Located::At { .. } | Located::Root => {
                Err(format!("the replay already holds {}", self.root.tokenized(absolute)))
            }
            Located::Missing => {
                Err(format!("the replay holds no folder for {}", self.root.tokenized(absolute)))
            }
        }
    }

    fn file(&mut self, ino: Ino) -> Result<&mut Vec<u8>, String> {
        self.model.touch(ino);
        match self.model.volatile.get_mut(&ino) {
            Some(Node::File { data, .. }) => Ok(data),
            _ => Err("a write to what the replay holds as no file".to_string()),
        }
    }

    fn apply(
        &mut self,
        call: &Call,
        group: u32,
        directories: &Directories,
        parents: &BTreeMap<u32, (u32, bool)>,
    ) -> Result<(), String> {
        let text = |index: usize| call.arguments.get(index);
        let raw = |index: usize| call.arguments.get(index).map(String::as_str).unwrap_or_default();
        // A path argument made absolute against its directory descriptor or the working directory.
        let path = |directory: Option<usize>, index: usize| -> Result<String, String> {
            let Some(Argument::Text(traced)) = text(index).map(|text| trace::argument(text)) else {
                return Err(format!("argument {} is no path", index));
            };
            let base = match directory.and_then(text).map(|text| trace::argument(text)) {
                Some(Argument::Descriptor { target, .. }) => target,
                Some(Argument::Cwd(Some(cwd))) => cwd,
                None | Some(Argument::Cwd(None)) => directories.of(call.tid),
                // A folder descriptor strace could not name: where a relative path lands is not known.
                Some(_) if !traced.starts_with('/') => {
                    return Err(format!(
                        "{} of {:?} is relative to a folder strace could not name",
                        call.name, traced
                    ));
                }
                Some(_) => String::new(),
            };
            Ok(trace::resolve(&traced, &base))
        };
        let returned = match &call.returned {
            Returned::Value(value) => value.clone(),
            Returned::Failed(_) if call.name == "close" => String::new(),
            _ => return Ok(()),
        };
        let number = || -> Result<u64, String> {
            let digits: String = returned.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().map_err(|_| format!("no count in its return {}", returned))
        };
        match call.name.as_str() {
            "open" | "openat" | "creat" | "openat2" => {
                let (flags, mode) = match call.name.as_str() {
                    "open" => (raw(1).to_string(), mode_of(raw(2))),
                    "creat" => ("O_CREAT|O_WRONLY|O_TRUNC".to_string(), mode_of(raw(1))),
                    "openat" => (raw(2).to_string(), mode_of(raw(3))),
                    _ => (
                        raw(2).to_string(),
                        raw(2).split_once("mode=").map_or_else(
                            || Err(format!("no mode in {}", raw(2))),
                            |(_, rest)| mode_of(rest),
                        ),
                    ),
                };
                let Argument::Descriptor { fd, target } = trace::argument(&returned) else {
                    return Err(format!(
                        "an open returned {}, a descriptor strace could not name",
                        returned
                    ));
                };
                let ino = if self.root.holds(&target) {
                    if flags.contains("O_TMPFILE") {
                        return Err("an unnamed temp file is not modelled".to_string());
                    }
                    // Each write through it is durable once it returns, which the model does not hold.
                    if ["O_SYNC", "O_DSYNC", "O_RSYNC"].iter().any(|flag| flags.contains(flag)) {
                        return Err(format!(
                            "a synchronous open of {}, whose writes the model does not make durable",
                            self.root.tokenized(&target)
                        ));
                    }
                    match self.locate(&target, false)? {
                        Located::Root => Some(self.model.root),
                        Located::At { ino: Some(ino), .. } => {
                            if flags.contains("O_TRUNC") {
                                self.model.touch(ino);
                                if let Node::File { data, .. } =
                                    self.model.volatile.get_mut(&ino).expect("located")
                                {
                                    if !data.is_empty() {
                                        self.model.truncated.insert(ino, 0);
                                    }
                                    data.clear();
                                }
                            }
                            Some(ino)
                        }
                        Located::At { parent, name, ino: None } if flags.contains("O_CREAT") => {
                            Some(self.model.create(
                                parent,
                                &name,
                                Node::File { data: Vec::new(), mode: mode? & !self.umasks[&group] },
                            )?)
                        }
                        _ => {
                            return Err(format!(
                                "the replay holds nothing at {}",
                                self.root.tokenized(&target)
                            ));
                        }
                    }
                } else {
                    None
                };
                self.descriptions.push(Description {
                    ino,
                    offset: 0,
                    append: flags.contains("O_APPEND"),
                });
                let description = self.descriptions.len() - 1;
                let now = self.model.now;
                self.table(group).insert(fd, (description, now));
            }
            "dup" | "dup2" | "dup3" | "fcntl" => {
                if call.name == "fcntl" && raw(1) == "F_SETFL" {
                    // The status flags belong to the open file description, shared by every dup.
                    if let Some((description, _)) =
                        fd_of(raw(0)).and_then(|fd| self.table(group).get(&fd).copied())
                    {
                        self.descriptions[description].append = raw(2).contains("O_APPEND");
                    }
                    return Ok(());
                }
                if call.name == "fcntl" && !raw(1).starts_with("F_DUPFD") {
                    return Ok(());
                }
                let old = fd_of(raw(0));
                let new = number()? as i64;
                let found = old.and_then(|old| self.table(group).get(&old).copied());
                let now = self.model.now;
                match found {
                    Some((description, _)) => self.table(group).insert(new, (description, now)),
                    None => self.table(group).remove(&new),
                };
            }
            // A close frees its number before it returns, so a descriptor another thread was
            // handed under that number while the close ran is not the one it closed.
            "close" => {
                if let Some(fd) = fd_of(raw(0)) {
                    if self
                        .table(group)
                        .get(&fd)
                        .is_some_and(|(_, installed)| *installed < call.entered)
                    {
                        self.table(group).remove(&fd);
                    }
                }
            }
            "close_range" => {
                // CLOSE_RANGE_UNSHARE gives the caller its own copy of the table first, so what it
                // closes the processes it shared with keep.
                if raw(2).contains("CLOSE_RANGE_UNSHARE") {
                    // The kernel unshares the calling thread alone, and the replay keeps one
                    // table per process.
                    if self.threaded.contains(&group) {
                        return Err(
                            "an unsharing close_range in a process of many threads is not modelled"
                                .to_string(),
                        );
                    }
                    let copy = self.table(group).clone();
                    // A fresh id: the caller's own may be the one the others still share.
                    let id =
                        self.tables.keys().next_back().map_or(0, |last| last + 1).max(u32::MAX / 2);
                    self.tables.insert(id, copy);
                    self.table_of.insert(group, id);
                }
                if !raw(2).contains("CLOSE_RANGE_CLOEXEC") {
                    let first = fd_of(raw(0)).unwrap_or(0);
                    let last = if raw(1).starts_with('~') {
                        i64::MAX
                    } else {
                        fd_of(raw(1)).unwrap_or(i64::MAX)
                    };
                    let entered = call.entered;
                    self.table(group).retain(|fd, (_, installed)| {
                        *fd < first || *fd > last || *installed >= entered
                    });
                }
            }
            // A preadv2 at offset -1 reads at the file offset and moves it, as a readv does.
            "preadv2" if raw(3) == "-1" => {
                if let Some(description) = self.held(group, text(0))? {
                    let count = number()?;
                    self.descriptions[description].offset += count;
                }
            }
            // Writing into the area is not replayed; reading from it with no offset given moves
            // the source's file offset.
            "sendfile" | "copy_file_range" => {
                let (source, given, target) =
                    if call.name == "sendfile" { (1, raw(2), 0) } else { (0, raw(1), 2) };
                if self.held(group, text(target))?.is_some() {
                    return Err("a change the power-loss model does not replay".to_string());
                }
                if given == "NULL" {
                    if let Some(description) = self.held(group, text(source))? {
                        let count = number()?;
                        self.descriptions[description].offset += count;
                    }
                }
            }
            // Into the area is not replayed; out of a file in it with no offset given moves the
            // source's file offset.
            "splice" => {
                if self.held(group, text(2))?.is_some() {
                    return Err("a change the power-loss model does not replay".to_string());
                }
                if raw(1) == "NULL" {
                    if let Some(description) = self.held(group, text(0))? {
                        let count = number()?;
                        self.descriptions[description].offset += count;
                    }
                }
            }
            // A shared mapping read-only is no change, but one made writable after writes unseen.
            "mmap" | "mmap2" => {
                // A shared writable mapping refuses, as the trace's own reading says.
                trace::touch(call).map_err(|unsound| unsound.to_string())?;
                if raw(3).contains("MAP_SHARED") && self.held(group, text(4))?.is_some() {
                    self.mapped = true;
                }
            }
            "mprotect" if self.mapped && raw(2).contains("PROT_WRITE") => {
                return Err("a mapping made writable after a file in the area was mapped shared"
                    .to_string());
            }
            "read" | "readv" | "lseek" => {
                if let Some(description) = self.held(group, text(0))? {
                    let count = number()?;
                    let held = &mut self.descriptions[description];
                    held.offset = if call.name == "lseek" { count } else { held.offset + count };
                }
            }
            "write" | "writev" | "pwrite64" | "pwritev" | "pwritev2" => {
                let Some(description) = self.held(group, text(0))? else { return Ok(()) };
                let count = number()? as usize;
                if let Some(why) = &call.unreadable {
                    return Err(why.clone());
                }
                if call.data.len() < count {
                    return Err(format!(
                        "the trace dumped {} of its {} bytes: trace with -e write=all",
                        call.data.len(),
                        count
                    ));
                }
                // pwritev2 at offset -1 writes at the description's offset, like writev; with
                // RWF_APPEND it appends whatever the description's own flag says.
                let positioned =
                    call.name.starts_with('p') && !(call.name == "pwritev2" && raw(3) == "-1");
                let appending = call.name == "pwritev2" && raw(4).contains("RWF_APPEND");
                let held = self.descriptions[description].clone();
                let ino = held.ino.expect("held returns only descriptions into the area");
                let data = self.file(ino)?;
                // Linux appends a positioned write on an O_APPEND description too (pwrite(2), BUGS).
                let at = if appending || held.append {
                    data.len()
                } else if positioned {
                    fd_of(raw(3)).ok_or_else(|| "no offset".to_string())? as usize
                } else {
                    held.offset as usize
                };
                if data.len() < at + count {
                    data.resize(at + count, 0);
                }
                data[at..at + count].copy_from_slice(&call.data[..count]);
                if !positioned {
                    self.descriptions[description].offset = (at + count) as u64;
                }
            }
            "ftruncate" | "truncate" => {
                let ino = if call.name == "ftruncate" {
                    self.held(group, text(0))?
                        .and_then(|description| self.descriptions[description].ino)
                } else {
                    self.existing(&path(None, 0)?, true)?
                };
                if let Some(ino) = ino {
                    let length = fd_of(raw(1)).ok_or_else(|| "no length".to_string())? as usize;
                    let data = self.file(ino)?;
                    let cut = length < data.len();
                    data.resize(length, 0);
                    if cut {
                        let shortest =
                            self.model.truncated.get(&ino).map_or(length, |&was| was.min(length));
                        self.model.truncated.insert(ino, shortest);
                    }
                }
            }
            "fsync" | "fdatasync" => {
                if let Some(description) = self.held(group, text(0))? {
                    let ino = self.descriptions[description]
                        .ino
                        .expect("held returns only descriptions into the area");
                    self.model.overlapped(Some(ino), call.entered)?;
                    self.model.sync(ino, call.name == "fdatasync");
                }
            }
            // syncfs promises only the file system its descriptor lies on, and whether one outside
            // the area shares the area's is not in the trace.
            "sync" | "syncfs" => {
                if call.name == "syncfs" && self.held(group, text(0))?.is_none() {
                    return Err("a syncfs through a descriptor outside the area, which may or may not cover it".to_string());
                }
                self.model.overlapped(None, call.entered)?;
                self.model.sync_all();
            }
            "mkdir" | "mkdirat" => {
                let (target, mode) = if call.name == "mkdir" {
                    (path(None, 0)?, mode_of(raw(1))?)
                } else {
                    (path(Some(0), 1)?, mode_of(raw(2))?)
                };
                if let Some((parent, name)) = self.free(&target)? {
                    // A folder made in a setgid folder is setgid too, as Linux makes it.
                    let inherited = match self.model.volatile.get(&parent) {
                        Some(Node::Dir { mode, .. }) => mode & 0o2000,
                        _ => 0,
                    };
                    self.model.create(
                        parent,
                        &name,
                        Node::Dir {
                            entries: BTreeMap::new(),
                            mode: (mode & 0o1777 & !self.umasks[&group]) | inherited,
                        },
                    )?;
                }
            }
            "rename" | "renameat" | "renameat2" => {
                let (from, to, flags) = match call.name.as_str() {
                    "rename" => (path(None, 0)?, path(None, 1)?, ""),
                    "renameat" => (path(Some(0), 1)?, path(Some(2), 3)?, ""),
                    _ => (path(Some(0), 1)?, path(Some(2), 3)?, raw(4)),
                };
                self.rename(&from, &to, flags)?;
            }
            "unlink" | "unlinkat" | "rmdir" => {
                let target =
                    if call.name == "unlinkat" { path(Some(0), 1)? } else { path(None, 0)? };
                match self.locate(&target, false)? {
                    Located::Outside => {}
                    Located::At { parent, name, ino: Some(_) } => {
                        self.model.entries_mut(parent)?.remove(&name);
                    }
                    _ => {
                        return Err(format!(
                            "the replay holds nothing at {}",
                            self.root.tokenized(&target)
                        ));
                    }
                }
            }
            "link" | "linkat" => {
                let (from, to, follow) = if call.name == "link" {
                    (path(None, 0)?, path(None, 1)?, false)
                } else {
                    (path(Some(0), 1)?, path(Some(2), 3)?, raw(4).contains("AT_SYMLINK_FOLLOW"))
                };
                let (source, place) = (self.existing(&from, follow)?, self.free(&to)?);
                match (source, place) {
                    (None, None) => {}
                    (Some(ino), Some((parent, name))) => {
                        self.model.entries_mut(parent)?.insert(name, ino);
                    }
                    _ => return Err("a hard link across the edge of the area".to_string()),
                }
            }
            "symlink" | "symlinkat" => {
                let Some(Argument::Text(target)) = text(0).map(|text| trace::argument(text)) else {
                    return Err("no link target".to_string());
                };
                let at = if call.name == "symlink" { path(None, 1)? } else { path(Some(1), 2)? };
                if let Some((parent, name)) = self.free(&at)? {
                    self.model.create(parent, &name, Node::Link { target })?;
                }
            }
            "chmod" | "fchmodat" | "fchmodat2" | "fchmod" => {
                let (ino, mode) = match call.name.as_str() {
                    "fchmod" => (
                        self.held(group, text(0))?
                            .and_then(|description| self.descriptions[description].ino),
                        mode_of(raw(1))?,
                    ),
                    "chmod" => (self.existing(&path(None, 0)?, true)?, mode_of(raw(1))?),
                    _ => (
                        self.existing(&path(Some(0), 1)?, !raw(3).contains("AT_SYMLINK_NOFOLLOW"))?,
                        mode_of(raw(2))?,
                    ),
                };
                if let Some(ino) = ino {
                    self.model.touch(ino);
                }
                if let Some(Node::File { mode: held, .. } | Node::Dir { mode: held, .. }) =
                    ino.and_then(|ino| self.model.volatile.get_mut(&ino))
                {
                    *held = mode;
                }
            }
            "clone" | "clone3" | "fork" | "vfork" => {
                // The child's table is its parent's as of now, unless the child already ran.
                if let Ok(child) = returned.parse::<u32>() {
                    if child != 0
                        && !call.arguments.iter().any(|argument| argument.contains("CLONE_THREAD"))
                    {
                        let child = directories.group(child);
                        self.ensure(child, parents, 0);
                    }
                }
            }
            "umask" => {
                let mask = u32::from_str_radix(raw(0).trim_start_matches("0o"), 8)
                    .map_err(|_| format!("no mask in {}", raw(0)))?;
                self.umasks.insert(group, mask & 0o777);
            }
            name if IGNORED.contains(&name) => {}
            _ => match trace::touch(call) {
                Ok(touched) if touched.class == Class::Inert => {}
                Ok(touched) => {
                    let inside = touched
                        .operands
                        .iter()
                        .any(|operand| self.root.holds(&directories.resolved(operand, call.tid)));
                    if inside || touched.operands.is_empty() {
                        return Err("a change the power-loss model does not replay".to_string());
                    }
                }
                Err(unsound) => return Err(unsound.to_string()),
            },
        }
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str, flags: &str) -> Result<(), String> {
        let (source, target) = (self.locate(from, false)?, self.locate(to, false)?);
        match (&source, &target) {
            (Located::Outside, Located::Outside) => return Ok(()),
            (Located::Outside, _) | (_, Located::Outside) => {
                return Err("a rename across the edge of the area".to_string());
            }
            _ => {}
        }
        if flags.contains("RENAME_WHITEOUT") {
            return Err("a whiteout rename is not modelled".to_string());
        }
        let Located::At { parent: from_parent, name: from_name, ino: Some(moved) } = source else {
            return Err(format!("the replay holds nothing at {}", self.root.tokenized(from)));
        };
        let Located::At { parent: to_parent, name: to_name, ino: replaced } = target else {
            return Err(format!("the replay holds no folder for {}", self.root.tokenized(to)));
        };
        if flags.contains("RENAME_EXCHANGE") {
            let replaced = replaced.ok_or_else(|| "an exchange with nothing".to_string())?;
            self.model.entries_mut(from_parent)?.insert(from_name, replaced);
            self.model.entries_mut(to_parent)?.insert(to_name, moved);
            return Ok(());
        }
        // A rename onto another link to the same file does nothing.
        if replaced == Some(moved) {
            return Ok(());
        }
        self.model.entries_mut(from_parent)?.remove(&from_name);
        self.model.entries_mut(to_parent)?.insert(to_name, moved);
        Ok(())
    }
}

/// A mode as strace prints it, octal; one it printed none of is not guessed.
fn mode_of(text: &str) -> Result<u32, String> {
    let digits: String = text.trim().chars().take_while(|c| c.is_digit(8)).collect();
    u32::from_str_radix(&digits, 8)
        .map(|mode| mode & 0o7777)
        .map_err(|_| format!("no octal mode in {:?}", text))
}

/// A descriptor or a number, as the argument's leading digits.
fn fd_of(text: &str) -> Option<i64> {
    let digits: String = text.trim().chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Reads the tree under `root` as it stands, links as links. A name or link target that is not
/// UTF-8 is an error, never read lossily into another name.
pub fn scan(root: &Path) -> std::io::Result<Image> {
    scan_except(root, &[])
}

/// [`scan`] without the root-relative paths in `unscanned`, nor anything under them.
pub(crate) fn scan_except(root: &Path, unscanned: &[String]) -> std::io::Result<Image> {
    let mut out = Image::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((at, path)) = stack.pop() {
        if unscanned.contains(&path) {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&at)?;
        let kind = metadata.file_type();
        if kind.is_symlink() {
            let target = std::fs::read_link(&at)?;
            let target = target.to_str().ok_or_else(|| {
                std::io::Error::other(format!(
                    "{} links to a path that is not UTF-8, which the model does not hold",
                    at.display()
                ))
            })?;
            out.insert(path, Entry::Link { target: target.to_string() });
        } else if kind.is_dir() {
            for entry in std::fs::read_dir(&at)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_str().ok_or_else(|| {
                    std::io::Error::other(format!(
                        "{} is not UTF-8, which the model does not hold",
                        entry.path().display()
                    ))
                })?;
                stack.push((entry.path(), join(&path, name)));
            }
            out.insert(path, Entry::Dir { mode: mode(&metadata, 0o755) });
        } else if kind.is_file() {
            out.insert(
                path,
                Entry::File { data: std::fs::read(&at)?, mode: mode(&metadata, 0o644) },
            );
        } else {
            return Err(std::io::Error::other(format!(
                "{} is neither file, folder nor link",
                at.display()
            )));
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn mode(metadata: &std::fs::Metadata, _: u32) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode(_: &std::fs::Metadata, default: u32) -> u32 {
    default
}

/// The first path where the replay's tree and the run's differ, said plainly: by kind, by a file's
/// bytes, by permission bits, or by a link's target.
pub fn difference(replayed: &Image, ran: &Image) -> Option<String> {
    let permissions = |mode: &u32| mode & 0o7777;
    let paths: BTreeSet<&String> = replayed.keys().chain(ran.keys()).collect();
    for path in paths {
        let shown = if path.is_empty() { "the root" } else { path.as_str() };
        let differs = match (replayed.get(path), ran.get(path)) {
            (Some(_), None) => Some("the replay holds it and the run had none".to_string()),
            (None, Some(_)) => Some("the run had it and the replay holds none".to_string()),
            (Some(Entry::Dir { mode: m }), Some(Entry::Dir { mode: n })) => {
                (permissions(m) != permissions(n)).then(|| {
                    format!(
                        "the replay makes it mode {:o} and the run had {:o}",
                        permissions(m),
                        permissions(n)
                    )
                })
            }
            (Some(Entry::File { data: a, mode: m }), Some(Entry::File { data: b, mode: n })) => {
                if a != b {
                    Some(format!(
                        "the replay holds {} bytes and the run had {} different ones",
                        a.len(),
                        b.len()
                    ))
                } else if permissions(m) != permissions(n) {
                    Some(format!(
                        "the replay makes it mode {:o} and the run had {:o}",
                        permissions(m),
                        permissions(n)
                    ))
                } else {
                    None
                }
            }
            (Some(Entry::Link { target: a }), Some(Entry::Link { target: b })) => {
                (a != b).then(|| format!("the replay links it to {} and the run to {}", a, b))
            }
            _ => Some("the replay and the run hold different kinds there".to_string()),
        };
        if let Some(why) = differs {
            return Some(format!("{}: {}", shown, why));
        }
    }
    None
}

/// Writes `image` into `root`, emptied first. Folder modes are set last, deepest first, so a
/// read-only folder does not stop its own contents being written.
pub fn materialize(image: &Image, root: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_tree(&entry.path())?;
        } else {
            #[allow(clippy::disallowed_methods)]
            // a scratch copy the harness made itself; no retry is wanted
            std::fs::remove_file(entry.path())?;
        }
    }
    for (path, entry) in image.iter().filter(|(path, _)| !path.is_empty()) {
        let at = root.join(path);
        match entry {
            Entry::Dir { .. } => std::fs::create_dir(&at)?,
            Entry::File { data, mode } => {
                std::fs::write(&at, data)?;
                set_mode(&at, *mode)?;
            }
            #[cfg(unix)]
            Entry::Link { target } => std::os::unix::fs::symlink(target, &at)?,
            #[cfg(not(unix))]
            Entry::Link { .. } => {
                return Err(std::io::Error::other(format!(
                    "a link at {} is not written on this platform",
                    path
                )));
            }
        }
    }
    for (path, entry) in image.iter().rev() {
        if let Entry::Dir { mode } = entry {
            set_mode(&root.join(path), *mode)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> std::io::Result<()> {
    Ok(())
}

/// Removes a tree the harness wrote itself, its folders made writable first, since a crash state
/// can hold a read-only folder whose entries could not be removed otherwise. Links are removed,
/// never followed.
pub(crate) fn remove_tree(path: &Path) -> std::io::Result<()> {
    fn open_up(path: &Path) -> std::io::Result<()> {
        if !std::fs::symlink_metadata(path)?.is_dir() {
            return Ok(());
        }
        set_mode(path, 0o700)?;
        for entry in std::fs::read_dir(path)? {
            open_up(&entry?.path())?;
        }
        Ok(())
    }
    open_up(path)?;
    #[allow(
        clippy::disallowed_methods,
        reason = "a scratch copy the harness made itself, under its own output directory"
    )]
    std::fs::remove_dir_all(path)
}

/// When a crash lands.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "at", rename_all = "kebab-case")]
pub enum Moment {
    /// At a kill point, before its call.
    During { point: Point },
    /// Before a sync no kill point stands at, a child's or another thread's: the durable state
    /// changes only at a sync, so these with the kill points reach every one the line passes.
    Synced { line: usize, command: String, call: usize, name: String },
    /// After a line's last call, before it exited: every sync it made has landed, and the line is
    /// still cut short.
    Ending { line: usize, command: String },
    /// After a line of the faulted command exited.
    After { line: usize, command: String },
    /// On the host's server while the faulted command ran: in the run cut once the server
    /// answered `request`, counted from 0 among the faulted command's, or in the run that went to
    /// its end when none; `when` says where in that run.
    Served { request: Option<usize>, route: String, when: String },
}

impl Moment {
    /// The step trail a crash here is graded with: how many lines finished before it, and whether
    /// the next one was cut short. Two moments with one trail grade one state alike.
    fn trail(&self) -> (usize, bool) {
        match self {
            Moment::During { point } => (point.line, true),
            Moment::Synced { line, .. } | Moment::Ending { line, .. } => (*line, true),
            Moment::After { line, .. } => (line + 1, false),
            // Every state of one served run is graded with that run's steps.
            Moment::Served { request, .. } => (request.unwrap_or(usize::MAX), false),
        }
    }

    /// The faulted command's line the crash is in or after, for a client's.
    pub fn line(&self) -> Option<usize> {
        match self {
            Moment::During { point } => Some(point.line),
            Moment::Synced { line, .. }
            | Moment::Ending { line, .. }
            | Moment::After { line, .. } => Some(*line),
            Moment::Served { .. } => None,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Moment::During { point } => format!(
                "line {} {} {}#{} {}",
                point.line + 1,
                point.command,
                point.name,
                point.when,
                point.base
            ),
            Moment::Synced { line, command, call, name } => {
                format!("line {} {} before {} at traced call {}", line + 1, command, name, call + 1)
            }
            Moment::Ending { line, command } => {
                format!("line {} {} after its last call, before it exited", line + 1, command)
            }
            Moment::After { line, command } => format!("after line {} {}", line + 1, command),
            Moment::Served { request: Some(request), route, when } => {
                format!("server, run cut at request {} {}: {}", request + 1, route, when)
            }
            Moment::Served { request: None, when, .. } => {
                format!("server, run to its end: {}", when)
            }
        }
    }
}

/// One state a crash can leave.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Crash {
    /// The moment it is reported at: the first that leaves it as its kind, or for a torn state
    /// the last of its span, which tears the most of what the calls wrote.
    pub moment: Moment,
    /// Whether the lines that acknowledge the faulted record had exited: the record is owed.
    pub acknowledged: bool,
    /// How many crash moments leave this same state.
    pub shared: usize,
    /// Which state it is: the durable one, or one between it and the volatile one.
    pub state: State,
    #[serde(skip)]
    pub image: std::sync::Arc<Image>,
}

/// Which state a crash leaves, most realistic first: one state reached as two keeps the first.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum State {
    /// What was synced, walked from the root.
    Durable,
    /// The namespace as the calls left it, each file's contents as synced: [`Model::ordered_image`].
    Ordered,
    /// The durable state but one file, torn under its durable name: [`Model::torn`].
    Torn { path: String, form: Form },
    /// A seeded draw between the two, numbered from 1.
    Seeded { number: usize },
}

impl State {
    fn rank(&self) -> u8 {
        match self {
            State::Durable => 0,
            State::Ordered => 1,
            State::Torn { .. } => 2,
            State::Seeded { .. } => 3,
        }
    }

    /// What a row says of the state beside its moment.
    pub fn label(&self) -> String {
        match self {
            State::Durable => String::new(),
            State::Ordered => " metadata committed, data not (delayed allocation)".to_string(),
            State::Torn { path, form } => format!(" {} torn: {}", path, form.label()),
            State::Seeded { number } => format!(" variant {}", number),
        }
    }
}

/// How many states between the durable and the volatile one each kind asked for, before states
/// already found were set aside, and how many distinct ones were left to grade.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Requested {
    pub ordered: (usize, usize),
    pub torn: (usize, usize),
    pub seeded: (usize, usize),
}

impl Requested {
    pub(crate) fn add(&mut self, other: Requested) {
        for (mine, theirs) in [
            (&mut self.ordered, other.ordered),
            (&mut self.torn, other.torn),
            (&mut self.seeded, other.seeded),
        ] {
            (mine.0, mine.1) = (mine.0 + theirs.0, mine.1 + theirs.1);
        }
    }

    pub fn label(&self) -> String {
        let one = |name: &str, (requested, graded): (usize, usize)| {
            format!("{}: requested {}, graded {} distinct", name, requested, graded)
        };
        [
            one("metadata committed, data not", self.ordered),
            one("one file torn", self.torn),
            one("seeded variants", self.seeded),
        ]
        .join("; ")
    }
}

/// One traced line as the crash enumeration reads it.
pub struct Line<'a> {
    pub calls: &'a [Call],
    pub command: String,
    /// The kill points in it, by their call index.
    pub points: Vec<&'a Point>,
    /// The area whole as the run left it when the line began: the replay must hold the same tree
    /// there, paths, kinds, bytes and modes, so a divergence a later line undoes still refuses.
    pub before: &'a Image,
}

/// What [`crashes`] found: every distinct state, how many of each kind between were asked for,
/// and the volatile tree the replay ended with, for the check against the run.
pub struct Found {
    pub crashes: Vec<Crash>,
    pub requested: Requested,
    pub replayed: Image,
}

/// Every distinct state a crash can leave in `lines`, replayed over `fixture` from the folder
/// `start` under `root`: the durable state at each moment, the states between it and the volatile
/// one that [`Collector`] adds, and `variants` seeded states drawn at seeded moments. A state is
/// acknowledged once the first `acknowledging` lines have exited.
#[allow(clippy::too_many_arguments)]
pub fn crashes(
    fixture: &Image,
    root: &Root,
    start: &str,
    umask: u32,
    lines: &[Line],
    acknowledging: usize,
    variants: usize,
    seed: u64,
) -> Result<Found, String> {
    let mut replay = Replay::new(Model::of(fixture)?, root.clone(), umask);
    let synced = |line: &Line| -> BTreeSet<usize> {
        let at_points: BTreeSet<usize> = line.points.iter().map(|point| point.call).collect();
        line.calls
            .iter()
            .enumerate()
            .filter(|(index, call)| {
                SYNCS.contains(&call.name.as_str())
                    && matches!(call.returned, Returned::Value(_))
                    && !at_points.contains(index)
            })
            .map(|(index, _)| index)
            .collect()
    };
    let moments: usize = lines.iter().map(|line| line.points.len() + synced(line).len() + 2).sum();
    let mut collector = Collector::new(moments, variants, seed);
    if lines.is_empty() {
        return Err("the faulted command has no lines".to_string());
    }
    for (index, line) in lines.iter().enumerate() {
        // Line `index` still running: acknowledged once every line acknowledging the record has
        // exited before it.
        let running = index >= acknowledging;
        let here: BTreeMap<usize, &Point> =
            line.points.iter().map(|point| (point.call, *point)).collect();
        let syncs = synced(line);
        if let Some(why) = difference(&replay.model.volatile_image(), line.before) {
            return Err(format!(
                "line {} {}: the replay does not reproduce the run before it: {}",
                index + 1,
                line.command,
                why
            ));
        }
        replay
            .line(line.calls, start, |call, model| {
                if let Some(point) = here.get(&call) {
                    collector.record(Moment::During { point: (*point).clone() }, model, running);
                } else if syncs.contains(&call) {
                    let moment = Moment::Synced {
                        line: index,
                        command: line.command.clone(),
                        call,
                        name: line.calls[call].name.clone(),
                    };
                    collector.record(moment, model, running);
                }
            })
            .map_err(|why| format!("line {} {}: {}", index + 1, line.command, why))?;
        collector.record(
            Moment::Ending { line: index, command: line.command.clone() },
            &replay.model,
            running,
        );
        collector.record(
            Moment::After { line: index, command: line.command.clone() },
            &replay.model,
            index + 1 >= acknowledging,
        );
    }
    let (crashes, requested) = collector.finish();
    Ok(Found { crashes, requested, replayed: replay.model.volatile_image() })
}

/// Every distinct state the moments recorded leave: at each moment the durable state, the
/// namespace committed over the durable contents, and each dirty file of the durable tree torn;
/// with seeded variants drawn at seeded moments.
///
/// A torn file's form changes at every write, so a file written in many chunks would give a state
/// per chunk; the forms are instead kept once per durable version and step trail, from the last
/// moment of that span, which tears the most of what the calls wrote while nothing else changed.
pub(crate) struct Collector {
    /// The states found in the order first found as their kind; a state a more realistic kind
    /// took over leaves a hole, so the order never depends on what was drawn.
    crashes: Vec<Option<Crash>>,
    /// Each state's crash, by its tree's digest, whether it was acknowledged, and its step trail.
    seen: BTreeMap<(String, bool, (usize, bool)), usize>,
    /// The durable tree of the last version walked, its digest and its files' paths.
    cached: Option<(u64, std::sync::Arc<Image>, String, std::sync::Arc<Names>)>,
    /// The torn forms of the span being recorded: its version, acknowledgement and trail, its
    /// durable tree and files, and per (file, form) the last moment and contents.
    pending: Option<Span>,
    draws: BTreeMap<usize, usize>,
    rng: Rng,
    /// The moment being recorded, counted from 0.
    moment: usize,
    drawn: usize,
    requested: Requested,
}

struct Span {
    key: (u64, bool, (usize, bool)),
    image: std::sync::Arc<Image>,
    files: std::sync::Arc<Names>,
    torn: BTreeMap<(Ino, Form), (Moment, Vec<u8>)>,
}

impl Collector {
    /// A collector of `moments` moments, `variants` of them drawn, with repeats, from `seed`.
    pub(crate) fn new(moments: usize, variants: usize, seed: u64) -> Collector {
        let mut rng = Rng::new(seed);
        // The moments a variant is drawn at, with repeats: each draw is its own variant.
        let mut draws: BTreeMap<usize, usize> = BTreeMap::new();
        for _ in 0..variants {
            if moments > 0 {
                *draws.entry(rng.below(moments as u64) as usize).or_default() += 1;
            }
        }
        Collector {
            crashes: Vec::new(),
            seen: BTreeMap::new(),
            cached: None,
            pending: None,
            draws,
            rng,
            moment: 0,
            drawn: 0,
            requested: Requested::default(),
        }
    }

    /// The states found, the seeded ones among them numbered from 1 (a draw a more realistic
    /// state superseded leaves no gap), and how many of each kind between were asked for.
    pub(crate) fn finish(mut self) -> (Vec<Crash>, Requested) {
        self.flush();
        let mut crashes: Vec<Crash> = self.crashes.into_iter().flatten().collect();
        let mut numbers = 0;
        let mut requested = self.requested;
        for crash in &mut crashes {
            match &mut crash.state {
                State::Seeded { number } => {
                    numbers += 1;
                    *number = numbers;
                    requested.seeded.1 += 1;
                }
                State::Ordered => requested.ordered.1 += 1,
                State::Torn { .. } => requested.torn.1 += 1,
                State::Durable => {}
            }
        }
        (crashes, requested)
    }

    pub(crate) fn record(&mut self, moment: Moment, model: &Model, acknowledged: bool) {
        if self.cached.as_ref().is_none_or(|(version, ..)| *version != model.version) {
            let image = model.durable_image();
            let key = digest(&image);
            self.cached = Some((
                model.version,
                std::sync::Arc::new(image),
                key,
                std::sync::Arc::new(model.durable_files()),
            ));
        }
        let (_, image, key, files) = self.cached.as_ref().expect("cached above");
        let (image, key, files) = (image.clone(), key.clone(), files.clone());
        // The span before this moment is reported before anything this moment leaves.
        let span = (model.version, acknowledged, moment.trail());
        if self.pending.as_ref().is_some_and(|pending| pending.key != span) {
            self.flush();
        }
        self.add(moment.clone(), image.clone(), key, acknowledged, State::Durable);

        let ordered = model.ordered_image();
        let key = digest(&ordered);
        self.requested.ordered.0 += 1;
        self.add(moment.clone(), std::sync::Arc::new(ordered), key, acknowledged, State::Ordered);

        let pending = self.pending.get_or_insert_with(|| Span {
            key: span,
            image,
            files,
            torn: BTreeMap::new(),
        });
        for (ino, forms) in model.torn(&pending.files) {
            for (form, data) in forms {
                pending.torn.insert((ino, form), (moment.clone(), data));
            }
        }

        for _ in 0..self.draws.get(&self.moment).copied().unwrap_or_default() {
            let image = model.variant(&mut self.rng);
            let key = digest(&image);
            self.requested.seeded.0 += 1;
            self.drawn += 1;
            self.add(
                moment.clone(),
                std::sync::Arc::new(image),
                key,
                acknowledged,
                State::Seeded { number: self.drawn },
            );
        }
        self.moment += 1;
    }

    /// Adds the torn states of the span recorded so far.
    fn flush(&mut self) {
        let Some(Span { key: (_, acknowledged, _), image, files, torn }) = self.pending.take()
        else {
            return;
        };
        for ((ino, form), (moment, data)) in torn {
            let Some(paths) = files.get(&ino) else { continue };
            let mut state = (*image).clone();
            for path in paths {
                if let Some(Entry::File { mode, .. }) = image.get(path) {
                    state.insert(path.clone(), Entry::File { data: data.clone(), mode: *mode });
                }
            }
            let key = digest(&state);
            self.requested.torn.0 += 1;
            let path = paths.iter().min().cloned().unwrap_or_default();
            self.add(
                moment,
                std::sync::Arc::new(state),
                key,
                acknowledged,
                State::Torn { path, form },
            );
        }
    }

    /// Records a state, or another moment that leaves one already found. A more realistic kind
    /// takes over a state a less realistic one found first: it happens with less going wrong, so
    /// it is reported as that, under its own moment, where that kind finds it.
    fn add(
        &mut self,
        moment: Moment,
        image: std::sync::Arc<Image>,
        digest: String,
        acknowledged: bool,
        state: State,
    ) {
        let key = (digest, acknowledged, moment.trail());
        if let Some(&at) = self.seen.get(&key) {
            let crash = self.crashes[at].as_mut().expect("a seen state holds its crash");
            if state.rank() > crash.state.rank() {
                return;
            }
            if state.rank() == crash.state.rank() {
                if !matches!(state, State::Seeded { .. }) {
                    crash.shared += 1;
                }
                return;
            }
            // The moments that already left this state still do; a seeded draw is not a moment.
            let before = self.crashes[at].take().expect("a seen state holds its crash");
            let shared =
                if matches!(before.state, State::Seeded { .. }) { 1 } else { before.shared + 1 };
            self.seen.insert(key, self.crashes.len());
            self.crashes.push(Some(Crash { moment, acknowledged, shared, state, image }));
            return;
        }
        self.seen.insert(key, self.crashes.len());
        self.crashes.push(Some(Crash { moment, acknowledged, shared: 1, state, image }));
    }
}

/// One crash state graded.
#[derive(Clone, Debug, serde::Serialize)]
pub struct GradedCrash {
    pub crash: Crash,
    /// The operation whose bound lines hold the line a client's crash is in; a server's has none.
    pub op: Option<String>,
    /// Why a tuned git's copy was graded without its fsmonitor daemon: the state let none watch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unwatched: Option<String>,
    pub graded: Graded,
}

/// Every crash state of one scenario's faulted command.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ScenarioPower {
    pub scenario: String,
    /// The subject the faulted command ran as.
    pub subject: Tool,
    /// Whether more than one subject runs the scenario, so its rows pair on the data plate.
    pub paired: bool,
    /// Why the scenario's power loss was not run, when it was not.
    pub not_run: Option<String>,
    /// What refused the replay: unmodelled calls, a replay that does not reproduce the run.
    pub refusals: Vec<String>,
    /// States whose grading failed to happen at all, with why.
    pub errors: Vec<String>,
    /// For a server's power loss, each run that never reached its cut, with why.
    pub not_reached: Vec<String>,
    /// How many states between the durable and the volatile one were asked for, and graded.
    pub requested: Requested,
    pub crashes: Vec<GradedCrash>,
}

/// Grades every state a power loss during `scenario`'s faulted command can leave, `variants`
/// seeded ones among them, from the run [`kill::count`] counted in `template` with its writes
/// dumped. Each state is written into its own area beside the template, `<template>-power-<n>`.
/// `tool` is the subject `counting` ran as.
#[allow(clippy::too_many_arguments)]
pub fn run(
    scenario: &Scenario,
    programs: &Programs,
    settings: &Settings,
    template: &Scratch,
    counting: &Counting,
    variants: usize,
    seed: u64,
    tool: Tool,
) -> Result<ScenarioPower, RunError> {
    let mut power = ScenarioPower {
        scenario: scenario.id.clone(),
        subject: tool,
        paired: kill::paired(scenario),
        ..Default::default()
    };
    let counted = match counting {
        Counting::Counted(counted) => counted,
        Counting::NotRun(reason) => {
            power.not_run = Some(reason.clone());
            return Ok(power);
        }
    };
    let (points, _, refusals) = kill::points_of(counted, settings.schema);
    if let Some((refusals, not_run)) = kill::stopped(refusals, counted.path_bound.as_ref()) {
        (power.refusals, power.not_run) = (refusals, not_run);
        return Ok(power);
    }
    let fixture = match &counted.fixture {
        Some(Ok(fixture)) => fixture,
        Some(Err(why)) => {
            power.refusals.push(format!("the counting area cannot be read whole: {}", why));
            return Ok(power);
        }
        None => {
            return Err(RunError::Io(
                "the faulted command was counted without its writes dumped".to_string(),
            ));
        }
    };
    let mut lines = Vec::new();
    for (index, line) in counted.lines.iter().enumerate() {
        let command = kill::command_of(counted.tool, settings.schema, &line.arguments)
            .map_err(RunError::Io)?;
        // The first line starts from the fixture, scanned once.
        let before = match (&line.start, index) {
            (_, 0) => fixture,
            (Some(Ok(start)), _) => start,
            (Some(Err(why)), _) => {
                power.refusals.push(format!(
                    "the counting area cannot be read whole before line {}: {}",
                    index + 1,
                    why
                ));
                return Ok(power);
            }
            (None, _) => {
                return Err(RunError::Io(
                    "the faulted command was counted without its writes dumped".to_string(),
                ));
            }
        };
        lines.push(Line {
            calls: &line.calls,
            command,
            points: points.iter().filter(|point| point.line == index).collect(),
            before,
        });
    }
    let start = counted.counting.work().to_string_lossy().into_owned();
    let umask = harness_umask().map_err(RunError::Io)?;
    // Each scenario draws its own variants, not the same corners of every scenario.
    let drawn = seed
        ^ u64::from_le_bytes(
            blake3::hash(scenario.id.as_bytes()).as_bytes()[..8].try_into().expect("eight bytes"),
        );
    // A client's copy is read back from its own work tree, as [`kill::context_of`] reads it.
    let acknowledging =
        faulted::acknowledging(counted.tool, &scenario.then, false).map_err(RunError::Io)?;
    let Found { crashes, requested, replayed } = match crashes(
        fixture,
        &counted.counting_root,
        &start,
        umask,
        &lines,
        acknowledging,
        variants,
        drawn,
    ) {
        Ok(found) => found,
        Err(refusal) => {
            power.refusals.push(refusal);
            return Ok(power);
        }
    };
    let ran = scan_except(counted.counting.root(), &counted.unscanned)
        .map_err(|error| RunError::Io(error.to_string()))?;
    // The same roots the counting run's final tree was checked for.
    let needles = [&counted.original_root, &counted.counting_root]
        .map(|root| [root.given.as_str(), root.canonical.as_str()])
        .concat();
    if let Some((refusals, not_run)) = stopped(&replayed, &ran, &crashes, &needles) {
        (power.refusals, power.not_run) = (refusals, not_run);
        return Ok(power);
    }
    power.requested = requested;

    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, Result<GradedCrash, String>)>> = Mutex::new(Vec::new());
    let workers = settings.jobs.clamp(1, crashes.len().max(1));
    // Each state is taken out to be graded, so its tree is freed once it is.
    let slots: Vec<Mutex<Option<Crash>>> =
        crashes.into_iter().map(|crash| Mutex::new(Some(crash))).collect();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let at = next.fetch_add(1, Ordering::SeqCst);
                    let Some(slot) = slots.get(at) else { break };
                    let mut crash = slot
                        .lock()
                        .expect("no worker panics holding the lock")
                        .take()
                        .expect("each state is taken once");
                    let result = grade(scenario, counted, programs, settings, template, &crash, at);
                    crash.image = std::sync::Arc::default();
                    let op = crash
                        .moment
                        .line()
                        .and_then(|line| counted.lines.get(line))
                        .map(|line| line.op.clone());
                    let result = match result {
                        Ok((graded, unwatched)) => Ok(GradedCrash { crash, op, graded, unwatched }),
                        Err(error) => Err(format!("{}: {}", crash.moment.label(), error)),
                    };
                    results.lock().expect("no worker panics holding the lock").push((at, result));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("no worker panics holding the lock");
    results.sort_by_key(|(at, _)| *at);
    for (_, result) in results {
        match result {
            Ok(graded) => power.crashes.push(graded),
            Err(error) => power.errors.push(error),
        }
    }
    Ok(power)
}

/// Whether the crash states stop before grading, as [`kill::stopped`] says: refused when the
/// replay does not reproduce the run, else not run when a state records the counting area's root.
/// The run's final tree was checked for that root when counted; a state between holds files the
/// run later removed, and one naming the counting area would tie its copy to that area.
fn stopped(
    replayed: &Image,
    ran: &Image,
    crashes: &[Crash],
    needles: &[&str],
) -> Option<(Vec<String>, Option<String>)> {
    let refusals: Vec<String> = difference(replayed, ran)
        .map(|difference| format!("the replay does not reproduce the run: {}", difference))
        .into_iter()
        .collect();
    let bound = crashes.iter().find_map(|crash| {
        bound(&crash.image, needles).map(|path| {
            format!(
                "path-bound: the crash state {} records the scratch area's root in {}",
                crash.moment.label(),
                path
            )
        })
    });
    kill::stopped(refusals, bound.as_ref())
}

/// The first path in `image` whose contents or link target hold one of `needles`, as
/// [`kill::recorded_root`] judges a tree on disk.
fn bound(image: &Image, needles: &[&str]) -> Option<String> {
    image.iter().find_map(|(path, entry)| {
        let bytes = match entry {
            Entry::File { data, .. } => data.as_slice(),
            Entry::Link { target } => target.as_bytes(),
            Entry::Dir { .. } => return None,
        };
        kill::records_root(path, bytes, needles).then(|| path.clone())
    })
}

/// The umask this process runs under, which every traced command inherits; read from /proc, since
/// the call that reads it sets it too.
pub(crate) fn harness_umask() -> Result<u32, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("reading /proc/self/status for the umask: {}", error))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .and_then(|mask| u32::from_str_radix(mask.trim(), 8).ok())
        .ok_or_else(|| "/proc/self/status names no umask".to_string())
}

/// What a graded copy watches under, from what starting its daemon gave: the daemon, and for a
/// state no daemon would watch, a guard from `stops` and why. What failed the harness stays its.
#[allow(clippy::type_complexity)]
fn watching<D, S>(
    started: Result<Result<Option<D>, String>, RunError>,
    stops: impl FnOnce() -> S,
) -> Result<(Option<D>, Option<S>, Option<String>), RunError> {
    Ok(match started? {
        Ok(daemon) => (daemon, None, None),
        Err(why) => (None, Some(stops()), Some(why)),
    })
}

/// One crash state written into a fresh copy and graded: the lines before the crash stand as the
/// counting run ran them, a line the crash cut short as killed. Beside the grade, why a tuned git's
/// copy was graded without its daemon, when the state let none watch.
fn grade(
    scenario: &Scenario,
    counted: &kill::Counted,
    programs: &Programs,
    settings: &Settings,
    template: &Scratch,
    crash: &Crash,
    at: usize,
) -> Result<(Graded, Option<String>), RunError> {
    let io = |error: std::io::Error| RunError::Io(error.to_string());
    // The state is the whole area, so the copy starts empty rather than as the template.
    let copy = Scratch::create(Path::new(&format!("{}-power-{}", template.root().display(), at)))
        .map_err(|error| RunError::Io(error.to_string()))?;
    materialize(&crash.image, copy.root()).map_err(io)?;
    let environment = kill::environment_of(settings, &copy)?;
    let context = kill::context_of(
        scenario,
        &counted.corpus,
        programs,
        settings,
        &copy,
        &environment,
        counted.tool,
    );
    // A tuned copy's daemon watches from before its first step until it is graded, as the run's.
    // A state no daemon would watch, a torn HEAD among them, is graded as it stands, without one:
    // the daemon's exit is git's, and its commands meet the same damage. Any daemon a command then
    // starts on its own is stopped as the grade ends, however it ends. What failed the harness
    // stays its error.
    let (daemon, stops, unwatched) =
        watching(kill::daemon_over(&context), || crate::runner::StopsDaemon {
            program: context.program().to_path_buf(),
            work: copy.work(),
            environment: environment.clone(),
        })?;
    let mut steps: Vec<Outcome> = Vec::new();
    match &crash.moment {
        Moment::During { point: Point { line, .. } }
        | Moment::Synced { line, .. }
        | Moment::Ending { line, .. } => {
            steps.extend(counted.lines[..*line].iter().map(|line| line.outcome.clone()));
            let mut cut = counted.lines[*line].outcome.clone();
            (cut.exit, cut.failure) = (None, None);
            cut.stdout.clear();
            cut.stderr.clear();
            steps.push(cut);
        }
        Moment::After { line, .. } => {
            steps.extend(counted.lines[..=*line].iter().map(|line| line.outcome.clone()))
        }
        Moment::Served { .. } => {
            return Err(RunError::Io(
                "a server's crash state is graded through its host, not a client's copy"
                    .to_string(),
            ));
        }
    }
    // The state was keyed by whether it owes the record; the grade reads that off the steps it
    // is given, and the two must agree.
    let made =
        faulted::Made::of(&steps, context.acknowledging()?, context.lines(counted.faulted)?.len());
    if made.acknowledged != crash.acknowledged {
        return Err(RunError::Io(format!(
            "the state was found {}acknowledged, and its steps say otherwise",
            if crash.acknowledged { "" } else { "un" }
        )));
    }
    let graded = faulted::grade_after(&context, &counted.expected, counted.faulted, |_, first| {
        first.append(&mut steps);
        Ok(())
    })?;
    drop((daemon, stops));
    // A copy that graded well holds nothing to look at; one that did not is kept for diagnosis.
    if !graded.grade.is_failure() {
        let _ = remove_tree(copy.root());
    }
    Ok((graded, unwatched))
}

/// What the power loss of a run adds to its report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub cell: Cell,
    pub rows: Vec<Row>,
    pub completeness: Vec<Completeness>,
}

/// The report's share of every scenario's power loss. A scenario reported not run is listed, and
/// fails nothing.
pub fn summarize(all: &[ScenarioPower]) -> Summary {
    summarize_as(all, kill::Side::Client)
}

/// The file in the output directory that holds one scenario's power loss of `side`, as `run`
/// writes it and as each row's detail names it.
pub fn details_file(side: kill::Side, scenario: &str) -> String {
    details_file_of(side, Tool::Forklift, scenario)
}

/// [`details_file`] for `subject`'s power loss: forklift's keep the plain names.
pub fn details_file_of(side: kill::Side, subject: Tool, scenario: &str) -> String {
    let file = match side {
        kill::Side::Client => format!("power-{}.json", scenario),
        kill::Side::Server => format!("server-power-{}.json", scenario),
    };
    match subject {
        Tool::Forklift => file,
        other => format!("{}-{}", other.label(), file),
    }
}

/// [`summarize`] for `side`'s power loss, each subject's apart, as [`kill::summarize_as`] keeps
/// them: a git subject's rows, missing states and unrun scenarios are its own, while what refused
/// its replay or failed its states is the run's. The lane's cell is forklift's. A server's names,
/// beside its states, each run that never reached its cut.
pub fn summarize_as(all: &[ScenarioPower], side: kill::Side) -> Summary {
    // Forklift's checks stand even over no scenario, so an empty lane reads as unmeasured.
    let mut subjects: Vec<Tool> = std::iter::once(Tool::Forklift)
        .chain(all.iter().map(|scenario| scenario.subject))
        .collect();
    subjects.sort();
    subjects.dedup();
    let mut summary = Summary {
        cell: Cell::not_run("no power-loss state was graded"),
        rows: Vec::new(),
        completeness: Vec::new(),
    };
    for subject in subjects {
        let of: Vec<&ScenarioPower> =
            all.iter().filter(|scenario| scenario.subject == subject).collect();
        let one = summarize_subject(&of, side, subject);
        if subject == Tool::Forklift {
            summary.cell = one.cell;
        }
        summary.rows.extend(one.rows);
        summary.completeness.extend(one.completeness);
    }
    summary
}

fn summarize_subject(all: &[&ScenarioPower], side: kill::Side, subject: Tool) -> Summary {
    let (category, binding, prefix) = match side {
        kill::Side::Client => (Category::PowerLossClient, subject.label(), ""),
        kill::Side::Server => (Category::PowerLossServer, "forklift-server", "server "),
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
    let (mut unreached, mut between) = (Vec::new(), Vec::new());
    let (mut rows, mut refusals, mut errors, mut not_run, mut missing) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for scenario in all {
        if let Some(reason) = &scenario.not_run {
            not_run.push(Completeness {
                subject: Some(subject),
                check: named(format!("{}power loss of {}", prefix, scenario.scenario)),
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
        unreached.extend(
            scenario.not_reached.iter().map(|why| format!("{}: {}", scenario.scenario, why)),
        );
        if scenario.refusals.is_empty() && scenario.errors.is_empty() && scenario.crashes.is_empty()
        {
            missing.push(format!("{}: no crash state was graded", scenario.scenario));
        }
        if !scenario.crashes.is_empty() {
            between.push(Completeness {
                subject: Some(subject),
                check: named(format!(
                    "{}power loss of {}, states between durable and volatile: {}",
                    prefix,
                    scenario.scenario,
                    scenario.requested.label()
                )),
                cell: Cell::Run,
                missing: vec![],
            });
        }
        for (index, GradedCrash { crash, op, graded, unwatched }) in
            scenario.crashes.iter().enumerate()
        {
            let mut notes = vec![CAVEAT.to_string(), REWRITTEN.to_string()];
            if let Some(why) = unwatched {
                notes.push(format!("graded without the fsmonitor daemon: {}", why));
            }
            if crash.shared > 1 {
                notes.push(format!("{} crash moments leave this state", crash.shared));
            }
            if !graded.unextractable.is_empty() {
                notes.push(format!("unextractable remedies: {}", graded.unextractable.join("; ")));
            }
            let pairing = op
                .as_ref()
                .filter(|_| scenario.paired && side == kill::Side::Client)
                .map(|op| Pairing {
                    scenario: scenario.scenario.clone(),
                    target: Target::Fault { lane: FaultLane::Power, op: op.clone() },
                    directions: Vec::new(),
                });
            rows.push(Row {
                subject,
                scenario: format!(
                    "{} power {}{}",
                    scenario.scenario,
                    crash.moment.label(),
                    crash.state.label()
                ),
                category,
                binding: binding.to_string(),
                grade: graded.grade,
                recoverability: graded.recoverability.clone(),
                note: Some(notes.join("; ")),
                detail: Some(format!(
                    "{}#/crashes/{}/graded",
                    details_file_of(side, subject, &scenario.scenario),
                    index
                )),
                pairing,
            });
        }
    }
    if all.iter().all(|scenario| scenario.not_run.is_some()) {
        missing.push(format!("no scenario's {}power loss ran", prefix));
    }
    let mut completeness = vec![
        Completeness {
            subject: Some(subject),
            check: named(format!("{}power-loss states", prefix)),
            cell: Cell::Run,
            missing,
        },
        Completeness {
            subject: harness,
            check: named(format!("{}power-loss soundness", prefix)),
            cell: Cell::Run,
            missing: refusals,
        },
        Completeness {
            subject: harness,
            check: named(format!("{}power-loss states ran", prefix)),
            cell: Cell::Run,
            missing: errors,
        },
    ];
    if side == kill::Side::Server {
        completeness.push(Completeness {
            subject: Some(subject),
            check: "server power-loss cuts reached".to_string(),
            cell: Cell::Run,
            missing: unreached,
        });
    }
    completeness.extend(between);
    completeness.extend(not_run);
    let cell = if rows.is_empty() {
        Cell::not_run(&format!("no {}power-loss state was graded", prefix))
    } else {
        Cell::Run
    };
    Summary { cell, rows, completeness }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> Root {
        Root { given: "/s".into(), canonical: "/s".into() }
    }

    /// The area before any line: a working folder holding `a`, written and synced.
    fn fixture() -> Image {
        Image::from([
            (String::new(), Entry::Dir { mode: 0o755 }),
            ("w".into(), Entry::Dir { mode: 0o755 }),
            ("w/a".into(), Entry::File { data: b"old".to_vec(), mode: 0o644 }),
        ])
    }

    /// strace's dump rows for `bytes`.
    fn dump(bytes: &[u8]) -> String {
        bytes
            .chunks(16)
            .enumerate()
            .map(|(row, chunk)| {
                let mut hex = String::new();
                for (index, byte) in chunk.iter().enumerate() {
                    hex.push_str(&format!("{:02x} ", byte));
                    if index == 7 {
                        hex.push(' ');
                    }
                }
                let text: String = chunk
                    .iter()
                    .map(|byte| if byte.is_ascii_graphic() { *byte as char } else { '.' })
                    .collect();
                format!(" | {:05x}  {:<49} {:<16} |\n", row * 16, hex, text)
            })
            .collect()
    }

    /// A write of `bytes` through descriptor `fd` on `path`, with its dump.
    fn write(tid: u32, fd: u32, path: &str, bytes: &[u8]) -> String {
        format!(
            "{} write({}<{}>, \"{}\", {}) = {}\n{}",
            tid,
            fd,
            path,
            String::from_utf8_lossy(bytes),
            bytes.len(),
            bytes.len(),
            dump(bytes)
        )
    }

    /// The model after replaying `lines`, each a trace's text, from /s/w.
    fn replayed(lines: &[String]) -> Result<Model, String> {
        let mut replay = Replay::new(Model::of(&fixture())?, root(), 0o022);
        for line in lines {
            replay.line(&trace::parse(line)?, "/s/w", |_, _| {})?;
        }
        Ok(replay.model)
    }

    /// The tree at each line's start, as the replay of the lines before it leaves it.
    fn starts(lines: &[String]) -> Vec<Image> {
        (0..lines.len()).map(|count| replayed(&lines[..count]).unwrap().volatile_image()).collect()
    }

    /// The durable states among `crashes`.
    fn durable(crashes: Vec<Crash>) -> Vec<Crash> {
        crashes.into_iter().filter(|crash| crash.state == State::Durable).collect()
    }

    fn data(image: &Image, path: &str) -> Option<Vec<u8>> {
        match image.get(path)? {
            Entry::File { data, .. } => Some(data.clone()),
            _ => None,
        }
    }

    fn rewrite(sync: bool) -> String {
        format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_TRUNC) = 3</s/w/a>\n{}{}1 close(3</s/w/a>) = 0\n",
            write(1, 3, "/s/w/a", b"new"),
            if sync { "1 fsync(3</s/w/a>) = 0\n" } else { "" }
        )
    }

    /// A write with no fsync comes back reverted, though the run left it.
    ///
    /// Revert: crash into the volatile state (a replay that kept everything) → `new` comes back.
    #[test]
    fn an_unsynced_write_comes_back_reverted() {
        let model = replayed(&[rewrite(false)]).unwrap();
        assert_eq!(data(&model.volatile_image(), "w/a").unwrap(), b"new");
        assert_eq!(data(&model.durable_image(), "w/a").unwrap(), b"old");
    }

    /// The same write with its fsync comes back kept.
    ///
    /// Revert: promote nothing on fsync (a replay that lost everything) → `old` comes back.
    #[test]
    fn a_synced_write_comes_back_kept() {
        let model = replayed(&[rewrite(true)]).unwrap();
        assert_eq!(data(&model.durable_image(), "w/a").unwrap(), b"new");
    }

    /// A file synced inside a nested new folder, the folder synced too, comes back absent while
    /// the folder above it was never synced, and present once it is.
    ///
    /// Revert: let a folder's fsync make the folder itself reachable (one that ignored nesting) →
    /// `f` comes back before `n` is synced.
    #[test]
    fn a_file_synced_under_a_new_folder_never_synced_comes_back_absent() {
        let made = format!(
            "1 mkdir(\"n\", 0755) = 0\n\
            1 mkdirat(AT_FDCWD</s/w>, \"n/m\", 0755) = 0\n\
            1 openat(AT_FDCWD</s/w>, \"n/m/f\", O_WRONLY|O_CREAT|O_EXCL, 0644) = 3</s/w/n/m/f>\n{}\
            1 fsync(3</s/w/n/m/f>) = 0\n\
            1 openat(AT_FDCWD</s/w>, \"n/m\", O_RDONLY|O_DIRECTORY) = 4</s/w/n/m>\n\
            1 fsync(4</s/w/n/m>) = 0\n\
            1 openat(AT_FDCWD</s/w>, \".\", O_RDONLY|O_DIRECTORY) = 5</s/w>\n\
            1 fsync(5</s/w>) = 0\n",
            write(1, 3, "/s/w/n/m/f", b"f")
        );
        let durable = replayed(std::slice::from_ref(&made)).unwrap().durable_image();
        assert!(durable.contains_key("w/n"), "n's own entry was synced");
        assert!(!durable.contains_key("w/n/m"), "m's entry in n never was");
        assert!(!durable.contains_key("w/n/m/f"));
        let synced = "1 openat(AT_FDCWD</s/w>, \"n\", O_RDONLY|O_DIRECTORY) = 3</s/w/n>\n1 fsync(3</s/w/n>) = 0\n".to_string();
        let durable = replayed(&[made, synced]).unwrap().durable_image();
        assert_eq!(data(&durable, "w/n/m/f").unwrap(), b"f");
    }

    /// A file one line made and synced but whose entry it never synced is absent after a second
    /// line that syncs a file naming it, and present once a third syncs their folder.
    ///
    /// Revert: take everything as durable when a line starts (a replay that reset per command) →
    /// `obj` comes back after the second line.
    #[test]
    fn a_file_one_line_left_unsynced_is_absent_after_a_second_that_syncs() {
        let first = format!(
            "1 openat(AT_FDCWD</s/w>, \"obj\", O_WRONLY|O_CREAT|O_EXCL, 0644) = 3</s/w/obj>\n{}1 fsync(3</s/w/obj>) = 0\n",
            write(1, 3, "/s/w/obj", b"o")
        );
        let second = format!(
            "2 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_TRUNC) = 3</s/w/a>\n{}2 fsync(3</s/w/a>) = 0\n",
            write(2, 3, "/s/w/a", b"obj")
        );
        let durable = replayed(&[first.clone(), second.clone()]).unwrap().durable_image();
        assert_eq!(data(&durable, "w/a").unwrap(), b"obj");
        assert!(!durable.contains_key("w/obj"));
        let third = "3 openat(AT_FDCWD</s/w>, \".\", O_RDONLY|O_DIRECTORY) = 4</s/w>\n3 fsync(4</s/w>) = 0\n".to_string();
        let durable = replayed(&[first, second, third]).unwrap().durable_image();
        assert_eq!(
            data(&durable, "w/obj").unwrap(),
            b"o",
            "a folder's fsync promotes an earlier line's entries"
        );
    }

    /// A temp written, synced and renamed over an existing name comes back with the new contents
    /// once its folder is synced after the rename, and with the old ones, and no temp, before.
    ///
    /// Revert: keep the replaced name's inode and copy the moved contents into it (a replay keyed
    /// by path) → `old` comes back after the folder's fsync.
    #[test]
    fn a_temp_renamed_over_a_name_is_new_only_once_its_folder_is_synced() {
        let renamed = format!(
            "1 openat(AT_FDCWD</s/w>, \"a.tmp\", O_WRONLY|O_CREAT|O_EXCL, 0644) = 3</s/w/a.tmp>\n{}\
            1 fsync(3</s/w/a.tmp>) = 0\n1 close(3</s/w/a.tmp>) = 0\n\
            1 renameat2(AT_FDCWD</s/w>, \"a.tmp\", AT_FDCWD</s/w>, \"a\", 0) = 0\n",
            write(1, 3, "/s/w/a.tmp", b"new")
        );
        let durable = replayed(std::slice::from_ref(&renamed)).unwrap().durable_image();
        assert_eq!(data(&durable, "w/a").unwrap(), b"old");
        assert!(!durable.contains_key("w/a.tmp"));
        let synced = format!(
            "{}1 openat(AT_FDCWD</s/w>, \".\", O_RDONLY|O_DIRECTORY) = 4</s/w>\n1 fsync(4</s/w>) = 0\n",
            renamed
        );
        let durable = replayed(&[synced]).unwrap().durable_image();
        assert_eq!(data(&durable, "w/a").unwrap(), b"new");
        assert!(!durable.contains_key("w/a.tmp"));
    }

    /// A forked child writes through the descriptors it inherited, whichever of its calls and its
    /// parent's clone prints first; offsets advance, appends land at the end, and a positioned
    /// write leaves the offset alone.
    ///
    /// Revert: give every process an empty table → the child's write refuses as never opened.
    #[test]
    fn a_child_writes_through_what_it_inherited() {
        let line = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_APPEND) = 3</s/w/a>\n\
            {}1 clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD) = 2\n{}\
            1 openat(AT_FDCWD</s/w>, \"b\", O_RDWR|O_CREAT, 0755) = 4</s/w/b>\n{}\
            1 pwrite64(4</s/w/b>, \"Z\", 1, 0) = 1\n{}{}",
            write(2, 3, "/s/w/a", b"+child"),
            write(1, 3, "/s/w/a", b"+parent"),
            write(1, 4, "/s/w/b", b"xy"),
            dump(b"Z"),
            write(1, 4, "/s/w/b", b"!")
        );
        let volatile = replayed(&[line]).unwrap().volatile_image();
        assert_eq!(data(&volatile, "w/a").unwrap(), b"old+child+parent");
        assert_eq!(data(&volatile, "w/b").unwrap(), b"Zy!");
        assert_eq!(volatile.get("w/b"), Some(&Entry::File { data: b"Zy!".to_vec(), mode: 0o755 }));
    }

    /// What the model cannot replay refuses rather than being skipped: a write whose bytes the
    /// trace did not dump, a write through a descriptor into the area never seen opened, an
    /// unmodelled change inside the area, and an unnamed temp file. The same calls outside the
    /// area change nothing.
    ///
    /// Revert: skip unmodelled calls → the fallocate replays as nothing and the test's refusal is
    /// missing.
    #[test]
    fn what_the_model_cannot_replay_refuses() {
        let short = "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n1 write(3</s/w/a>, \"new\", 3) = 3\n".to_string();
        assert!(replayed(&[short]).unwrap_err().contains("dumped 0 of its 3 bytes"));
        assert!(
            replayed(&[write(1, 7, "/s/w/a", b"x")]).unwrap_err().contains("never seen opened")
        );
        let allocated = "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n1 fallocate(3</s/w/a>, 0, 0, 4096) = 0\n".to_string();
        assert!(replayed(&[allocated]).unwrap_err().contains("does not replay"));
        let unnamed =
            "1 openat(AT_FDCWD</s/w>, \".\", O_RDWR|O_TMPFILE, 0600) = 3</s/w/#123 (deleted)>\n"
                .to_string();
        assert!(replayed(&[unnamed]).unwrap_err().contains("unnamed temp"));
        let outside = format!(
            "1 openat(AT_FDCWD</s/w>, \"/t/x\", O_WRONLY|O_CREAT, 0644) = 3</t/x>\n{}1 fallocate(3</t/x>, 0, 0, 1) = 0\n1 write(1<pipe:[5]>, \"y\", 1) = 1\n",
            write(1, 3, "/t/x", b"x")
        );
        assert_eq!(replayed(&[outside]).unwrap().volatile_image(), fixture());
    }

    /// A sync that another thread's change overlapped refuses, since whether the sync covered
    /// that change is not known; the same change made before the sync started is covered, and
    /// one to something the sync does not cover is no overlap.
    ///
    /// Revert: replay calls where they finished, never asking where they started → the folder's
    /// new entry reads as durable.
    #[test]
    fn a_sync_another_thread_overlapped_refuses() {
        let threaded = |between: &str, before: &str| {
            format!(
                "1 openat(AT_FDCWD</s/w>, \".\", O_RDONLY|O_DIRECTORY) = 3</s/w>\n\
            1 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM) = 2\n\
            {}2 fsync(3</s/w> <unfinished ...>\n{}2 <... fsync resumed>) = 0\n",
                before, between
            )
        };
        let made = "1 mkdir(\"n\", 0755) = 0\n";
        assert!(replayed(&[threaded(made, "")]).unwrap_err().contains("overlapped"));
        let model = replayed(&[threaded("", made)]).unwrap();
        assert!(model.durable_image().contains_key("w/n"), "made before the sync started");
        let elsewhere = "1 mkdir(\"/s/m\", 0755) = 0\n";
        assert!(replayed(&[threaded(elsewhere, "")]).is_ok(), "a change the sync does not cover");
    }

    /// A descriptor number strace names as something outside the area is no longer the area
    /// file the table remembers under it, and an open whose descriptor strace did not name
    /// refuses.
    ///
    /// Revert: trust the table over strace's name → the pipe's byte lands in `a`; skip an unnamed
    /// open → it replays as nothing.
    #[test]
    fn a_reused_descriptor_follows_what_strace_names() {
        let reused = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n1 write(3<pipe:[9]>, \"x\", 1) = 1\n{}",
            dump(b"x")
        );
        assert_eq!(data(&replayed(&[reused]).unwrap().volatile_image(), "w/a").unwrap(), b"old");
        let unnamed = "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3\n".to_string();
        assert!(replayed(&[unnamed]).unwrap_err().contains("could not name"));
    }

    /// A close another thread's open overlapped frees only the descriptor it closed: the number
    /// the open was handed while the close ran is the new file, and writes through it land.
    ///
    /// Revert: let a close remove whatever its number holds when it finishes → the write refuses
    /// as a descriptor never seen opened.
    #[test]
    fn an_overlapped_close_leaves_the_descriptor_reopened_under_its_number() {
        let text = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_RDONLY) = 3</s/w/a>\n\
            1 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM) = 2\n\
            1 close(3</s/w/a> <unfinished ...>\n\
            2 openat(AT_FDCWD</s/w>, \"b\", O_WRONLY|O_CREAT, 0644) = 3</s/w/b>\n\
            1 <... close resumed>) = 0\n{}",
            write(2, 3, "/s/w/b", b"x")
        );
        let model = replayed(&[text]).unwrap();
        assert_eq!(data(&model.volatile_image(), "w/b").unwrap(), b"x");
    }

    /// The replay is held to the run: any path where its tree and the run's differ is named.
    ///
    /// Revert: compare paths only → a file whose bytes differ passes; skip folder modes → a folder
    /// made under another umask passes.
    #[test]
    fn a_replay_that_does_not_reproduce_the_run_is_named() {
        let replayed = replayed(&[rewrite(false)]).unwrap().volatile_image();
        let mut ran = fixture();
        ran.insert("w/a".into(), Entry::File { data: b"new".to_vec(), mode: 0o644 });
        assert_eq!(difference(&replayed, &ran), None);
        ran.insert("w/a".into(), Entry::File { data: b"neW".to_vec(), mode: 0o644 });
        assert!(difference(&replayed, &ran).unwrap().starts_with("w/a:"));
        ran.insert("w/a".into(), Entry::File { data: b"new".to_vec(), mode: 0o755 });
        assert!(difference(&replayed, &ran).unwrap().contains("mode 644 and the run had 755"));
        ran.insert("w/a".into(), Entry::File { data: b"new".to_vec(), mode: 0o600 });
        assert!(difference(&replayed, &ran).unwrap().contains("mode 644 and the run had 600"));
        ran.insert("w/a".into(), Entry::File { data: b"new".to_vec(), mode: 0o644 });
        ran.insert("w".into(), Entry::Dir { mode: 0o700 });
        assert_eq!(
            difference(&replayed, &ran).as_deref(),
            Some("w: the replay makes it mode 755 and the run had 700")
        );
        ran.insert("w".into(), Entry::Dir { mode: 0o755 });
        ran.insert("w/a".into(), Entry::File { data: b"new".to_vec(), mode: 0o644 });
        ran.insert("w/z".into(), Entry::Link { target: "a".into() });
        assert!(difference(&replayed, &ran).unwrap().starts_with("w/z:"));
    }

    /// Crashes land before each kill point's call, after each line's last call while it still runs,
    /// and after each line; a state many moments leave is graded once, counted; only the moment
    /// after the last line is acknowledged, even when it leaves the same state as an earlier one.
    ///
    /// Revert: take the state after the call → the crash at the fsync already holds `new`; key a
    /// state by its tree alone → the last line's state merges into an earlier unacknowledged one;
    /// drop the moment at a line's end → its synced state is never graded with the line cut short.
    #[test]
    fn crashes_land_before_each_point_and_after_each_line() {
        let texts =
            [rewrite(true), "2 openat(AT_FDCWD</s/w>, \"a\", O_RDONLY) = 3</s/w/a>\n".to_string()];
        let calls: Vec<Vec<Call>> = texts.iter().map(|text| trace::parse(text).unwrap()).collect();
        let points: Vec<Vec<Point>> = calls
            .iter()
            .enumerate()
            .map(|(line, calls)| {
                kill::enumerate(
                    calls,
                    line,
                    "stack",
                    &kill::Subject { binary: "/b/forklift".into(), exec_path: None },
                    &root(),
                    "/s/w",
                    |_| false,
                )
                .unwrap()
                .points
            })
            .collect();
        assert_eq!(
            points[0].iter().map(|point| point.name.as_str()).collect::<Vec<_>>(),
            ["openat", "write", "fsync"]
        );
        let starts = starts(&texts);
        let lines: Vec<Line> = calls
            .iter()
            .zip(&points)
            .zip(&starts)
            .map(|((calls, points), before)| Line {
                calls,
                command: "stack".into(),
                points: points.iter().collect(),
                before,
            })
            .collect();
        let Found { crashes, replayed, .. } =
            crashes(&fixture(), &root(), "/s/w", 0o022, &lines, lines.len(), 0, 7).unwrap();
        let crashes = durable(crashes);
        assert_eq!(data(&replayed, "w/a").unwrap(), b"new");
        let found: Vec<(Vec<u8>, bool, usize)> = crashes
            .iter()
            .map(|crash| (data(&crash.image, "w/a").unwrap(), crash.acknowledged, crash.shared))
            .collect();
        // Before the open, the write and the fsync: old. At line 1's end and after it: new, the
        // first cut short. The same for line 2, its last acknowledged.
        let new = |acknowledged| (b"new".to_vec(), acknowledged, 1);
        assert_eq!(
            found,
            vec![(b"old".to_vec(), false, 3), new(false), new(false), new(false), new(true)]
        );
        assert!(matches!(&crashes[0].moment, Moment::During { point } if point.name == "openat"));
        assert_eq!(crashes[1].moment, Moment::Ending { line: 0, command: "stack".into() });
        assert_eq!(crashes[2].moment, Moment::After { line: 0, command: "stack".into() });
        assert_eq!(crashes[4].moment, Moment::After { line: 1, command: "stack".into() });
    }

    /// A record its first line acknowledges is owed by every crash once that line exited, those
    /// cut short in the lines after it included, and by none before.
    ///
    /// Revert: acknowledge after the last line only → the state after line 1 and every one in
    /// line 2 owe nothing; acknowledge a line's own moments as it runs → its end, before it
    /// exited, owes the record.
    #[test]
    fn crashes_past_the_acknowledging_lines_owe_the_record() {
        let texts =
            [rewrite(true), "2 openat(AT_FDCWD</s/w>, \"a\", O_RDONLY) = 3</s/w/a>\n".to_string()];
        let calls: Vec<Vec<Call>> = texts.iter().map(|text| trace::parse(text).unwrap()).collect();
        let points: Vec<Vec<Point>> = calls
            .iter()
            .enumerate()
            .map(|(line, calls)| {
                kill::enumerate(
                    calls,
                    line,
                    "stack",
                    &kill::Subject { binary: "/b/forklift".into(), exec_path: None },
                    &root(),
                    "/s/w",
                    |_| false,
                )
                .unwrap()
                .points
            })
            .collect();
        let starts = starts(&texts);
        let lines: Vec<Line> = calls
            .iter()
            .zip(&points)
            .zip(&starts)
            .map(|((calls, points), before)| Line {
                calls,
                command: "stack".into(),
                points: points.iter().collect(),
                before,
            })
            .collect();
        let crashes =
            durable(crashes(&fixture(), &root(), "/s/w", 0o022, &lines, 1, 0, 7).unwrap().crashes);
        let found: Vec<(Moment, bool)> =
            crashes.iter().map(|crash| (crash.moment.clone(), crash.acknowledged)).collect();
        assert_eq!(
            found.iter().map(|(_, acknowledged)| *acknowledged).collect::<Vec<_>>(),
            [false, false, true, true, true]
        );
        assert_eq!(found[1].0, Moment::Ending { line: 0, command: "stack".into() });
        assert_eq!(found[2].0, Moment::After { line: 0, command: "stack".into() });
        assert_eq!(found[3].0, Moment::Ending { line: 1, command: "stack".into() });
    }

    /// A child's syncs are crash moments though no kill point stands at them: the state its first
    /// fsync made durable, before its second, is graded.
    ///
    /// Revert: record crashes at kill points only → the child's `new` is never a crash state.
    #[test]
    fn a_crash_lands_before_every_sync_a_child_makes() {
        let text = format!(
            "1 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD) = 9\n\
            9 execve(\"/usr/bin/git\", [], 0x1) = 0\n\
            9 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_TRUNC) = 3</s/w/a>\n{}9 fsync(3</s/w/a>) = 0\n{}9 fsync(3</s/w/a>) = 0\n",
            write(9, 3, "/s/w/a", b"new"),
            write(9, 3, "/s/w/a", b"more")
        );
        let calls = trace::parse(&text).unwrap();
        let points = kill::enumerate(
            &calls,
            0,
            "stack",
            &kill::Subject { binary: "/b/forklift".into(), exec_path: None },
            &root(),
            "/s/w",
            |_| false,
        )
        .unwrap()
        .points;
        assert!(
            points.iter().all(|point| point.name != "fsync"),
            "the child's syncs are no kill points"
        );
        let first = fixture();
        let lines = [Line {
            calls: &calls,
            command: "stack".into(),
            points: points.iter().collect(),
            before: &first,
        }];
        let crashes =
            crashes(&fixture(), &root(), "/s/w", 0o022, &lines, lines.len(), 0, 7).unwrap().crashes;
        let held: Vec<Vec<u8>> =
            crashes.iter().map(|crash| data(&crash.image, "w/a").unwrap()).collect();
        assert!(held.contains(&b"new".to_vec()), "{:?}", held);
        assert!(
            crashes.iter().any(
                |crash| matches!(&crash.moment, Moment::Synced { name, .. } if name == "fsync")
            )
        );
    }

    /// A crash state that records the counting area's root is found, in a file's bytes or a
    /// link's target, at a path-component boundary only.
    ///
    /// Revert: check only the run's final tree → a lock naming the area mid-line is graded.
    #[test]
    fn a_crash_state_naming_the_counting_root_is_found() {
        let mut image = fixture();
        assert_eq!(bound(&image, &["/s"]), None);
        image.insert("w/lock".into(), Entry::File { data: b"held by /s/w".to_vec(), mode: 0o644 });
        assert_eq!(bound(&image, &["/s"]).as_deref(), Some("w/lock"));
        image.insert("w/lock".into(), Entry::File { data: b"held by /sx".to_vec(), mode: 0o644 });
        image.insert("w/z".into(), Entry::Link { target: "/s/w/a".into() });
        assert_eq!(bound(&image, &["/s"]).as_deref(), Some("w/z"));
    }

    /// A file cut short and rewritten since its sync can come back as any prefix of its new
    /// contents, empty included, and never as its old bytes with the new ones' tail; one only
    /// appended to keeps its synced bytes.
    ///
    /// Revert: tear every file by growing its synced contents → `old` with `newer`'s tail comes
    /// back, and the empty file never does.
    #[test]
    fn a_truncated_file_tears_to_a_prefix_of_its_new_contents() {
        let rewritten = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_TRUNC) = 3</s/w/a>\n{}",
            write(1, 3, "/s/w/a", b"newer")
        );
        let model = replayed(&[rewritten]).unwrap();
        let mut rng = Rng::new(3);
        let torn: BTreeSet<Vec<u8>> =
            (0..200).map(|_| data(&model.variant(&mut rng), "w/a").unwrap()).collect();
        assert!(torn.contains(&Vec::new()), "{:?}", torn);
        assert!(torn.iter().all(|held| held == b"old" || b"newer".starts_with(held)), "{:?}", torn);
        let appended = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_APPEND) = 3</s/w/a>\n{}",
            write(1, 3, "/s/w/a", b"er")
        );
        let model = replayed(&[appended]).unwrap();
        let mut rng = Rng::new(3);
        assert!(
            (0..200).all(|_| data(&model.variant(&mut rng), "w/a").unwrap().starts_with(b"old"))
        );
    }

    /// A file cut shorter and not rewritten keeps every byte below the cut: it comes back at its
    /// synced length or the cut one.
    ///
    /// Revert: tear a cut file to any prefix → it comes back shorter than the cut.
    #[test]
    fn a_cut_file_keeps_what_lay_below_the_cut() {
        let cut = "1 truncate(\"a\", 2) = 0\n".to_string();
        let model = replayed(&[cut]).unwrap();
        let mut rng = Rng::new(9);
        let torn: BTreeSet<Vec<u8>> =
            (0..200).map(|_| data(&model.variant(&mut rng), "w/a").unwrap()).collect();
        assert_eq!(torn, BTreeSet::from([b"old".to_vec(), b"ol".to_vec()]));
    }

    /// A cut below the synced length keeps only the synced bytes: a file born since its sync,
    /// written and cut, can come back shorter than the cut, since none of it was ever durable.
    ///
    /// Revert: floor the tear at the cut → no state shorter than the cut but empty comes back.
    #[test]
    fn a_cut_keeps_only_the_synced_bytes_below_it() {
        let born = format!(
            "1 openat(AT_FDCWD</s/w>, \"n\", O_WRONLY|O_CREAT, 0644) = 3</s/w/n>\n{}1 ftruncate(3</s/w/n>, 4) = 0\n",
            write(1, 3, "/s/w/n", b"abcdef")
        );
        let model = replayed(&[born]).unwrap();
        let mut rng = Rng::new(5);
        let torn: BTreeSet<Vec<u8>> =
            (0..200).filter_map(|_| data(&model.variant(&mut rng), "w/n")).collect();
        assert!(torn.iter().any(|held| (1..4).contains(&held.len())), "{:?}", torn);
        assert!(torn.iter().all(|held| b"abcd".starts_with(held)), "{:?}", torn);
    }

    /// A folder made in a setgid folder is setgid, and a mode bit above the permissions is a
    /// difference the replay check reports.
    ///
    /// Revert: drop the inherited bit → `w/n` is 755; compare 0o777 → 2755 and 755 read alike.
    #[test]
    fn a_folder_made_in_a_setgid_folder_is_setgid() {
        let mut fixture = fixture();
        fixture.insert("w".into(), Entry::Dir { mode: 0o2755 });
        let mut replay = Replay::new(Model::of(&fixture).unwrap(), root(), 0o022);
        replay
            .line(&trace::parse("1 mkdir(\"n\", 0777) = 0\n").unwrap(), "/s/w", |_, _| {})
            .unwrap();
        assert_eq!(replay.model.volatile_image().get("w/n"), Some(&Entry::Dir { mode: 0o2755 }));
        let ran = Image::from([("w".to_string(), Entry::Dir { mode: 0o755 })]);
        let replayed = Image::from([("w".to_string(), Entry::Dir { mode: 0o2755 })]);
        assert!(difference(&replayed, &ran).is_some());
    }

    /// A descriptor opened outside the area that strace later shows naming a file in it refuses
    /// as naming another file than the one opened, not as never opened.
    ///
    /// Revert: fall through to the never-opened refusal → the message says it was never seen.
    #[test]
    fn a_descriptor_opened_outside_that_names_the_area_refuses_as_another_file() {
        let reused = "1 openat(AT_FDCWD</s/w>, \"/elsewhere/x\", O_RDONLY) = 3</elsewhere/x>\n1 fsync(3</s/w/a>) = 0\n".to_string();
        let refused = replayed(&[reused]).err().unwrap();
        assert!(refused.contains("names <root>/w/a, which is not the file"), "{}", refused);
    }

    /// A splice out of a file in the area with no offset given moves its file offset, so a later
    /// write lands past what it read; one into the area refuses.
    ///
    /// Revert: leave the offset → `+` lands at 0 and the file reads `+ld`.
    #[test]
    fn a_splice_out_of_the_area_moves_the_offset() {
        let spliced = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_RDWR) = 3</s/w/a>\n\
            1 splice(3</s/w/a>, NULL, 5<pipe:[9]>, NULL, 2, 0) = 2\n{}",
            write(1, 3, "/s/w/a", b"+")
        );
        let model = replayed(&[spliced]).unwrap();
        assert_eq!(data(&model.volatile_image(), "w/a").unwrap(), b"ol+");
        let into = "1 openat(AT_FDCWD</s/w>, \"a\", O_RDWR) = 3</s/w/a>\n1 splice(5<pipe:[9]>, NULL, 3</s/w/a>, NULL, 2, 0) = 2\n".to_string();
        assert!(replayed(&[into]).is_err());
    }

    /// A file in the area mapped shared read-only and then made writable refuses, since writes
    /// through the mapping are no calls; a synchronous open refuses too.
    ///
    /// Revert: take mmap and mprotect as inert → the replay goes on past the writable mapping;
    /// replay an O_SYNC open → its writes are held volatile.
    #[test]
    fn a_shared_mapping_made_writable_and_a_synchronous_open_refuse() {
        let mapped = "1 openat(AT_FDCWD</s/w>, \"a\", O_RDWR) = 3</s/w/a>\n\
            1 mmap(NULL, 4096, PROT_READ, MAP_SHARED, 3</s/w/a>, 0) = 0x7f00\n\
            1 mprotect(0x7f00, 4096, PROT_READ|PROT_WRITE) = 0\n"
            .to_string();
        assert!(replayed(&[mapped]).err().unwrap().contains("made writable"));
        let private = "1 mmap(NULL, 4096, PROT_READ, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f00\n1 mprotect(0x7f00, 4096, PROT_READ|PROT_WRITE) = 0\n".to_string();
        assert!(replayed(&[private]).is_ok());
        let synchronous =
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_DSYNC) = 3</s/w/a>\n".to_string();
        assert!(replayed(&[synchronous]).err().unwrap().contains("synchronous open"));
    }

    /// The replay is held to the run at every line's start, not only at the end, and by the whole
    /// tree, not its names: a path the run did not have when a line began refuses, though a later
    /// line removes it, and so do bytes the run did not hold, though a later line rewrites them.
    ///
    /// Revert: skip the check at each line's start → both replays go on; compare paths alone →
    /// the bytes go unseen.
    #[test]
    fn the_replay_is_held_to_the_run_at_each_line() {
        let check = |texts: [String; 2], second: Image| {
            let calls: Vec<Vec<Call>> =
                texts.iter().map(|text| trace::parse(text).unwrap()).collect();
            let first = fixture();
            let lines = [&first, &second]
                .into_iter()
                .zip(&calls)
                .map(|(before, calls)| Line {
                    calls,
                    command: "stack".into(),
                    points: Vec::new(),
                    before,
                })
                .collect::<Vec<_>>();
            crashes(&fixture(), &root(), "/s/w", 0o022, &lines, lines.len(), 0, 7).map(|_| ())
        };
        let made = ["1 mkdir(\"x\", 0755) = 0\n".to_string(), "1 rmdir(\"x\") = 0\n".to_string()];
        let mut with_x = fixture();
        with_x.insert("w/x".into(), Entry::Dir { mode: 0o755 });
        assert_eq!(check(made.clone(), with_x), Ok(()));
        let refused = check(made, fixture()).unwrap_err();
        assert!(refused.contains("line 2 stack: the replay does not reproduce the run before it: w/x: the replay holds it"), "{}", refused);

        let rewritten = [rewrite(false), rewrite(false)];
        let holding = |bytes: &[u8]| {
            let mut image = fixture();
            image.insert("w/a".into(), Entry::File { data: bytes.to_vec(), mode: 0o644 });
            image
        };
        assert_eq!(check(rewritten.clone(), holding(b"new")), Ok(()));
        let refused = check(rewritten, holding(b"run")).unwrap_err();
        assert!(refused.contains("line 2 stack: the replay does not reproduce the run before it: w/a: the replay holds 3 bytes"), "{}", refused);
    }

    /// What strace did not name is not guessed: a relative path under a folder descriptor it did
    /// not name refuses, and so does a descriptor it did not name that the replay never saw.
    ///
    /// Revert: resolve against the working folder → `x` is made in `w`; skip the unnamed
    /// descriptor → the fsync is dropped.
    #[test]
    fn what_strace_did_not_name_refuses() {
        let unnamed = replayed(&["1 mkdirat(5, \"x\", 0777) = 0\n".to_string()]).err().unwrap();
        assert!(
            unnamed.contains("mkdirat of \"x\" is relative to a folder strace could not name"),
            "{}",
            unnamed
        );
        let unseen = replayed(&["1 fsync(7) = 0\n".to_string()]).err().unwrap();
        assert!(unseen.contains("strace could not name"), "{}", unseen);
    }

    /// mkdir keeps only the permission and sticky bits of its mode, as Linux does.
    ///
    /// Revert: keep the setgid bit given → `w/n` is 2755 in a parent that is not setgid.
    #[test]
    fn mkdir_drops_the_setgid_bit_it_is_given() {
        let model = replayed(&["1 mkdir(\"n\", 02775) = 0\n".to_string()]).unwrap();
        assert_eq!(model.volatile_image().get("w/n"), Some(&Entry::Dir { mode: 0o755 }));
    }

    /// A folder chmodded since its sync can come back under either mode.
    ///
    /// Revert: take the folder's synced mode always → 0700 never comes back.
    #[test]
    fn a_variant_draws_an_unsynced_folder_mode() {
        let model = replayed(&["1 chmod(\"/s/w\", 0700) = 0\n".to_string()]).unwrap();
        let mut rng = Rng::new(1);
        let modes: BTreeSet<u32> = (0..64)
            .filter_map(|_| match model.variant(&mut rng).get("w") {
                Some(Entry::Dir { mode }) => Some(*mode),
                _ => None,
            })
            .collect();
        assert_eq!(modes, BTreeSet::from([0o700, 0o755]));
    }

    /// Reads that move a file offset without a read or readv move it in the replay too: a
    /// preadv2 at offset -1, and a sendfile with no offset given.
    ///
    /// Revert: leave them to the inert calls → the write lands at offset 0.
    #[test]
    fn offset_moving_reads_move_the_offset() {
        let after = |read: &str| {
            format!(
                "1 openat(AT_FDCWD</s/w>, \"a\", O_RDWR) = 3</s/w/a>\n{}{}",
                read,
                write(1, 3, "/s/w/a", b"x")
            )
        };
        let preadv2 = after("1 preadv2(3</s/w/a>, [{iov_base=\"ol\", iov_len=2}], 1, -1, 0) = 2\n");
        assert_eq!(data(&replayed(&[preadv2]).unwrap().volatile_image(), "w/a").unwrap(), b"olx");
        let sent = after("1 sendfile(1<pipe:[4]>, 3</s/w/a>, NULL, 2) = 2\n");
        assert_eq!(data(&replayed(&[sent]).unwrap().volatile_image(), "w/a").unwrap(), b"olx");
        let into = "1 openat(AT_FDCWD</s/w>, \"a\", O_RDWR) = 3</s/w/a>\n1 sendfile(3</s/w/a>, 0<pipe:[4]>, NULL, 2) = 2\n".to_string();
        assert!(replayed(&[into]).unwrap_err().contains("does not replay"));
    }

    /// The crash states stop before grading: refused when the replay does not reproduce the run,
    /// which outranks a state that records the counting root, which stops them as not run.
    ///
    /// Revert: check the states for the root first → the unreproduced replay reads as not run,
    /// which fails nothing.
    #[test]
    fn an_unreproduced_replay_outranks_a_path_bound_state() {
        let mut held = fixture();
        held.insert("w/lock".into(), Entry::File { data: b"/s/w".to_vec(), mode: 0o644 });
        let moment = Moment::After { line: 0, command: "stack".into() };
        let crashes = [Crash {
            moment,
            acknowledged: false,
            shared: 1,
            state: State::Durable,
            image: std::sync::Arc::new(held),
        }];
        assert_eq!(stopped(&fixture(), &fixture(), &[], &["/s"]), None);
        let (refusals, not_run) = stopped(&fixture(), &fixture(), &crashes, &["/s"]).unwrap();
        assert!(refusals.is_empty() && not_run.unwrap().contains("w/lock"));
        let mut ran = fixture();
        ran.remove("w/a");
        let (refusals, not_run) = stopped(&fixture(), &ran, &crashes, &["/s"]).unwrap();
        assert!(refusals[0].contains("does not reproduce") && not_run.is_none(), "{:?}", refusals);
    }

    /// A name that is not UTF-8 stops the scan rather than read as another name.
    ///
    /// Revert: read names lossily → the scan holds a name with a replacement character.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_name_that_is_not_utf8_stops_the_scan() {
        use std::os::unix::ffi::OsStrExt;
        let area = std::env::temp_dir().join(format!("proof-load-scan-{}", std::process::id()));
        std::fs::create_dir_all(&area).unwrap();
        std::fs::write(area.join(std::ffi::OsStr::from_bytes(b"n\xff")), b"x").unwrap();
        let scanned = scan(&area);
        let _ = remove_tree(&area);
        assert!(scanned.unwrap_err().to_string().contains("not UTF-8"));
    }

    /// A dump row strace printed that cannot be read leaves the trace readable, for the kill
    /// points, and refuses only a replay of that write's bytes.
    ///
    /// Revert: refuse the trace on the row → the kill points of the line are lost with it.
    #[test]
    fn an_unreadable_dump_refuses_only_the_replay_of_its_bytes() {
        let text = "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n1 write(3</s/w/a>, \"x\", 1) = 1\n | zz\n".to_string();
        let calls = trace::parse(&text).unwrap();
        assert!(calls[1].unreadable.as_deref().unwrap().contains("an unreadable dump row"));
        assert!(replayed(&[text]).unwrap_err().contains("an unreadable dump row"));
    }

    /// An attached trace's threads are the running process's own, whichever of them prints first:
    /// one writes through a descriptor another opened.
    ///
    /// Revert: replay an attached trace as a line, its first thread the only process → the second
    /// thread's write refuses as never opened.
    #[test]
    fn an_attached_server_s_threads_share_its_descriptors() {
        let text = format!(
            "5 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_APPEND) = 3</s/w/a>\n{}",
            write(6, 3, "/s/w/a", b"+served")
        );
        let calls = trace::parse(&text).unwrap();
        let mut attached = Replay::new(Model::of(&fixture()).unwrap(), root(), 0o022);
        attached.attached(&calls, 4, "/", |_, _| {}).unwrap();
        assert_eq!(data(&attached.model.volatile_image(), "w/a").unwrap(), b"old+served");
        let mut line = Replay::new(Model::of(&fixture()).unwrap(), root(), 0o022);
        assert!(line.line(&calls, "/", |_, _| {}).unwrap_err().contains("never seen opened"));
    }

    /// A server's power loss is reported under its own category and binding, its rows and checks
    /// named for the server, and each run that never reached its cut is listed missing.
    ///
    /// Revert: report a server's states as a client's → the rows land in the client's category;
    /// drop the unreached runs → the cut check lists nothing; count the states between for a
    /// refused scenario → it claims a sweep that never ran.
    #[test]
    fn a_server_s_power_loss_is_reported_as_the_server_s() {
        let graded = Graded {
            grade: crate::oracle::Grade::Healed,
            evidence: Default::default(),
            recoverability: Default::default(),
            steps: vec![],
            readbacks: vec![],
            probes: vec![],
            unextractable: vec![],
        };
        let moment = Moment::Served {
            request: Some(1),
            route: "POST /v1/pallets/{name}".into(),
            when: "as the server died".into(),
        };
        let crash = Crash {
            moment,
            acknowledged: false,
            shared: 1,
            state: State::Durable,
            image: Default::default(),
        };
        let all = vec![ScenarioPower {
            scenario: "lifted".into(),
            not_reached: vec!["the run cut at request 3: never request 3".into()],
            crashes: vec![GradedCrash { crash, op: None, graded, unwatched: None }],
            ..Default::default()
        }];
        let summary = summarize_as(&all, kill::Side::Server);
        assert_eq!(summary.cell, Cell::Run);
        assert_eq!(summary.rows.len(), 1);
        assert_eq!(
            (summary.rows[0].category, summary.rows[0].binding.as_str()),
            (Category::PowerLossServer, "forklift-server")
        );
        assert_eq!(
            summary.rows[0].scenario,
            "lifted power server, run cut at request 2 POST /v1/pallets/{name}: as the server died"
        );
        let checks: Vec<&str> =
            summary.completeness.iter().map(|check| check.check.as_str()).collect();
        assert_eq!(
            checks[..4],
            [
                "server power-loss states",
                "server power-loss soundness",
                "server power-loss states ran",
                "server power-loss cuts reached"
            ]
        );
        assert_eq!(
            checks[4..],
            [
                "server power loss of lifted, states between durable and volatile: metadata committed, data not: requested 0, graded 0 distinct; one file torn: requested 0, graded 0 distinct; seeded variants: requested 0, graded 0 distinct"
            ]
        );
        assert_eq!(
            summary.completeness[3].missing,
            ["lifted: the run cut at request 3: never request 3"]
        );
        let client = summarize(&all);
        assert_eq!(client.rows[0].category, Category::PowerLossClient);
        assert_eq!(client.completeness.len(), 4, "a client's power loss has no cuts");
        // A scenario whose replay refused graded no state, so it claims no states between.
        let refused = vec![ScenarioPower {
            scenario: "lifted".into(),
            refusals: vec!["unmodelled".into()],
            ..Default::default()
        }];
        assert!(
            summarize(&refused)
                .completeness
                .iter()
                .all(|check| !check.check.contains("states between"))
        );
    }

    /// A crash moment's label names its line, so two lines' moments at the same call read apart.
    ///
    /// Revert: leave the line out → both read `stack before fsync at traced call 4`.
    #[test]
    fn a_moment_label_names_its_line() {
        let moment =
            |line| Moment::Synced { line, command: "stack".into(), call: 3, name: "fsync".into() };
        assert_eq!(moment(1).label(), "line 2 stack before fsync at traced call 4");
        assert_ne!(moment(0).label(), moment(1).label());
    }

    /// A copy whose daemon exited is graded unwatched, under a guard and with the reason; one
    /// that watches has no guard; what failed the harness stays an error.
    ///
    /// Revert: refuse an exited daemon → the state fails the run; guard a watched copy → a stop
    /// races the harness's daemon; take a harness failure for an exit → it grades unwatched.
    #[test]
    fn a_copy_no_daemon_would_watch_is_graded_unwatched_under_a_guard() {
        let exited = watching::<(), _>(
            Ok(Err("the fsmonitor daemon exited with code 128 before it watched".into())),
            || "guard",
        )
        .unwrap();
        assert_eq!(
            exited,
            (
                None,
                Some("guard"),
                Some("the fsmonitor daemon exited with code 128 before it watched".to_string())
            )
        );
        assert_eq!(watching(Ok(Ok(Some(()))), || "guard").unwrap(), (Some(()), None, None));
        assert!(
            watching::<(), _>(
                Err(RunError::Io("starting the fsmonitor daemon: EAGAIN".into())),
                || "guard"
            )
            .is_err()
        );
    }

    /// A client's moment names the line it is in or after, which its row pairs by; a server's
    /// names none.
    ///
    /// Revert: name the next line after one → `after line 2` pairs with line 3's operation.
    #[test]
    fn a_moment_names_its_line() {
        assert_eq!(Moment::After { line: 1, command: "stack".into() }.line(), Some(1));
        assert_eq!(Moment::Ending { line: 2, command: "stack".into() }.line(), Some(2));
        assert_eq!(
            Moment::Synced { line: 3, command: "stack".into(), call: 0, name: "fsync".into() }
                .line(),
            Some(3)
        );
        assert_eq!(
            Moment::Served { request: None, route: String::new(), when: String::new() }.line(),
            None
        );
        let point = kill::Point {
            line: 4,
            call: 0,
            command: "stack".into(),
            op: String::new(),
            name: "write".into(),
            aim: kill::Aim::Position,
            when: 1,
            base: String::new(),
            sampled: false,
            target: kill::Identity { detail: String::new(), paths: vec![] },
        };
        assert_eq!(Moment::During { point }.line(), Some(4));
    }

    /// A git subject's power loss is its own: its rows bear its name and binding and pair by the
    /// operation of the crash's line, its missing states and unrun scenarios are git's, and what
    /// refused its replay or failed its states is the run's. The lane's cell is forklift's.
    ///
    /// Revert: pair on the kill lane → the row pairs with a kill row; leave git's refusals
    /// forklift's → a git replay refusal reads as forklift's; take the last subject's cell → the
    /// lane reads run while forklift graded nothing.
    #[test]
    fn a_git_subject_s_power_loss_is_its_own() {
        let graded = Graded {
            grade: crate::oracle::Grade::DataLost,
            evidence: Default::default(),
            recoverability: Default::default(),
            steps: vec![],
            readbacks: vec![],
            probes: vec![],
            unextractable: vec![],
        };
        let crash = Crash {
            moment: Moment::After { line: 0, command: "commit".into() },
            acknowledged: true,
            shared: 1,
            state: State::Durable,
            image: Default::default(),
        };
        let all = vec![
            ScenarioPower {
                scenario: "history".into(),
                subject: Tool::Forklift,
                paired: true,
                not_run: Some("path-bound".into()),
                ..Default::default()
            },
            ScenarioPower {
                scenario: "history".into(),
                subject: Tool::Git,
                paired: true,
                crashes: vec![GradedCrash {
                    crash: crash.clone(),
                    op: Some("record".into()),
                    graded: graded.clone(),
                    unwatched: Some(
                        "the fsmonitor daemon exited with code 128 before it watched".into(),
                    ),
                }],
                ..Default::default()
            },
            ScenarioPower {
                scenario: "branched".into(),
                subject: Tool::Git,
                paired: true,
                refusals: vec!["the replay does not reproduce the run".into()],
                ..Default::default()
            },
            ScenarioPower {
                scenario: "parked".into(),
                subject: Tool::GitTuned,
                not_run: Some("background maintenance".into()),
                ..Default::default()
            },
        ];
        let summary = summarize(&all);
        assert_eq!(
            summary.cell,
            Cell::not_run("no power-loss state was graded"),
            "the lane's cell is forklift's"
        );
        assert_eq!(summary.rows.len(), 1);
        let row = &summary.rows[0];
        assert_eq!((row.subject, row.binding.as_str()), (Tool::Git, "git"));
        assert_eq!(
            row.pairing,
            Some(Pairing {
                scenario: "history".into(),
                target: Target::Fault { lane: FaultLane::Power, op: "record".into() },
                directions: vec![]
            })
        );
        assert_eq!(row.detail.as_deref(), Some("git-power-history.json#/crashes/0/graded"));
        assert!(row.note.as_deref().unwrap().contains("graded without the fsmonitor daemon: the fsmonitor daemon exited with code 128 before it watched"));
        let check = |name: &str| {
            summary
                .completeness
                .iter()
                .find(|check| check.check == name)
                .unwrap_or_else(|| panic!("no check {}", name))
        };
        assert_eq!(
            check("power-loss soundness, git").subject,
            None,
            "what refused git's replay is the run's"
        );
        assert_eq!(
            check("power-loss soundness, git").missing,
            ["branched: the replay does not reproduce the run"]
        );
        assert_eq!(check("power-loss states ran, git").subject, None);
        assert_eq!(check("power-loss states, git").subject, Some(Tool::Git));
        assert_eq!(check("power loss of parked, git-tuned").subject, Some(Tool::GitTuned));
        assert_eq!(
            check("power loss of parked, git-tuned").cell,
            Cell::not_run("background maintenance")
        );
        assert_eq!(check("power-loss states, git-tuned").missing, ["no scenario's power loss ran"]);
        assert_eq!(check("power loss of history").subject, Some(Tool::Forklift));
        assert!(check("power-loss soundness").missing.is_empty());
        // Forklift graded nothing, so the lane is unrun whichever subject comes last.
        assert_eq!(summarize(&all[..2]).cell, Cell::not_run("no power-loss state was graded"));
        // A server's state pairs with nothing, nor does an unpaired scenario's row.
        assert_eq!(summarize_as(&all[1..2], kill::Side::Server).rows[0].pairing, None);
        let unpaired = vec![ScenarioPower {
            scenario: "compacted".into(),
            subject: Tool::Git,
            crashes: vec![GradedCrash {
                crash,
                op: Some("record".into()),
                graded,
                unwatched: None,
            }],
            ..Default::default()
        }];
        assert_eq!(summarize(&unpaired).rows[0].pairing, None);
        assert_eq!(summarize_as(&unpaired, kill::Side::Server).rows[0].pairing, None);
    }

    /// A tuned git's fsmonitor daemon keeps a socket in the work tree, which no scan can hold, and
    /// cookies the trace never sees; the power loss's scans leave both out.
    ///
    /// Revert: scan the copy whole → the socket stops the scan; leave out only the socket → the
    /// cookie folder stands in the scan.
    #[cfg(unix)]
    #[test]
    fn a_daemon_s_own_files_are_left_out_of_the_scan() {
        let name = "git";
        let git = std::env::split_paths(&std::env::var_os("PATH").expect("a PATH"))
            .map(|folder| folder.join(name))
            .find(|path| path.is_file())
            .expect("a git on PATH");
        if !crate::runner::has_fsmonitor_daemon(&git) {
            return;
        }
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let scratch = Scratch::create(&std::env::temp_dir().join(format!(
            "proof-load-daemon-scan-{}-{}",
            std::process::id(),
            nanos
        )))
        .unwrap();
        let search = crate::scrub::search_path(Some(&git), std::env::var_os("PATH"));
        let environment =
            crate::scrub::Environment::scrubbed(&scratch, search, &BTreeMap::new()).unwrap();
        let init = crate::tool::run(
            &crate::tool::Invocation {
                program: git.clone(),
                arguments: vec!["init".into(), "-q".into()],
                directory: scratch.work(),
                limit: std::time::Duration::from_secs(30),
            },
            &scratch,
            &environment,
        )
        .unwrap();
        assert!(init.succeeded());
        let (daemon, _) = crate::runner::FsmonitorDaemon::start(
            &git,
            &scratch.work(),
            &scratch,
            &environment,
            std::time::Duration::from_secs(60),
        )
        .unwrap();
        assert!(
            scan(scratch.root()).unwrap_err().to_string().contains("neither file, folder nor link"),
            "the daemon keeps no socket in the work tree"
        );
        let unscanned = kill::daemon_owned(&scratch);
        assert_eq!(unscanned, ["work/.git/fsmonitor--daemon", "work/.git/fsmonitor--daemon.ipc"]);
        let scanned = scan_except(scratch.root(), &unscanned).unwrap();
        assert!(scanned.contains_key("work/.git/config"));
        assert!(
            scanned.keys().all(|path| !path.contains("fsmonitor--daemon")),
            "{:?}",
            scanned.keys().filter(|path| path.contains("fsmonitor")).collect::<Vec<_>>()
        );
        drop(daemon);
        let _ = remove_tree(scratch.root());
    }

    /// A close_range that unshares first closes in the caller's own copy: the process it shared
    /// the table with keeps its descriptors, whichever of the two made the table.
    ///
    /// Revert: close in the shared table → the other process's write refuses as never opened;
    /// unshare under the caller's own id → the owner's close still reaches the child's table;
    /// unshare a whole process for one thread → its other threads lose their descriptors.
    #[test]
    fn an_unsharing_close_range_leaves_the_shared_table_whole() {
        let text = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n\
            1 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|SIGCHLD) = 9\n\
            9 close_range(3, 4294967295, CLOSE_RANGE_UNSHARE) = 0\n{}",
            write(1, 3, "/s/w/a", b"x")
        );
        assert_eq!(data(&replayed(&[text]).unwrap().volatile_image(), "w/a").unwrap(), b"xld");
        let owner = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n\
            1 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|SIGCHLD) = 9\n\
            1 close_range(3, 4294967295, CLOSE_RANGE_UNSHARE) = 0\n{}",
            write(9, 3, "/s/w/a", b"x")
        );
        assert_eq!(
            data(&replayed(&[owner]).unwrap().volatile_image(), "w/a").unwrap(),
            b"xld",
            "the owner unshared, the child keeps it"
        );
        let threaded = "1 clone(child_stack=0x1, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM) = 2\n\
            2 close_range(3, 4294967295, CLOSE_RANGE_UNSHARE) = 0\n".to_string();
        assert!(replayed(&[threaded]).unwrap_err().contains("many threads"));
    }

    /// A file chmodded since its sync can come back under either mode.
    ///
    /// Revert: take the synced mode always → 0600 never comes back.
    #[test]
    fn a_variant_draws_an_unsynced_mode() {
        let changed = "1 chmod(\"a\", 0600) = 0\n".to_string();
        let model = replayed(&[changed]).unwrap();
        let mut rng = Rng::new(1);
        let modes: BTreeSet<u32> = (0..64)
            .filter_map(|_| match model.variant(&mut rng).get("w/a") {
                Some(Entry::File { mode, .. }) => Some(*mode),
                _ => None,
            })
            .collect();
        assert_eq!(modes, BTreeSet::from([0o600, 0o644]));
    }

    /// A file's hard links come back alike in a variant: one inode holds one state, whichever
    /// name it is reached under.
    ///
    /// Revert: draw each path on its own → `a` and `b` come back with different bytes.
    #[test]
    fn a_variant_draws_a_hard_linked_file_once() {
        let linked = format!(
            "1 link(\"a\", \"b\") = 0\n1 openat(AT_FDCWD</s/w>, \".\", O_RDONLY|O_DIRECTORY) = 4</s/w>\n1 fsync(4</s/w>) = 0\n{}",
            rewrite(false)
        );
        let model = replayed(&[linked]).unwrap();
        let mut rng = Rng::new(3);
        let mut both = 0;
        for _ in 0..64 {
            let variant = model.variant(&mut rng);
            if let (Some(a), Some(b)) = (data(&variant, "w/a"), data(&variant, "w/b")) {
                assert_eq!(a, b);
                both += 1;
            }
        }
        assert!(both > 0, "the synced link is in every variant");
    }

    /// A descriptor on a file another was renamed over is the file it was opened on: strace marks
    /// it deleted, and its path names the newcomer, which the replay does not take for it.
    ///
    /// Revert: look the deleted path up → the fsync refuses as naming another file.
    #[test]
    fn a_descriptor_on_a_replaced_file_holds_the_old_one() {
        let replaced = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_RDONLY) = 3</s/w/a>\n\
            1 openat(AT_FDCWD</s/w>, \"a.tmp\", O_WRONLY|O_CREAT|O_EXCL, 0644) = 4</s/w/a.tmp>\n{}\
            1 rename(\"a.tmp\", \"a\") = 0\n1 fsync(3</s/w/a (deleted)>) = 0\n",
            write(1, 4, "/s/w/a.tmp", b"new")
        );
        let model = replayed(&[replaced]).unwrap();
        assert_eq!(data(&model.volatile_image(), "w/a").unwrap(), b"new");
    }

    /// A file created with no mode strace printed refuses: the replay does not guess one.
    ///
    /// Revert: fall back to 0644 → the replay goes on with a mode the trace never stated.
    #[test]
    fn a_create_with_no_mode_refuses() {
        let unstated =
            "1 openat(AT_FDCWD</s/w>, \"n\", O_WRONLY|O_CREAT) = 3</s/w/n>\n".to_string();
        let refused = replayed(&[unstated]).err().unwrap();
        assert!(refused.contains("no octal mode"), "{}", refused);
    }

    /// An fdatasync makes a file's bytes durable and not its mode; an fsync makes both.
    ///
    /// Revert: promote the whole node on fdatasync → the crash keeps the new mode.
    #[test]
    fn an_fdatasync_keeps_the_synced_mode() {
        let synced = |call: &str| {
            format!(
                "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n1 fchmod(3</s/w/a>, 0600) = 0\n{}1 {}(3</s/w/a>) = 0\n",
                write(1, 3, "/s/w/a", b"new"),
                call
            )
        };
        let durable = replayed(&[synced("fdatasync")]).unwrap().durable_image();
        assert_eq!(durable.get("w/a"), Some(&Entry::File { data: b"new".to_vec(), mode: 0o644 }));
        let durable = replayed(&[synced("fsync")]).unwrap().durable_image();
        assert_eq!(durable.get("w/a"), Some(&Entry::File { data: b"new".to_vec(), mode: 0o600 }));
    }

    /// A file overwritten in place without growing can come back torn there: a prefix of the new
    /// bytes over the synced ones.
    ///
    /// Revert: keep the synced contents of a file that did not grow → only `old` and `new` come
    /// back.
    #[test]
    fn an_overwrite_in_place_tears_in_place() {
        let overwritten = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n{}",
            write(1, 3, "/s/w/a", b"new")
        );
        let model = replayed(&[overwritten]).unwrap();
        let mut rng = Rng::new(5);
        let torn: BTreeSet<Vec<u8>> =
            (0..200).map(|_| data(&model.variant(&mut rng), "w/a").unwrap()).collect();
        assert!(torn.iter().any(|held| held != b"old" && held != b"new"), "{:?}", torn);
        assert!(
            torn.iter()
                .all(|held| (0..=3).any(|landed| held[..landed] == b"new"[..landed]
                    && held[landed..] == b"old"[landed..])),
            "{:?}",
            torn
        );
    }

    /// Files and folders are made under the umask the command started under, or the one it set.
    ///
    /// Revert: assume 022 → the file comes back 0644 under 077.
    #[test]
    fn files_are_made_under_the_umask_in_force() {
        let made = "1 openat(AT_FDCWD</s/w>, \"n\", O_WRONLY|O_CREAT, 0666) = 3</s/w/n>\n1 mkdir(\"d\", 0777) = 0\n";
        let mut replay = Replay::new(Model::of(&fixture()).unwrap(), root(), 0o077);
        replay.line(&trace::parse(made).unwrap(), "/s/w", |_, _| {}).unwrap();
        let image = replay.model.volatile_image();
        assert_eq!(image.get("w/n"), Some(&Entry::File { data: Vec::new(), mode: 0o600 }));
        assert_eq!(image.get("w/d"), Some(&Entry::Dir { mode: 0o700 }));
        let set = format!("1 umask(027) = 022\n{}", made);
        let image = replayed(&[set]).unwrap().volatile_image();
        assert_eq!(image.get("w/n"), Some(&Entry::File { data: Vec::new(), mode: 0o640 }));
        assert_eq!(image.get("w/d"), Some(&Entry::Dir { mode: 0o750 }));
    }

    /// A syncfs through a descriptor into the area makes everything durable; one through a
    /// descriptor outside it refuses, since whether it shares the area's file system is not known.
    ///
    /// Revert: treat every syncfs as sync → the outside one makes the write durable; skip the
    /// outside one → it reads as promising nothing.
    #[test]
    fn a_syncfs_outside_the_area_refuses() {
        let synced = |fd: &str| {
            format!(
                "{}1 openat(AT_FDCWD</s/w>, \"{}\", O_RDONLY) = 4<{}>\n1 syncfs(4<{}>) = 0\n",
                rewrite(false),
                fd,
                fd,
                fd
            )
        };
        assert!(replayed(&[synced("/t/x")]).unwrap_err().contains("may or may not cover"));
        assert_eq!(
            data(&replayed(&[synced("/s/w/a")]).unwrap().durable_image(), "w/a").unwrap(),
            b"new"
        );
    }

    /// A failed close frees its number all the same, and a descriptor strace names as another file
    /// in the area than the one the table holds refuses rather than write the wrong file.
    ///
    /// Revert: skip failed calls → the write lands in `a` through the closed number; trust the
    /// table → the byte meant for `b` lands in `a`.
    #[test]
    fn a_descriptor_is_held_only_while_it_names_its_file() {
        let closed = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n1 close(3</s/w/a>) = -1 EINTR (Interrupted system call)\n{}",
            write(1, 3, "/s/w/a", b"x")
        );
        assert!(replayed(&[closed]).unwrap_err().contains("never seen opened"));
        let other = format!(
            "1 openat(AT_FDCWD</s/w>, \"b\", O_WRONLY|O_CREAT, 0644) = 4</s/w/b>\n1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n{}",
            write(1, 3, "/s/w/b", b"x")
        );
        assert!(replayed(&[other]).unwrap_err().contains("not the file the replay saw opened"));
    }

    /// A crash is graded with the trail it happens on: a state left after a line finished and
    /// again inside the next line, before it changed anything durable, is two crashes, since the
    /// second is graded with that line cut short.
    ///
    /// Revert: key a state by its tree alone → the next line's kill points merge into the crash
    /// after the first line.
    #[test]
    fn one_state_on_two_trails_is_two_crashes() {
        let texts = [rewrite(false), rewrite(false)];
        let calls: Vec<Vec<Call>> = texts.iter().map(|text| trace::parse(text).unwrap()).collect();
        let points: Vec<Vec<Point>> = calls
            .iter()
            .enumerate()
            .map(|(line, calls)| {
                kill::enumerate(
                    calls,
                    line,
                    "stack",
                    &kill::Subject { binary: "/b/forklift".into(), exec_path: None },
                    &root(),
                    "/s/w",
                    |_| true,
                )
                .unwrap()
                .points
            })
            .collect();
        let starts = starts(&texts);
        let lines: Vec<Line> = calls
            .iter()
            .zip(&points)
            .zip(&starts)
            .map(|((calls, points), before)| Line {
                calls,
                command: "stack".into(),
                points: points.iter().collect(),
                before,
            })
            .collect();
        let crashes = durable(
            crashes(&fixture(), &root(), "/s/w", 0o022, &lines, lines.len(), 0, 7).unwrap().crashes,
        );
        assert!(crashes.iter().all(|crash| data(&crash.image, "w/a").unwrap() == b"old"));
        let trails: Vec<(usize, bool)> = crashes.iter().map(|crash| crash.moment.trail()).collect();
        assert_eq!(trails, [(0, true), (1, false), (1, true), (2, false)]);
    }

    /// A file system that commits metadata in order but allocates data late leaves the calls'
    /// names with each file's synced bytes: a new file empty, a renamed one under its new name
    /// with what it held, a rewritten one cut where its truncate cut it.
    ///
    /// Revert: take the bytes from the volatile state → `b` holds `bb`; ignore the cut → `a` comes
    /// back `old` though its truncate landed.
    #[test]
    fn the_ordered_state_has_the_calls_names_and_the_synced_bytes() {
        let created = format!(
            "1 openat(AT_FDCWD</s/w>, \"b\", O_WRONLY|O_CREAT|O_EXCL, 0644) = 3</s/w/b>\n{}1 close(3</s/w/b>) = 0\n1 rename(\"a\", \"c\") = 0\n",
            write(1, 3, "/s/w/b", b"bb")
        );
        let model = replayed(&[created]).unwrap();
        let ordered = model.ordered_image();
        assert_eq!(data(&ordered, "w/b").unwrap(), b"");
        assert_eq!(data(&ordered, "w/c").unwrap(), b"old");
        assert!(!ordered.contains_key("w/a"));
        assert!(model.durable_image().contains_key("w/a"));
        let ordered = replayed(&[rewrite(false)]).unwrap().ordered_image();
        assert_eq!(data(&ordered, "w/a").unwrap(), b"");
    }

    /// No torn form is cut below the synced bytes: below the synced length, or a truncate's cut
    /// since the sync, every form holds what was synced but the half an overwrite in place
    /// rewrote; a form the same as the synced file is left out.
    ///
    /// Revert: floor every form at 0 → an appended file tears to `ol`; drop the cut from the floor
    /// → a rewritten file keeps `old` under the new bytes' zeros; overwrite the file's first half
    /// → a change in its second half tears to the synced bytes and is left out; round the half up
    /// → a one-byte change tears to the whole write; tear in place only a file that did not grow
    /// → the grown file's new header never tears, and neither does a cut file's.
    #[test]
    fn a_torn_file_is_never_cut_below_its_synced_bytes() {
        let forms = |kept: &[u8], made: &[u8], cut| {
            torn_forms(kept, made, cut)
                .into_iter()
                .map(|(form, data)| (form, String::from_utf8(data).unwrap()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            forms(b"old", b"olders", None),
            [(Form::ZeroTail, "old\0\0\0".to_string()), (Form::HalfTail, "olde".to_string())]
        );
        assert_eq!(
            forms(b"old", b"newer", Some(0)),
            [
                (Form::Cut, String::new()),
                (Form::ZeroTail, "\0\0\0\0\0".to_string()),
                (Form::HalfTail, "ne".to_string())
            ]
        );
        assert_eq!(
            forms(b"old", b"olx", Some(2)),
            [(Form::Cut, "ol".to_string()), (Form::ZeroTail, "ol\0".to_string())]
        );
        assert_eq!(forms(b"old", b"new", None), [(Form::HalfOverwritten, "nld".to_string())]);
        // A change of one byte has no half: it lands whole or not at all.
        assert!(forms(b"old", b"olx", None).is_empty());
        // A file cut part way and rewritten below the cut tears in place on the cut base.
        assert_eq!(
            forms(b"abcdefgh", b"XYcd", Some(4)),
            [(Form::Cut, "abcd".to_string()), (Form::HalfOverwritten, "Xbcd".to_string())]
        );
        // A file rewritten in place and grown tears in place too, at its synced length.
        assert_eq!(
            forms(b"HDR1body", b"NEW2bodyMORE", None),
            [
                (Form::ZeroTail, "HDR1body\0\0\0\0".to_string()),
                (Form::HalfTail, "HDR1bodyMO".to_string()),
                (Form::HalfOverwritten, "NER1body".to_string())
            ]
        );
        // Only the changed bytes tear, wherever in the file they lie.
        assert_eq!(
            forms(b"AAAAAAAA", b"AAAAAABB", None),
            [(Form::HalfOverwritten, "AAAAAABA".to_string())]
        );
        assert!(forms(b"old", b"old", None).is_empty());
    }

    /// The crash states of one line, every kind among them.
    fn found(text: &str) -> Found {
        let calls = trace::parse(text).unwrap();
        let points = kill::enumerate(
            &calls,
            0,
            "stack",
            &kill::Subject { binary: "/b/forklift".into(), exec_path: None },
            &root(),
            "/s/w",
            |_| true,
        )
        .unwrap()
        .points;
        let first = fixture();
        let lines = [Line {
            calls: &calls,
            command: "stack".into(),
            points: points.iter().collect(),
            before: &first,
        }];
        crashes(&fixture(), &root(), "/s/w", 0o022, &lines, lines.len(), 0, 0).unwrap()
    }

    /// A torn file is torn under every name the durable tree gives its inode, whatever the calls
    /// renamed it to since, and nothing else in the tree changes.
    ///
    /// Revert: find the names in the volatile tree → the torn bytes land only at `b`, `c` being
    /// a name the durable tree lacks; tear one path of the inode → `b` keeps `old` beside a torn
    /// `a`.
    #[test]
    fn a_file_is_torn_under_every_durable_name_of_its_inode() {
        // The rename is not synced, but the fsync of `d` after it moves the durable state on.
        let text = format!(
            "1 link(\"a\", \"b\") = 0\n1 openat(AT_FDCWD</s/w>, \".\", O_RDONLY|O_DIRECTORY) = 4</s/w>\n1 fsync(4</s/w>) = 0\n\
            1 rename(\"a\", \"c\") = 0\n1 openat(AT_FDCWD</s/w>, \"d\", O_WRONLY|O_CREAT|O_EXCL, 0644) = 5</s/w/d>\n{}1 fsync(5</s/w/d>) = 0\n\
            1 openat(AT_FDCWD</s/w>, \"c\", O_WRONLY|O_APPEND) = 3</s/w/c>\n{}1 close(3</s/w/c>) = 0\n",
            write(1, 5, "/s/w/d", b"d"),
            write(1, 3, "/s/w/c", b"er")
        );
        let torn: Vec<Crash> = found(&text)
            .crashes
            .into_iter()
            .filter(|crash| matches!(crash.state, State::Torn { .. }))
            .collect();
        assert!(!torn.is_empty());
        for crash in &torn {
            assert!(!crash.image.contains_key("w/c"), "{:?}", crash.state);
            let (a, b) = (data(&crash.image, "w/a").unwrap(), data(&crash.image, "w/b").unwrap());
            assert_eq!(a, b);
            assert!(a.starts_with(b"old") && a != b"old");
            assert!(matches!(&crash.state, State::Torn { path, .. } if path == "w/a"));
        }
    }

    /// A file written in many chunks while nothing else changes tears once per form and trail,
    /// from the last chunk, not once per chunk; the count of torn states graded says as much.
    ///
    /// Revert: add each moment's torn forms as it is recorded → a state per chunk and form.
    #[test]
    fn a_file_written_in_chunks_tears_once_per_form() {
        let chunks: String = (0..4).map(|_| write(1, 3, "/s/w/a", b"ab")).collect();
        let text = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_APPEND) = 3</s/w/a>\n{}1 close(3</s/w/a>) = 0\n",
            chunks
        );
        let Found { crashes, requested, .. } = found(&text);
        let torn: Vec<((usize, bool), Form, Vec<u8>)> = crashes
            .iter()
            .filter_map(|crash| match &crash.state {
                State::Torn { form, .. } => {
                    Some((crash.moment.trail(), *form, data(&crash.image, "w/a").unwrap()))
                }
                _ => None,
            })
            .collect();
        let kept: BTreeSet<((usize, bool), Form)> =
            torn.iter().map(|(trail, form, _)| (*trail, *form)).collect();
        assert_eq!(kept.len(), torn.len(), "{:?}", torn);
        // Inside the line, and after it.
        assert_eq!(
            kept.iter().map(|(trail, _)| *trail).collect::<BTreeSet<_>>().len(),
            2,
            "{:?}",
            torn
        );
        for (_, form, held) in &torn {
            match form {
                Form::ZeroTail => assert_eq!(held, b"old\0\0\0\0\0\0\0\0"),
                Form::HalfTail => assert_eq!(held, b"oldabab"),
                other => panic!("{:?}", other),
            }
        }
        assert_eq!(requested.torn.1, torn.len());
        assert!(requested.torn.0 >= requested.torn.1);
    }

    /// A state a more realistic kind also leaves is reported once, as that kind: an ordered
    /// state no different from the durable one is the durable one.
    ///
    /// Revert: keep a state per kind → an ordered state with the durable one's tree is reported.
    #[test]
    fn a_state_two_kinds_leave_is_the_more_realistic_one() {
        let Found { crashes, requested, .. } = found(&rewrite(false));
        let durable: BTreeSet<(String, bool, (usize, bool))> = crashes
            .iter()
            .filter(|crash| crash.state == State::Durable)
            .map(|crash| (digest(&crash.image), crash.acknowledged, crash.moment.trail()))
            .collect();
        let mut ordered = 0;
        for crash in crashes.iter().filter(|crash| crash.state == State::Ordered) {
            assert!(
                !durable.contains(&(
                    digest(&crash.image),
                    crash.acknowledged,
                    crash.moment.trail()
                )),
                "{}",
                crash.moment.label()
            );
            ordered += 1;
        }
        assert!(ordered > 0, "the truncate leaves an ordered state of its own");
        assert_eq!(requested.ordered.1, ordered);
        assert!(requested.ordered.0 > ordered, "every moment asks for one");
    }

    /// A file cut and written back to its synced bytes still tears at the cut: the truncate can
    /// land without the write, in every durable state after it too.
    ///
    /// Revert: tear only files whose bytes differ → once the folder's fsync moves the durable
    /// state on, `a` no longer tears.
    #[test]
    fn a_file_rewritten_to_its_synced_bytes_tears_at_the_cut() {
        // The folder's fsync makes `d` durable; `m` after it keeps the ordered state apart.
        let text = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_TRUNC) = 3</s/w/a>\n{}1 close(3</s/w/a>) = 0\n\
            1 openat(AT_FDCWD</s/w>, \"d\", O_WRONLY|O_CREAT|O_EXCL, 0644) = 5</s/w/d>\n1 close(5</s/w/d>) = 0\n\
            1 openat(AT_FDCWD</s/w>, \".\", O_RDONLY|O_DIRECTORY) = 4</s/w>\n1 fsync(4</s/w>) = 0\n1 mkdir(\"m\", 0755) = 0\n",
            write(1, 3, "/s/w/a", b"old")
        );
        let later: Vec<Vec<u8>> = found(&text)
            .crashes
            .iter()
            .filter(|crash| {
                matches!(crash.state, State::Torn { form: Form::Cut, .. })
                    && crash.image.contains_key("w/d")
            })
            .map(|crash| data(&crash.image, "w/a").unwrap())
            .collect();
        assert!(!later.is_empty());
        assert!(later.iter().all(|held| held.is_empty()));
    }

    /// A state a more realistic kind takes over keeps the moments that already left it, and the
    /// torn states of a span are reported before anything the moment after it leaves.
    ///
    /// Revert: restart the count at the takeover → a seedless run's shared counts drop; flush
    /// after the moment's own states → a torn row follows the next span's durable one.
    #[test]
    fn a_takeover_keeps_its_moments_and_a_span_is_reported_in_order() {
        let mut collector = Collector::new(0, 0, 0);
        let image = std::sync::Arc::new(fixture());
        let moment =
            |call| Moment::Synced { line: 0, command: "stack".into(), call, name: "fsync".into() };
        collector.add(moment(1), image.clone(), "x".into(), false, State::Ordered);
        collector.add(moment(2), image.clone(), "x".into(), false, State::Ordered);
        collector.add(moment(3), image.clone(), "x".into(), false, State::Durable);
        let (crashes, _) = collector.finish();
        assert_eq!(crashes.len(), 1);
        assert_eq!((crashes[0].state.clone(), crashes[0].shared), (State::Durable, 3));
        let chunks: String = (0..2).map(|_| write(1, 3, "/s/w/a", b"ab")).collect();
        let text = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_APPEND) = 3</s/w/a>\n{}1 fsync(3</s/w/a>) = 0\n1 close(3</s/w/a>) = 0\n",
            chunks
        );
        let crashes = found(&text).crashes;
        let synced = crashes
            .iter()
            .position(|crash| {
                crash.state == State::Durable && data(&crash.image, "w/a").unwrap() == b"oldabab"
            })
            .unwrap();
        let torn =
            crashes.iter().rposition(|crash| matches!(crash.state, State::Torn { .. })).unwrap();
        assert!(
            torn < synced,
            "{:?}",
            crashes
                .iter()
                .map(|crash| (crash.moment.label(), crash.state.label()))
                .collect::<Vec<_>>()
        );
    }

    /// A state found without a draw is never reported as a variant: drawing variants leaves every
    /// other crash exactly as a run with none, even when a draw happens to match a later one, and
    /// the variants left are numbered from 1 without a gap.
    ///
    /// Revert: count a durable state into the variant it matches → it is missing from the
    /// durable crashes for some seed; skip the renumbering → a superseded draw leaves a gap.
    #[test]
    fn a_durable_state_a_variant_found_first_stays_durable() {
        // The fsync makes `new` durable; the mkdir after it leaves that state at its own point, so
        // a variant drawn at the fsync that takes `new` matches it.
        let text = format!(
            "{}1 mkdir(\"n\", 0755) = 0\n",
            rewrite(true).replace("1 close(3</s/w/a>) = 0\n", "")
        );
        let calls = trace::parse(&text).unwrap();
        let points = kill::enumerate(
            &calls,
            0,
            "stack",
            &kill::Subject { binary: "/b/forklift".into(), exec_path: None },
            &root(),
            "/s/w",
            |_| true,
        )
        .unwrap()
        .points;
        let first = fixture();
        let lines = [Line {
            calls: &calls,
            command: "stack".into(),
            points: points.iter().collect(),
            before: &first,
        }];
        let durable = |crashes: &[Crash]| -> Vec<(String, usize)> {
            crashes
                .iter()
                .filter(|crash| !matches!(crash.state, State::Seeded { .. }))
                .map(|crash| (crash.moment.label(), crash.shared))
                .collect()
        };
        let plain =
            crashes(&fixture(), &root(), "/s/w", 0o022, &lines, lines.len(), 0, 0).unwrap().crashes;
        let mut matched = false;
        for seed in 0..64 {
            let drawn = crashes(&fixture(), &root(), "/s/w", 0o022, &lines, lines.len(), 8, seed)
                .unwrap()
                .crashes;
            assert_eq!(durable(&drawn), durable(&plain), "seed {}", seed);
            let numbers: Vec<usize> = drawn
                .iter()
                .filter_map(|crash| match crash.state {
                    State::Seeded { number } => Some(number),
                    _ => None,
                })
                .collect();
            assert_eq!(numbers, (1..=numbers.len()).collect::<Vec<_>>(), "seed {}", seed);
            matched |= drawn.len() < plain.len() + 8;
        }
        assert!(matched, "some seed draws a variant that matches a durable state");
    }

    /// pwritev2 at offset -1 writes at the description's offset, RWF_APPEND appends, an O_APPEND
    /// set by fcntl after the open makes later writes append, and so does a positioned write on
    /// an O_APPEND description, as Linux does.
    ///
    /// Revert: read pwritev2's -1 as an offset → the replay refuses; ignore F_SETFL → `+x`
    /// overwrites from the start; honour pwrite64's offset under O_APPEND → `?` lands at 0.
    #[test]
    fn positioned_and_appending_writes_land_where_the_kernel_puts_them() {
        let vectored = |fd: u32, offset: &str, flags: &str, bytes: &[u8]| {
            format!(
                "1 pwritev2({}</s/w/a>, [{{iov_base=\"{}\", iov_len={}}}], 1, {}, {}) = {}\n{}",
                fd,
                String::from_utf8_lossy(bytes),
                bytes.len(),
                offset,
                flags,
                bytes.len(),
                dump(bytes)
            )
        };
        let text = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 4</s/w/a>\n{}{}\
            1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY) = 3</s/w/a>\n\
            1 fcntl(3</s/w/a>, F_SETFL, O_WRONLY|O_APPEND) = 0\n{}{}",
            vectored(4, "-1", "0", b"NE"),
            write(1, 4, "/s/w/a", b"W"),
            write(1, 3, "/s/w/a", b"+x"),
            vectored(4, "0", "RWF_APPEND", b"!")
        );
        let positioned = format!("1 pwrite64(3</s/w/a>, \"?\", 1, 0) = 1\n{}", dump(b"?"));
        let model = replayed(&[format!("{}{}", text, positioned)]).unwrap();
        assert_eq!(data(&model.volatile_image(), "w/a").unwrap(), b"NEW+x!?");
    }

    /// Seeded variants lie between the durable and the volatile state: each entry and file from
    /// one or the other, or a file grown past its synced size with a zero or torn tail. One seed
    /// draws the same variants every time.
    ///
    /// Revert: draw from an unseeded source → two runs of one seed differ.
    #[test]
    fn seeded_variants_lie_between_the_durable_and_the_volatile_state() {
        let line = format!(
            "1 openat(AT_FDCWD</s/w>, \"a\", O_WRONLY|O_APPEND) = 3</s/w/a>\n{}\
            1 openat(AT_FDCWD</s/w>, \"b\", O_WRONLY|O_CREAT, 0644) = 4</s/w/b>\n",
            write(1, 3, "/s/w/a", b"-appended")
        );
        let model = replayed(&[line]).unwrap();
        let mut seen = BTreeSet::new();
        let mut rng = Rng::new(3);
        for _ in 0..64 {
            let variant = model.variant(&mut rng);
            let a = data(&variant, "w/a").unwrap();
            assert!(a.starts_with(b"old") && a.len() <= b"old-appended".len());
            let tail = &a[3..];
            assert!(
                tail.iter().all(|byte| *byte == 0) || b"-appended".starts_with(tail),
                "{:?}",
                a
            );
            assert!(variant.keys().all(|path| ["", "w", "w/a", "w/b"].contains(&path.as_str())));
            seen.insert((a, variant.contains_key("w/b")));
        }
        assert!(seen.len() > 3, "variants differ: {:?}", seen);
        let draw = |seed| {
            let mut rng = Rng::new(seed);
            (0..8).map(|_| model.variant(&mut rng)).collect::<Vec<_>>()
        };
        assert_eq!(draw(5), draw(5));
    }

    /// A tree written out reads back as itself, and is removed whole, its read-only folder too.
    ///
    /// Revert: skip the links → the scan misses `w/l`; remove without making the folders writable
    /// → the read-only folder's file cannot be removed.
    #[cfg(unix)]
    #[test]
    fn a_materialized_tree_scans_back_as_itself() {
        let scratch = std::env::temp_dir().join(format!("proof-load-power-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::write(scratch.join("stale"), b"x").unwrap();
        let mut image = fixture();
        image.insert(String::new(), Entry::Dir { mode: 0o700 });
        image.insert("w/l".into(), Entry::Link { target: "a".into() });
        image.insert("w/x".into(), Entry::File { data: b"#!".to_vec(), mode: 0o755 });
        image.insert("r".into(), Entry::Dir { mode: 0o555 });
        image.insert("r/in".into(), Entry::File { data: vec![], mode: 0o444 });
        materialize(&image, &scratch).unwrap();
        // Written again over its own read-only folder, as a second state over one copy would be.
        materialize(&image, &scratch).unwrap();
        let scanned = scan(&scratch);
        remove_tree(&scratch).unwrap();
        assert_eq!(scanned.unwrap(), image);
        assert!(
            std::fs::symlink_metadata(&scratch).is_err(),
            "the read-only folder is removed too"
        );
    }
}
