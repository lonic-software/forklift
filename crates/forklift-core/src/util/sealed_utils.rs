//! The sealed-by-hash record: the objects a warehouse holds by hash alone, because a parent that
//! is present names them and the remote holds them. A walk that meets one of these absent
//! tolerates the absence and does not descend, as it does for content outside the fetch scope;
//! everything under an absent recorded tree or recipe is tolerated by that same non-descent. A
//! recorded object that is present seals nothing: it is walked like any other. One exception: an
//! unchunked file's content or a chunk that is here only as a delta whose base is lost is held by
//! its record as an absent one is.
//!
//! The record is a log at `<forklift root>/sealed`, shared by every bay. It is appended to, and
//! rewritten whole only atomically (see Writing). It is replayed in order: a record entry adds a
//! hash, a removal entry drops it.
//!
//! ## Format
//!
//! ```text
//! /forklift-sealed 2\n
//! frame*
//! ```
//!
//! Each frame is `magic | length | entries | crc`: the magic is [`FRAME_MAGIC`], the length counts
//! the entries' bytes, and the CRC-32 covers the magic, the length and the entries, all
//! little-endian. An entry is one operation byte ([`SealOp`]) followed by the object's raw 32-byte
//! hash. A frame holds at least one entry and at most [`MAX_FRAME_ENTRIES`], and stands or falls
//! whole: an append of up to that many entries cannot land half-applied. A longer one is written a
//! frame at a time, and lands frame by frame.
//!
//! A reader takes no lock. It stops at the first frame that does not validate, which is how a torn
//! append reads: everything after the last valid frame is ignored. A region of zeros never
//! validates, because the magic is nonzero. Every frame is synced before the next is written (see
//! [`append_locked`]; with fsync turned off this does not hold, and a crash may leave the record
//! damaged rather than torn), so a torn append is the last frame and only that: nothing after it
//! validates, and at most the largest frame's worth of bytes, zeros included, follow the last valid
//! frame. A valid frame anywhere past the last one read, or more bytes than that, is damage inside
//! the log, and fails the read rather than dropping the frames behind it (until `heal` rebuilds the
//! record, see Writing). Two losses cannot be told from a shorter record, so they read as one:
//! damage that leaves no valid frame after it within that many bytes of the end reads as a torn
//! append, and a cut on a frame boundary, however much it drops, leaves a record that is valid as
//! it stands (a commit point outside the log could tell it, at the cost of a second write on every
//! append). Either hides only entries: a lost record reads as a missing object, which `audit` and
//! `heal` report and heal records again where the origin's held history reaches it
//! ([`reseal_utils`](crate::util::reseal_utils)), and a lost removal leaves a present object
//! recorded. That seals nothing while the object is present; were it lost later, it would be held
//! by hash as it was before its refill, on the same premise that the remote holds it, or, where an
//! eviction removed the record because the origin's host withholds the object, on a premise that no
//! longer holds: an eviction or `heal` removes such a record only while its object is present, so
//! once the object is lost its absence stays held until a read fails to refill it. `heal` removes
//! such records (see Removing). A frame that validates but whose entries do not parse fails the
//! read, as does a header naming another version: neither is guessed at.
//!
//! ## Writing
//!
//! Every write takes the ref lock ([`RefLock`]) and re-reads the record under it, so writes are
//! ordered and each one sees the last. A record that does not parse is never written over, except
//! that `heal` rebuilds a damaged one ([`rebuild`]) as its header and the frames before the
//! damage. A header naming another version, or a valid frame whose entries do not parse, is not
//! damage (an intact frame is not what damage leaves), and a record whose first problem is either
//! is never rewritten; one that follows damage is dropped with everything else past it. One whose valid prefix is followed by a torn append is rewritten atomically to that prefix and the
//! new frames: a reader reading the file in pieces must never see a new frame after old torn bytes.
//! The first write creates the record atomically, so its header is never torn. Compaction
//! ([`compact`]) rewrites the log as the set it replays to, which drops no recorded hash. The
//! atomic writes are never staged by a bulk store session (they go through
//! [`file_utils::replace_file_atomically`]): a rename that waited for the session to finish would
//! land over the appends made in between.
//!
//! ## Removing
//!
//! [`unseal`] removes a record once its object can be read here again. Before it goes,
//! the coverage it gave is pushed down: every absent object reached from the present object, by a
//! walk that does not descend into what is absent, is recorded, since an object being recorded
//! means the remote holds its whole closure. The push-down is keyed by hash alone, never by path
//! or scope. Its records are written before the removals, so a crash between the two leaves the
//! object present and recorded, which seals nothing and the next `heal` repairs. The walk runs
//! without the ref lock, under the caller's store-access hold, so nothing it found present is
//! deleted under it; the commit re-reads the record under the ref lock and removes only what is
//! still recorded. An object the walk could not finish keeps its record.
//!
//! ## Bounding
//!
//! An eviction records every object it frees, so the record would grow by each one. [`bound`]
//! gives that back: it drops the record of an absent object that nothing present references, since
//! a walk only meets an object through a parent, and one whose every parent is absent and recorded
//! is never met. "Present" is judged from the roots a sweep keeps (every pallet, haul, tombstone,
//! mirror and trust-pin head, every held head a copy of a pallet ref whose file is gone names,
//! every bay's checkout and in-progress parcels, every staged leaf),
//! plus the parcels the caller names: every parcel they reach references its tree and its parents,
//! and the walk descends every present tree and recipe from there. A present object nothing reaches
//! is garbage a sweep deletes, so what only it references is dropped with it in view. A walk that
//! meets an absent object the record does not hold drops nothing: that is damage, and `heal`'s to
//! judge, not a boundary to compact past.
//!
//! ## Applied redactions
//!
//! An object can be absent for a second reason the record does not hold: a redaction this
//! warehouse applied names it ([`applied_redactions`]). That absence is not the record's: no
//! remote is promised to hold the object, so nothing fetches it, and it is never written into the
//! record (a push-down or a fetch's recording leaves it out). A walk that meets one absent holds it
//! as it holds a recorded one, without descending, and keeps it apart: it is never damage, and
//! never among the absences a caller treats as owed by an origin. [`Tolerated`] carries both sets,
//! kept apart, to every walk that judges an absence; [`read_tolerated`] reads them.
//!
//! A redaction names a file's content, a blob or a recipe, never a tree or a chunk, so the walk
//! holds it only where a file's content sits ([`At::File`]). A tree or a chunk absent under an
//! applied hash, which only a cell naming such a hash by itself could bring about, is judged as if
//! no redaction named it: a chunk no redaction covers, since other files may share it.
//!
//! ## Withheld content
//!
//! A head's host may withhold a file's content ([`withholding`]) while the warehouse's heads keep
//! naming it, so the head may lack it: it never took it, or deleted it. A walk holds such an
//! absence too, where a file's content sits, as it holds a redacted one: never damage, never
//! fetched, and kept apart from both other sets. The record of withheld content only grows, so a
//! walk that leaned on it stays sound once its caller acts on the result.
//!
//! ## Unavailable content
//!
//! A fetch leaves out a file's content its remote's host withholds, and this warehouse records what
//! it lacks of it ([`unavailable`]). A walk holds such an absence where a file's content sits, below
//! a redaction and a withholding and above the sealed record: never damage, never fetched, and
//! never recorded sealed, since no remote serves it. The record shrinks only by an entry whose
//! object is present, which a walk walks, or under exclusive store access, which no walk under the
//! shared hold overlaps.

use crate::enums::dir_entry_type::DirEntryType;
use crate::enums::object_type::ObjectType;
use crate::error::{CoreError, RefusalCode};
use crate::globals;
use crate::util::applied_redactions::AppliedSet;
use crate::util::lock_utils::{RefLock, StoreAccessExclusive, StoreAccessLock};
use crate::util::unavailable::{self, UnavailableSet};
use crate::util::withholding::{self, WithheldSet};
use crate::util::{
    applied_redactions, audit_utils, bay_utils, file_utils, object_utils, office_utils,
    origin_move, origin_utils, pack_utils, record_utils, recovery_utils, sign_utils,
    whole_objects::{self, HeldWhole},
};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};

/// The record's file name under the shared forklift root.
const FILE_NAME_SEALED: &str = "sealed";

/// The [`record_utils`] kind and version of the record's header line.
const SEALED_RECORD: &str = "sealed";
const SEALED_VERSION: u32 = 2;

/// Opens every frame. Nonzero, so a zero-filled region left by a crash never reads as a frame.
pub const FRAME_MAGIC: u32 = 0x5345_414C;

/// The bytes of a frame around its entries: magic and length before them, the CRC after.
const FRAME_OVERHEAD: usize = 12;

/// The length of an object hash, in bytes.
const HASH_LEN: usize = 32;

/// The length of one entry: an operation byte and a hash.
const ENTRY_LEN: usize = 1 + HASH_LEN;

/// The most entries one frame holds. A longer append writes several frames.
pub const MAX_FRAME_ENTRIES: usize = 1024;

/// The length of the largest frame.
const MAX_FRAME_LEN: usize = FRAME_OVERHEAD + MAX_FRAME_ENTRIES * ENTRY_LEN;

/// What one frame does to the hash it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealOp {
    /// The object is held by hash alone from here on.
    Record,
    /// The object is no longer held by hash alone.
    Remove,
}

impl SealOp {
    fn to_byte(self) -> u8 {
        match self {
            SealOp::Record => 1,
            SealOp::Remove => 2,
        }
    }

    fn from_byte(byte: u8) -> Option<SealOp> {
        match byte {
            1 => Some(SealOp::Record),
            2 => Some(SealOp::Remove),
            _ => None,
        }
    }
}

/// The hashes the record holds after replaying every valid frame.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealedSet {
    hashes: HashSet<String>,
}

impl SealedSet {
    /// Whether `hash` is recorded.
    pub fn contains(&self, hash: &str) -> bool {
        self.hashes.contains(hash)
    }

    /// Whether nothing is recorded.
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// How many hashes are recorded.
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    /// Whether every hash `earlier` holds is still recorded here: only an entry's removal can
    /// undo what a check that leaned on `earlier` accepted.
    pub fn holds_all_of(&self, earlier: &SealedSet) -> bool {
        earlier.hashes.is_subset(&self.hashes)
    }

    /// Apply one entry, as replaying its frame does.
    fn apply(&mut self, op: SealOp, hash: String) {
        match op {
            SealOp::Record => self.hashes.insert(hash),
            SealOp::Remove => self.hashes.remove(&hash),
        };
    }
}

/// A parsed record: its replayed set, and how many leading bytes are the header and valid frames.
/// A writer that finds bytes past `valid_len` rewrites the file to that prefix and its new frames.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedSealed {
    pub set: SealedSet,
    pub valid_len: usize,
}

/// The path of the record.
pub fn sealed_path() -> PathBuf {
    globals::forklift_root().join(FILE_NAME_SEALED)
}

/// The length of a frame of `entries` entries.
#[cfg(test)]
pub(crate) fn frame_len(entries: usize) -> usize {
    FRAME_OVERHEAD + entries * ENTRY_LEN
}

/// The header line a record opens with, line ending included.
pub fn header_bytes() -> Vec<u8> {
    let mut header = record_utils::header(SEALED_RECORD, SEALED_VERSION).into_bytes();
    header.push(b'\n');
    header
}

/// Encode one frame that applies `op` to `hash`.
///
/// # Arguments
/// * `op`   - What the frame does.
/// * `hash` - The object's hash, as lowercase hex.
///
/// # Returns
/// * `Ok(Vec<u8>)` - The frame's bytes.
/// * `Err(String)` - If `hash` is not a 32-byte lowercase hex hash.
pub fn encode_frame(op: SealOp, hash: &str) -> Result<Vec<u8>, String> {
    encode_frames(&[(op, hash)]).map(|frames| frames.concat())
}

/// Encode `ops` as frames of at most [`MAX_FRAME_ENTRIES`] entries each, in order.
///
/// # Returns
/// * `Ok(Vec<Vec<u8>>)` - Each frame's bytes (none for no ops).
/// * `Err(String)`      - If a hash is not a 32-byte lowercase hex hash.
fn encode_frames(ops: &[(SealOp, &str)]) -> Result<Vec<Vec<u8>>, String> {
    let mut frames = Vec::new();

    for batch in ops.chunks(MAX_FRAME_ENTRIES) {
        let mut entries = Vec::with_capacity(batch.len() * ENTRY_LEN);
        for (op, hash) in batch {
            // Lowercase only, the spelling a replay gives back, so a caller's set and the record's agree.
            let raw = sign_utils::from_hex(hash)
                .filter(|raw| raw.len() == HASH_LEN && sign_utils::to_hex(raw) == *hash)
                .ok_or_else(|| {
                    format!("\"{}\" is not an object hash (64 lowercase hex characters).", hash)
                })?;
            entries.push(op.to_byte());
            entries.extend_from_slice(&raw);
        }

        let mut frame = Vec::with_capacity(FRAME_OVERHEAD + entries.len());
        frame.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
        frame.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        frame.extend_from_slice(&entries);
        let crc = crc32fast::hash(&frame);
        frame.extend_from_slice(&crc.to_le_bytes());
        frames.push(frame);
    }

    Ok(frames)
}

/// The entries of the frame at the start of `bytes` and the frame's whole length, or `None` when no
/// valid frame starts there: too few bytes, the wrong magic, a zero length, or a CRC mismatch.
fn read_frame(bytes: &[u8]) -> Option<(&[u8], usize)> {
    let word = |at: usize| -> Option<u32> {
        bytes.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().expect("four bytes")))
    };

    if word(0)? != FRAME_MAGIC {
        return None;
    }

    let length = word(4)? as usize;
    if length == 0 {
        return None;
    }

    let entry_end = 8usize.checked_add(length)?;
    let stored_crc = word(entry_end)?;
    if crc32fast::hash(&bytes[..entry_end]) != stored_crc {
        return None;
    }

    Some((&bytes[8..entry_end], entry_end + 4))
}

/// Whether `unread`, everything after the last valid frame, is what a torn append leaves: one
/// frame's worth of bytes at most, zeros included (a crash can extend the file over the write it
/// cut short, and no further), and no valid frame among them, since a frame is synced before the
/// next is written. The torn frame's own header is not trusted for its length: a header torn
/// inside its length field can name a shorter one.
fn is_torn_tail(unread: &[u8]) -> bool {
    unread.len() <= MAX_FRAME_LEN
        && !(0..unread.len()).any(|at| read_frame(&unread[at..]).is_some())
}

/// Whether a frame may declare `length` bytes of entries: a whole number of them, at least one,
/// at most [`MAX_FRAME_ENTRIES`].
fn is_entries_len(length: usize) -> bool {
    length > 0 && length.is_multiple_of(ENTRY_LEN) && length / ENTRY_LEN <= MAX_FRAME_ENTRIES
}

/// Why a record's bytes do not parse.
#[derive(Debug, PartialEq, Eq)]
enum Unparsed {
    /// Damage: the header is missing, or what follows the valid frames is not what an interrupted
    /// write leaves. A write with fsync off, a failed sync followed by a later append, or stale
    /// blocks after a crash can leave it. The first `valid_len` bytes are the header and the frames
    /// before the damage (none when the header is missing), which [`rebuild`] rewrites the record to.
    Damaged { reason: String, valid_len: usize },

    /// A header naming another version: that version wrote the record. Never rewritten.
    OtherVersion(String),

    /// A frame whose CRC holds over entries this version's header does not define, before any
    /// damage. An intact frame is not what damage leaves, and no version is named to read it, so
    /// the record is never rewritten.
    Unreadable(String),
}

impl Unparsed {
    fn reason(&self) -> &str {
        match self {
            Unparsed::Damaged { reason, .. }
            | Unparsed::OtherVersion(reason)
            | Unparsed::Unreadable(reason) => reason,
        }
    }
}

/// Parse a record's bytes (see the module doc comment for the format).
///
/// # Returns
/// * `Ok(ParsedSealed)` - The replayed set and the length of the valid prefix.
/// * `Err(String)`      - If the header is missing or names another version, a valid frame
///   is of a size no frame has or holds an entry that does not parse, or
///   what follows the last valid frame is not a torn append: more than one
///   frame's worth of bytes, or a valid frame among them. Phrased to follow "The record ".
pub fn parse(bytes: &[u8]) -> Result<ParsedSealed, String> {
    parse_classified(bytes).map_err(|unparsed| unparsed.reason().to_string())
}

/// [`parse`], telling damage, which [`rebuild`] repairs, from what this version does not read.
fn parse_classified(bytes: &[u8]) -> Result<ParsedSealed, Unparsed> {
    let header = header_bytes();

    if !bytes.starts_with(&header) {
        let tag = format!("/forklift-{} ", SEALED_RECORD);
        let first = bytes.split(|&b| b == b'\n').next().unwrap_or_default();
        return Err(if first.starts_with(tag.as_bytes()) {
            Unparsed::OtherVersion(format!(
                "is in a format this version of Forklift does not know (\"{}\").",
                String::from_utf8_lossy(first)
            ))
        } else {
            Unparsed::Damaged {
                reason: "does not open with its header, so it is not a sealed-object record."
                    .to_string(),
                valid_len: 0,
            }
        });
    }

    let mut set = SealedSet::default();
    let mut offset = header.len();

    while let Some((entries, frame_len)) = read_frame(&bytes[offset..]) {
        let unreadable = |at: usize| {
            Unparsed::Unreadable(format!(
                "holds an entry at byte {} that this version of Forklift cannot read.",
                at
            ))
        };

        if !is_entries_len(entries.len()) {
            return Err(Unparsed::Unreadable(format!(
                "holds a frame at byte {} of a size no frame has.",
                offset
            )));
        }

        for (index, entry) in entries.chunks(ENTRY_LEN).enumerate() {
            let op = SealOp::from_byte(entry[0])
                .ok_or_else(|| unreadable(offset + 8 + index * ENTRY_LEN))?;
            set.apply(op, sign_utils::to_hex(&entry[1..]));
        }

        offset += frame_len;
    }

    // A torn append leaves at most one frame's bytes, zeros the filesystem extended the file with
    // included. Anything longer is not a torn tail: the frames behind it would be lost.
    if !is_torn_tail(&bytes[offset..]) {
        return Err(Unparsed::Damaged {
            reason: format!(
                "is damaged at byte {}: what follows it is not what an interrupted write leaves.",
                offset
            ),
            valid_len: offset,
        });
    }

    Ok(ParsedSealed { set, valid_len: offset })
}

/// Read the record. A warehouse without one has sealed nothing.
///
/// # Returns
/// * `Ok(SealedSet)` - The recorded hashes (empty when there is no record).
/// * `Err(String)`   - If the record cannot be read or parsed.
pub fn read_sealed() -> Result<SealedSet, String> {
    let path = sealed_path();

    Ok(match read_record(&path)? {
        Some((_, parsed)) => parsed.set,
        None => SealedSet::default(),
    })
}

/// Why a walk may meet an object absent without that being damage (see Applied redactions and
/// Withheld content and Unavailable content in the module doc comment): the sealed record holds it,
/// a redaction this warehouse applied names it, its head withholds it, or its remote's host does
/// and this warehouse recorded it unavailable. The four are kept apart, since only the sealed
/// record leans on a remote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tolerated {
    pub sealed: SealedSet,
    pub applied: AppliedSet,
    pub withheld: WithheldSet,
    pub unavailable: UnavailableSet,
}

/// Which set holds an absent object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// The sealed record: the remote holds it, and a read may fetch it.
    Sealed,
    /// An applied redaction: nobody is promised to hold it, and nothing fetches it.
    Redacted,
    /// Withheld by this warehouse's head: it serves and takes none of it, and nothing fetches it.
    Withheld,
    /// Recorded unavailable: the remote's host withholds it, so nothing fetches it.
    Unavailable,
}

/// Where a walk meets an object: what an applied redaction may hold there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// A file's content, a blob or a recipe: what a redaction names.
    File,
    /// A tree.
    Tree,
    /// A chunk of a recipe.
    Chunk,
}

impl Tolerated {
    /// Only the applied redactions and the withheld content: for a warehouse whose every other
    /// object must be present, and that records nothing unavailable.
    pub fn removed_only(applied: AppliedSet, withheld: WithheldSet) -> Tolerated {
        Tolerated {
            sealed: SealedSet::default(),
            applied,
            withheld,
            unavailable: UnavailableSet::default(),
        }
    }

    /// Which set holds `hash`, met `at`, if any does. An applied redaction, and then withheld
    /// content, and then unavailable content, holds a file's content only (see Applied redactions
    /// in the module doc comment), and there wins over a record of the same hash: nothing fetches
    /// any. A redaction wins over a withholding, since it is for good, and this head's withholding
    /// over a remote's. Checks no presence: a held object the store has whole is held by nothing, and
    /// walked.
    pub fn held(&self, hash: &str, at: At) -> Option<Held> {
        if at == At::File && self.applied.contains(hash) {
            Some(Held::Redacted)
        } else if at == At::File && self.withheld.contains(hash) {
            Some(Held::Withheld)
        } else if at == At::File && self.unavailable.contains(hash) {
            Some(Held::Unavailable)
        } else if self.sealed.contains(hash) {
            Some(Held::Sealed)
        } else {
            None
        }
    }

    /// Whether no set holds anything.
    pub fn is_empty(&self) -> bool {
        self.sealed.is_empty()
            && self.applied.is_empty()
            && self.withheld.is_empty()
            && self.unavailable.is_empty()
    }
}

/// Read the sealed record, the applied redactions, the withheld content and the unavailable
/// content, for a walk that judges an absence.
///
/// # Returns
/// * `Ok(Tolerated)` - The four sets.
/// * `Err(String)`   - If any record cannot be read or parsed.
pub fn read_tolerated() -> Result<Tolerated, String> {
    Ok(Tolerated { sealed: read_sealed()?, ..read_removed()? })
}

/// Read the records a walk of a head's closure judges an absence by, as the warehouse's mode
/// decides: [`read_tolerated`] where content may be absent, else [`read_removed`]. The one reader
/// for every judge of a closure, so a put-back's basis tolerates what the walk it stands in for
/// would.
///
/// # Arguments
/// * `content_may_be_absent` - Whether this warehouse may lack content by design
///   ([`content_may_be_absent`](crate::util::scope_utils::content_may_be_absent)).
///
/// # Returns
/// * `Ok(Tolerated)` - The sets.
/// * `Err(String)`   - If any record cannot be read or parsed.
pub fn read_tolerated_for(content_may_be_absent: bool) -> Result<Tolerated, String> {
    match content_may_be_absent {
        true => read_tolerated(),
        false => read_removed(),
    }
}

/// Read the applied redactions, the withheld content and the unavailable content, for a walk in a
/// warehouse whose every other object must be present.
///
/// # Returns
/// * `Ok(Tolerated)` - The three sets, and an empty sealed set.
/// * `Err(String)`   - If any record cannot be read or parsed.
pub fn read_removed() -> Result<Tolerated, String> {
    Ok(Tolerated {
        unavailable: unavailable::read_unavailable()?,
        ..Tolerated::removed_only(
            applied_redactions::read_applied()?,
            withholding::read_withheld()?,
        )
    })
}

/// Read the applied redactions and the withheld content alone, for a server's push gate: a served
/// root lacks nothing its unavailable record lists, so a push never leans on that record, and both
/// of these only ever grow.
///
/// # Returns
/// * `Ok(Tolerated)` - The two sets, and empty sealed and unavailable sets.
/// * `Err(String)`   - If either record cannot be read or parsed.
pub fn read_redacted_and_withheld() -> Result<Tolerated, String> {
    Ok(Tolerated::removed_only(applied_redactions::read_applied()?, withholding::read_withheld()?))
}

/// Read and parse the record at `path`.
///
/// # Returns
/// * `Ok(Some((bytes, parsed)))` - The record's bytes and what they parse to.
/// * `Ok(None)`                  - There is no record.
/// * `Err(String)`               - If the record cannot be read or parsed.
fn read_record(path: &Path) -> Result<Option<(Vec<u8>, ParsedSealed)>, String> {
    match std::fs::read(path) {
        Ok(bytes) => match parse_classified(&bytes) {
            Ok(parsed) => Ok(Some((bytes, parsed))),
            // Coded, so a server answers it as damage only its operator mends; heal is the next
            // step only for the damage `rebuild` mends.
            Err(unparsed) => Err(CoreError::refusal(
                RefusalCode::SealedDamaged,
                format!(
                    "The sealed-object record \"{}\" {} {}",
                    path.to_string_lossy(),
                    unparsed.reason(),
                    match &unparsed {
                        Unparsed::Damaged { valid_len: 0, .. } => "Heal rebuilds it empty: \
                            every record in it is dropped, and an absent object it held by hash then \
                            reads as missing.",
                        Unparsed::Damaged { .. } => "Heal rebuilds it from the part before the \
                            damage and reports what it drops.",
                        Unparsed::OtherVersion(_) => "Use the version of Forklift that wrote it: this one \
                            never writes over it.",
                        Unparsed::Unreadable(_) => "Nothing rebuilds an intact frame this version cannot \
                            read: restore the record from a good copy.",
                    }
                ),
                match &unparsed {
                    Unparsed::Damaged { .. } => "forklift heal",
                    Unparsed::OtherVersion(_) | Unparsed::Unreadable(_) => "",
                },
            ).into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "Error while reading the sealed-object record \"{}\": {}",
            path.to_string_lossy(),
            e
        )),
    }
}

/// What [`rebuild`] dropped from a damaged record.
#[derive(Debug, PartialEq, Eq)]
pub struct Rebuilt {
    /// The byte the damage starts at: everything before it was kept.
    pub at: usize,

    /// How many bytes from there on were dropped.
    pub dropped_bytes: usize,
}

/// [`rebuild_locked`] under a ref lock it takes and releases, taken only when a read without it
/// finds the record damaged: a sound record, the usual case, waits on no writer. A record that
/// cannot be read at all is not known to be damaged, so it is left to the readers after this,
/// each of which says what it could not read.
///
/// # Returns
/// * `Ok(Some(Rebuilt))` - The record was damaged and now holds what it held before the damage.
/// * `Ok(None)`          - There is no record, it is not damaged, or it cannot be read.
/// * `Err(String)`       - The record is damaged and could not be rebuilt.
pub fn rebuild() -> Result<Option<Rebuilt>, String> {
    let Ok(bytes) = std::fs::read(sealed_path()) else {
        return Ok(None);
    };
    if !matches!(parse_classified(&bytes), Err(Unparsed::Damaged { .. })) {
        return Ok(None);
    }

    let lock = RefLock::acquire().map_err(|error| {
        format!("The sealed-object record is damaged and could not be rebuilt: {}", error)
    })?;
    rebuild_locked(&lock)
}

/// Rewrite a damaged record, atomically, as its header and the frames before the damage.
///
/// Only damage is rewritten (see [`parse`]): a record that reads, a torn append included, is left
/// for the next write, and one this version does not read is left as it is. The frames are kept
/// as they were and nothing past the damage is salvaged, though intact frames may follow it: their
/// order against the entries lost in the damage cannot be known, and a frame from stale blocks
/// could record a hash again. Dropping entries can only lose what the log can already lose (see
/// the module doc comment): a dropped record reads as a missing object, which every walk reports,
/// and a dropped removal leaves a present object recorded, which `heal` removes.
///
/// # Returns
/// * `Ok(Some(Rebuilt))` - The record was damaged and now holds what it held before the damage.
/// * `Ok(None)`          - There is no record, it is not damaged, or it cannot be read (which the
///   record's readers report, as [`rebuild`] leaves them to).
/// * `Err(String)`       - If the rewrite fails. A rewrite that fails after its rename has still
///   replaced the record, so the message says what the rewrite drops.
fn rebuild_locked(lock: &RefLock) -> Result<Option<Rebuilt>, String> {
    let path = sealed_path();
    let Ok(bytes) = std::fs::read(&path) else {
        return Ok(None);
    };

    let Err(Unparsed::Damaged { valid_len, .. }) = parse_classified(&bytes) else {
        return Ok(None);
    };

    origin_move::refuse_if_pending(lock)?;

    let rebuilt = match valid_len {
        0 => header_bytes(),
        _ => bytes[..valid_len].to_vec(),
    };
    file_utils::replace_file_atomically(&path, &rebuilt).map_err(|error| format!(
        "Rebuilding the damaged sealed-object record, which drops the {} byte(s) from byte {} on, \
        failed, though the rewrite may have landed. {}",
        bytes.len() - valid_len, valid_len, error
    ))?;

    Ok(Some(Rebuilt { at: valid_len, dropped_bytes: bytes.len() - valid_len }))
}

/// [`append_locked`] under a ref lock it takes and releases.
pub fn append(ops: &[(SealOp, &str)]) -> Result<SealedSet, String> {
    let lock = RefLock::acquire()?;
    append_locked(&lock, ops)
}

/// Apply `ops` to the record, in order, for a caller that holds the ref lock.
///
/// The record is re-read under the lock first. A record that does not parse is left as it is. With
/// no record yet, it is created holding `ops`, atomically. When a torn append follows the valid
/// frames, the record is rewritten atomically to them and `ops`, which drops the torn bytes, and a
/// reader that read the old file in pieces never sees new frames after them. Otherwise the frames
/// are appended, each synced before the next is written, so a torn append can only ever be the
/// last frame. Every way, `ops` are on disk when this returns, unless fsync is turned off, when a
/// crash may leave the record damaged.
///
/// # Arguments
/// * `lock` - The held ref lock, which orders this write against every other.
/// * `ops`  - What to record and remove, in order. None writes nothing.
///
/// # Returns
/// * `Ok(SealedSet)` - The set the record now replays to. A `Record` naming a redaction this
///   warehouse applied is dropped, never written: its absence is not held by
///   a remote.
/// * `Err(String)`   - If a hash is not an object hash, the record cannot be read or parsed, the
///   record of applied redactions cannot be read when `ops` record anything,
///   an entry would be added where no origin is recorded, a move of the
///   origin is pending (`origin_move_pending`), or the write fails. Nothing is
///   written in the first five cases. A failed
///   write may still have landed: some of its frames whole (and perhaps a
///   torn one, which the next write drops), or the whole new record when the
///   create failed after its rename. Read the record back to learn which.
pub fn append_locked(lock: &RefLock, ops: &[(SealOp, &str)]) -> Result<SealedSet, String> {
    let ops: Vec<(SealOp, String)> = ops.iter().map(|(op, hash)| (*op, hash.to_string())).collect();
    append_decided_locked(lock, Entries::Claimed, |_| Ok(ops))
}

/// Record every absence in the closures of `roots` the record does not already hold: a root that
/// is absent itself, and beneath one that is present, every absent object its present closure
/// reaches. A root can be present above absent subtrees and blobs when a fetch of its closure
/// stopped partway. The closures are walked before the ref lock is taken, then what is already
/// recorded is judged on the record as it is re-read under the lock, so a concurrent writer's
/// entry is not written twice. Synced when this returns, as [`append_locked`] is; nothing is
/// written when nothing is absent. A file or chunk that cannot be rebuilt counts as absent
/// ([`is_held`]).
///
/// # Returns
/// * `Ok(())`      - Every absence is recorded.
/// * `Err(String)` - If a present closure cannot be walked, or as [`append_locked`].
pub fn record_absences_under(roots: &[String]) -> Result<(), String> {
    let mut absent: Vec<String> = Vec::new();
    let mut closed: HashSet<String> = HashSet::new();
    let held = HeldWhole::raw();

    for root in roots {
        if !is_present(root)? {
            absent.push(root.clone());
        } else if !closed.contains(root) {
            let walk = closure_absences(root, &closed, &held)
                .map_err(|why| format!("Could not walk the content of {}: {}", root, why))?;
            absent.extend(walk.absent);
            closed.extend(walk.walked);
        }
    }

    if absent.is_empty() {
        return Ok(());
    }

    let lock = RefLock::acquire()?;

    append_decided_locked(&lock, Entries::Claimed, |set| {
        let mut written: HashSet<&str> = HashSet::new();

        Ok(absent
            .iter()
            .filter(|hash| !set.contains(hash) && written.insert(hash.as_str()))
            .map(|hash| (SealOp::Record, hash.clone()))
            .collect())
    })?;

    Ok(())
}

/// Record each of `absent`, objects a caller found absent and judged held by the origin, that the
/// record does not already hold: those alone, never anything beneath them, which [`record_absences_under`]
/// would walk. What is already recorded is judged on the record as it is re-read under the ref lock
/// this takes, so a concurrent writer's entry is not written twice. Synced when this returns, as
/// [`append_locked`] is.
///
/// # Returns
/// * `Ok(Vec<String>)` - The entries this wrote: one already recorded, or one an applied redaction or
///   the unavailable record names, is left out, as the append never writes it.
/// * `Err(String)`     - As [`append_locked`].
pub fn record_held_absences(absent: &[String]) -> Result<Vec<String>, String> {
    if absent.is_empty() {
        return Ok(Vec::new());
    }

    let lock = RefLock::acquire()?;
    let mut asked = Vec::new();

    let set = append_decided_locked(&lock, Entries::Claimed, |set| {
        let mut written: HashSet<&str> = HashSet::new();
        let ops: Vec<(SealOp, String)> = absent
            .iter()
            .filter(|hash| !set.contains(hash) && written.insert(hash.as_str()))
            .map(|hash| (SealOp::Record, hash.clone()))
            .collect();
        asked = ops.iter().map(|(_, hash)| hash.clone()).collect();
        Ok(ops)
    })?;

    // The append drops what another record already accounts for, so only what landed is reported,
    // judged on the set it wrote under the lock rather than on a second read.
    Ok(asked.into_iter().filter(|hash| set.contains(hash)).collect())
}

/// Remove the records of those of `filled` the record holds, under a ref lock it takes and
/// releases. Unlike [`unseal`] this pushes nothing down, so the caller must have just made the
/// whole closure of each present: every tree and file of it, not a part. Judged
/// on the record as it is re-read under the lock; nothing is written when none is recorded.
///
/// # Returns
/// * `Ok(())`      - None of `filled` is recorded.
/// * `Err(String)` - As [`append_locked`].
pub fn forget_filled<'a>(filled: impl Iterator<Item = &'a String>) -> Result<(), String> {
    let lock = RefLock::acquire()?;

    append_decided_locked(&lock, Entries::PushedDown, |set| {
        Ok(filled
            .filter(|hash| set.contains(hash))
            .map(|hash| (SealOp::Remove, hash.clone()))
            .collect())
    })?;

    Ok(())
}

/// What the entries an append adds stand on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Entries {
    /// New claims that the origin holds each object, so an origin must be recorded.
    Claimed,
    /// Coverage pushed down from entries already recorded, which carry the claim beneath them; a
    /// warehouse with no origin may hold such entries (an `unseal` there must still remove them).
    PushedDown,
}

/// [`append_locked`] with the ops decided from the set the record replays to when it is re-read
/// under the lock, so a decision about what is recorded is made on what is recorded.
fn append_decided_locked(
    lock: &RefLock,
    entries: Entries,
    decide: impl FnOnce(&SealedSet) -> Result<Vec<(SealOp, String)>, String>,
) -> Result<SealedSet, String> {
    let path = sealed_path();
    let existing = read_record(&path)?;

    // A prefix to rewrite the record from: the header when there is no record, the valid frames
    // when a torn append follows them, and none when the frames can be appended in place.
    let (rewrite_from, mut set) = match existing {
        Some((mut bytes, parsed)) => {
            let torn = parsed.valid_len < bytes.len();
            bytes.truncate(parsed.valid_len);
            (torn.then_some(bytes), parsed.set)
        }
        None => (Some(header_bytes()), SealedSet::default()),
    };

    let ops = decide(&set)?;

    // An absence an applied redaction names, or one recorded unavailable, is never claimed held by
    // a remote, whatever a caller decided. Both records are read here, under the ref lock each is
    // added to under, so a redaction applied or content recorded unavailable between a caller's
    // walk and this append is still seen.
    let ops = if ops.iter().any(|(op, _)| *op == SealOp::Record) {
        let applied = applied_redactions::read_applied()?;
        let unavailable = unavailable::read_unavailable()?;
        ops.into_iter()
            .filter(|(op, hash)| {
                *op != SealOp::Record || !(applied.contains(hash) || unavailable.contains(hash))
            })
            .collect()
    } else {
        ops
    };

    // An entry says the origin holds the object, so no new claim is added where no origin is
    // recorded: a full warehouse, or a partial one whose record is gone. Removals stand on their
    // own, and a push-down only moves a claim already recorded.
    if entries == Entries::Claimed
        && ops.iter().any(|(op, _)| *op == SealOp::Record)
        && origin_utils::read_origin()?.is_none()
    {
        return Err(format!(
            "This warehouse records no origin, so nothing can be recorded as held by hash: no remote \
            is known to hold it. The record \"{}\" was not changed.",
            path.to_string_lossy()
        ));
    }

    let borrowed: Vec<(SealOp, &str)> = ops.iter().map(|(op, hash)| (*op, hash.as_str())).collect();
    let frames = encode_frames(&borrowed)?;

    for (op, hash) in ops {
        set.apply(op, hash);
    }

    if frames.is_empty() {
        return Ok(set);
    }

    origin_move::refuse_if_pending(lock)?;

    match rewrite_from {
        Some(mut prefix) => {
            prefix.extend(frames.concat());
            file_utils::replace_file_atomically(&path, &prefix)?;
        }
        None => append_frames(&path, &frames)?,
    }

    Ok(set)
}

/// Append `frames` to the end of the record at `path`, syncing each before writing the next.
fn append_frames(path: &Path, frames: &[Vec<u8>]) -> Result<(), String> {
    let failed = |e: std::io::Error| {
        format!(
            "Error while appending to the sealed-object record \"{}\": {}",
            path.to_string_lossy(),
            e
        )
    };

    // A write handle that is not an append-only one: Windows flushes only a handle opened for
    // writing. The ref lock keeps every other writer out, so the end found here stays the end.
    let mut file = std::fs::OpenOptions::new().write(true).open(path).map_err(failed)?;
    file.seek(std::io::SeekFrom::End(0)).map_err(failed)?;

    for frame in frames {
        file.write_all(frame).map_err(failed)?;

        if file_utils::fsync_enabled() {
            file.sync_all().map_err(failed)?;
        }
    }

    Ok(())
}

/// [`compact_locked`] under a ref lock it takes and releases.
pub fn compact() -> Result<SealedSet, String> {
    let lock = RefLock::acquire()?;
    compact_locked(&lock)
}

/// Rewrite the record, atomically, as the set it replays to: one record entry per hash, sorted.
///
/// That collapses each removal with the record before it and keeps any record after it, so
/// evict → refill → evict leaves the hash recorded. It drops no recorded hash, so it needs no
/// push-down: a removal that lost coverage was pushed down when it was appended. A torn append
/// after the valid frames is dropped with the rest of the old log.
///
/// # Returns
/// * `Ok(SealedSet)` - The set the record replays to, unchanged.
/// * `Err(String)`   - If the record cannot be read or parsed, which leaves it as it was, or the
///   rewrite fails. A rewrite that fails after its rename has still replaced
///   the record (with the same set): read it back to learn which.
pub fn compact_locked(lock: &RefLock) -> Result<SealedSet, String> {
    rewrite_locked(lock, &HashSet::new()).map(|(set, _)| set)
}

/// Rewrite the record, atomically, as the set it replays to without `drop`: one record entry per
/// hash, sorted. Nothing is written when that is the record as it stands.
///
/// # Returns
/// * `Ok((SealedSet, Vec<String>))` - The set the record replays to now, and the hashes of `drop`
///   it held and no longer does, sorted.
/// * `Err(String)`                  - As [`compact_locked`].
fn rewrite_locked(
    lock: &RefLock,
    drop: &HashSet<String>,
) -> Result<(SealedSet, Vec<String>), String> {
    let path = sealed_path();
    let Some((bytes, mut parsed)) = read_record(&path)? else {
        return Ok((SealedSet::default(), Vec::new()));
    };

    let mut dropped: Vec<String> =
        parsed.set.hashes.iter().filter(|hash| drop.contains(*hash)).cloned().collect();
    dropped.sort();
    for hash in &dropped {
        parsed.set.hashes.remove(hash);
    }

    let mut hashes: Vec<&String> = parsed.set.hashes.iter().collect();
    hashes.sort();
    let ops: Vec<(SealOp, &str)> =
        hashes.into_iter().map(|hash| (SealOp::Record, hash.as_str())).collect();

    let mut compacted = header_bytes();
    compacted.extend(encode_frames(&ops)?.concat());

    if compacted != bytes {
        origin_move::refuse_if_pending(lock)?;
        file_utils::replace_file_atomically(&path, &compacted)?;
    }

    Ok((parsed.set, dropped))
}

/// What [`bound`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bounded {
    /// The records dropped: absent objects nothing present references, sorted.
    pub dropped: Vec<String>,

    /// Why nothing was dropped, when the walk met an absent object the record does not hold. The
    /// record was still compacted.
    pub skipped: Option<String>,
}

/// Compact the record of a cache warehouse down to what a walk can meet: drop the record of every
/// absent object that nothing present references, then rewrite the rest as [`compact`] does (see
/// Bounding in the module doc comment).
///
/// Exclusive store access, so nothing is fetched or stored while the walk runs: a refill landing
/// mid-walk could make a dropped record's object referenced again, from a parent the walk had
/// already judged absent.
///
/// # Arguments
/// * `_hold`   - Exclusive store access, spanning the call.
/// * `parcels` - Parcels to root the walk at beyond the ones a sweep keeps (an eviction names the
///   heads its origin holds).
///
/// # Returns
/// * `Ok(Bounded)` - What was dropped, or why nothing was.
/// * `Err(String)` - If a root source, a present object or the store cannot be read, or as
///   [`compact_locked`]. Nothing is dropped then.
pub fn bound(_hold: &StoreAccessExclusive, parcels: &[String]) -> Result<Bounded, String> {
    let sealed = read_sealed()?;
    if sealed.is_empty() {
        return Ok(Bounded::default());
    }
    let tolerated = Tolerated { sealed, ..read_removed()? };

    // An object absent by an applied redaction or a withholding is a boundary like a recorded one,
    // never damage, so a cache that applied a redaction still shrinks its record.
    let (drop, skipped) = match walk(parcels, &tolerated, Unrecorded::Damage)? {
        Ok(walked) => {
            let mut drop = HashSet::new();
            for hash in &tolerated.sealed.hashes {
                if !walked.referenced.contains(hash) && !is_present(hash)? {
                    drop.insert(hash.clone());
                }
            }
            (drop, None)
        }
        Err(damage) => (
            HashSet::new(),
            Some(damage.describe("so no eviction shrinks the record until that content is back")),
        ),
    };

    let lock = RefLock::acquire()?;
    let (_, dropped) = rewrite_locked(&lock, &drop)?;

    Ok(Bounded { dropped, skipped })
}

/// What a walk met an object as.
enum Met {
    /// Met before.
    Again,
    /// In the store, to descend.
    Present,
    /// Absent and held (recorded, or redacted), or absent where the walk takes that as a boundary.
    Absent,
    /// Absent and not recorded, where the walk takes that as damage.
    Unrecorded,
}

/// How a [`walk`] takes an absent object neither the record nor an applied redaction holds: as
/// damage in a cache, where the record holds every absence, or as one more boundary in a sparse
/// warehouse, which records none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Unrecorded {
    Damage,
    Boundary,
}

/// The first absent object a [`walk`] met that the record does not hold, where that is damage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkDamage {
    /// The absent object.
    pub hash: String,
    /// What references it: an object, or "staged work".
    pub named_by: String,
}

impl WalkDamage {
    /// The damage as a sentence fragment, `consequence` saying what it stops.
    pub fn describe(&self, consequence: &str) -> String {
        format!(
            "object {} is missing, and the record does not say the origin holds it ({} references it), {}",
            self.hash, self.named_by, consequence
        )
    }
}

/// What a [`walk`] met.
#[derive(Default)]
pub struct Walked {
    /// Every object referenced, present or absent, absent parcels included.
    pub referenced: HashSet<String>,
    /// The absent trees, files and chunks among them that nothing holds (an applied redaction holds
    /// only a file's content, never a tree or a chunk): the
    /// boundaries the walk stopped at that a remote is leaned on for. Absent parcels are not among
    /// them.
    pub absent: HashSet<String>,
    /// The file contents (blobs and recipes) among `absent`: what a host may have withheld, where
    /// an absent tree or chunk never was.
    pub absent_files: HashSet<String>,
    /// The trees among `absent`, and each absent hash a record holds as file content that an entry
    /// also names as a tree: boundaries the walk could not see beneath. Not a subset of `absent`.
    pub absent_trees: HashSet<String>,
    /// The absent parcels a loss edge reached: a root this warehouse's own refs set (a user or meta
    /// pallet head, a bay's parcel, a tombstone's head, the trust anchor's `adopts` and
    /// `replaced` pins, or a parcel the caller named), or a parent of a present parcel. Judged over every edge that reaches one,
    /// whatever order the walk met them in. An absent parcel only an unmerged haul's head, a mirror
    /// root or an enrollment or revocation pin reaches is not among them: that may be history this
    /// warehouse never held, and nothing here can tell it from history held and lost.
    pub lost_parcels: HashSet<String>,
    /// The absent hashes a record held as file content, which `absent` leaves out: one an entry
    /// names as a tree too is still a boundary the walk could not see beneath.
    held_absent: HashSet<String>,
}

impl Walked {
    /// Note `hash` as referenced and say what it was met as.
    fn meet(
        &mut self,
        hash: &str,
        at: At,
        tolerated: &Tolerated,
        unrecorded: Unrecorded,
    ) -> Result<Met, String> {
        if !self.referenced.insert(hash.to_string()) {
            // Met first as a tree or chunk of the same bytes and held by nothing, it is a file's
            // content too. (Met first as a held file, a chunk or tree of it is not judged again.)
            if at == At::File
                && self.absent.contains(hash)
                && tolerated.held(hash, At::File).is_none()
            {
                self.absent_files.insert(hash.to_string());
            }
            // Met first as a chunk or file of the same bytes, held or not, it is a tree too: a
            // withholding is of file content, and holds nothing beneath a folder.
            if at == At::Tree && (self.absent.contains(hash) || self.held_absent.contains(hash)) {
                self.absent_trees.insert(hash.to_string());
            }
            return Ok(Met::Again);
        }

        if is_present(hash)? {
            return Ok(Met::Present);
        }

        match tolerated.held(hash, at) {
            // A boundary too, but never one a remote is leaned on for, so not among `absent`.
            Some(Held::Redacted | Held::Withheld | Held::Unavailable) => {
                self.held_absent.insert(hash.to_string());
                return Ok(Met::Absent);
            }
            Some(Held::Sealed) => {}
            None if unrecorded == Unrecorded::Damage => return Ok(Met::Unrecorded),
            None => {}
        }

        self.absent.insert(hash.to_string());
        match at {
            At::File => {
                self.absent_files.insert(hash.to_string());
            }
            At::Tree => {
                self.absent_trees.insert(hash.to_string());
            }
            At::Chunk => {}
        }
        Ok(Met::Absent)
    }

    /// Note every chunk of the present recipe `hash` as referenced, and name the first one absent
    /// and not held, where that is damage, if any.
    fn meet_chunks(
        &mut self,
        hash: &str,
        tolerated: &Tolerated,
        unrecorded: Unrecorded,
    ) -> Result<Option<String>, String> {
        for chunk in object_utils::recipe_chunk_hashes(hash)? {
            if let Met::Unrecorded = self.meet(&chunk, At::Chunk, tolerated, unrecorded)? {
                return Ok(Some(chunk));
            }
        }

        Ok(None)
    }
}

/// Every object a present object or a root references, walked from the roots a sweep keeps and
/// `parcels` (see Bounding in the module doc comment). An absent parcel a root or a parent names
/// is referenced but never judged: a haul, mirror or pin may name history this warehouse never had.
/// It is only classed, among [`Walked::lost_parcels`] when a loss edge reaches it, for a caller
/// that must know where the walk could not see.
///
/// # Arguments
/// * `parcels`    - Parcels to root the walk at beyond the ones a sweep keeps.
/// * `tolerated`  - The record and the applied redactions.
/// * `unrecorded` - How to take an absent object neither holds.
///
/// # Returns
/// * `Ok(Ok(Walked))`       - Every object referenced, and the absent ones, redacted ones apart.
/// * `Ok(Err(WalkDamage))`  - The walk met an absent object neither set holds, where that is
///   damage.
/// * `Err(String)`          - If a root source or a present object could not be read.
pub fn walk(
    parcels: &[String],
    tolerated: &Tolerated,
    unrecorded: Unrecorded,
) -> Result<Result<Walked, WalkDamage>, String> {
    let bay_dirs = bay_utils::all_bay_state_dirs()?;
    let sources = recovery_utils::gc_root_sources(
        &bay_dirs,
        bay_utils::BayReadPolicy::FailClosed,
        office_utils::TrustPinReadPolicy::FailClosed,
        recovery_utils::NotedIn::Other,
    )?;

    let mut heads: Vec<String> = parcels.to_vec();
    heads.extend(sources.heads());
    let adopted = sources.adopted_heads();

    // The roots whose absence is loss: what this warehouse's own refs set, and what the caller
    // named. Taken apart in full, so a root field added later is judged here before this compiles.
    let recovery_utils::GcRootSources {
        parcels: own,
        copy_heads,
        meta_heads,
        tombstone_heads,
        // Declared heads this warehouse may never have fetched, or the remote holds: a gap.
        haul_heads: _,
        mirror_roots: _,
        // The adopted pins are loss (above); the other pins name declared heads, whose absence is a gap.
        pin_parcels: _,
        shard_leaves,
        degraded: _,
        unread_refs: _,
    } = sources;
    let mut loss_roots: HashSet<String> = parcels.iter().cloned().collect();
    loss_roots.extend(own);
    loss_roots.extend(copy_heads);
    loss_roots.extend(meta_heads);
    loss_roots.extend(tombstone_heads);
    loss_roots.extend(adopted);

    let (present_parcels, gaps) = audit_utils::collect_reachable_noting_gaps(&heads, is_present)?;
    let mut walked = Walked { referenced: gaps.iter().cloned().collect(), ..Walked::default() };
    let damage = |hash: &str, named_by: &str| {
        Ok(Err(WalkDamage { hash: hash.to_string(), named_by: named_by.to_string() }))
    };

    // A gap is loss when any edge reaching it is: computed over every present parcel's parents once
    // the parcel walk is done, so the order it met the edges in cannot matter.
    let mut parents: HashSet<String> = HashSet::new();
    let mut trees: Vec<(String, String)> = Vec::new();
    for parcel in &present_parcels {
        walked.referenced.insert(parcel.clone());
        let loaded = object_utils::load_parcel(parcel)?;
        parents.extend(loaded.parents);
        trees.push((loaded.tree_hash, parcel.clone()));
    }
    walked.lost_parcels =
        gaps.into_iter().filter(|gap| loss_roots.contains(gap) || parents.contains(gap)).collect();

    for (hash, item_type) in &shard_leaves {
        // A tree is met when it is popped.
        if *item_type == DirEntryType::Tree {
            trees.push((hash.clone(), "staged work".to_string()));
            continue;
        }

        match walked.meet(hash, At::File, tolerated, unrecorded)? {
            Met::Unrecorded => return damage(hash, "staged work"),
            Met::Present if item_type.is_chunked() => {
                if let Some(chunk) = walked.meet_chunks(hash, tolerated, unrecorded)? {
                    return damage(&chunk, hash);
                }
            }
            _ => {}
        }
    }

    // A tree is noted and judged when it is popped, with the object that named it for the message.
    while let Some((hash, named_by)) = trees.pop() {
        match walked.meet(&hash, At::Tree, tolerated, unrecorded)? {
            Met::Present => {}
            Met::Unrecorded => return damage(&hash, &named_by),
            Met::Again | Met::Absent => continue,
        }

        let tree = object_utils::load_tree(&hash)?;

        for (_, file) in tree.get_files() {
            match walked.meet(&file.hash, At::File, tolerated, unrecorded)? {
                Met::Unrecorded => return damage(&file.hash, &hash),
                Met::Present if file.item_type.is_chunked() => {
                    if let Some(chunk) = walked.meet_chunks(&file.hash, tolerated, unrecorded)? {
                        return damage(&chunk, &file.hash);
                    }
                }
                _ => {}
            }
        }

        for (_, subtree) in tree.get_subtrees() {
            trees.push((subtree.hash.clone(), hash.clone()));
        }
    }

    Ok(Ok(walked))
}

/// A hold on the store-access lock: the shared [`StoreAccessLock`], or the [`StoreAccessExclusive`]
/// a deleter holds. While one is held, no other process deletes an object from the store.
pub trait StoreAccessHold {}

impl StoreAccessHold for StoreAccessLock {}

impl StoreAccessHold for StoreAccessExclusive {}

/// What [`unseal`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Unsealed {
    /// The objects whose records were removed, sorted.
    pub removed: Vec<String>,
    /// The absent objects beneath them that the record holds now and did not before, sorted.
    pub pushed_down: Vec<String>,
    /// The objects left recorded, each with why: one not in the store, or one whose closure could
    /// not be walked.
    pub kept: Vec<(String, String)>,
}

/// The recorded objects the store holds whole ([`whole_objects`]), sorted. Each seals nothing while
/// it is held, and [`unseal`] removes its record.
///
/// # Returns
/// * `Ok(Vec<String>)` - The recorded hashes held whole, loose or packed. One held only as a delta
///   whose base is lost is left out: the ref gate misses it, so it needs its record.
/// * `Err(String)`     - If the store could not be checked.
pub fn present_recorded(record: &SealedSet) -> Result<Vec<String>, String> {
    let mut present = Vec::new();

    for hash in &record.hashes {
        if whole_objects::is_held_whole_raw(hash)? {
            present.push(hash.clone());
        }
    }

    present.sort();
    Ok(present)
}

/// The recorded objects the store has only as a delta whose base is lost, sorted. Each keeps its
/// record: this warehouse cannot read it.
///
/// # Returns
/// * `Ok(Vec<String>)` - The recorded hashes present and not held whole.
/// * `Err(String)`     - If the store could not be checked.
pub fn broken_recorded(record: &SealedSet) -> Result<Vec<String>, String> {
    let held = HeldWhole::raw();
    let mut broken = Vec::new();

    for hash in &record.hashes {
        if file_utils::raw_object_present(hash)? && !held.is_held(hash)? {
            broken.push(hash.clone());
        }
    }

    broken.sort();
    Ok(broken)
}

/// Remove the records of the present objects `hashes`, each after a deep push-down: every absent
/// object its present closure reaches is recorded first, so the removal exposes nothing it held.
/// An absent object beneath a recorded one is held on the same premise as that one, that the
/// remote holds its closure. The walk is by hash, not path: it records an absent object whatever
/// the fetch scope says of the paths that reach it.
///
/// The walk runs without the ref lock. The commit takes it, re-reads the record, and appends the
/// push-down's records, then the removals of those `hashes` still recorded, synced before this
/// returns. Records first: a crash between them leaves an object present and recorded, which this
/// repairs on the next run. Every absence the walks found is recorded, even beneath an object
/// whose record another writer removed meanwhile: the premise is what the remote holds, and that
/// object was recorded when it was walked. An absence a fetch has filled since the walk is not,
/// unless the fill lands after the last check, just before the commit.
///
/// # Arguments
/// * `_hold`  - The caller's store-access hold, shared or exclusive. It must span the whole call,
///   so that nothing deletes an object the walk found present before the commit lands.
///   This never takes one of its own, so a deleter calling it does not wait on itself.
/// * `hashes` - The objects to unseal. One not in the store, or whose closure cannot be walked
///   (an object beneath it is unreadable, or may be in a pack index that cannot be
///   read), stays recorded and is listed in [`Unsealed::kept`].
///
/// # Returns
/// * `Ok(Unsealed)` - What was removed, pushed down and kept.
/// * `Err(String)`  - If the record cannot be read or parsed under the lock, the ref lock cannot be
///   taken, or the append fails ([`append_locked`] says what a failed append may
///   have left).
pub fn unseal(_hold: &impl StoreAccessHold, hashes: &[String]) -> Result<Unsealed, String> {
    // Trees and recipes whose whole closure a walk that finished has checked: a later walk that
    // reaches one has nothing more to find beneath it.
    let mut closed: HashSet<String> = HashSet::new();
    let mut absent: BTreeSet<String> = BTreeSet::new();
    let mut walked: Vec<String> = Vec::new();
    let mut kept: Vec<(String, String)> = Vec::new();
    let held = HeldWhole::raw();

    for hash in hashes {
        match closure_absences(hash, &closed, &held) {
            Ok(closure) => {
                closed.extend(closure.walked);
                absent.extend(closure.absent);
                walked.push(hash.clone());
            }
            Err(reason) => kept.push((hash.clone(), reason)),
        }
    }

    if walked.is_empty() {
        return Ok(Unsealed { kept, ..Unsealed::default() });
    }

    // An absence a fetch has filled since the walk is not recorded: recorded and present, it would
    // be the very state this repairs. Checked before the lock, so the time it is held does not grow
    // with the push-down; a fill landing after this check seals nothing, and the next run repairs it.
    let mut still_absent = Vec::new();
    for hash in absent {
        if !whole_objects::is_held_whole_raw(&hash)? {
            still_absent.push(hash);
        }
    }
    let lock = RefLock::acquire()?;
    let mut removed = Vec::new();
    let mut pushed_down = Vec::new();

    let after = append_decided_locked(&lock, Entries::PushedDown, |set| {
        pushed_down = still_absent.into_iter().filter(|hash| !set.contains(hash)).collect();
        removed = walked
            .into_iter()
            .filter(|hash| set.contains(hash))
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();

        Ok(pushed_down
            .iter()
            .map(|hash| (SealOp::Record, hash.clone()))
            .chain(removed.iter().map(|hash| (SealOp::Remove, hash.clone())))
            .collect())
    })?;

    // The append records no applied redaction's absence, so report only what it recorded.
    pushed_down.retain(|hash| after.contains(hash));

    Ok(Unsealed { removed, pushed_down, kept })
}

/// Store `objects`, each the bytes fetched for a recorded object, and remove their records,
/// pushing their coverage down first as [`unseal`] does: every absent object their closures reach
/// is recorded, in one synced append, before any of them is stored, and the removals are appended
/// after, in one. A crash between any two steps leaves each object absent and recorded with more
/// recorded beneath it, or present and recorded, and both seal what they sealed before. Two
/// refills of one object both store the same bytes and remove a record at most once, since each
/// decides on the record re-read under the ref lock.
///
/// An object's children are judged before anything is stored, so a child fetched in
/// the same batch is recorded by the push-down and its record removed with the rest.
///
/// A parcel's parents are recorded when absent, but not walked when present: the history they name
/// is the parcel record's to hold.
///
/// # Arguments
/// * `_hold`   - The caller's store-access hold, spanning the call, so nothing the push-down found
///   present is deleted before the objects land above it.
/// * `objects` - Each recorded object's hash and its bytes, as the remote sent them, each already
///   verified against its hash by the caller, so a corrupt object never reaches this
///   call. The store checks each again as it writes it.
///
/// # Returns
/// * `Ok(())`      - Every object is in the store and the record holds none of them.
/// * `Err(String)` - If some bytes do not parse, a present object beneath one cannot be walked,
///   or as [`append_locked`]. Before the store, nothing but push-down records may
///   have been written.
pub(crate) fn refill_all(
    _hold: &impl StoreAccessHold,
    objects: &[(&str, &[u8])],
) -> Result<(), String> {
    // A tree or recipe child has a closure to walk when present; a leaf (an unchunked file, a
    // chunk, a parcel's parent) is only looked for, never read.
    let mut walked: Vec<String> = Vec::new();
    let mut leaves: Vec<String> = Vec::new();

    for (hash, bytes) in objects {
        match object_utils::peek_object_header(bytes)?.0 {
            ObjectType::Tree => {
                let tree = object_utils::parse_tree_bytes(hash, bytes)?;

                for (_, file) in tree.get_files() {
                    if file.item_type.is_chunked() {
                        walked.push(file.hash.clone());
                    } else {
                        leaves.push(file.hash.clone());
                    }
                }

                walked.extend(tree.get_subtrees().map(|(_, subtree)| subtree.hash.clone()));
            }
            ObjectType::Recipe => {
                let recipe = object_utils::parse_recipe_bytes(hash, bytes)?;
                leaves.extend(recipe.chunks.into_iter().map(|chunk| chunk.hash));
            }
            ObjectType::Parcel => {
                let parcel = object_utils::parse_parcel_bytes(hash, bytes)?;
                walked.push(parcel.tree_hash);
                leaves.extend(parcel.parents);
            }
            ObjectType::Blob | ObjectType::Chunk => {}
        }
    }

    let mut closed: HashSet<String> = HashSet::new();
    let mut absent: Vec<String> = Vec::new();
    let held = HeldWhole::raw();

    for child in &walked {
        if !is_present(child)? {
            absent.push(child.clone());
        } else if !closed.contains(child) {
            let walk = closure_absences(child, &closed, &held)
                .map_err(|why| format!("Could not walk the content of {}: {}", child, why))?;
            absent.extend(walk.absent);
            closed.extend(walk.walked);
        }
    }

    for leaf in leaves {
        if !is_held(&held, &leaf)? {
            absent.push(leaf);
        }
    }

    if !absent.is_empty() {
        let lock = RefLock::acquire()?;

        append_decided_locked(&lock, Entries::PushedDown, |set| {
            let mut written: HashSet<&str> = HashSet::new();

            Ok(absent
                .iter()
                .filter(|child| !set.contains(child) && written.insert(child.as_str()))
                .map(|child| (SealOp::Record, child.clone()))
                .collect())
        })?;
    }

    for (hash, bytes) in objects {
        object_utils::store_object_bytes(hash, bytes)?;
    }

    let lock = RefLock::acquire()?;

    append_decided_locked(&lock, Entries::PushedDown, |set| {
        let mut written: HashSet<&str> = HashSet::new();

        Ok(objects
            .iter()
            .filter(|(hash, _)| set.contains(hash) && written.insert(hash))
            .map(|(hash, _)| (SealOp::Remove, hash.to_string()))
            .collect())
    })?;

    Ok(())
}

/// What one push-down walk found.
struct ClosureAbsences {
    /// The trees and recipes it walked.
    walked: HashSet<String>,
    /// The absent objects it reached.
    absent: Vec<String>,
}

/// Walk the present closure of `hash`, collecting every absent object it reaches. An absent object
/// is not descended: whatever lies beneath it is held by its own record. A tree or recipe in
/// `closed` is not walked again. `held` is the caller's memory of what the store holds whole.
///
/// # Returns
/// * `Ok(ClosureAbsences)` - What the walk went through and what it found absent.
/// * `Err(String)`         - Why the closure could not be walked: `hash` is not in the store, or
///   an object beneath it could not be read or may be in a pack index
///   that cannot be read.
fn closure_absences(
    hash: &str,
    closed: &HashSet<String>,
    held: &HeldWhole,
) -> Result<ClosureAbsences, String> {
    let mut walk = ClosureAbsences { walked: HashSet::new(), absent: Vec::new() };

    if !is_present(hash)? {
        return Err("it is not in the store".to_string());
    }

    let bytes = file_utils::retrieve_object_by_hash_shared(hash)?;
    let mut trees: VecDeque<String> = VecDeque::new();

    match object_utils::peek_object_header(&bytes)?.0 {
        ObjectType::Tree => trees.push_back(hash.to_string()),
        ObjectType::Recipe => recipe_absences(hash, closed, held, &mut walk)?,
        ObjectType::Blob | ObjectType::Chunk => {}
        // A parcel names its tree and its parents, a history this walk does not follow, so its
        // record is not removed on a push-down that would miss them.
        ObjectType::Parcel => {
            return Err("it is a parcel, and the history it names is not walked here".to_string());
        }
    }

    while let Some(tree_hash) = trees.pop_front() {
        if closed.contains(&tree_hash) || !walk.walked.insert(tree_hash.clone()) {
            continue;
        }

        let tree = object_utils::load_tree_shared(&tree_hash)?;

        for (_, file) in tree.get_files() {
            let is_chunked = file.item_type.is_chunked();
            let is_here =
                if is_chunked { is_present(&file.hash)? } else { is_held(held, &file.hash)? };

            if !is_here {
                walk.absent.push(file.hash.clone());
            } else if is_chunked {
                recipe_absences(&file.hash, closed, held, &mut walk)?;
            }
        }

        for (_, subtree) in tree.get_subtrees() {
            if is_present(&subtree.hash)? {
                trees.push_back(subtree.hash.clone());
            } else {
                walk.absent.push(subtree.hash.clone());
            }
        }
    }

    Ok(walk)
}

/// Collect the absent chunks of the present recipe `hash` into `walk`, unless `closed` or `walk`
/// already holds it.
fn recipe_absences(
    hash: &str,
    closed: &HashSet<String>,
    held: &HeldWhole,
    walk: &mut ClosureAbsences,
) -> Result<(), String> {
    if closed.contains(hash) || !walk.walked.insert(hash.to_string()) {
        return Ok(());
    }

    for chunk in object_utils::recipe_chunk_hashes(hash)? {
        if !is_held(held, &chunk)? {
            walk.absent.push(chunk);
        }
    }

    Ok(())
}

/// Whether the store holds `hash`, a file's content, a chunk or a parcel's parent, whole. One held only as a delta
/// whose base is lost is recorded as an absent one is, since the ref gate misses it all the same. A
/// tree or a recipe is asked for by [`is_present`] instead: the walk reads it, so one that cannot
/// be rebuilt stops the walk, as it stops every other walk that meets it.
fn is_held(held: &HeldWhole, hash: &str) -> Result<bool, String> {
    Ok(is_present(hash)? && held.is_held(hash)?)
}

/// Whether the store holds `hash`. An object only an unreadable pack index might hold is neither:
/// its bytes may be on disk, and what it references may be present, so the walk cannot go on.
pub(crate) fn is_present(hash: &str) -> Result<bool, String> {
    if file_utils::raw_object_present(hash)? {
        return Ok(true);
    }

    match pack_utils::sweep_unreadable_reason(hash)? {
        None => Ok(false),
        Some(reason) => {
            Err(format!("{} may be in the store but cannot be read ({})", hash, reason))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::object::loose_object_builder::LooseObjectBuilder;
    use crate::model::blob::Blob;

    /// The length of a frame of one entry.
    const FRAME_LEN: usize = FRAME_OVERHEAD + ENTRY_LEN;

    const A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

    fn record(frames: &[(SealOp, &str)]) -> Vec<u8> {
        let mut bytes = header_bytes();
        for (op, hash) in frames {
            bytes.extend(encode_frame(*op, hash).unwrap());
        }
        bytes
    }

    /// A frame whose CRC is right over an entry this build cannot read.
    fn frame_with_entry(entry: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
        frame.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        frame.extend_from_slice(entry);
        let crc = crc32fast::hash(&frame);
        frame.extend_from_slice(&crc.to_le_bytes());
        frame
    }

    #[test]
    fn frames_replay_in_order() {
        let bytes = record(&[(SealOp::Record, A), (SealOp::Record, B), (SealOp::Remove, A)]);
        let parsed = parse(&bytes).unwrap();

        assert!(!parsed.set.contains(A));
        assert!(parsed.set.contains(B));
        assert_eq!(parsed.valid_len, bytes.len());

        // Recorded again after its removal: the last frame wins.
        let bytes = record(&[(SealOp::Record, A), (SealOp::Remove, A), (SealOp::Record, A)]);
        assert!(parse(&bytes).unwrap().set.contains(A));
    }

    #[test]
    fn a_torn_tail_is_ignored_and_the_valid_prefix_measured() {
        let whole = record(&[(SealOp::Record, A), (SealOp::Record, B)]);
        let first_end = header_bytes().len() + FRAME_OVERHEAD + 1 + HASH_LEN;

        for cut in first_end..whole.len() {
            let parsed = parse(&whole[..cut]).unwrap();
            assert!(parsed.set.contains(A), "cut at {}", cut);
            assert!(!parsed.set.contains(B), "cut at {}", cut);
            assert_eq!(parsed.valid_len, first_end, "cut at {}", cut);
        }
    }

    #[test]
    fn zeros_after_the_last_frame_never_read_as_frames() {
        let mut bytes = record(&[(SealOp::Record, A)]);
        let valid = bytes.len();
        bytes.extend(std::iter::repeat_n(0u8, 4096));

        let parsed = parse(&bytes).unwrap();
        assert!(parsed.set.contains(A));
        assert_eq!(parsed.valid_len, valid);
    }

    #[test]
    fn zeros_past_one_frame_are_damage_not_a_torn_tail() {
        // A crash extends the file over the one write it cut short, and no further: a longer run
        // of zeros is synced frames lost to damage, and must not be cut away as a torn tail.
        let mut bytes = record(&[(SealOp::Record, A)]);
        bytes.extend(std::iter::repeat_n(0u8, MAX_FRAME_LEN));
        assert!(parse(&bytes).is_ok());

        bytes.push(0);
        assert!(parse(&bytes).unwrap_err().contains("damaged"));
    }

    #[test]
    fn an_unreadable_entry_is_named_at_its_own_byte() {
        let mut bytes = record(&[(SealOp::Record, A)]);
        let frame_at = bytes.len();
        let mut entries = vec![1u8];
        entries.extend_from_slice(&[0xaa; HASH_LEN]);
        entries.push(9);
        entries.extend_from_slice(&[0xbb; HASH_LEN]);
        bytes.extend(frame_with_entry(&entries));

        let err = parse(&bytes).unwrap_err();
        assert!(err.contains(&format!("at byte {} ", frame_at + 8 + ENTRY_LEN)), "{}", err);
    }

    #[test]
    fn a_frame_with_a_bad_crc_ends_the_record() {
        let mut bytes = record(&[(SealOp::Record, A), (SealOp::Record, B)]);
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;

        let parsed = parse(&bytes).unwrap();
        assert!(parsed.set.contains(A));
        assert!(!parsed.set.contains(B));
    }

    #[test]
    fn a_whole_torn_frame_is_still_a_torn_tail() {
        let mut bytes = record(&[(SealOp::Record, A), (SealOp::Remove, A)]);
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;

        let parsed = parse(&bytes).unwrap();
        assert!(parsed.set.contains(A), "the torn removal is not replayed");
    }

    #[test]
    fn damage_with_frames_behind_it_fails_the_read() {
        let mut bytes = record(&[(SealOp::Record, A), (SealOp::Record, B), (SealOp::Remove, A)]);
        let middle = header_bytes().len() + FRAME_LEN + 9;
        bytes[middle] ^= 0xff;

        let err = parse(&bytes).expect_err("a later removal must not be silently dropped");
        assert!(err.contains("damaged"), "{}", err);
    }

    #[test]
    fn a_valid_frame_holding_an_unknown_entry_fails_the_read() {
        let mut unknown_op = record(&[(SealOp::Record, A)]);
        let mut entry = vec![9u8];
        entry.extend_from_slice(&[0u8; HASH_LEN]);
        unknown_op.extend(frame_with_entry(&entry));
        assert!(parse(&unknown_op).unwrap_err().contains("cannot read"));

        let mut short_hash = record(&[(SealOp::Record, A)]);
        short_hash.extend(frame_with_entry(&[1u8, 0xaa, 0xbb]));
        assert!(parse(&short_hash).unwrap_err().contains("of a size no frame has"));
    }

    #[test]
    fn another_version_or_no_header_fails_the_read() {
        let mut other = b"/forklift-sealed 3\n".to_vec();
        other.extend(encode_frame(SealOp::Record, A).unwrap());
        assert!(parse(&other).unwrap_err().contains("format this version"));

        let bare = encode_frame(SealOp::Record, A).unwrap();
        assert!(parse(&bare).unwrap_err().contains("header"));
        assert!(parse(b"").unwrap_err().contains("header"));
    }

    #[test]
    fn a_header_alone_records_nothing() {
        let parsed = parse(&header_bytes()).unwrap();
        assert!(parsed.set.is_empty());
        assert_eq!(parsed.valid_len, header_bytes().len());
    }

    #[test]
    fn a_frame_holds_many_entries_and_stands_or_falls_whole() {
        let mut bytes = header_bytes();
        bytes.extend(
            encode_frames(&[(SealOp::Record, A), (SealOp::Record, B), (SealOp::Remove, A)])
                .unwrap()
                .concat(),
        );
        let parsed = parse(&bytes).unwrap();
        assert!(!parsed.set.contains(A));
        assert!(parsed.set.contains(B));

        // Torn anywhere inside, the frame replays none of its entries.
        for cut in header_bytes().len()..bytes.len() {
            let parsed = parse(&bytes[..cut]).unwrap();
            assert!(parsed.set.is_empty(), "cut at {}", cut);
        }
    }

    #[test]
    fn a_long_batch_splits_into_frames_of_at_most_the_largest_size() {
        let hashes: Vec<String> =
            (0..MAX_FRAME_ENTRIES + 1).map(|i| format!("{:064x}", i + 1)).collect();
        let ops: Vec<(SealOp, &str)> =
            hashes.iter().map(|hash| (SealOp::Record, hash.as_str())).collect();

        let frames = encode_frames(&ops).unwrap();
        assert_eq!(
            frames.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![MAX_FRAME_LEN, FRAME_OVERHEAD + ENTRY_LEN]
        );

        let mut bytes = header_bytes();
        bytes.extend(frames.concat());
        let parsed = parse(&bytes).unwrap();
        assert!(hashes.iter().all(|hash| parsed.set.contains(hash)));
    }

    #[test]
    fn a_torn_frame_whose_header_never_landed_is_bounded_by_the_largest_frame() {
        // The append's first bytes never reached the disk; later ones did.
        let mut bytes = record(&[(SealOp::Record, A)]);
        let valid = bytes.len();
        bytes.extend(std::iter::repeat_n(0u8, 4096));
        bytes.extend(std::iter::repeat_n(0x5au8, MAX_FRAME_LEN - 4096));
        assert_eq!(parse(&bytes).unwrap().valid_len, valid);

        bytes.push(0x5a);
        assert!(parse(&bytes).unwrap_err().contains("damaged"));
    }

    #[test]
    fn a_torn_frame_whose_length_field_tore_is_still_a_torn_tail() {
        // A long append whose second length byte never landed, though later bytes of it did:
        // the header now names a one-entry frame, far shorter than what follows.
        let hashes: Vec<String> = (0..257).map(|i| format!("{:064x}", i + 1)).collect();
        let ops: Vec<(SealOp, &str)> =
            hashes.iter().map(|hash| (SealOp::Record, hash.as_str())).collect();
        let mut torn = encode_frames(&ops).unwrap().concat();
        assert_eq!(&torn[4..6], &[0x21, 0x21]);
        torn[5] = 0;
        torn.truncate(torn.len() - 1);

        let mut bytes = record(&[(SealOp::Record, A)]);
        let valid = bytes.len();
        bytes.extend(&torn);
        assert_eq!(parse(&bytes).unwrap().valid_len, valid);
    }

    #[test]
    fn a_valid_frame_after_the_break_is_damage_however_near_the_end() {
        // Each frame is synced before the next is written, so a torn append has nothing valid
        // after it: a frame that validates there proves the break is damage.
        let mut bytes = record(&[(SealOp::Record, A), (SealOp::Record, B), (SealOp::Remove, A)]);
        bytes[header_bytes().len() + FRAME_LEN] ^= 0xff;

        let err =
            parse(&bytes).expect_err("the removal behind a damaged magic must not be dropped");
        assert!(err.contains("damaged"), "{}", err);
    }

    #[test]
    fn a_valid_frame_of_a_size_no_frame_has_fails_the_read() {
        let mut ragged = record(&[(SealOp::Record, A)]);
        let mut entries = vec![1u8];
        entries.extend_from_slice(&[0xaa; HASH_LEN]);
        entries.push(1);
        ragged.extend(frame_with_entry(&entries));
        assert!(parse(&ragged).unwrap_err().contains("of a size no frame has"));

        let mut oversized = record(&[(SealOp::Record, A)]);
        let entries: Vec<u8> = (0..MAX_FRAME_ENTRIES + 1)
            .flat_map(|_| {
                let mut entry = vec![1u8];
                entry.extend_from_slice(&[0xaa; HASH_LEN]);
                entry
            })
            .collect();
        oversized.extend(frame_with_entry(&entries));
        assert!(parse(&oversized).unwrap_err().contains("of a size no frame has"));
    }

    fn scratch(name: &str) -> (PathBuf, crate::globals::StorageRootScope) {
        let root =
            std::env::temp_dir().join(format!("forklift-sealed-{}-{}", name, std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&root);
        origin_utils::write_for_tests("http://origin.test");
        (root, scope)
    }

    #[test]
    fn the_first_append_creates_the_record_and_later_ones_append_in_order() {
        // Runs the sealed record's append syncs for real: the unit tests skip syncs otherwise.
        let _syncs = crate::util::file_utils::real_syncs();
        let (root, _scope) = scratch("append");

        assert!(append(&[]).unwrap().is_empty());
        assert!(!sealed_path().exists(), "no ops, no record");

        let set = append(&[(SealOp::Record, A)]).unwrap();
        assert!(set.contains(A));
        assert_eq!(std::fs::read(sealed_path()).unwrap(), record(&[(SealOp::Record, A)]));

        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(sealed_path()).unwrap().ino()
        };
        let set = append(&[(SealOp::Record, B), (SealOp::Remove, A)]).unwrap();
        assert!(!set.contains(A) && set.contains(B));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(sealed_path()).unwrap().ino(), created, "not rewritten");
        }
        assert_eq!(read_sealed().unwrap(), set);

        let mut expected = record(&[(SealOp::Record, A)]);
        expected
            .extend(encode_frames(&[(SealOp::Record, B), (SealOp::Remove, A)]).unwrap().concat());
        assert_eq!(std::fs::read(sealed_path()).unwrap(), expected, "appended in place, one frame");

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn an_append_past_one_frame_lands_as_several_frames_in_place() {
        let (root, _scope) = scratch("split-append");
        append(&[(SealOp::Record, A)]).unwrap();

        let hashes: Vec<String> =
            (0..MAX_FRAME_ENTRIES + 1).map(|i| format!("{:064x}", i + 1)).collect();
        let ops: Vec<(SealOp, &str)> =
            hashes.iter().map(|hash| (SealOp::Record, hash.as_str())).collect();
        let set = append(&ops).unwrap();

        let mut expected = record(&[(SealOp::Record, A)]);
        expected.extend(encode_frames(&ops).unwrap().concat());
        assert_eq!(std::fs::read(sealed_path()).unwrap(), expected, "two frames, appended");
        assert_eq!(read_sealed().unwrap(), set);
        assert!(set.contains(A) && hashes.iter().all(|hash| set.contains(hash)));

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn an_append_after_a_torn_one_drops_the_torn_bytes() {
        let (root, _scope) = scratch("torn");
        append(&[(SealOp::Record, A)]).unwrap();

        let mut bytes = std::fs::read(sealed_path()).unwrap();
        bytes.extend(&encode_frame(SealOp::Remove, A).unwrap()[..20]);
        bytes.extend([0u8; 100]);
        std::fs::write(sealed_path(), &bytes).unwrap();

        let set = append(&[(SealOp::Record, B)]).unwrap();
        assert!(set.contains(A) && set.contains(B), "the torn removal was never replayed");
        assert_eq!(
            std::fs::read(sealed_path()).unwrap(),
            record(&[(SealOp::Record, A), (SealOp::Record, B)])
        );

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn a_write_leaves_a_record_it_cannot_read_as_it_is() {
        let (root, _scope) = scratch("damaged");

        let mut damaged = record(&[(SealOp::Record, A), (SealOp::Record, B), (SealOp::Remove, A)]);
        damaged[header_bytes().len() + FRAME_LEN + 9] ^= 0xff;
        std::fs::write(sealed_path(), &damaged).unwrap();

        assert!(append(&[(SealOp::Record, B)]).unwrap_err().contains("damaged"));
        assert!(compact().unwrap_err().contains("damaged"));
        assert_eq!(std::fs::read(sealed_path()).unwrap(), damaged);

        let other = b"/forklift-sealed 3\n".to_vec();
        std::fs::write(sealed_path(), &other).unwrap();
        assert!(append(&[(SealOp::Record, B)]).unwrap_err().contains("format this version"));
        assert_eq!(std::fs::read(sealed_path()).unwrap(), other);

        let _ = file_utils::remove_dir_all(&root);
    }

    /// FORK-309: heal's rebuild keeps the header and the frames before the damage, verbatim, and
    /// drops the rest, intact frames after it included; writes then work again. Mutations: rebuild
    /// to the frames past the damage as well → the removal of A is replayed → red; skip the
    /// rewrite → the read still fails → red.
    #[test]
    fn a_damaged_record_is_rebuilt_from_the_frames_before_the_damage() {
        let (root, _scope) = scratch("rebuild");

        let mut damaged = record(&[(SealOp::Record, A), (SealOp::Record, B), (SealOp::Remove, A)]);
        let at = header_bytes().len() + FRAME_LEN;
        damaged[at + 9] ^= 0xff;
        std::fs::write(sealed_path(), &damaged).unwrap();
        let err = read_sealed().unwrap_err();
        assert!(err.contains("damaged") && err.contains("Heal rebuilds it"), "{}", err);

        assert_eq!(rebuild().unwrap(), Some(Rebuilt { at, dropped_bytes: damaged.len() - at }));
        assert_eq!(std::fs::read(sealed_path()).unwrap(), record(&[(SealOp::Record, A)]));
        assert!(read_sealed().unwrap().contains(A), "the removal past the damage is not replayed");
        assert_eq!(rebuild().unwrap(), None, "a sound record is not rebuilt again");

        assert!(append(&[(SealOp::Record, B)]).unwrap().contains(B));

        let _ = file_utils::remove_dir_all(&root);
    }

    /// A record whose header is missing is damage too: its read says it is rebuilt empty, and it is
    /// rebuilt as a header alone. Mutation: name the salvage step for it → red.
    #[test]
    fn a_record_without_its_header_is_rebuilt_empty() {
        let (root, _scope) = scratch("rebuild-headless");

        let headless = encode_frame(SealOp::Record, A).unwrap();
        std::fs::write(sealed_path(), &headless).unwrap();
        let err = read_sealed().unwrap_err();
        assert!(err.contains("rebuilds it empty"), "{}", err);

        assert_eq!(rebuild().unwrap(), Some(Rebuilt { at: 0, dropped_bytes: headless.len() }));
        assert_eq!(std::fs::read(sealed_path()).unwrap(), header_bytes());
        assert!(read_sealed().unwrap().is_empty());

        let _ = file_utils::remove_dir_all(&root);
    }

    /// What is not damage is never rebuilt: a record that reads (a torn append left for the next
    /// write), one in another version, and one holding an intact frame this version cannot read.
    /// Each is left byte for byte, and the read names a remedy other than heal for the last two.
    /// Mutation: rebuild every record that does not parse → the other version is rewritten → red.
    #[test]
    fn what_is_not_damage_is_never_rebuilt() {
        let (root, _scope) = scratch("rebuild-refused");

        let mut torn = record(&[(SealOp::Record, A)]);
        torn.extend(&encode_frame(SealOp::Record, B).unwrap()[..20]);
        let mut other = b"/forklift-sealed 3\n".to_vec();
        other.extend(encode_frame(SealOp::Record, A).unwrap());
        let mut unknown_op = record(&[(SealOp::Record, A)]);
        let mut entry = vec![9u8];
        entry.extend_from_slice(&[0u8; HASH_LEN]);
        unknown_op.extend(frame_with_entry(&entry));
        unknown_op.extend(std::iter::repeat_n(0xabu8, MAX_FRAME_LEN + 1));

        for (bytes, remedy) in [
            (&torn, None),
            (&other, Some("Use the version of Forklift that wrote it")),
            (&unknown_op, Some("restore the record from a good copy")),
        ] {
            std::fs::write(sealed_path(), bytes).unwrap();
            assert_eq!(rebuild().unwrap(), None);
            assert_eq!(&std::fs::read(sealed_path()).unwrap(), bytes);
            if let Some(remedy) = remedy {
                let err = read_sealed().unwrap_err();
                assert!(err.contains(remedy) && !err.contains("forklift heal"), "{}", err);
            }
        }

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn an_append_naming_something_that_is_not_a_hash_writes_nothing() {
        let (root, _scope) = scratch("bad-hash");
        append(&[(SealOp::Record, A)]).unwrap();
        let before = std::fs::read(sealed_path()).unwrap();

        assert!(append(&[(SealOp::Record, B), (SealOp::Record, "abc")]).is_err());
        // An uppercase spelling is refused too: the replay would give it back lowercase.
        assert!(append(&[(SealOp::Record, &B.to_uppercase())]).is_err());
        assert_eq!(std::fs::read(sealed_path()).unwrap(), before);

        let _ = file_utils::remove_dir_all(&root);
    }

    /// An entry says the origin holds the object, so with no origin recorded no new claim is
    /// added; a removal still lands. A push-down only moves a recorded claim and is not refused:
    /// `heal_pushes_a_present_recorded_trees_coverage_down` (audit_bounds) unseals in a full
    /// warehouse.
    ///
    /// Revert: drop the origin check → the entry lands; apply it to push-downs too → that heal
    /// test's unseal fails.
    #[test]
    fn an_entry_is_never_added_where_no_origin_is_recorded() {
        let (root, _scope) = scratch("no-origin");
        append(&[(SealOp::Record, A)]).unwrap();
        file_utils::remove_file(globals::forklift_root().join(origin_utils::FILE_NAME)).unwrap();
        let before = std::fs::read(sealed_path()).unwrap();

        let error = append(&[(SealOp::Remove, A), (SealOp::Record, B)]).unwrap_err();
        assert!(error.contains("records no origin"), "{}", error);
        assert_eq!(std::fs::read(sealed_path()).unwrap(), before);
        assert!(record_absences_under(&[B.to_string()]).unwrap_err().contains("records no origin"));
        assert_eq!(std::fs::read(sealed_path()).unwrap(), before);

        append(&[(SealOp::Remove, A)]).unwrap();
        assert!(!read_sealed().unwrap().contains(A));

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn compaction_keeps_the_set_and_a_record_after_a_removal() {
        let (root, _scope) = scratch("compact");
        const C: &str = "cc00000000000000000000000000000000000000000000000000000000000003";

        // evict → refill → evict for A; evict → refill for B; a removal of C nothing recorded.
        append(&[(SealOp::Record, A), (SealOp::Record, B)]).unwrap();
        append(&[(SealOp::Remove, A), (SealOp::Remove, B), (SealOp::Remove, C)]).unwrap();
        let before = append(&[(SealOp::Record, A)]).unwrap();

        let set = compact().unwrap();
        assert_eq!(set, before);
        assert!(set.contains(A) && !set.contains(B) && !set.contains(C));
        assert_eq!(std::fs::read(sealed_path()).unwrap(), record(&[(SealOp::Record, A)]));
        assert_eq!(read_sealed().unwrap(), before);

        // Compacting a compact record, or no record, writes nothing: no rename, so the same inode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let inode = || std::fs::metadata(sealed_path()).unwrap().ino();
            let compacted = inode();
            compact().unwrap();
            assert_eq!(inode(), compacted);
        }
        file_utils::remove_file(sealed_path()).unwrap();
        assert!(compact().unwrap().is_empty());
        assert!(!sealed_path().exists());

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn compaction_drops_a_torn_tail() {
        let (root, _scope) = scratch("compact-torn");
        append(&[(SealOp::Record, B), (SealOp::Record, A)]).unwrap();

        let mut bytes = std::fs::read(sealed_path()).unwrap();
        bytes.extend(&encode_frame(SealOp::Remove, A).unwrap()[..30]);
        std::fs::write(sealed_path(), &bytes).unwrap();

        compact().unwrap();
        let mut expected = header_bytes();
        expected
            .extend(encode_frames(&[(SealOp::Record, A), (SealOp::Record, B)]).unwrap().concat());
        assert_eq!(std::fs::read(sealed_path()).unwrap(), expected, "one frame, sorted");

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn encode_refuses_what_is_not_a_hash() {
        assert!(encode_frame(SealOp::Record, "abc").is_err());
        assert!(encode_frame(SealOp::Record, &"zz".repeat(32)).is_err());
    }

    /// The shared store-access hold, which nothing else contends for in a scratch store.
    fn hold() -> StoreAccessLock {
        StoreAccessLock::shared(|| panic!("nothing holds the store exclusively")).unwrap()
    }

    /// Unsealing a present tree records every absent object its present closure reaches before its
    /// own record is removed: an absent subtree, blob and recipe, an absent chunk of a present
    /// recipe, and an absent blob of a present subtree. Nothing present is recorded, nothing
    /// beneath an absent object is looked for, and an absence already recorded is not recorded
    /// again.
    ///
    /// Mutations, each red on the `pushed_down` assertion: skip any one absence arm of the walk
    /// (subtree, file, chunk), skip descending a present subtree or recipe, or record what is
    /// present; and drop the removal → red on the record assertion.
    #[test]
    fn unsealing_a_present_tree_records_every_absence_beneath_it() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::gc_utils::tests::{store_chunk, store_recipe, store_tree};

        let (root, _scope) = scratch("unseal-tree");
        let lost = |digit: char| digit.to_string().repeat(64);
        let (lost_tree, lost_blob, lost_recipe, lost_chunk, lost_deep, recorded) =
            (lost('1'), lost('2'), lost('3'), lost('4'), lost('5'), lost('6'));

        let present_chunk = store_chunk(b"a chunk that is present");
        let recipe = store_recipe(&[(present_chunk.clone(), 23), (lost_chunk.clone(), 23)]);
        let inner = store_tree(&[("deep.txt", &lost_deep, DirEntryType::Normal)]);
        let tree = store_tree(&[
            ("lost", &lost_tree, DirEntryType::Tree),
            ("lost.txt", &lost_blob, DirEntryType::Normal),
            ("lost.bin", &lost_recipe, DirEntryType::NormalChunked),
            ("big.bin", &recipe, DirEntryType::NormalChunked),
            ("inner", &inner, DirEntryType::Tree),
            ("recorded.txt", &recorded, DirEntryType::Normal),
            ("here.txt", &present_chunk, DirEntryType::Normal),
        ]);
        append(&[(SealOp::Record, &tree), (SealOp::Record, &recorded)]).unwrap();

        let present = present_recorded(&read_sealed().unwrap()).unwrap();
        assert_eq!(present, vec![tree.clone()]);

        let unsealed = unseal(&hold(), &present).unwrap();
        assert_eq!(unsealed.removed, vec![tree.clone()]);
        assert_eq!(
            unsealed.pushed_down,
            vec![lost_tree, lost_blob, lost_recipe, lost_chunk, lost_deep]
        );
        assert!(unsealed.kept.is_empty(), "{:?}", unsealed.kept);

        let record = read_sealed().unwrap();
        assert!(!record.contains(&tree), "the present tree is no longer recorded");
        assert!(record.contains(&recorded));
        for hash in &unsealed.pushed_down {
            assert!(record.contains(hash), "{} is recorded", hash);
        }
        assert!(present_recorded(&record).unwrap().is_empty(), "nothing present is recorded");

        file_utils::remove_dir_all(&root).ok();
    }

    /// A file or chunk held only as a delta whose base is lost is recorded by every writer of
    /// absences, beneath a present tree and beneath a refilled one, and its own record is not one
    /// to remove.
    ///
    /// Revert: `is_held` answers presence alone → the first two rows or the third red; `unseal` or
    /// `present_recorded` asks presence → its own assertion is red.
    #[test]
    fn an_object_whose_delta_base_is_lost_is_recorded_as_an_absent_one() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::gc_utils::tests::{store_recipe, store_tree};
        use crate::util::whole_objects::tests::put_on_a_lost_base;

        type Writer = fn(&str);
        let writers: [(&str, Writer); 3] = [
            ("a fetch", |tree| record_absences_under(&[tree.to_string()]).unwrap()),
            ("unseal", |tree| {
                append(&[(SealOp::Record, tree)]).unwrap();
                assert_eq!(unseal(&hold(), &[tree.to_string()]).unwrap().pushed_down.len(), 2);
            }),
            ("a refill", |tree| {
                let bytes = file_utils::retrieve_object_by_hash(tree).unwrap();
                file_utils::remove_file(file_utils::get_path_for_object_file(tree).unwrap())
                    .unwrap();
                append(&[(SealOp::Record, tree)]).unwrap();
                refill_all(&hold(), &[(tree, bytes.as_slice())]).unwrap();
            }),
        ];

        for (i, (writer, record)) in writers.into_iter().enumerate() {
            let (root, _scope) = scratch(&format!("lost-base-{}", i));
            let [file, chunk] = [&b"a file"[..], b"a chunk"]
                .map(|content| LooseObjectBuilder::build_blob(&Blob { content: content.to_vec() }));
            put_on_a_lost_base(&file);
            put_on_a_lost_base(&chunk);
            let recipe = store_recipe(&[(chunk.hash.clone(), 7)]);
            let tree = store_tree(&[
                ("big.bin", &recipe, DirEntryType::NormalChunked),
                ("file.txt", &file.hash, DirEntryType::Normal),
            ]);

            record(&tree);

            let recorded = read_sealed().unwrap();
            assert!(recorded.contains(&file.hash), "{} records the file", writer);
            assert!(recorded.contains(&chunk.hash), "{} records the chunk", writer);
            assert!(!recorded.contains(&tree) && !recorded.contains(&recipe), "{}", writer);
            assert!(present_recorded(&recorded).unwrap().is_empty(), "{}", writer);
            let mut both = vec![file.hash.clone(), chunk.hash.clone()];
            both.sort();
            assert_eq!(broken_recorded(&recorded).unwrap(), both, "{}", writer);

            object_utils::store_object_bytes(&file.hash, &file.content).unwrap();
            assert_eq!(present_recorded(&recorded).unwrap(), vec![file.hash]);
            assert_eq!(broken_recorded(&recorded).unwrap(), vec![chunk.hash]);
            file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A tree or a recipe that is here and cannot be rebuilt is recorded by no writer of absences: a
    /// fetch and a refill fail, and `unseal` keeps the record above it.
    ///
    /// Revert: the walk or `refill_all` asks `is_held` of a tree or a recipe → its row records it.
    #[test]
    fn a_tree_or_recipe_whose_delta_base_is_lost_is_not_recorded() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::gc_utils::tests::store_tree;
        use crate::util::whole_objects::tests::put_on_a_lost_base;

        for (i, kind) in [DirEntryType::Tree, DirEntryType::NormalChunked].into_iter().enumerate() {
            let (root, _scope) = scratch(&format!("lost-base-above-{}", i));
            let broken = LooseObjectBuilder::build_blob(&Blob { content: b"stands for it".into() });
            put_on_a_lost_base(&broken);
            let tree = store_tree(&[("broken", &broken.hash, kind)]);

            let fetched = record_absences_under(std::slice::from_ref(&tree));
            assert!(fetched.unwrap_err().contains(&tree), "row {}", i);

            append(&[(SealOp::Record, &tree)]).unwrap();
            let unsealed = unseal(&hold(), std::slice::from_ref(&tree)).unwrap();
            assert!(unsealed.pushed_down.is_empty() && unsealed.removed.is_empty(), "row {}", i);
            assert_eq!(unsealed.kept.len(), 1, "row {}", i);

            let bytes = file_utils::retrieve_object_by_hash(&tree).unwrap();
            file_utils::remove_file(file_utils::get_path_for_object_file(&tree).unwrap()).unwrap();
            let refilled = refill_all(&hold(), &[(&tree, bytes.as_slice())]);
            assert!(refilled.unwrap_err().contains(&broken.hash), "row {}", i);

            assert_eq!(read_sealed().unwrap().hashes, HashSet::from([tree]), "row {}", i);
            file_utils::remove_dir_all(&root).ok();
        }
    }

    /// The push-down's records land before the removal: a crash after the first frame of a longer
    /// append leaves the tree recorded, not its absences exposed. The tree names one absence more
    /// than a frame holds, so the append is two frames. Mutation: append the removal before the
    /// records → the first frame holds it → red.
    #[test]
    fn the_removal_lands_after_the_push_down() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::gc_utils::tests::store_tree;

        let (root, _scope) = scratch("unseal-order");
        let names: Vec<(String, String)> = (0..=MAX_FRAME_ENTRIES)
            .map(|n| (format!("f{}", n), format!("{:064x}", n + 1)))
            .collect();
        let entries: Vec<(&str, &str, DirEntryType)> = names
            .iter()
            .map(|(name, hash)| (name.as_str(), hash.as_str(), DirEntryType::Normal))
            .collect();
        let tree = store_tree(&entries);
        append(&[(SealOp::Record, &tree)]).unwrap();
        let before = std::fs::read(sealed_path()).unwrap().len();

        let unsealed = unseal(&hold(), std::slice::from_ref(&tree)).unwrap();
        assert_eq!(unsealed.removed, vec![tree.clone()]);
        assert_eq!(unsealed.pushed_down.len(), MAX_FRAME_ENTRIES + 1);

        // The record as a crash after the first new frame leaves it.
        let bytes = std::fs::read(sealed_path()).unwrap();
        let first_frame = parse(&bytes[..before + MAX_FRAME_LEN]).unwrap();
        assert_eq!(first_frame.valid_len, before + MAX_FRAME_LEN);
        assert!(first_frame.set.contains(&tree), "the first frame removes nothing");
        assert!(!parse(&bytes).unwrap().set.contains(&tree));

        file_utils::remove_dir_all(&root).ok();
    }

    /// An object whose closure cannot be walked stays recorded, and so does one not in the store;
    /// with nothing walked, nothing is written. One that is present but no longer recorded is not
    /// removed. Mutations: drop the not-in-the-store check → the absent object is removed → red;
    /// remove what the re-read no longer records → `removed` names it → red.
    #[test]
    fn what_cannot_be_walked_or_is_not_recorded_is_not_removed() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::gc_utils::tests::{store_chunk, store_tree};

        let (root, _scope) = scratch("unseal-kept");
        let chunk = store_chunk(b"not a tree");
        let broken = store_tree(&[("sub", &chunk, DirEntryType::Tree)]);
        let absent = "7".repeat(64);
        append(&[(SealOp::Record, &broken), (SealOp::Record, &absent)]).unwrap();
        let before = std::fs::read(sealed_path()).unwrap();

        let unsealed = unseal(&hold(), &[broken.clone(), absent.clone()]).unwrap();
        assert!(unsealed.removed.is_empty() && unsealed.pushed_down.is_empty(), "{:?}", unsealed);
        let kept: Vec<&str> = unsealed.kept.iter().map(|(hash, _)| hash.as_str()).collect();
        assert_eq!(kept, vec![broken.as_str(), absent.as_str()]);
        assert!(unsealed.kept[0].1.contains("not a tree"), "{}", unsealed.kept[0].1);
        assert_eq!(unsealed.kept[1].1, "it is not in the store");
        assert_eq!(std::fs::read(sealed_path()).unwrap(), before, "nothing was written");

        // A parcel names a history the walk does not follow. Mutation: treat it as a leaf → its
        // record is removed → red.
        let mut object =
            crate::builder::object::loose_object_builder::LooseObjectBuilder::build_parcel(
                &crate::model::parcel::Parcel {
                    tree_hash: absent.clone(),
                    parents: Vec::new(),
                    actions: Vec::new(),
                    description: None,
                },
            );
        let parcel = object.hash.clone();
        object.store().unwrap();
        append(&[(SealOp::Record, &parcel)]).unwrap();
        let unsealed = unseal(&hold(), std::slice::from_ref(&parcel)).unwrap();
        assert!(unsealed.removed.is_empty() && unsealed.pushed_down.is_empty(), "{:?}", unsealed);
        assert!(unsealed.kept[0].1.contains("parcel"), "{:?}", unsealed);
        assert!(read_sealed().unwrap().contains(&parcel));

        // Present, walkable, and not recorded.
        let unrecorded = store_tree(&[]);
        let unsealed = unseal(&hold(), &[unrecorded]).unwrap();
        assert_eq!(unsealed, Unsealed::default());

        file_utils::remove_dir_all(&root).ok();
    }

    /// A walk that fails counts nothing it went through as checked: a later object reaching the
    /// same subtree walks it again. The first tree reaches `shared` and then fails at `z-broken`
    /// before descending `shared`'s present child; the second reaches `shared` too. Mutation: mark
    /// a failed walk's trees closed → the second walk skips `shared` → the absence beneath it is
    /// not recorded → red.
    #[test]
    fn a_failed_walk_closes_nothing_for_the_next() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::gc_utils::tests::{store_chunk, store_tree};

        let (root, _scope) = scratch("unseal-closed");
        let lost = "8".repeat(64);
        let deep = store_tree(&[("lost.txt", &lost, DirEntryType::Normal)]);
        let shared = store_tree(&[("deep", &deep, DirEntryType::Tree)]);
        let chunk = store_chunk(b"not a tree either");
        let first = store_tree(&[
            ("shared", &shared, DirEntryType::Tree),
            ("z-broken", &chunk, DirEntryType::Tree),
        ]);
        let second = store_tree(&[
            ("shared", &shared, DirEntryType::Tree),
            ("other", &store_tree(&[]), DirEntryType::Tree),
        ]);
        append(&[(SealOp::Record, &first), (SealOp::Record, &second)]).unwrap();

        let unsealed = unseal(&hold(), &[first.clone(), second.clone()]).unwrap();
        assert_eq!(unsealed.removed, vec![second]);
        assert_eq!(unsealed.pushed_down, vec![lost]);
        assert_eq!(unsealed.kept.len(), 1);

        file_utils::remove_dir_all(&root).ok();
    }

    /// An applied redaction holds its hash whether or not the sealed record names it too, and says
    /// it is redacted, not sealed: precedence goes to the applied set, which only grows.
    ///
    /// Revert: look the hash up in the sealed record first → `Held::Sealed` → red.
    #[test]
    fn an_applied_redaction_is_held_as_redacted_even_where_the_record_names_it() {
        let (root, _scope) = scratch("held-precedence");
        let (both, sealed_only, neither) = ("1".repeat(64), "2".repeat(64), "3".repeat(64));
        append(&[(SealOp::Record, &both), (SealOp::Record, &sealed_only)]).unwrap();
        applied_redactions::apply_for_test(&[&both]);

        let tolerated = read_tolerated().unwrap();
        assert_eq!(tolerated.held(&both, At::File), Some(Held::Redacted));
        assert_eq!(tolerated.held(&sealed_only, At::File), Some(Held::Sealed));
        assert_eq!(tolerated.held(&neither, At::File), None);
        assert!(
            !tolerated.is_empty()
                && !Tolerated::removed_only(tolerated.applied.clone(), WithheldSet::default())
                    .is_empty()
        );
        assert!(Tolerated::default().is_empty());

        file_utils::remove_dir_all(&root).ok();
    }

    /// Withheld content holds a file's content only, below an applied redaction of the same hash
    /// and above the record: both of the others are read beside it.
    ///
    /// An absent hash met first as a chunk and then as a file is a file's content a host may have
    /// withheld, not only damage to the store.
    /// Revert: drop the `Met::Again` file arm of `meet` → the file never joins `absent_files` → red.
    #[test]
    fn an_absent_chunk_met_again_as_a_file_is_an_absent_file() {
        let (_root, _scope) = scratch("met-again-as-file");
        let hash = "7".repeat(64);
        let tolerated = Tolerated::default();
        let mut walked = Walked::default();
        assert!(matches!(
            walked.meet(&hash, At::Chunk, &tolerated, Unrecorded::Boundary).unwrap(),
            Met::Absent
        ));
        assert!(walked.absent_files.is_empty());
        assert!(matches!(
            walked.meet(&hash, At::File, &tolerated, Unrecorded::Boundary).unwrap(),
            Met::Again
        ));
        assert!(walked.absent_files.contains(&hash), "the same bytes are a file's content too");
    }

    /// A file the record holds is not listed among the absent files when its bytes were met first
    /// as a chunk.
    /// Revert: drop the `held()` check of the `Met::Again` file arm → the withheld file is listed
    /// as unheld → red.
    #[test]
    fn a_held_file_met_after_a_chunk_of_the_same_bytes_is_not_an_absent_file() {
        let (_root, _scope) = scratch("met-again-held");
        let hash = "8".repeat(64);
        withholding::withhold(&hash, "court order 7").unwrap();
        let tolerated = read_tolerated().unwrap();

        let mut walked = Walked::default();
        assert!(matches!(
            walked.meet(&hash, At::Chunk, &tolerated, Unrecorded::Boundary).unwrap(),
            Met::Absent
        ));
        assert!(matches!(
            walked.meet(&hash, At::File, &tolerated, Unrecorded::Boundary).unwrap(),
            Met::Again
        ));
        assert!(walked.absent_files.is_empty(), "the record holds the file");
    }

    /// Revert: drop the withheld arm of `held` → the withheld-only hash is held by nothing → red;
    /// look it up before the applied set → the redacted hash reads as withheld → red.
    #[test]
    fn withheld_content_is_held_as_withheld_where_a_file_sits() {
        let (root, _scope) = scratch("held-withheld");
        let (redacted, withheld, sealed_too) = ("1".repeat(64), "5".repeat(64), "6".repeat(64));
        append(&[(SealOp::Record, &sealed_too)]).unwrap();
        applied_redactions::apply_for_test(&[&redacted]);
        for hash in [&redacted, &withheld, &sealed_too] {
            withholding::withhold(hash, "court order 7").unwrap();
        }

        for tolerated in [read_tolerated().unwrap(), read_removed().unwrap()] {
            assert_eq!(tolerated.held(&redacted, At::File), Some(Held::Redacted));
            assert_eq!(tolerated.held(&withheld, At::File), Some(Held::Withheld));
            assert_eq!(tolerated.held(&sealed_too, At::File), Some(Held::Withheld));
            assert_eq!(tolerated.held(&withheld, At::Tree), None);
            assert_eq!(tolerated.held(&withheld, At::Chunk), None);
        }
        assert_eq!(read_tolerated().unwrap().held(&sealed_too, At::Tree), Some(Held::Sealed));
        assert!(read_removed().unwrap().sealed.is_empty());
        assert!(
            !Tolerated::removed_only(AppliedSet::default(), withholding::read_withheld().unwrap())
                .is_empty()
        );

        file_utils::remove_dir_all(&root).ok();
    }

    /// A closure refusal about a withheld object says the host withholds it, whatever its text names;
    /// one that only names it is left as it is.
    ///
    /// Revert: search the refusal's text → the one that only names it gets the note → red.
    #[test]
    fn a_refusal_about_a_withheld_object_says_the_host_withholds_it() {
        use crate::util::audit_utils::{WalkFailure, withheld_beyond_files};

        let (root, _scope) = scratch("withheld-note");
        let withheld = "7".repeat(64);
        withholding::withhold(&withheld, "court order 8").unwrap();
        let set = withholding::read_withheld().unwrap();
        let note = format!("This server's host withholds {}", withheld);

        let other = "8".repeat(64);
        let told = |text: &str, subjects: &[&String]| {
            let refusal = WalkFailure::told(text.to_string())
                .about(subjects.iter().map(|hash| hash.to_string()).collect());
            withheld_beyond_files(refusal, &set).for_client().to_string()
        };
        assert!(told("Objects are missing.", &[&other, &withheld]).contains(&note));
        let naming = format!("{} is missing: its delta base {} is lost.", other, withheld);
        assert_eq!(told(&naming, &[&other]), naming);

        file_utils::remove_dir_all(&root).ok();
    }

    /// An applied redaction holds a file's content only: met as a tree or a chunk, its hash is held
    /// by the record alone, if at all.
    ///
    /// Revert: hold an applied hash wherever it is met → `Held::Redacted` at a tree and a chunk → red.
    #[test]
    fn an_applied_redaction_holds_nothing_met_as_a_tree_or_a_chunk() {
        let (root, _scope) = scratch("held-at");
        let (both, applied_only) = ("1".repeat(64), "4".repeat(64));
        append(&[(SealOp::Record, &both)]).unwrap();
        applied_redactions::apply_for_test(&[&both, &applied_only]);

        let tolerated = read_tolerated().unwrap();
        for at in [At::Tree, At::Chunk] {
            assert_eq!(tolerated.held(&both, at), Some(Held::Sealed), "{:?}", at);
            assert_eq!(tolerated.held(&applied_only, at), None, "{:?}", at);
        }
        assert_eq!(tolerated.held(&applied_only, At::File), Some(Held::Redacted));

        file_utils::remove_dir_all(&root).ok();
    }

    /// No absence an applied redaction names is recorded as held by the remote: not by a fetch's
    /// recording, not by an unseal's push-down, not by a refill's push-down, not by a plain append.
    /// An absence no redaction names is recorded by each, which shows each records at all.
    ///
    /// Revert: drop the applied filter from `append_decided_locked` → red on the first record
    /// assertion; drop unseal's narrowing of `pushed_down` to what was recorded → red on it.
    #[test]
    fn no_append_records_an_absence_an_applied_redaction_names() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::gc_utils::tests::store_tree;

        let (root, _scope) = scratch("record-applied");
        let (redacted_blob, redacted_recipe, lost) =
            ("4".repeat(64), "5".repeat(64), "6".repeat(64));
        let tree = store_tree(&[
            ("leak.env", &redacted_blob, DirEntryType::Normal),
            ("leak.bin", &redacted_recipe, DirEntryType::NormalChunked),
            ("lost.txt", &lost, DirEntryType::Normal),
        ]);
        applied_redactions::apply_for_test(&[&redacted_blob, &redacted_recipe]);
        let redacted_unrecorded = |why: &str| {
            let record = read_sealed().unwrap();
            for hash in [&redacted_blob, &redacted_recipe] {
                assert!(!record.contains(hash), "{}: {} is recorded", why, hash);
            }
        };

        record_absences_under(std::slice::from_ref(&tree)).unwrap();
        assert!(read_sealed().unwrap().contains(&lost), "the fetch's recording records");
        redacted_unrecorded("the fetch's recording");

        append(&[(SealOp::Remove, &lost), (SealOp::Record, &tree)]).unwrap();
        let unsealed = unseal(&hold(), std::slice::from_ref(&tree)).unwrap();
        assert_eq!(unsealed.pushed_down, vec![lost.clone()]);
        redacted_unrecorded("the unseal");

        let bytes = crate::util::file_utils::retrieve_object_by_hash(&tree).unwrap();
        let (folder, file) = crate::util::file_utils::get_path_for_object(&tree).unwrap();
        file_utils::remove_file(folder.join(file)).unwrap();
        append(&[(SealOp::Remove, &lost), (SealOp::Record, &tree)]).unwrap();
        refill_all(&hold(), &[(tree.as_str(), bytes.as_slice())]).unwrap();
        assert!(read_sealed().unwrap().contains(&lost), "the refill pushes down");
        redacted_unrecorded("the refill");

        // A caller's own ops, as evict's records what it frees: an applied hash among them is
        // dropped, the rest still recorded.
        append(&[(SealOp::Remove, &lost)]).unwrap();
        append(&[(SealOp::Record, &redacted_blob), (SealOp::Record, &lost)]).unwrap();
        assert!(read_sealed().unwrap().contains(&lost), "a plain append records");
        redacted_unrecorded("a plain append");

        file_utils::remove_dir_all(&root).ok();
    }

    /// Unavailable content holds a file's content only, below an applied redaction and a
    /// withholding of the same hash and above the record, and a full warehouse's read holds it too.
    ///
    /// Revert: drop the unavailable arm of `held` → the unavailable-only hash is held by nothing →
    /// red; look it up before the withheld set → the withheld hash reads as unavailable → red;
    /// leave it out of `read_removed` → the full warehouse's read holds nothing → red.
    #[test]
    fn unavailable_content_is_held_as_unavailable_where_a_file_sits() {
        let (root, _scope) = scratch("held-unavailable");
        let (redacted, withheld, unavailable_only, sealed_too) =
            ("1".repeat(64), "5".repeat(64), "6".repeat(64), "7".repeat(64));
        append(&[(SealOp::Record, &sealed_too)]).unwrap();
        applied_redactions::apply_for_test(&[&redacted]);
        withholding::withhold(&withheld, "court order 7").unwrap();
        unavailable::record(
            [&redacted, &withheld, &unavailable_only, &sealed_too]
                .map(|hash| (hash.clone(), "DMCA notice 3".to_string())),
        )
        .unwrap();

        for tolerated in [read_tolerated().unwrap(), read_removed().unwrap()] {
            assert_eq!(tolerated.held(&redacted, At::File), Some(Held::Redacted));
            assert_eq!(tolerated.held(&withheld, At::File), Some(Held::Withheld));
            assert_eq!(tolerated.held(&unavailable_only, At::File), Some(Held::Unavailable));
            assert_eq!(tolerated.held(&sealed_too, At::File), Some(Held::Unavailable));
            assert_eq!(tolerated.held(&unavailable_only, At::Tree), None);
            assert_eq!(tolerated.held(&unavailable_only, At::Chunk), None);
        }
        assert_eq!(read_tolerated().unwrap().held(&sealed_too, At::Tree), Some(Held::Sealed));
        assert!(
            !Tolerated {
                unavailable: unavailable::read_unavailable().unwrap(),
                ..Tolerated::default()
            }
            .is_empty()
        );

        file_utils::remove_dir_all(&root).ok();
    }

    /// No append records an absence the unavailable record lists: the fetch's recording, the
    /// unseal's push-down, the refill's and a caller's own ops all leave it out, read under the lock.
    ///
    /// Revert: drop the unavailable filter in `append_decided_locked` → each path records it → red.
    #[test]
    fn no_append_records_an_absence_the_unavailable_record_lists() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::gc_utils::tests::store_tree;

        let (root, _scope) = scratch("record-unavailable");
        let (unavailable_blob, lost) = ("4".repeat(64), "6".repeat(64));
        let tree = store_tree(&[
            ("film.mkv", &unavailable_blob, DirEntryType::Normal),
            ("lost.txt", &lost, DirEntryType::Normal),
        ]);
        unavailable::record([(unavailable_blob.clone(), "DMCA notice 4".to_string())]).unwrap();
        let unrecorded = |why: &str| {
            assert!(!read_sealed().unwrap().contains(&unavailable_blob), "{}: recorded", why)
        };

        record_absences_under(std::slice::from_ref(&tree)).unwrap();
        assert!(read_sealed().unwrap().contains(&lost), "the fetch's recording records");
        unrecorded("the fetch's recording");

        append(&[(SealOp::Remove, &lost), (SealOp::Record, &tree)]).unwrap();
        let unsealed = unseal(&hold(), std::slice::from_ref(&tree)).unwrap();
        assert_eq!(unsealed.pushed_down, vec![lost.clone()]);
        unrecorded("the unseal");

        let bytes = crate::util::file_utils::retrieve_object_by_hash(&tree).unwrap();
        let (folder, file) = crate::util::file_utils::get_path_for_object(&tree).unwrap();
        file_utils::remove_file(folder.join(file)).unwrap();
        append(&[(SealOp::Remove, &lost), (SealOp::Record, &tree)]).unwrap();
        refill_all(&hold(), &[(tree.as_str(), bytes.as_slice())]).unwrap();
        assert!(read_sealed().unwrap().contains(&lost), "the refill pushes down");
        unrecorded("the refill");

        append(&[(SealOp::Remove, &lost)]).unwrap();
        append(&[(SealOp::Record, &unavailable_blob), (SealOp::Record, &lost)]).unwrap();
        assert!(read_sealed().unwrap().contains(&lost), "a plain append records");
        unrecorded("a plain append");

        file_utils::remove_dir_all(&root).ok();
    }

    /// The walk roots at the present parcel a pallet ref's copy names, while a copy naming a
    /// parcel the store lacks is no loss it reports: the copy may outlive what it named.
    ///
    /// Revert: root every copy head, present or not → the absent one is a lost parcel; read no
    /// copy → the orphan copy's tree is not referenced.
    #[test]
    fn the_walk_roots_at_a_present_copy_head_and_reports_no_absent_one_as_lost() {
        use crate::util::gc_utils::tests::{store_blob, store_tree};
        use crate::util::pallet_utils;

        let (root, _scope) = scratch("copy-heads");
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        pallet_utils::create_position_if_not_exists().unwrap();
        let tree =
            store_tree(&[("a.txt", &store_blob("only a copy names me\n"), DirEntryType::Normal)]);
        let mut orphan =
            crate::builder::object::loose_object_builder::LooseObjectBuilder::build_parcel(
                &crate::model::parcel::Parcel {
                    tree_hash: tree.clone(),
                    parents: Vec::new(),
                    actions: Vec::new(),
                    description: Some("orphan".to_string()),
                },
            );
        orphan.store().unwrap();
        let absent = "ab".repeat(32);
        for (name, head) in [("orphan", &orphan.hash), ("gone", &absent)] {
            let copy = pallet_utils::copy_durable_path(pallet_utils::PalletNamespace::User, name)
                .as_path()
                .to_path_buf();
            std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
            std::fs::write(&copy, format!("{}\n", head)).unwrap();
        }

        let walked = walk(&[], &Tolerated::default(), Unrecorded::Damage).unwrap().unwrap();
        assert!(
            walked.referenced.contains(&orphan.hash) && walked.referenced.contains(&tree),
            "{:?}",
            walked.referenced
        );
        assert!(!walked.lost_parcels.contains(&absent), "{:?}", walked.lost_parcels);

        file_utils::remove_dir_all(&root).ok();
    }
}
