//! Whether the store holds an object whole: a copy of it, and every object that copy is rebuilt
//! from. A packed delta whose base is lost is present, as `file_utils::does_object_exist` answers,
//! and yet no read can serve it.
//!
//! This is the question for a write or a fetch about to be skipped, and for whether history or staged
//! work is complete. Code that must not lose sight of bytes on disk, such as a sweep or a redaction,
//! asks for presence instead.
//!
//! [`is_held_whole`] reads no content, so a copy damaged past its first bytes counts as held. It
//! is what local writes ask, once for every unchanged file of a `load`; damage there is `heal`'s.
//! [`judge`] reads the content too. A server asks it before telling a lift what to upload, and
//! [`is_held_intact`] is what the store asks before it skips an object received on its own. Both
//! are one check, so what a server asks for is what its store then takes.
//!
//! [`read_back`] is for a server whose client frees its own copy on the answer. It takes nothing
//! for granted: every object is read in full, however long, and a failed read vouches for none.

use std::cell::RefCell;
use std::collections::HashSet;
use std::time::Duration;

use crate::enums::object_type::ObjectType;
use crate::globals::forklift_root;
use crate::util::{file_utils, object_utils, pack_utils, taint_utils};

/// File content longer than this is judged by its header alone, where a whole or loose copy gives
/// it one. A packed delta has no header of its own and is rebuilt whole, as the closure check of a
/// ref update rebuilds it.
const MAX_CONTENT_READ_BYTES: u64 = 1024 * 1024;

/// How long a server reads for one request ([`judge`], [`read_back`]), past the object it is
/// reading when the time is up. The client waits longer than this for the first byte of the answer.
pub const MAX_JUDGING_TIME: Duration = Duration::from_secs(10);

/// Whether the store holds `hash` whole. Any one copy is enough, of the object and of each base.
/// The cost is an index lookup and a record header for each delta in the object's chain.
///
/// # Returns
/// * `Err(String)` - The store could not be consulted, as [`file_utils::does_object_exist`] says.
pub fn is_held_whole(hash: &str) -> Result<bool, String> {
    HeldWhole::default().is_held(hash)
}

/// [`is_held_whole`] without the taint check, for a walk that may run while a taint stands: what
/// [`file_utils::raw_object_present`] is to presence, and under the same limits.
pub(crate) fn is_held_whole_raw(hash: &str) -> Result<bool, String> {
    HeldWhole::raw().is_held(hash)
}

/// [`is_held_whole`] for a walk over a whole history. It remembers the deltas it found whole, so a
/// chain ends at the first one it met before, and a store of long chains costs about what its
/// records do. Keep it for one walk only: it does not see an object lost later.
#[derive(Default)]
pub struct HeldWhole {
    deltas: RefCell<HashSet<[u8; 32]>>,
    skips_taint_check: bool,
}

impl HeldWhole {
    /// One that answers as [`is_held_whole_raw`] does.
    pub(crate) fn raw() -> HeldWhole {
        HeldWhole { skips_taint_check: true, ..HeldWhole::default() }
    }

    /// [`is_held_whole`], from what this walk already found where it can.
    pub fn is_held(&self, hash: &str) -> Result<bool, String> {
        let is_present = match self.skips_taint_check {
            true => file_utils::raw_object_present,
            false => file_utils::does_object_exist,
        };
        let mut seen: HashSet<String> = HashSet::from([hash.to_string()]);
        let mut pending: Vec<String> = vec![hash.to_string()];
        let mut only_deltas: Vec<String> = Vec::new();
        // While each object named one base, whatever ends the chain holds all of it whole.
        let mut is_one_chain = true;

        while let Some(object) = pending.pop() {
            if self.is_known(&object) {
                self.remember(&only_deltas, is_one_chain);
                return Ok(true);
            }
            if !is_present(&object)? {
                continue;
            }
            let Some(mut bases) = pack_utils::bases_of_packed(&object)? else {
                self.remember(&only_deltas, is_one_chain);
                return Ok(true);
            };
            // Two packs may hold the same delta.
            bases.sort_unstable();
            bases.dedup();
            is_one_chain &= bases.len() == 1;
            pending.extend(bases.into_iter().filter(|base| seen.insert(base.clone())));
            only_deltas.push(object);
        }

        if only_deltas.is_empty() {
            return Ok(false);
        }

        // No chain of packed records ends, so a loose copy beside one of them decides. The pack hits
        // above passed without the taint check a loose copy's answer needs.
        if !self.skips_taint_check {
            taint_utils::gate_check(&forklift_root())?;
        }
        for object in &only_deltas {
            if file_utils::loose_dentry_exists(object)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn is_known(&self, hash: &str) -> bool {
        pack_utils::hash_to_bytes(hash).is_some_and(|hash| self.deltas.borrow().contains(&hash))
    }

    /// Remember the object asked about, the first of `chain`, and with `is_one_chain` the rest too.
    fn remember(&self, chain: &[String], is_one_chain: bool) {
        let proven = if is_one_chain { chain } else { &chain[..chain.len().min(1)] };
        self.deltas
            .borrow_mut()
            .extend(proven.iter().filter_map(|hash| pack_utils::hash_to_bytes(hash)));
    }
}

/// What [`judge`] or [`read_back`] found of the objects asked about. One in neither set is not
/// held, or to [`read_back`] could not be read.
pub struct Judged {
    /// Held whole, and read back.
    pub intact: HashSet<String>,

    /// Not read, since the time was up. [`judge`] names none here that it found not held.
    pub unjudged: HashSet<String>,
}

/// Judge which of `hashes` the store holds whole and can still read. Every one is asked about first
/// without reading content, as [`is_held_whole`] asks. Those held are then read and hashed, past the
/// caches of this process and without loading the packs again over a damaged record, so call
/// `pack_utils::refresh_cached_packs` first. File content over [`MAX_CONTENT_READ_BYTES`] is judged
/// by its header where it has one.
///
/// # Arguments
/// * `is_time_up` - Asked after each object read. At least one is always read.
///
/// # Returns
/// * `Err(String)` - The store could not be consulted, for an object's presence or its content. A
///   damaged copy is not held, never an error.
pub fn judge<'a>(
    hashes: impl IntoIterator<Item = &'a String>,
    mut is_time_up: impl FnMut() -> bool,
) -> Result<Judged, String> {
    let _fresh = file_utils::FreshReads::enter();
    let _no_reloads = pack_utils::NoForcedReloads::enter();
    let mut seen = HashSet::new();
    let mut held: Vec<&String> = Vec::new();
    for hash in hashes {
        if seen.insert(hash) && is_held_whole(hash)? {
            held.push(hash);
        }
    }

    let mut held = held.into_iter();
    let mut intact = HashSet::new();
    for hash in held.by_ref() {
        match reading_of(hash) {
            Reading::Intact => {
                intact.insert(hash.clone());
            }
            Reading::Unservable => {}
            Reading::Unknown(error) => return Err(error),
        }
        if is_time_up() {
            break;
        }
    }
    Ok(Judged { intact, unjudged: held.cloned().collect() })
}

/// Read each of `hashes` in full and name those that read back to their hash, past the caches of
/// this process and without loading the packs again over a damaged record, as [`judge`] does, so
/// call `pack_utils::refresh_cached_packs` first. A read that fails for any reason leaves that one
/// object out and no other: the client then keeps its copy, which is the safe answer.
///
/// # Arguments
/// * `is_time_up` - Asked after each object. At least one is always settled.
pub fn read_back<'a>(
    hashes: impl IntoIterator<Item = &'a String>,
    mut is_time_up: impl FnMut() -> bool,
) -> Judged {
    let _fresh = file_utils::FreshReads::enter();
    let _no_reloads = pack_utils::NoForcedReloads::enter();
    let mut seen = HashSet::new();
    let mut open = hashes.into_iter().filter(|hash| seen.insert(*hash));
    let mut intact = HashSet::new();
    for hash in open.by_ref() {
        let outcome = file_utils::read_object_classified(hash);
        if matches!(outcome, Ok(file_utils::StoreReadOutcome::Verified(_))) {
            intact.insert(hash.clone());
        }
        if is_time_up() {
            break;
        }
    }
    Judged { intact, unjudged: open.cloned().collect() }
}

/// Whether the store holds `hash` whole and can still read it, judged as [`judge`] does. A read
/// that tells nothing of the object is a no: the caller holds verified bytes, so the wrong answer
/// costs one write.
pub fn is_held_intact(hash: &str) -> Result<bool, String> {
    if !is_held_whole(hash)? {
        return Ok(false);
    }
    let _fresh = file_utils::FreshReads::enter();
    Ok(matches!(reading_of(hash), Reading::Intact))
}

/// What reading an object says of it.
enum Reading {
    Intact,

    /// No read of this store gives the object until it is stored again, or `heal` rebuilds the
    /// damaged pack index it is behind.
    Unservable,

    /// The store could not be consulted, which says nothing of the object.
    Unknown(String),
}

/// Read `hash`, or its header alone where it is long file content.
fn reading_of(hash: &str) -> Reading {
    use file_utils::{StoreReadOutcome, Unreadable};

    let header = file_utils::stored_header(hash);
    let declared = header.and_then(|header| object_utils::peek_type_and_length(&header));
    let is_long_content = matches!(declared, Some((ObjectType::Blob | ObjectType::Chunk, length))
        if length > MAX_CONTENT_READ_BYTES);
    if is_long_content {
        return Reading::Intact;
    }
    match file_utils::read_object_classified(hash) {
        Ok(StoreReadOutcome::Verified(_)) => Reading::Intact,
        Ok(StoreReadOutcome::Absent) => Reading::Unservable,
        Ok(StoreReadOutcome::Unverifiable(error, cause)) => match cause {
            Unreadable::LooseCorrupt | Unreadable::RecordDamage | Unreadable::PackDamage => {
                Reading::Unservable
            }
            Unreadable::Other => Reading::Unknown(error),
        },
        Err(error) => Reading::Unknown(error),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::builder::object::loose_object_builder::LooseObjectBuilder;
    use crate::globals::StorageRootScope;
    use crate::model::blob::Blob;
    use crate::model::object::loose_object::LooseObject;
    use crate::util::pack_utils::tests::{
        delta_record, full_record, stack_history, write_named_pack,
    };
    use crate::util::pack_utils::{IngestBase, IngestStored, StoreIngest, TransportPackBuilder};
    use crate::util::progress_utils::Progress;
    use crate::util::warehouse_utils::{WarehouseMode, mark_for_test};
    use std::path::PathBuf;

    /// A fresh warehouse, entered.
    fn warehouse(name: &str) -> (PathBuf, StorageRootScope) {
        let root = std::env::temp_dir().join(format!("forklift-{}-{}", name, std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let scope = StorageRootScope::enter(&root);
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        mark_for_test(WarehouseMode::Full);
        (root, scope)
    }

    /// The `n`th version of one file, not stored.
    fn version(n: u32) -> LooseObject {
        LooseObjectBuilder::build_blob(&version_content(n))
    }

    fn version_content(n: u32) -> Blob {
        let mut content: Vec<u8> = (0..500u32).flat_map(|word| word.to_le_bytes()).collect();
        content.extend_from_slice(&n.to_le_bytes());
        Blob { content }
    }

    /// Put `object` in a pack of its own, whole or as a delta on `base`. A second object tells the
    /// packs of two such deltas apart: a pack is named by its objects and their lengths alone.
    fn pack(object: &LooseObject, base: Option<&LooseObject>) {
        let record = match base {
            Some(base) => delta_record(&base.hash, &base.content, &object.content),
            None => full_record(&object.content),
        };
        let on = base.map_or("whole", |base| &base.hash);
        let filler = LooseObjectBuilder::build_blob(&Blob { content: on.as_bytes().to_vec() });
        let filler_record = full_record(&filler.content);
        write_named_pack(&[(object.hash.clone(), record), (filler.hash, filler_record)]);
    }

    /// Put `object` in the store as a delta on an object the store lacks, and nothing else of it:
    /// present, and no read can serve it.
    pub(crate) fn put_on_a_lost_base(object: &LooseObject) {
        let base = LooseObjectBuilder::build_blob(&Blob { content: object.hash.clone().into() });
        pack(object, Some(&base));
        assert!(file_utils::does_object_exist(&object.hash).unwrap());
        assert!(!is_readable(object));
    }

    fn put_loose(object: &LooseObject) {
        object_utils::force_store_object_bytes(&object.hash, &object.content).unwrap();
    }

    pub(crate) fn is_readable(object: &LooseObject) -> bool {
        file_utils::retrieve_object_by_hash_uncached(&object.hash).is_ok()
    }

    /// An object is held whole exactly when a read can serve it, whichever copies there are of it
    /// and of its bases. The expected answer is written out, and the read is held to it too.
    #[test]
    fn an_object_is_held_whole_when_one_of_its_copies_can_be_rebuilt() {
        type Arrange = fn(&LooseObject, &LooseObject, &LooseObject);
        let shapes: &[(&str, bool, Arrange)] = &[
            ("absent", false, |_, _, _| {}),
            ("loose", true, |target, _, _| put_loose(target)),
            ("packed whole", true, |target, _, _| pack(target, None)),
            ("a delta, its base lost", false, |target, base, _| pack(target, Some(base))),
            ("a delta on a packed base", true, |target, base, _| {
                pack(target, Some(base));
                pack(base, None);
            }),
            ("a delta on a loose base", true, |target, base, _| {
                pack(target, Some(base));
                put_loose(base);
            }),
            ("a chain whose end is lost", false, |target, base, root| {
                pack(target, Some(base));
                pack(base, Some(root));
            }),
            ("a whole chain", true, |target, base, root| {
                pack(target, Some(base));
                pack(base, Some(root));
                pack(root, None);
            }),
            ("a lost base beside a loose copy", true, |target, base, _| {
                pack(target, Some(base));
                put_loose(target);
            }),
            ("a lost base beside a whole packed copy", true, |target, base, _| {
                pack(target, Some(base));
                pack(target, None);
            }),
            // Both ways round, since the packs' names decide which is read first.
            ("two deltas, the first's base lost", true, |target, base, root| {
                pack(target, Some(base));
                pack(target, Some(root));
                pack(root, None);
            }),
            ("two deltas, the second's base lost", true, |target, base, root| {
                pack(target, Some(base));
                pack(target, Some(root));
                pack(base, None);
            }),
            // The base whose own base is lost is not held, though the object is. Both ways round.
            ("two deltas, the first's chain lost", true, |target, base, root| {
                pack(target, Some(base));
                pack(target, Some(root));
                pack(base, Some(&version(4)));
                pack(root, None);
            }),
            ("two deltas, the second's chain lost", true, |target, base, root| {
                pack(target, Some(base));
                pack(target, Some(root));
                pack(base, None);
                pack(root, Some(&version(4)));
            }),
            (
                "a chain cut in the middle, beside a loose copy of the base",
                true,
                |t, base, root| {
                    pack(t, Some(base));
                    pack(base, Some(root));
                    put_loose(base);
                },
            ),
            ("a delta on itself", false, |target, _, _| pack(target, Some(target))),
            ("two deltas on each other", false, |target, base, _| {
                pack(target, Some(base));
                pack(base, Some(target));
            }),
            ("a delta on two that stand on each other", false, |target, base, root| {
                pack(target, Some(base));
                pack(base, Some(root));
                pack(root, Some(base));
            }),
            ("two deltas on each other, beside a loose copy of the object", true, |t, base, _| {
                pack(t, Some(base));
                pack(base, Some(t));
                put_loose(t);
            }),
            ("a delta cut off before its base", false, |target, base, _| {
                let record = delta_record(&base.hash, &base.content, &target.content);
                write_named_pack(&[(target.hash.clone(), record[..20].to_vec())]);
                put_loose(base);
            }),
        ];

        for (i, (shape, is_held, arrange)) in shapes.iter().enumerate() {
            let (root, _scope) = warehouse(&format!("whole-shape-{}", i));
            let (target, base, end) = (version(1), version(2), version(3));
            arrange(&target, &base, &end);

            assert_eq!(is_held_whole(&target.hash).unwrap(), *is_held, "{}", shape);
            assert_eq!(is_readable(&target), *is_held, "a read of {}", shape);
            // One walk asks about all three, in either order, and answers each the same way.
            for order in [[&target, &base, &end], [&end, &base, &target]] {
                let held = HeldWhole::default();
                for object in order {
                    let answer = held.is_held(&object.hash).unwrap();
                    assert_eq!(answer, is_readable(object), "{} in one walk", shape);
                }
            }
            let _ = file_utils::remove_dir_all(&root);
        }
    }

    /// A walk asks the store about each delta of a chain once: what it found whole it answers from
    /// memory, here inside a warehouse that holds nothing.
    ///
    /// Revert: remember only the object asked about → the base is looked up again → red.
    #[test]
    fn a_walk_remembers_every_delta_of_a_whole_chain() {
        let (target, base, end) = (version(1), version(2), version(3));
        let held = HeldWhole::default();
        {
            let (_root, _scope) = warehouse("whole-walk");
            pack(&target, Some(&base));
            pack(&base, Some(&end));
            pack(&end, None);
            assert!(held.is_held(&target.hash).unwrap());
        }

        let (_root, _scope) = warehouse("whole-walk-empty");
        assert!(held.is_held(&target.hash).unwrap() && held.is_held(&base.hash).unwrap());
        assert!(!HeldWhole::default().is_held(&base.hash).unwrap(), "the warehouse is empty");
    }

    /// Put a loose copy at `hash` that decompresses to `content`, whatever that hashes to.
    fn put_loose_as(hash: &str, content: &[u8]) {
        let path = file_utils::get_path_for_object_file(hash).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, zstd::encode_all(content, 0).unwrap()).unwrap();
    }

    /// `object`'s bytes with a middle one changed: its header still reads, and a delta on it takes
    /// the changed byte over.
    fn damaged(object: &LooseObject) -> Vec<u8> {
        let mut bytes = object.content.clone();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        bytes
    }

    fn pack_damaged(object: &LooseObject) {
        write_named_pack(&[(object.hash.clone(), full_record(&damaged(object)))]);
    }

    /// An object is held intact exactly when one of its copies reads back to its hash, wherever the
    /// damage is, and where none does, both ways of storing bytes from elsewhere replace it.
    ///
    /// Revert: `judge` or `is_held_intact` drops `reading_of` → a damaged row is held → red.
    /// Revert: a store asks `is_held_whole` → it skips the write → red.
    #[test]
    fn a_damaged_object_is_not_held_intact_and_a_store_replaces_it() {
        type Arrange = fn(&LooseObject, &LooseObject);
        let shapes: &[(&str, bool, Arrange)] = &[
            ("absent", false, |_, _| {}),
            ("loose", true, |target, _| put_loose(target)),
            ("packed whole", true, |target, _| pack(target, None)),
            ("a delta on a packed base", true, |target, base| {
                pack(target, Some(base));
                pack(base, None);
            }),
            ("a damaged loose copy", false, |t, _| put_loose_as(&t.hash, &damaged(t))),
            ("a loose copy that is not zstd", false, |target, _| {
                put_loose(target);
                let path = file_utils::get_path_for_object_file(&target.hash).unwrap();
                std::fs::write(path, b"not zstd at all").unwrap();
            }),
            ("a damaged packed copy", false, |target, _| pack_damaged(target)),
            ("a delta on a damaged base", false, |target, base| {
                pack(target, Some(base));
                pack_damaged(base);
            }),
            ("a damaged packed copy beside a whole loose one", true, |target, _| {
                pack_damaged(target);
                put_loose(target);
            }),
        ];
        type Store = fn(&LooseObject) -> bool;
        let stores: &[(&str, Store)] = &[
            ("bytes", |o| object_utils::store_object_bytes(&o.hash, &o.content).unwrap()),
            ("stream", |o| {
                let length = o.content.len() as u64;
                object_utils::store_object_stream(&o.hash, &mut &o.content[..], length).unwrap()
            }),
        ];

        for (i, (shape, is_intact, arrange)) in shapes.iter().enumerate() {
            for (name, store) in stores {
                let (root, _scope) = warehouse(&format!("intact-{}-{}", i, name));
                let (target, base) = (version(1), version(2));
                arrange(&target, &base);

                let judged = judge([&target.hash], || false).unwrap();
                assert_eq!(judged.intact.contains(&target.hash), *is_intact, "{}", shape);
                assert!(judged.unjudged.is_empty(), "{}", shape);
                assert_eq!(is_held_intact(&target.hash).unwrap(), *is_intact, "{}", shape);
                let read = read_back([&target.hash], || false);
                assert_eq!(read.intact.contains(&target.hash), *is_intact, "{} read back", shape);
                assert_eq!(is_readable(&target), *is_intact, "a read of {}", shape);

                assert_eq!(store(&target), !is_intact, "{} stored over {}", name, shape);
                assert!(is_readable(&target), "{} left {} unreadable", name, shape);
                assert!(!store(&target), "{} stored {} twice", name, shape);
                let _ = file_utils::remove_dir_all(&root);
            }
        }
    }

    /// A read the store could not make is no verdict: the judgement fails, and a store with the
    /// bytes in hand writes them. A folder in an object's place stands for such a read, of the
    /// object itself and of a delta's base.
    ///
    /// Revert: `reading_of` answers either failure `Unservable` → the judgement passes → red.
    /// Revert: `is_held_intact` passes the failure on → the store fails → red.
    /// Revert: `read_back` stops at a failed read → the object after it is not intact → red.
    #[test]
    fn a_read_the_store_could_not_make_is_no_verdict() {
        let put_folder_at = |hash: &str| {
            let path = file_utils::get_path_for_object_file(hash).unwrap();
            std::fs::create_dir_all(path).unwrap();
        };
        let (root, _scope) = warehouse("unknown");
        let (target, base, alone) = (version(1), version(2), version(3));
        pack(&target, Some(&base));
        put_folder_at(&base.hash);
        put_folder_at(&alone.hash);

        for hash in [&target.hash, &alone.hash] {
            assert!(is_held_whole(hash).unwrap(), "{} is not even present", hash);
            assert!(judge([hash], || false).is_err(), "{} was judged", hash);
        }
        let whole = version(4);
        put_loose(&whole);
        let read = read_back([&alone.hash, &target.hash, &whole.hash], || false);
        assert_eq!(read.intact, HashSet::from([whole.hash.clone()]));
        assert!(read.unjudged.is_empty(), "a failed read is an answer, not a question left open");

        assert!(object_utils::store_object_bytes(&target.hash, &target.content).unwrap());
        assert!(judge([&target.hash], || false).unwrap().intact.contains(&target.hash));
        let _ = file_utils::remove_dir_all(&root);
    }

    /// Only file content over the limit is judged by its header: at the limit it is read, and an
    /// object of another kind is read whatever its length.
    ///
    /// A read-back goes by no header.
    ///
    /// Revert: judge every kind by its header → the tree is held → red. Judge content at the limit
    /// by its header too, or none → the shorter blob is held, or the longer one is not → red.
    /// Revert: `read_back` asks `reading_of` → the longer blob is intact → red.
    #[test]
    fn only_file_content_over_the_limit_is_judged_by_its_header() {
        let (root, _scope) = warehouse("intact-limit");
        let blob = |length: u64| {
            // The body of a blob is its own version byte and then the file's content.
            let content = vec![7; length as usize - 1];
            LooseObjectBuilder::build_blob(&Blob { content })
        };
        let (at_limit, over) = (blob(MAX_CONTENT_READ_BYTES), blob(MAX_CONTENT_READ_BYTES + 1));
        let length = |bytes: &[u8]| object_utils::peek_type_and_length(bytes).unwrap();
        assert_eq!(length(&at_limit.content), (ObjectType::Blob, MAX_CONTENT_READ_BYTES));

        for object in [&at_limit, &over] {
            put_loose_as(&object.hash, &damaged(object));
        }
        assert!(!is_held_intact(&at_limit.hash).unwrap());
        assert!(is_held_intact(&over.hash).unwrap());
        assert!(read_back([&over.hash], || false).intact.is_empty());

        // The same bytes under a tree's type code, the second byte of the header.
        let mut tree = over.content.clone();
        tree[1] = ObjectType::Tree.get_code() as u8;
        assert_eq!(length(&tree).0, ObjectType::Tree);
        put_loose_as(&over.hash, &tree);
        assert!(!is_held_intact(&over.hash).unwrap());
        let _ = file_utils::remove_dir_all(&root);
    }

    /// A base this process read before it was damaged does not vouch for the delta on it.
    ///
    /// Revert: drop `FreshReads` from any of the three functions → the cached base rebuilds the
    /// object → red.
    #[test]
    fn a_base_read_before_it_was_damaged_does_not_keep_a_delta_intact() {
        let (root, _scope) = warehouse("intact-cached-base");
        let (target, base) = (version(1), version(2));
        pack(&target, Some(&base));
        put_loose(&base);
        file_utils::retrieve_object_by_hash(&base.hash).unwrap();
        assert!(is_readable(&target) && is_held_intact(&target.hash).unwrap());

        put_loose_as(&base.hash, &damaged(&base));
        assert!(is_readable(&target), "the cached base still answers an ordinary read");
        assert!(!is_held_intact(&target.hash).unwrap());
        assert!(judge([&target.hash], || false).unwrap().intact.is_empty());
        assert!(read_back([&target.hash], || false).intact.is_empty());
        let _ = file_utils::remove_dir_all(&root);
    }

    /// When the time is up, the held objects not read yet are named as such, and never an absent one,
    /// wherever it stands in the question. One object is read even with no time at all. A damaged
    /// packed object does not make the batch load the packs again.
    ///
    /// Revert: look at the time before the first read → nothing is settled → red. Read in the one
    /// pass that asks what is held → the absent object is left unjudged → red. Drop
    /// `NoForcedReloads`, from either function → a reload for each damaged object → red.
    #[test]
    fn what_the_time_did_not_allow_is_named_unjudged() {
        let (root, _scope) = warehouse("judge-time");
        let objects: Vec<LooseObject> = (0..4).map(version).collect();
        let [first, damaged_one, damaged_two, last] = &objects[..] else { unreachable!() };
        write_named_pack(&[
            (first.hash.clone(), full_record(&first.content)),
            (damaged_one.hash.clone(), full_record(&damaged(damaged_one))),
            (damaged_two.hash.clone(), full_record(&damaged(damaged_two))),
            (last.hash.clone(), full_record(&last.content)),
        ]);
        pack_utils::refresh_cached_packs().unwrap();
        let absent = version(9).hash;
        let mut asked: Vec<&String> = objects.iter().map(|object| &object.hash).collect();
        asked.push(&absent);
        asked.push(&first.hash);

        let set = |objects: &[&LooseObject]| -> HashSet<String> {
            objects.iter().map(|object| object.hash.clone()).collect()
        };
        let reloads = pack_utils::tests::forced_reloads();
        for (reads, intact, unjudged) in [
            (1, set(&[first]), set(&[damaged_one, damaged_two, last])),
            (3, set(&[first]), set(&[last])),
            (4, set(&[first, last]), set(&[])),
            (9, set(&[first, last]), set(&[])),
        ] {
            let mut read = 0;
            let judged = judge(asked.iter().copied(), || {
                read += 1;
                read >= reads
            })
            .unwrap();
            assert_eq!(judged.intact, intact, "{} reads", reads);
            assert_eq!(judged.unjudged, unjudged, "{} reads", reads);
            assert_eq!(read, reads.min(4), "each object is read once");

            // A read-back asks nothing first, so what it did not reach may also be absent.
            let mut read = 0;
            let judged = read_back(asked.iter().copied(), || {
                read += 1;
                read >= reads
            });
            let mut open = unjudged;
            if reads < 5 {
                open.insert(absent.clone());
            }
            assert_eq!((judged.intact, judged.unjudged), (intact, open), "{} read back", reads);
            assert_eq!(read, reads.min(5), "each object is read back once");
        }
        assert_eq!(pack_utils::tests::forced_reloads(), reloads);
        assert!(!is_held_intact(&damaged_one.hash).unwrap());
        assert_eq!(pack_utils::tests::forced_reloads(), reloads + 1, "the count is of this thread");
        let _ = file_utils::remove_dir_all(&root);
    }

    /// A loose copy beside a delta that cannot be rebuilt is not vouched for while a taint stands,
    /// as no loose copy is: the question is refused, never answered.
    ///
    /// Revert: drop the taint check → the loose copy counts as held → red.
    #[test]
    fn a_loose_copy_beside_a_broken_delta_is_not_vouched_for_under_a_taint() {
        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();
        let (root, _scope) = warehouse("whole-taint");
        let (object, base) = (version(1), version(2));
        let record = delta_record(&base.hash, &base.content, &object.content);
        write_named_pack(&[(object.hash.clone(), record[..20].to_vec())]);
        put_loose(&object);
        assert!(is_held_whole(&object.hash).unwrap());

        let unrelated = forklift_root().join("objects").join("ff").join("unrelated");
        taint_utils::record_taint(&[unrelated.as_path()]).unwrap();
        let refused = is_held_whole(&object.hash).unwrap_err();
        assert!(refused.contains(taint_utils::GATE_TAINT_MARKER), "{}", refused);

        taint_utils::test_clear_gate(&forklift_root());
        let _ = file_utils::remove_dir_all(&root);
    }

    /// Every way into the store writes an object again where only a delta on a lost base stands,
    /// says it stored it, and leaves it readable; a second write is then the skip it always was.
    ///
    /// Revert: any one of them asks `does_object_exist` → it skips, named in the failure → red.
    #[test]
    fn every_write_repairs_an_object_whose_delta_base_is_lost() {
        type Write = fn(&mut LooseObject) -> bool;
        let writes: &[(&str, Write)] = &[
            ("store", |object| object.store().unwrap().1),
            ("store_deferred", |object| {
                let batch = file_utils::WriteBatch::new();
                let (_, is_written) = object.store_deferred(&batch).unwrap();
                batch.finish().unwrap();
                is_written
            }),
            ("store_object_bytes", |object| {
                object_utils::store_object_bytes(&object.hash, &object.content).unwrap()
            }),
            ("store_object_stream", |object| {
                let length = object.content.len() as u64;
                object_utils::store_object_stream(&object.hash, &mut &object.content[..], length)
                    .unwrap()
            }),
            ("StoreIngest", |object| {
                let mut ingest = StoreIngest::new().unwrap();
                let stored = ingest.store(object).unwrap();
                ingest.finish().unwrap();
                stored == IngestStored::Full
            }),
            ("import_transport_packs", import),
        ];

        for (name, write) in writes {
            let (root, _scope) = warehouse(&format!("whole-write-{}", name));
            let mut object = version(1);
            pack(&object, Some(&version(2)));
            assert!(!is_readable(&object));

            assert!(write(&mut object), "{} skipped the write", name);
            assert!(is_readable(&object), "{} left the object unreadable", name);
            assert!(!write(&mut object), "{} wrote it twice", name);
            let _ = file_utils::remove_dir_all(&root);
        }
    }

    /// Import `object` as a transport bundle's pack brings it. Whether it was stored.
    fn import(object: &mut LooseObject) -> bool {
        let staging = crate::globals::forklift_root().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let mut builder = TransportPackBuilder::new(&staging).unwrap();
        builder.append_full(&object.hash, &object.content).unwrap();
        let packs = builder.finish().unwrap();
        let data = std::fs::read(&packs[0].data_path).unwrap();
        let index = std::fs::read(&packs[0].index_path).unwrap();
        let sections = [(data.len() as u64, index.len() as u64)];
        let mut stream = std::io::Cursor::new([data, index].concat());
        let (stats, ()) =
            crate::util::pack_utils::import_transport_packs(&mut stream, &sections, |_, _| Ok(()))
                .unwrap();
        stats.stored_objects == 1
    }

    /// An import that stores an object again bases no delta on it: the older record of it stands on
    /// the very object the import writes next, so that delta would close a circle.
    ///
    /// Revert: take any base `store_with_base` is given → the second object is a delta → red.
    #[test]
    fn an_import_bases_no_delta_on_an_object_it_stores_again() {
        let (root, _scope) = warehouse("whole-ingest-base");
        let (object, lost) = (version(1), version(2));
        pack(&object, Some(&lost));

        let mut ingest = StoreIngest::new().unwrap();
        assert_eq!(ingest.store(&object).unwrap(), IngestStored::Full);
        let base = IngestBase { hash: &object.hash, bytes: &object.content, depth: 0 };
        assert_eq!(ingest.store_with_base(&lost, Some(base)).unwrap(), IngestStored::Full);
        let base = IngestBase { hash: &lost.hash, bytes: &lost.content, depth: 0 };
        let next = ingest.store_with_base(&version(3), Some(base)).unwrap();
        assert_eq!(next, IngestStored::Delta { depth: 1 }, "any other base still serves");
        ingest.finish().unwrap();

        assert!([&object, &lost, &version(3)].into_iter().all(is_readable));
        let _ = file_utils::remove_dir_all(&root);
    }

    /// A repack after a repair of both versions keeps both readable, whichever of them the broken
    /// delta was of, and whether the repack takes in the pack that holds it or leaves it.
    ///
    /// Revert: `store` asks `does_object_exist` → the broken version is not stored again → red.
    #[test]
    fn a_repack_after_the_repair_keeps_every_version_readable() {
        for (all, broken, lost) in [(false, 1, 2), (false, 2, 1), (true, 1, 2), (true, 2, 1)] {
            let versions = [version(1), version(2)];
            let [first, second] = [1, 2].map(version_content);
            let (root, _scope) = stack_history(
                &format!("whole-repack-{}-{}", all, broken),
                &[vec![("file", &first)], vec![("file", &second)]],
            );
            for object in &versions {
                file_utils::remove_file(
                    file_utils::get_path_for_object_file(&object.hash).unwrap(),
                )
                .unwrap();
            }
            pack(&versions[broken - 1], Some(&versions[lost - 1]));
            for n in [broken, lost] {
                assert!(version(n as u32).store().unwrap().1, "version {} is stored again", n);
            }

            crate::util::pack_utils::compact(all, false, false, &Progress::NONE).unwrap();
            for object in &versions {
                assert!(is_held_whole(&object.hash).unwrap(), "all: {}, {}", all, broken);
                assert!(is_readable(object), "all: {}, {}", all, broken);
            }
            let _ = file_utils::remove_dir_all(&root);
        }
    }
}
