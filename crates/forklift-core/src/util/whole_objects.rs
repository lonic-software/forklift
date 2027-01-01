//! Whether the store holds an object whole: a copy of it, and every object that copy is rebuilt
//! from. A packed delta whose base is lost is present, as `file_utils::does_object_exist` answers,
//! and yet no read can serve it.
//!
//! This is the question for a write about to be skipped, and for a server telling a client what to
//! upload. The two ask it here, so what a server asks for is what its store then takes. Code that
//! must not lose sight of bytes on disk, such as a sweep or a redaction, asks for presence instead.
//! Nothing here reads an object's content, so a copy damaged past its first bytes counts as held.

use std::collections::HashSet;

use crate::globals::forklift_root;
use crate::util::{file_utils, pack_utils, taint_utils};

/// Whether the store holds `hash` whole. Any one copy is enough, of the object and of each base.
/// The cost is an index lookup and a record header for each delta in the object's chain.
///
/// # Returns
/// * `Err(String)` - The store could not be consulted, as [`file_utils::does_object_exist`] says.
pub fn is_held_whole(hash: &str) -> Result<bool, String> {
    let mut seen: HashSet<String> = HashSet::from([hash.to_string()]);
    let mut pending: Vec<String> = vec![hash.to_string()];
    let mut only_deltas: Vec<String> = Vec::new();

    while let Some(object) = pending.pop() {
        if !file_utils::does_object_exist(&object)? {
            continue;
        }
        let Some(bases) = pack_utils::bases_of_packed(&object)? else {
            return Ok(true);
        };
        pending.extend(bases.into_iter().filter(|base| seen.insert(base.clone())));
        only_deltas.push(object);
    }

    if only_deltas.is_empty() {
        return Ok(false);
    }

    // No chain of packed records ends, so a loose copy beside one of them decides. The pack hits
    // above passed without the taint check a loose copy's answer needs.
    taint_utils::gate_check(&forklift_root())?;
    for object in &only_deltas {
        if file_utils::loose_dentry_exists(object)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::object::loose_object_builder::LooseObjectBuilder;
    use crate::globals::StorageRootScope;
    use crate::model::blob::Blob;
    use crate::model::object::loose_object::LooseObject;
    use crate::util::object_utils;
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

    fn put_loose(object: &LooseObject) {
        object_utils::force_store_object_bytes(&object.hash, &object.content).unwrap();
    }

    fn is_readable(object: &LooseObject) -> bool {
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
            (
                "a chain cut in the middle, beside a loose copy of the base",
                true,
                |t, base, root| {
                    pack(t, Some(base));
                    pack(base, Some(root));
                    put_loose(base);
                },
            ),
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
            let _ = file_utils::remove_dir_all(&root);
        }
    }

    /// Two deltas on each other end nowhere, so neither is held until one has another copy. Not
    /// held to a read, which follows the circle to its depth limit and needs a deep stack for it.
    #[test]
    fn two_deltas_on_each_other_are_not_held() {
        let (root, _scope) = warehouse("whole-circle");
        let (object, base) = (version(1), version(2));
        pack(&object, Some(&base));
        pack(&base, Some(&object));
        assert!(!is_held_whole(&object.hash).unwrap());

        pack(&base, None);
        assert!(is_held_whole(&object.hash).unwrap());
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
