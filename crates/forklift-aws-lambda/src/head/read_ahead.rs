//! Reading the objects a request names ahead of their use, in a `batch` answer's bundle or an
//! `intact` answer's check: several at once, in rounds small enough that the objects held for it
//! stay within a fixed size.

use std::collections::{HashMap, VecDeque};

use crate::store::ObjectStore;

/// How many objects the first round asks for. A round's bodies are bounded in bytes too, and a
/// store may start a read it then leaves unfinished, so the width starts small and follows what
/// the rounds actually bring back.
const FIRST_ROUND: usize = 8;

/// How many objects a round asks for at most.
const WIDEST_ROUND: usize = 64;

/// How many object bytes a round holds at most, unless its first object alone is larger. A quarter
/// of the largest object the store takes in, so reading ahead never holds more than that one
/// object read on its own would.
const ROUND_BYTES: u64 = 16 * 1024 * 1024;

/// The objects a request still has to read from the store, taken in order.
pub struct ReadAhead<'a, O: ObjectStore + ?Sized> {
    store: &'a O,
    unread: VecDeque<String>,
    width: usize,
    in_hand: HashMap<String, Result<Option<Vec<u8>>, String>>,
}

impl<'a, O: ObjectStore + ?Sized> ReadAhead<'a, O> {
    /// Reads `unread`, distinct hashes in the order they will be taken, from `store`.
    pub fn new(store: &'a O, unread: VecDeque<String>) -> ReadAhead<'a, O> {
        ReadAhead { store, unread, width: FIRST_ROUND, in_hand: HashMap::new() }
    }

    /// Whether an earlier round already looked for `hash`, so taking it reads nothing.
    pub fn holds(&self, hash: &str) -> bool {
        self.in_hand.contains_key(hash)
    }

    /// The object at `hash`, or `None` when the store lacks it. When no round has looked for it,
    /// one is read now, of `hash` and those after it: no more of them than fit in `room` bytes,
    /// the space the answer has left as the round starts, unless `hash` alone is larger.
    pub fn take(&mut self, hash: &str, room: u64) -> Result<Option<Vec<u8>>, String> {
        if let Some(read) = self.in_hand.remove(hash) {
            return read;
        }

        match self.unread.iter().position(|next| next == hash) {
            // The ones passed over reached the scratch some other way since the list was made.
            Some(passed) => drop(self.unread.drain(..passed)),
            // Not one that was to be read: the scratch held a copy that is not carried.
            None => return self.store.get(hash),
        }

        let round: Vec<String> = self.unread.iter().take(self.width).cloned().collect();
        let read = self.store.get_within(&round, room.min(ROUND_BYTES));
        let answered = read.len();

        self.width = if answered == round.len() {
            (self.width * 2).min(WIDEST_ROUND)
        } else {
            answered.max(1)
        };
        self.unread.drain(..answered);
        // Anything still in hand from the last round was passed over too.
        self.in_hand = round.into_iter().zip(read).collect();

        self.in_hand
            .remove(hash)
            .unwrap_or_else(|| Err(format!("The store did not answer for object {}.", hash)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryObjectStore;
    use forklift_core::util::object_utils;

    const MIB: usize = 1024 * 1024;

    /// A store of `count` objects of about `size` bytes each, and their hashes.
    fn stored(count: usize, size: usize) -> (MemoryObjectStore, Vec<String>) {
        let store = MemoryObjectStore::new();
        let hashes = (0..count)
            .map(|i| {
                let mut content = format!("{i}-").into_bytes();
                content.resize(size, b'x');
                let bytes = object_utils::blob_bytes(&content);
                let hash = object_utils::hash_object_bytes(&bytes);
                store.put_verified(&hash, &bytes).expect("seed");
                hash
            })
            .collect();

        (store, hashes)
    }

    /// Take every one of `hashes` in turn, returning how many objects each round read.
    fn rounds(store: &MemoryObjectStore, hashes: &[String], room: u64) -> Vec<usize> {
        let mut ahead = ReadAhead::new(store, hashes.iter().cloned().collect());
        let mut rounds = Vec::new();

        for hash in hashes {
            let before = store.reads();
            assert!(ahead.take(hash, room).expect("a read").is_some(), "{} is stored", hash);
            if store.reads() > before {
                rounds.push(store.reads() - before);
            }
        }

        rounds
    }

    /// Rounds of small objects widen up to 64, so a long request does not open hundreds of reads.
    /// Revert: double past the cap → a round of 128.
    #[test]
    fn rounds_of_small_objects_widen_to_a_limit() {
        let (store, hashes) = stored(300, 100);

        assert_eq!(rounds(&store, &hashes, u64::MAX), [8, 16, 32, 64, 64, 64, 52]);
    }

    /// A round holds at most 16 MiB however many objects it could ask for, and an object above
    /// that is read alone.
    /// Revert: bound a round by the answer's room alone → eight objects at once.
    #[test]
    fn a_round_holds_a_bounded_size() {
        let (store, hashes) = stored(9, 5 * MIB);
        assert_eq!(rounds(&store, &hashes, u64::MAX), [3, 3, 3]);

        let (store, hashes) = stored(2, 17 * MIB);
        assert_eq!(rounds(&store, &hashes, u64::MAX), [1, 1]);
    }

    /// A round reads only what the answer has room for, and always its first object.
    /// Revert: ignore `room` → eight objects at once.
    #[test]
    fn a_round_reads_no_more_than_the_answer_has_room_for() {
        let (store, hashes) = stored(4, 1000);

        assert_eq!(rounds(&store, &hashes, 2500), [2, 2]);
        assert_eq!(rounds(&store, &hashes, 0), [1, 1, 1, 1]);
    }

    /// Objects the caller passes over, having found them elsewhere, are not read, and reading
    /// ahead goes on from the one it asks for. One that was never to be read is read alone.
    /// Revert: read alone whatever is not at the front → the round of 8 becomes one read.
    #[test]
    fn passed_over_objects_do_not_stop_the_rounds() {
        let (store, hashes) = stored(30, 100);
        let mut ahead = ReadAhead::new(&store, hashes[..29].iter().cloned().collect());

        ahead.take(&hashes[3], u64::MAX).expect("a read").expect("stored");
        assert_eq!(store.reads(), 8);
        assert!(!ahead.holds(&hashes[2]) && ahead.holds(&hashes[10]) && !ahead.holds(&hashes[11]));

        ahead.take(&hashes[29], u64::MAX).expect("a read").expect("stored");
        assert_eq!(store.reads(), 9);
        assert!(ahead.holds(&hashes[10]), "a read on its own leaves the round in hand");
    }
}
