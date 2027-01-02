//! What a prune or an eviction keeps because the remote may not be able to serve it again.
//!
//! The remote's pallet heads say which history it took in, not that it can still read every object
//! of it: a damaged or restored server lists the same heads. So each candidate is asked about by
//! hash, and only one the remote read back whole may be freed. The rest stays, as does what its
//! host withholds, with every recipe and tree above it: garbage collection and a resumed prune
//! reach an object only through those, so a freed tree would turn a last copy below it into
//! garbage.
//!
//! Content the remote redacted counts as withheld: the remote serves none of it, and what names it
//! here the remote cannot know. No prune or eviction frees such a copy.

use std::collections::HashSet;

/// What the remote answered about the history and the content it holds.
#[derive(Default)]
pub struct RemoteHeld {
    /// The heads whose history the remote holds: its live pallet and tombstone heads, and the
    /// recorded heads it confirmed.
    pub heads: Vec<String>,

    /// The content the remote does not serve, since its host withholds it or a redaction removed it.
    /// The remote confirms none of it, but it may confirm the chunks such a file names, so a
    /// confirmation says nothing about those.
    pub withheld: HashSet<String>,

    /// The objects the remote read back whole when it was asked, each by hash, and serves. An
    /// object that was not asked about is not in here, and is kept.
    pub confirmed: HashSet<String>,
}

/// The objects to keep, gathered by a walk that reports each present object after everything below
/// it.
pub(crate) struct RemoteKeeps<'a> {
    remote: &'a RemoteHeld,

    /// Each withheld file, every chunk it names (present or not), and every tree above it.
    pub withheld: HashSet<String>,

    /// Each present object the remote did not confirm, for whatever reason, and every recipe and
    /// tree above it.
    pub unconfirmed: HashSet<String>,
}

impl<'a> RemoteKeeps<'a> {
    pub fn new(remote: &'a RemoteHeld) -> RemoteKeeps<'a> {
        RemoteKeeps { remote, withheld: HashSet::new(), unconfirmed: HashSet::new() }
    }

    /// Judge a present chunk.
    pub fn chunk(&mut self, hash: &str) {
        if !self.remote.confirmed.contains(hash) {
            self.unconfirmed.insert(hash.to_string());
        }
    }

    /// Judge a present file, `chunks` being what its recipe names, met before or not.
    ///
    /// A withheld recipe keeps every chunk, one another recipe names too: the host also withholds
    /// the chunks only that recipe names, which nothing here tells from shared ones. So does one
    /// naming a chunk that is listed by itself.
    pub fn file(&mut self, hash: &str, chunks: &[String]) {
        let listed = &self.remote.withheld;
        if listed.contains(hash) || chunks.iter().any(|chunk| listed.contains(chunk)) {
            self.withheld.insert(hash.to_string());
            self.withheld.extend(chunks.iter().cloned());
        }

        self.above(hash, chunks);
    }

    /// Judge a present tree by every child it names.
    pub fn tree(&mut self, hash: &str, children: &[String]) {
        if self.remote.withheld.contains(hash)
            || children.iter().any(|child| self.withheld.contains(child))
        {
            self.withheld.insert(hash.to_string());
        }

        self.above(hash, children);
    }

    /// Keep `hash` if the remote did not confirm it, or anything it names is kept for that.
    fn above(&mut self, hash: &str, named: &[String]) {
        if !self.remote.confirmed.contains(hash)
            || named.iter().any(|child| self.unconfirmed.contains(child))
        {
            self.unconfirmed.insert(hash.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listed hash that is a chunk here keeps the recipe naming it and the tree above, though the
    /// remote says it has every one of them.
    ///
    /// Revert: look only for the recipe's own hash → nothing is kept → red.
    #[test]
    fn a_listed_chunk_keeps_what_names_it() {
        let names = |list: &[&str]| list.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        let remote = RemoteHeld {
            withheld: names(&["chunk"]).into_iter().collect(),
            confirmed: names(&["chunk", "recipe", "tree"]).into_iter().collect(),
            ..Default::default()
        };
        let mut keeps = RemoteKeeps::new(&remote);

        keeps.chunk("chunk");
        keeps.file("recipe", &names(&["chunk"]));
        keeps.tree("tree", &names(&["recipe"]));

        assert_eq!(keeps.withheld, names(&["chunk", "recipe", "tree"]).into_iter().collect());
    }
}
