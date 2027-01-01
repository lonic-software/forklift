//! What a prune or an eviction keeps because the remote may not be able to serve it again.
//!
//! The remote's pallet heads say which history it took in, not that every object of it is still
//! there: a damaged or restored server lists the same heads. So each candidate is asked about by
//! hash, and only one the remote says it has may be freed. The rest stays, as does what its host
//! withholds, with every recipe and tree above it: garbage collection and a resumed prune reach an
//! object only through those, so a freed tree would turn a last copy below it into garbage.
//!
//! Content the remote redacted stays too. That the remote applied the redaction says nothing about
//! what names the content here; a lower applies it here, and deletes the copy nothing here holds.

use std::collections::HashSet;

/// What the remote answered about the history and the content it holds.
#[derive(Default)]
pub struct RemoteHeld {
    /// The heads whose history the remote holds: its live pallet and tombstone heads, and the
    /// recorded heads it confirmed.
    pub heads: Vec<String>,

    /// The content the remote's host withholds. The remote never reports it missing, so a
    /// confirmation says nothing about it.
    pub withheld: HashSet<String>,

    /// The objects the remote said it has, each asked about by hash, but for what it reports
    /// redacted: it serves none of that, though it may still hold the bytes. An object that was not
    /// asked about is not in here, and is kept.
    pub confirmed: HashSet<String>,
}

/// The objects to keep, gathered by a walk that reports each present object after everything below
/// it.
pub(crate) struct RemoteKeeps<'a> {
    remote: &'a RemoteHeld,

    /// Each withheld file, every chunk it names (present or not), and every tree above it.
    pub withheld: HashSet<String>,

    /// Each present object the remote did not confirm, and every recipe and tree above it.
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
    /// the chunks only that recipe names, which nothing here tells from shared ones.
    pub fn file(&mut self, hash: &str, chunks: &[String]) {
        if self.remote.withheld.contains(hash) {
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
