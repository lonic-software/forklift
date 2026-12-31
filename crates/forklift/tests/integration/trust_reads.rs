//! Every production read of the trust file that can see a missing file as "no anchor held".
//!
//! [`read_trust_anchor`](forklift_core::util::office_utils::read_trust_anchor) refuses a missing
//! trust file when anything says trust was established here: the office pallet born, or the
//! file's copy standing. Two reads skip that judgement. The raw byte read returns `None` for a
//! missing file whatever stands beside it, and the adoption read ignores the office, so that
//! `forklift lower` can take a remote's anchor over a lost one. A caller that read either as
//! "never enrolled" would sign nothing, or judge a remote as first contact, under an office that
//! requires signatures. This test fails when the set of those callers changes, so each new one is
//! judged before it lands.

use crate::source_scan::{calls, differences, production_sites};

/// Where production code is read: the client, the core and the server.
const DIRS: &[&str] =
    &["crates/forklift/src", "crates/forklift-core/src", "crates/forklift-server/src"];

/// Every production call of the byte reads (the coded one, the raw file read beneath it, and the
/// entry read over that), by file and function, once per call.
const BYTE_READS: &[(&str, &str)] = &[
    // The read layer itself: the file before the witnesses are read, and again after one stood;
    // the coded byte read over the raw one; and its String form over the typed one.
    ("crates/forklift-core/src/util/office_utils.rs", "read_trust_anchor_judged"),
    ("crates/forklift-core/src/util/office_utils.rs", "read_trust_anchor_judged"),
    ("crates/forklift-core/src/util/office_utils.rs", "read_trust_anchor_bytes_judged"),
    ("crates/forklift-core/src/util/office_utils.rs", "read_trust_anchor_bytes"),
    // An install compares the bytes it would write and reads its own write back; it never reads
    // a missing file as permission to sign.
    ("crates/forklift-core/src/util/office_utils.rs", "install_trust"),
    ("crates/forklift-core/src/util/office_utils.rs", "install_trust"),
    // A failed put-back's message names what the trust file holds; the read decides wording only,
    // and a missing file is what the removal of a file the install created leaves.
    ("crates/forklift-core/src/util/office_utils.rs", "put_back_failed_message"),
    // The check before a copy write reads only the copy, never the trust file.
    ("crates/forklift-core/src/util/office_utils.rs", "refuse_unwritable_copy"),
    // The entry read only tells a file from what is not one; its callers below judge it.
    ("crates/forklift-core/src/util/office_utils.rs", "read_trust_entry"),
    // The first serve's check judges a trust file that stands; a missing one it leaves to the
    // coded read, which refuses it where trust was established.
    ("crates/forklift-core/src/util/office_utils.rs", "refuse_unsettled_trust"),
    ("crates/forklift-core/src/util/office_utils.rs", "refuse_unsettled_trust"),
    // The server's checks before it serves a root, and before a re-genesis, ask only whether a
    // newer version wrote a file that stands and reads; anything else, a missing trust file
    // included, they leave to the reads after them.
    ("crates/forklift-core/src/util/office_utils.rs", "trust_written_by_newer"),
    ("crates/forklift-core/src/util/office_utils.rs", "copy_written_by_newer"),
    // heal's repair reads both files (under the ref lock) and writes one from the other; a missing
    // trust file it restores only from a copy that stands, and with neither it writes nothing,
    // leaving the coded read to refuse a lost anchor. A refusal reads them the same way, without
    // the lock and writing nothing, only to say whether heal would restore the trust file. The
    // copy's levelling reads them so too, and writes the copy only while the trust file holds the
    // anchor its caller judged.
    ("crates/forklift-core/src/util/office_utils.rs", "read_trust_files"),
    // The copy's levelling first compares both files to the bytes its caller judged. A missing file
    // or a non-file equals none, a match writes nothing, and anything else is left to
    // `read_trust_files` above.
    ("crates/forklift-core/src/util/office_utils.rs", "judge_trust_copy"),
    // What stands at both paths, for heal's office rebuild to judge (a missing trust file offers
    // no anchor, and with neither standing nothing is rebuilt) and for the write's precondition
    // to compare under the lock; a missing file there meets only a decision that found none.
    ("crates/forklift-core/src/util/office_utils.rs", "observe_trust_files"),
    // A ref write's anchor precondition compares the file's bytes to the ones the caller judged;
    // a missing file meets only a caller that read none, and is then read through the witnesses.
    ("crates/forklift-core/src/util/pallet_utils.rs", "check_preconditions"),
];

/// Every production construction of the adoption read: lower's check and its adoption, which
/// verify the office against the remote's anchor before writing it. The mode travels from them
/// into the adoption itself (`PreparedTrust::commit`: its install and its read-back), which names
/// no mode of its own.
const ADOPTS: &[(&str, &str)] = &[
    ("crates/forklift/src/commands/lower.rs", "lower"),
    ("crates/forklift/src/commands/lower.rs", "lower"),
];

/// How often `line` names the adoption variant, however it reaches it: through the enum, or bare
/// after an import of it. Its own declaration is not a construction.
fn adoptions(line: &str) -> usize {
    match line.trim() == "Adopt," {
        true => 0,
        false => words(line).filter(|word| *word == "Adopt").count(),
    }
}

/// An import of the variant counts as a use of it, as the enum path does; the declaration does not.
// Revert: count only the `TrustReadMode::Adopt` spelling → the import and the bare use are missed.
#[test]
fn the_adoption_read_is_found_however_it_is_named() {
    assert_eq!(
        adoptions("    check_remote_trust(&client, &info, None, TrustReadMode::Adopt)?;"),
        1
    );
    assert_eq!(
        adoptions("use forklift_core::util::office_utils::TrustReadMode::{self, Adopt};"),
        1
    );
    assert_eq!(adoptions("    let mode = Adopt;"), 1);
    assert_eq!(adoptions("    Adopt,"), 0);
    assert_eq!(adoptions("    let adopted = adopt_anchor(Adopted);"), 0);
}

/// The identifiers in `line`.
fn words(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|word| !word.is_empty())
}

/// The production callers of the byte read and the constructions of the adoption read are
/// exactly the listed ones. Revert: call `read_trust_anchor_bytes` (or its typed form) from another production
/// function, or pass `TrustReadMode::Adopt` from another caller, and this fails naming it.
#[test]
fn every_trust_read_that_can_skip_the_witnesses_is_listed() {
    let byte_reads = production_sites(DIRS, |line| {
        usize::from(calls(line, "read_trust_anchor_bytes"))
            + usize::from(calls(line, "read_trust_anchor_bytes_judged"))
            + usize::from(calls(line, "read_trust_file"))
            + usize::from(calls(line, "read_trust_entry"))
    });
    let adopts = production_sites(DIRS, adoptions);

    for (what, found, expected) in
        [("byte read", &byte_reads, BYTE_READS), ("adoption read", &adopts, ADOPTS)]
    {
        let (unlisted, gone) = differences(found, expected);
        assert!(
            unlisted.is_empty() && gone.is_empty(),
            "The production callers of the trust file's {} changed. It reads a missing trust file as \
            no anchor held, even where trust was established, so judge each new caller before \
            listing it.\nFound but not listed: {:#?}\nListed but not found: {:#?}",
            what,
            unlisted,
            gone
        );
    }
}
