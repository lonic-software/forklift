//! What a lift or a lower put on the remote, and how each of their error exits says so.
//!
//! An exit is an [`Exit`], opaque outside this module: a `?` or `from` makes one that has not said
//! what landed, and [`Landed::told`] is the only way from one to the command's error, appending the
//! whole landed set there. Only [`Landed::stopped`] and [`Landed::meta_stopped`] make one that has
//! said it already, from the landed set and the output mode: under `--json` they write the set into
//! the error; for the human lines they take a [`Shown`], which only [`Landed::lines`] makes, by
//! printing a landed set's lines. So the compiler refuses an exit that reads its error out without
//! `told`, and one that claims the set was said without building it here.

use crate::commands::lower::{self, HeldDrop, MetaPalletConflicts, MetaPalletFailure};
use crate::output;
use forklift_core::util::remote_utils::AnchorSent;

/// Which command's words the landed set is told in.
#[derive(Clone, Copy)]
enum Command {
    Lift,
    Lower,
}

/// What a lift or a lower has put on the remote, over every attempt so far, and the meta pallets that
/// failed or conflicted in the last one. Each remote write records here where it returns Ok, so a
/// write whose local follow-up then fails is named all the same.
pub(crate) struct Landed {
    command: Command,

    /// The trust anchor sent: the first one an attempt sent, as a later one finds it on the remote.
    anchor: Option<AnchorSent>,

    /// The office's new parcels, summed over the attempts that moved it.
    office: Option<usize>,

    /// The meta pallets lifted, each named once.
    lifted: Vec<String>,

    /// The cells a meta pallet's replay re-signed under the current key.
    resigned: Vec<String>,

    /// The working pallet and the head it was lifted to, once its lift went through.
    pallet: Option<(String, String)>,

    failed: Vec<MetaPalletFailure>,
    conflicts: Vec<MetaPalletConflicts>,

    /// The one command that drops what holds every failed meta pallet, when their own messages
    /// leave it out.
    drop_all: Option<String>,

    /// A lift's meta pallets held with a drop in this attempt, by their place in `failed`, whose
    /// refusals [`Landed::settle_held`] writes there once every meta pallet was tried.
    held: Vec<(usize, Box<HeldDrop>)>,
}

/// How an attempt failed. Its error is read out only by [`Landed::told`].
pub(crate) struct Exit(Told);

/// An error that does not yet say what the command put on the remote (`Unsaid`), or one the landed
/// set has already been told with (`Said`), built only in this module from a [`Landed`].
enum Told {
    Unsaid(String),
    Said(String),
}

/// Proof that the landed set's human lines were printed: made only by [`Landed::lines`].
pub(crate) struct Shown(());

impl From<String> for Exit {
    fn from(why: String) -> Self {
        Exit(Told::Unsaid(why))
    }
}

impl From<forklift_core::error::CoreError> for Exit {
    fn from(error: forklift_core::error::CoreError) -> Self {
        Exit(Told::Unsaid(error.into()))
    }
}

impl Landed {
    /// A lift's landed set, told in a lift's words.
    pub(crate) fn lift() -> Landed {
        Landed::told_by(Command::Lift)
    }

    /// A lower's landed set: the replays it lifted, told in a lower's words.
    pub(crate) fn lower() -> Landed {
        Landed::told_by(Command::Lower)
    }

    fn told_by(command: Command) -> Landed {
        Landed {
            command,
            anchor: None,
            office: None,
            lifted: Vec::new(),
            resigned: Vec::new(),
            pallet: None,
            failed: Vec::new(),
            conflicts: Vec::new(),
            drop_all: None,
            held: Vec::new(),
        }
    }

    pub(crate) fn anchor(&mut self, sent: Option<AnchorSent>) {
        self.anchor = self.anchor.or(sent);
    }

    pub(crate) fn office(&mut self, new_parcels: usize) {
        *self.office.get_or_insert(0) += new_parcels;
    }

    /// The working pallet's lift went through, to `head`.
    pub(crate) fn pallet(&mut self, pallet: String, head: String) {
        self.pallet = Some((pallet, head));
    }

    /// A meta pallet the remote now holds, named once however often it is recorded.
    pub(crate) fn lifted(&mut self, pallet: String) {
        if !self.lifted.contains(&pallet) {
            self.lifted.push(pallet);
        }
    }

    /// A meta pallet's replay that the remote accepted, with the cells it re-signed: recorded
    /// before the local head moves, since that move can still fail and the remote keeps the replay.
    pub(crate) fn replayed(&mut self, pallet: String, resigned: Vec<String>) {
        self.lifted(pallet);
        self.resigned.extend(resigned);
    }

    /// A meta pallet that failed in this attempt.
    pub(crate) fn failed(&mut self, failure: MetaPalletFailure) {
        self.failed.push(failure);
    }

    /// A meta pallet held in this attempt with a way out that drops local changes, which
    /// [`Landed::settle_held`] tells, alone or with the other held pallets' drops. Until then it
    /// reads with its own drop, so an attempt that stops before settling still says how it goes.
    pub(crate) fn held(&mut self, pallet: String, drop: Box<HeldDrop>) {
        let own = drop.own();
        self.held.push((self.failed.len(), drop));
        self.failed.push(MetaPalletFailure::new(pallet, own));
    }

    /// Write the refusals of the pallets held in this attempt, and the one command that drops what
    /// holds them all when no pallet's own drop is it ([`lower::settle_held`]). A lift resolves
    /// nothing, so the command repeats no resolution of its own.
    pub(crate) fn settle_held(&mut self) {
        let held = std::mem::take(&mut self.held);
        self.drop_all = lower::settle_held(&mut self.failed, held, &lower::Keeps::new(), &[]);
    }

    /// Forget the failures of an earlier attempt, which this one tries again.
    pub(crate) fn clear_failed(&mut self) {
        self.failed.clear();
        self.drop_all = None;
        self.held.clear();
    }

    /// The meta pallets that failed and conflicted while a lower synced them, and the one command
    /// that drops what holds the failed ones, when their own messages leave it out.
    pub(crate) fn unlanded(
        &mut self,
        failed: Vec<MetaPalletFailure>,
        conflicts: Vec<MetaPalletConflicts>,
        drop_all: Option<String>,
    ) {
        self.failed = failed;
        self.conflicts = conflicts;
        self.drop_all = drop_all;
    }

    /// The one command that drops what holds every failed meta pallet, if their messages leave it out.
    pub(crate) fn drop_all(&self) -> Option<&str> {
        self.drop_all.as_deref()
    }

    /// The trust anchor sent, if any was.
    pub(crate) fn sent_anchor(&self) -> Option<AnchorSent> {
        self.anchor
    }

    /// The office's new parcels, when an office lift moved it.
    pub(crate) fn office_parcels(&self) -> Option<usize> {
        self.office
    }

    /// The cells re-signed under the current key, recorded so far.
    pub(crate) fn resigned(&self) -> &[String] {
        &self.resigned
    }

    /// The meta pallets lifted, recorded so far, in the order they landed.
    pub(crate) fn pallets(&self) -> &[String] {
        &self.lifted
    }

    /// The meta pallets that conflicted while a lower synced them.
    pub(crate) fn conflicts(&self) -> &[MetaPalletConflicts] {
        &self.conflicts
    }

    /// The meta pallets that failed, recorded so far.
    pub(crate) fn failures(&self) -> &[MetaPalletFailure] {
        &self.failed
    }

    /// Whether nothing went onto the remote beside the working pallet, and no meta pallet failed to.
    /// Conflicts are not counted: only a lower has them.
    pub(crate) fn is_empty(&self) -> bool {
        self.anchor.is_none()
            && self.office.is_none()
            && self.lifted.is_empty()
            && self.failed.is_empty()
    }

    /// Print the human lines of what landed beside the working pallet.
    pub(crate) fn lines(&self) -> Shown {
        match self.command {
            Command::Lift => {
                print_lift_lines(self.anchor, self.office, &self.lifted, &self.resigned)
            }
            Command::Lower => print_lower_lines(&self.lifted, &self.resigned),
        }

        Shown(())
    }

    /// The command's error for `exit`: an `Unsaid` error followed by what went through all the same
    /// (it is not undone), the cells re-signed onto the remote, and the meta pallets that failed or
    /// conflicted; a `Said` error as it is.
    pub(crate) fn told(&self, exit: Exit) -> String {
        match exit.0 {
            Told::Unsaid(why) => lower::with_meta_conflicts(
                lower::with_meta_failures(self.in_words(why), &self.failed, self.drop_all()),
                &self.conflicts,
            ),
            Told::Said(why) => why,
        }
    }

    /// The command's own failure `why`, after which the meta pallets that failed or conflicted are
    /// named. Under `--json` it is told in full; for the human lines `show` prints the report around
    /// the landed set's lines, and the error names the rest.
    pub(crate) fn stopped(&self, why: String, show: impl FnOnce(&Landed) -> Shown) -> Exit {
        if output::is_json() {
            return Exit(Told::Unsaid(why));
        }

        let Shown(()) = show(self);

        Exit(Told::Said(lower::with_meta_conflicts(
            lower::with_meta_failures(why, &self.failed, self.drop_all()),
            &self.conflicts,
        )))
    }

    /// A failure whose `error` is the meta pallets' own. Under `--json` it is told with what went
    /// through, the working pallet included; for the human lines `show` prints the report around the
    /// landed set's lines.
    pub(crate) fn meta_stopped(&self, error: String, show: impl FnOnce(&Landed) -> Shown) -> Exit {
        if output::is_json() {
            return Exit(Told::Said(self.in_words(error)));
        }

        let Shown(()) = show(self);

        Exit(Told::Said(error))
    }

    /// `why`, followed by what went onto the remote all the same, and the cells re-signed there.
    fn in_words(&self, why: String) -> String {
        let why = match self.command {
            Command::Lift => with_landed(why, landed_sentence(&self.lift_parts())),
            Command::Lower => lower::with_replayed(why, &self.lifted),
        };

        lower::with_resigned(why, &self.resigned)
    }

    /// What a lift put on the remote, the working pallet included, in the order it went.
    fn lift_parts(&self) -> Vec<String> {
        let mut parts = landed_parts(self.anchor, self.office, &self.lifted);

        if let Some((pallet, head)) = &self.pallet {
            parts.push(format!("lifted pallet \"{}\" to {}", pallet, head));
        }

        parts
    }
}

/// The human lines of what a lift put on the remote before the working pallet: the trust anchor
/// sent, the office's new parcels, the meta pallets lifted and the cells re-signed.
pub(crate) fn print_lift_lines(
    anchor: Option<AnchorSent>,
    office: Option<usize>,
    lifted: &[String],
    resigned: &[String],
) {
    match anchor {
        Some(AnchorSent::Reset) => {
            println!("Replaced the remote's trust anchor with this warehouse's re-genesis.")
        }
        Some(AnchorSent::First) => println!("Sent the remote this warehouse's trust anchor."),
        None => {}
    }

    if let Some(new_parcels) = office {
        println!("Lifted the office pallet: {} new parcel(s).", new_parcels);
    }

    for pallet in lifted {
        println!("Lifted the {} pallet.", forklift_core::error::sanitize(pallet));
    }

    print_resigned(resigned);
}

/// The human lines of the replays a lower lifted, and the cells they re-signed.
pub(crate) fn print_lower_lines(replayed: &[String], resigned: &[String]) {
    for pallet in replayed {
        println!("Replayed the local {} changes onto the remote's and lifted them.", pallet);
    }

    print_resigned(resigned);
}

fn print_resigned(resigned: &[String]) {
    for cell in resigned {
        println!("Re-signed {} under your current key.", forklift_core::error::sanitize(cell));
    }
}

/// `error`, followed by what the lift put on the remote all the same (`landed`), when it put anything.
fn with_landed(error: String, landed: Option<String>) -> String {
    match landed {
        Some(landed) => forklift_core::error::append_to_message(error, &landed),
        None => error,
    }
}

/// What a failed lift put on the remote all the same, as a sentence of `parts`. `None` when it put
/// nothing there.
fn landed_sentence(parts: &[String]) -> Option<String> {
    (!parts.is_empty()).then(|| format!("This lift still {}.", join_parts(parts)))
}

/// What a lift put on the remote beside the working pallet: the trust anchor it sent (`anchor`), the
/// office lift's new parcels (`office`) and the meta pallets lifted (`meta`), in that order.
fn landed_parts(anchor: Option<AnchorSent>, office: Option<usize>, meta: &[String]) -> Vec<String> {
    let mut parts = Vec::new();

    match anchor {
        Some(AnchorSent::Reset) => parts.push(
            "replaced the remote's trust anchor with this warehouse's re-genesis".to_string(),
        ),
        Some(AnchorSent::First) => {
            parts.push("sent the remote this warehouse's trust anchor".to_string())
        }
        None => {}
    }

    if let Some(new_parcels) = office {
        parts.push(format!("lifted the office pallet ({} new parcel(s))", new_parcels));
    }

    for pallet in meta {
        parts.push(format!("lifted the {} pallet", pallet));
    }

    parts
}

/// `parts` joined as a list in prose: "a", "a and b", "a, b and c".
pub(crate) fn join_parts(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {}", rest.join(", "), last),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use forklift_core::util::tag_utils;

    use super::*;

    /// A held pallet reads with its own drop until the attempt settles, so an attempt that stops
    /// first still says how it goes; settled with a second, the one command replaces both drops.
    // Revert: record a held pallet with an empty refusal → its own drop is missing.
    // Revert: settle each held pallet alone → no one command.
    #[test]
    fn a_held_pallet_reads_its_own_drop_until_settled() {
        let tag = |name: &str| {
            HeldDrop::tags(
                format!("{} is held", name),
                &[tag_utils::PublishedTag { name: name.to_string(), subject: "ab".repeat(32) }],
                &BTreeMap::new(),
            )
            .unwrap()
        };

        let mut landed = Landed::lift();
        landed.held("@tags".to_string(), tag("v1"));
        assert_eq!(
            landed.failures()[0].error,
            "v1 is held; or drop the tag with \"forklift lower --keep @tags:v1=theirs --confirm\".",
            "unsettled"
        );

        landed.held("@tags".to_string(), tag("v2"));
        landed.settle_held();
        assert_eq!(landed.failures()[0].error, "v1 is held.", "settled with another");
        assert_eq!(landed.failures()[1].error, "v2 is held.", "settled with another");
        assert!(
            landed
                .drop_all
                .as_deref()
                .is_some_and(|all| all.contains("--keep @tags:v1=theirs --keep @tags:v2=theirs")),
            "{:?}",
            landed.drop_all
        );
    }

    /// Attempts merge into one account: the first anchor sent stands, the office's parcels add up,
    /// and a meta pallet lifted twice is named once.
    // Revert: let a later anchor replace the first → First stays expected.
    // Revert: let the office count be replaced, not added → 3 expected.
    // Revert: push a lifted pallet unconditionally → named twice.
    #[test]
    fn landed_carries_every_attempt() {
        let mut landed = Landed::lift();
        assert!(landed.is_empty());

        landed.anchor(Some(AnchorSent::First));
        landed.anchor(None);
        landed.anchor(Some(AnchorSent::Reset));
        assert_eq!(landed.anchor, Some(AnchorSent::First));

        landed.office(1);
        landed.office(2);
        assert_eq!(landed.office, Some(3));

        landed.lifted("@tags".to_string());
        landed.lifted("@manifest".to_string());
        landed.lifted("@tags".to_string());
        assert_eq!(landed.lifted, ["@tags", "@manifest"]);
        assert!(!landed.is_empty());
    }
}
