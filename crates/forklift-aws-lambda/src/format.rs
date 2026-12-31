//! The AWS head's warehouse format (docs/format/WAREHOUSE_FORMAT.md): what a request checks before
//! it serves a warehouse, the fence every write carries, and the operator's in-place upgrade.
//!
//! A warehouse records its format in one DynamoDB item, `entity = "format"`, whose `state` is the
//! format number, or `N>M owner step until` while an upgrade from `N` to `M` holds it, where `until`
//! is the time, in seconds since the Unix epoch, until which the run that wrote the mark promises
//! to be alive (its lease). Every request reads it strongly consistent and is refused unless it is
//! exactly [`AWS_FORMAT`] ([`gate`]): with a `503` and `Retry-After` while a live lease holds on a
//! step this deployment's own chain does, since that refusal ends by itself, and with a `409`
//! otherwise. Every ref and trust write carries what the gate read as a [`FormatFence`] in its
//! transaction, and a write whose fence no longer holds is refused and gated again ([`fenced`]): so
//! once an upgrade has marked the item, no request prepared before the mark can write. A refusal
//! there comes from inside a route, which may already have written, so it says so, and a live
//! lease is a `503` without `Retry-After`.
//!
//! An item that is absent is a new warehouse when nothing at all is stored in its partition: its
//! first write stamps the item at this format. When something is stored there, the warehouse was
//! written before formats were recorded, and it is refused rather than read on trust.
//!
//! The upgrade ([`upgrade`]) runs from the operator binary, `forklift-aws-upgrade`, never from a
//! Lambda. It moves one format at a time: it swaps the state for a mark carrying a fresh owner token
//! and step 0, waits out every request that gated before the mark, runs that migration's steps,
//! advancing the mark's step after each, and swaps the mark for the new format. The lease rides on
//! those writes: marking or taking over sets it past the wait by [`MARK_LEASE`], and each advance
//! renews it by [`MARK_LEASE`]. A run that returns an error, from a step or from a write of its
//! mark, first makes the closing swaps of `stopped`, so requests are not left waiting on a mark
//! nothing will move; a run that dies without returning, or whose closing swaps fail and leave the
//! failed write's condition in place, leaves its lease to run out. Every write a step
//! makes is fenced on the exact mark, so an operator that stalls and is taken over can no longer
//! write. A mark on record is taken over only when the operator says the run that left it is dead
//! (`--takeover`). Steps are confined to the warehouse's own DynamoDB partition: a step is given
//! no object store, and nothing fences the bucket's keys, which the verifier writes without a
//! gate. An S3 layout change therefore has no in-place path.
//!
//! The chain is a parameter, so tests run the upgrade over chains of their own; [`CHAIN`] is this
//! build's. Format 5 keeps a witness beside every withheld item (`crate::withheld`), so an item lost
//! from the table is damage a request refuses rather than content it serves again; the migration to
//! it writes the witness of each item the warehouse holds. Format 4 stores what format 3 does, and
//! only builds that read the trust seal (`head::seal`) read it: a build from before the seal that
//! records a format reads format 3 or older and refuses a format 4 warehouse, so it cannot commit
//! there. Its migration has no steps: the mark, the wait and the swap are the whole upgrade. Format
//! 3 records every canonical object's kind in its S3 metadata, which no step can add, since a step
//! is given no object store: a format 2 warehouse is refused, never upgraded, and made again under a
//! new id. Format 2 keyed the bucket per warehouse, and format 1 shared one key per object between
//! every warehouse in the bucket, which no step could split.

use std::fmt;
use std::time::{Duration, SystemTime};

use crate::error::{HeadError, HeadResult, Status};
use crate::store::{FormatFence, FormatStore, RefStore, SwapError};
use crate::withheld;

/// The format this build of the AWS head reads.
pub const AWS_FORMAT: u32 = 5;

/// How long, in seconds, a mark's lease runs past the write that sets it: longer than any step is
/// expected to take, since a step longer than this reads as a run that stopped.
pub const MARK_LEASE: u64 = 600;

/// The `Retry-After`, in seconds, a request refused by a live upgrade carries.
pub const UPGRADE_RETRY_AFTER_SECONDS: u32 = 30;

/// The system clock in whole seconds since the Unix epoch: the time [`gate`] judges a lease by, and
/// the clock `forklift-aws-upgrade` writes one with.
pub fn epoch_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// What a warehouse's format item holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatState {
    /// The warehouse is in this format.
    At(u32),
    /// An upgrade from `from` to `to` holds the warehouse: `owner`'s run, with `step` of that
    /// migration's steps done, which promises to be alive until `until` (seconds since the Unix
    /// epoch).
    Upgrading { from: u32, to: u32, owner: String, step: u32, until: u64 },
}

impl FormatState {
    /// Parse a stored state. Strict: a state that does not print back to exactly the same text is
    /// not one this build wrote, and is `None`, never a guess.
    pub fn parse(text: &str) -> Option<FormatState> {
        let state = match text.split_once('>') {
            None => FormatState::At(text.parse().ok()?),
            Some((from, rest)) => {
                let mut fields = rest.split(' ');
                let to = fields.next()?.parse().ok()?;
                let owner = fields.next()?.to_string();
                let step = fields.next()?.parse().ok()?;
                let until = fields.next()?.parse().ok()?;

                if fields.next().is_some() || owner.is_empty() {
                    return None;
                }

                FormatState::Upgrading { from: from.parse().ok()?, to, owner, step, until }
            }
        };

        (state.to_string() == text).then_some(state)
    }
}

impl fmt::Display for FormatState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FormatState::At(format) => write!(f, "{}", format),
            FormatState::Upgrading { from, to, owner, step, until } => {
                write!(f, "{}>{} {} {} {}", from, to, owner, step, until)
            }
        }
    }
}

/// Decide whether this build serves the warehouse behind `refs`, and how its writes are fenced.
///
/// # Returns
/// * `Ok(FormatFence)` - The warehouse is in [`AWS_FORMAT`], or is new and its first write stamps it.
/// * `Err(HeadError)`  - A `503` with `Retry-After` while an upgrade [`CHAIN`] does holds the
///                       warehouse under a live lease. A `409` naming why it is not served for
///                       every other refusal: an older or newer format, an upgrade whose lease
///                       has lapsed or that this build's chain does not do, no format recorded over
///                       stored data, or a state this build cannot read. A `500` when the store
///                       could not be read. An older format is sent to the upgrade when [`CHAIN`]
///                       reaches it, and to making the warehouse again when it does not.
///
/// This is the form for the start of a request, before anything in it has run: each refusal says
/// that nothing in the warehouse was changed. Inside a route, where the request may already have
/// written, [`fenced`] says instead that the request stopped before its write.
pub fn gate<R: RefStore + ?Sized>(refs: &R) -> HeadResult<FormatFence> {
    gate_for(refs, &CHAIN, epoch_now())
}

/// [`gate`] for a build whose upgrade chain is `chain`, judging a mark's lease live while its
/// `until` is later than `now` (seconds since the Unix epoch).
pub fn gate_for<R: RefStore + ?Sized>(
    refs: &R,
    chain: &AwsUpgradeChain<'_>,
    now: u64,
) -> HeadResult<FormatFence> {
    judge(refs, chain, now).map_err(at_start)
}

/// [`gate`]'s judgment with nothing said of what the caller changed, for a caller outside any
/// request that knows better than either form what its own writes may have done, and says so with
/// `form`: [`at_start`] where nothing of its own can have landed.
pub fn judgment<R: RefStore + ?Sized>(
    refs: &R,
    form: impl Fn(HeadError) -> HeadError,
) -> HeadResult<FormatFence> {
    judge(refs, &CHAIN, epoch_now()).map_err(form)
}

/// The request-start form of a refusal of [`judge`]'s: it says nothing in the warehouse was
/// changed. A store read failure is left as it is.
pub fn at_start(refusal: HeadError) -> HeadError {
    if refusal.status == Status::Internal {
        return refusal;
    }

    HeadError { message: format!("{} Nothing in it was changed.", refusal.message), ..refusal }
}

/// The in-route form of a refusal of [`judge`]'s, [`fenced`]'s: each says the request stopped
/// before this write and that what it wrote before then stays, and none carries `Retry-After`,
/// which would promise the request changed nothing, so a live lease is a `503` without it.
fn in_route(refusal: HeadError) -> HeadError {
    if refusal.status == Status::Internal {
        return refusal;
    }

    HeadError {
        message: format!(
            "{} The request stopped before this write; what it wrote before then stays.",
            refusal.message
        ),
        retry_after_seconds: None,
        ..refusal
    }
}

/// Refuse the warehouse behind `refs` when its format item names a format this build does not
/// serve: the judgment of the staging verifier, whose role reads single items and cannot make the
/// `Query` that [`gate`] tells a new warehouse from an unstamped one by.
///
/// # Returns
/// * `Ok(())`         - The warehouse is in [`AWS_FORMAT`], or has no format item. A new warehouse
///                      has none until its first write, which comes after its first uploads; one
///                      holding data without one is the gate's to refuse.
/// * `Err(HeadError)` - As [`gate`], saying nothing of what the caller changed.
pub fn refuse_unserved<R: RefStore + ?Sized>(refs: &R) -> HeadResult<()> {
    match refs.read_format().map_err(HeadError::internal)? {
        Some(state) => judge_state(state, &CHAIN, epoch_now()).map(|_| ()),
        None => Ok(()),
    }
}

/// Whether this build, with `chain`, serves the warehouse behind `refs` at `now`. A refusal says
/// why and what to do, and nothing of what the request changed, which only its caller knows.
fn judge<R: RefStore + ?Sized>(
    refs: &R,
    chain: &AwsUpgradeChain<'_>,
    now: u64,
) -> HeadResult<FormatFence> {
    let state = match refs.read_format().map_err(HeadError::internal)? {
        Some(state) => state,
        None if !refs.partition_has_items().map_err(HeadError::internal)? => {
            return Ok(FormatFence::Stamp(FormatState::At(chain.reads).to_string()));
        }
        // A first writer may have stamped the item between the two reads above: its transaction
        // writes the stamp with its first item, so a partition holding anything shows the stamp to
        // a strongly consistent read made after it.
        None => match refs.read_format().map_err(HeadError::internal)? {
            Some(state) => state,
            None => return Err(unstamped()),
        },
    };

    judge_state(state, chain, now)
}

/// [`judge`] for a warehouse whose format item holds `state`.
fn judge_state(state: String, chain: &AwsUpgradeChain<'_>, now: u64) -> HeadResult<FormatFence> {
    let reads = chain.reads;

    match FormatState::parse(&state) {
        Some(FormatState::At(format)) if format == reads => Ok(FormatFence::At(state)),
        Some(FormatState::At(format)) if format < chain.floor() => {
            Err(HeadError::conflict(format!(
                "This warehouse is in format {}, older than format {}, the one this deployment reads, \
            and {}. Make it again under a new id.",
                format,
                reads,
                chain.reach()
            )))
        }
        Some(FormatState::At(format)) if format < reads => Err(HeadError::conflict(format!(
            "This warehouse is in format {}, older than format {}, the one this deployment reads. \
            Its operator has to upgrade it.",
            format, reads
        ))),
        Some(FormatState::At(format)) => Err(HeadError::conflict(format!(
            "This warehouse is in format {}, newer than format {}, the one this deployment reads. \
            Update the deployment to a version that reads format {}.",
            format, reads, format
        ))),
        // A live lease on a step this chain does: the run is this deployment's own upgrade, as the
        // deployment guide advises, and the refusal ends when it does.
        Some(FormatState::Upgrading { from, to, until, .. })
            if until > now && chain.does_step(from, to) =>
        {
            Err(HeadError::retry_after(
                format!(
                    "This warehouse is being upgraded from format {} to format {}. Try again once the \
                    upgrade has finished.",
                    from, to
                ),
                UPGRADE_RETRY_AFTER_SECONDS,
            ))
        }
        Some(FormatState::Upgrading { from, to, until, .. }) if until > now => {
            Err(HeadError::conflict(format!(
                "This warehouse is being upgraded from format {} to format {} by a version this \
            deployment does not match. Update the deployment to one that does that upgrade, or \
            wait for its operator to finish it.",
                from, to
            )))
        }
        Some(FormatState::Upgrading { from, to, until, .. }) => Err(HeadError::conflict(format!(
            "This warehouse is being upgraded from format {} to format {}, but the hold of the run \
            doing it ran out at {} (seconds since the Unix epoch), so the run may have stopped. Once \
            its operator is sure it has, they run the upgrade again with --takeover and this \
            warehouse's id, with a version that does that upgrade.",
            from, to, until
        ))),
        None => Err(HeadError::conflict(format!(
            "This warehouse's format record holds \"{}\", which this deployment cannot read. It \
            refuses the warehouse rather than guess at its format.",
            state
        ))),
    }
}

fn unstamped() -> HeadError {
    HeadError::conflict(
        "This warehouse holds data but records no format: it was written by a deployment from \
        before warehouse formats were recorded, and this one cannot read it. Make the warehouse \
        again under a new id and lift its pallets into it."
            .to_string(),
    )
}

/// Run a write fenced on the warehouse's format: gate, run `write` with the fence, and when
/// `moved` says the fence no longer held, gate again and run it once more under the new fence.
///
/// A fence moves from a stamp to the format a concurrent first write stamped, which the next gate
/// serves; any other move is a mark or a format this build refuses, which the gate answers. A gate
/// that returns the very fence that just failed answers `503` rather than loop, so this ends.
///
/// It runs inside a route, which may already have written in this request, so its gate's refusals
/// take the in-route form: they say the request stopped before this write, and a live lease is a
/// `503` without `Retry-After`.
///
/// # Returns
/// * `Ok(T)`          - The outcome of the last `write`, never one `moved` names.
/// * `Err(HeadError)` - The gate's refusal, or `write`'s own error.
pub fn fenced<R: RefStore + ?Sized, T>(
    refs: &R,
    write: impl FnMut(&FormatFence) -> HeadResult<T>,
    moved: impl Fn(&T) -> bool,
) -> HeadResult<T> {
    fenced_by(refs, |refs| judge(refs, &CHAIN, epoch_now()), write, moved)
}

/// [`fenced`] over the judgment `judged`, so tests can give it a chain of their own.
fn fenced_by<R: RefStore + ?Sized, T>(
    refs: &R,
    judged: impl Fn(&R) -> HeadResult<FormatFence>,
    mut write: impl FnMut(&FormatFence) -> HeadResult<T>,
    moved: impl Fn(&T) -> bool,
) -> HeadResult<T> {
    let gate = |refs: &R| judged(refs).map_err(in_route);
    let mut fence = gate(refs)?;

    loop {
        let outcome = write(&fence)?;

        if !moved(&outcome) {
            return Ok(outcome);
        }

        let next = gate(refs)?;

        if next == fence {
            return Err(HeadError::service_unavailable(
                "This warehouse's format record changed while the write was being made, and \
                changed back. Nothing was written; run the request again."
                    .to_string(),
            ));
        }

        fence = next;
    }
}

/// What a migration step is given: the warehouse it upgrades, its ref store, and the fence every
/// write it makes must carry, the exact mark on record while it runs.
pub struct StepContext<'a> {
    pub warehouse: &'a str,
    pub refs: &'a dyn RefStore,
    pub fence: FormatFence,
}

/// One step of an AWS migration. It must be idempotent, since a step interrupted part way is run
/// again from its start, and it writes only through `refs` with `fence`, inside the warehouse's
/// own partition.
pub type AwsUpgradeStep<'a> = &'a (dyn Fn(&StepContext) -> Result<(), String> + Sync);

/// The steps that move a warehouse from one format to the next.
pub struct AwsMigration<'a> {
    pub steps: &'a [AwsUpgradeStep<'a>],
}

/// The migrations a build upgrades with: the last one moves a warehouse to `reads`, and each one
/// before it to the format the next one starts from.
pub struct AwsUpgradeChain<'a> {
    /// The format the chain ends at: the one the build reads.
    pub reads: u32,

    /// One migration per format, oldest first.
    pub migrations: &'a [AwsMigration<'a>],
}

impl AwsUpgradeChain<'_> {
    /// The oldest format the chain upgrades.
    pub fn floor(&self) -> u32 {
        u32::try_from(self.migrations.len())
            .ok()
            .and_then(|count| self.reads.checked_sub(count))
            .expect("a chain has no more migrations than there are formats before the one it reads")
    }

    /// How far back the chain reaches, for a refusal of a format below it.
    fn reach(&self) -> String {
        if self.migrations.is_empty() {
            "no upgrade reaches it, since no older format is upgraded".to_string()
        } else {
            let floor = self.floor();
            format!("no upgrade reaches it, since format {} is the oldest one upgraded", floor)
        }
    }

    fn migration_from(&self, format: u32) -> Option<&AwsMigration<'_>> {
        let index = format.checked_sub(self.floor())?;
        self.migrations.get(index as usize)
    }

    /// Whether this chain does the step a mark from `from` to `to` names: it has a migration from
    /// `from`, and that migration moves to `to`. Each migration ends at or below `reads`.
    fn does_step(&self, from: u32, to: u32) -> bool {
        self.migration_from(from).is_some() && from.checked_add(1) == Some(to)
    }
}

/// This build's chain: format 3 to 4, with no steps, and 4 to 5, whose one step writes the witness
/// of every withheld item. No format before format 3 is upgraded (the module docs say why).
pub static CHAIN: AwsUpgradeChain<'static> = AwsUpgradeChain {
    reads: AWS_FORMAT,
    migrations: &[
        AwsMigration { steps: &[] },
        AwsMigration { steps: &[&withheld::write_missing_witnesses] },
    ],
};

/// How an upgrade runs.
pub struct UpgradeOptions {
    /// The token this run marks the warehouse with; fresh for every run.
    pub owner: String,

    /// Take over a mark another run left on record. The operator says so only once that run is
    /// known to be dead.
    pub takeover: bool,

    /// How long to wait after marking a warehouse before its first step: longer than any request
    /// that gated before the mark can still be running.
    pub wait: Duration,

    /// The clock each mark's lease is written from, in whole seconds since the Unix epoch:
    /// [`epoch_now`] in `forklift-aws-upgrade`.
    pub now: Box<dyn Fn() -> u64>,
}

/// What an upgrade did to one warehouse.
#[derive(Debug, PartialEq, Eq)]
pub struct AwsUpgradeReport {
    pub warehouse: String,

    /// The format the warehouse was in when the upgrade started, or was moving from.
    pub from: u32,

    /// The format it is in now.
    pub to: u32,

    /// The upgrade on record that this run took over: its target format and the steps it had done.
    pub took_over: Option<(u32, u32)>,

    /// The steps this run ran.
    pub steps_run: u32,
}

impl AwsUpgradeReport {
    /// What the upgrade did, in lines for a person.
    pub fn summary(&self) -> Vec<String> {
        let mut lines = Vec::new();

        if let Some((target, step)) = self.took_over {
            lines.push(format!(
                "Warehouse {}: took over the upgrade to format {}, which had done {} of its steps.",
                self.warehouse, target, step
            ));
        }

        if self.from == self.to && self.took_over.is_none() {
            lines.push(format!(
                "Warehouse {}: in format {}, the one this version reads. Nothing to do.",
                self.warehouse, self.to
            ));
        } else {
            lines.push(format!(
                "Warehouse {}: upgraded from format {} to format {}.",
                self.warehouse, self.from, self.to
            ));
        }

        lines
    }
}

/// Upgrade `warehouse`, whose ref store is `store`, to `chain.reads`, or take over an upgrade on
/// record when `options.takeover` says its run is dead.
///
/// # Returns
/// * `Ok(AwsUpgradeReport)` - The warehouse is in `chain.reads`.
/// * `Err(String)`          - Nothing is stored for the warehouse; it records no format over
///                            stored data; its state cannot be read; it is in a format past
///                            `chain.reads` or before the chain's floor; another run's mark is on
///                            record and `takeover` is off; another run took the mark from this
///                            one; a step failed, leaving the mark on record for a rerun with
///                            `takeover`; or the store failed. Before each error after this run
///                            wrote, or tried to write, a mark of its own, it makes the closing
///                            swaps `stopped` describes, and says whether one was taken.
pub fn upgrade<S: RefStore + FormatStore>(
    store: &S,
    chain: &AwsUpgradeChain,
    warehouse: &str,
    options: &UpgradeOptions,
) -> Result<AwsUpgradeReport, String> {
    let mut took_over = None;
    let mut steps_run = 0;
    let mut from = None;

    loop {
        let text = match store.read_format()? {
            Some(text) => text,
            None if store.partition_has_items()? => {
                return Err(format!(
                    "Warehouse {} holds data but records no format: it was written before warehouse \
                    formats were recorded, and no upgrade reaches it. Make it again under a new id.",
                    warehouse
                ));
            }
            None => {
                return Err(format!(
                    "Warehouse {} has nothing stored; there is nothing to upgrade. Check the id.",
                    warehouse
                ));
            }
        };

        let state = FormatState::parse(&text).ok_or_else(|| {
            format!(
                "Warehouse {}'s format record holds \"{}\", which this version cannot read.",
                warehouse, text
            )
        })?;

        let (mark, migration, step) = match state {
            FormatState::At(format) if format == chain.reads => {
                return Ok(AwsUpgradeReport {
                    warehouse: warehouse.to_string(),
                    from: from.unwrap_or(format),
                    to: format,
                    took_over,
                    steps_run,
                });
            }
            FormatState::At(format) if format > chain.reads => {
                return Err(format!(
                    "Warehouse {} is in format {}, newer than format {}, the one this version reads. \
                    Upgrade with a version that reads it.",
                    warehouse, format, chain.reads
                ));
            }
            FormatState::At(format) => {
                let migration = chain.migration_from(format).ok_or_else(|| {
                    format!(
                        "Warehouse {} is in format {}, older than format {}, the one this version \
                        reads, and {}. Make it again under a new id.",
                        warehouse,
                        format,
                        chain.reads,
                        chain.reach()
                    )
                })?;
                let mark = FormatState::Upgrading {
                    from: format,
                    to: format + 1,
                    owner: options.owner.clone(),
                    step: 0,
                    until: past_the_wait(options),
                };

                match store.swap_format(&text, &mark.to_string()) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        return Err(stopped(
                            store,
                            warehouse,
                            error,
                            Closing::Taking { expected: &text, mark: &mark },
                            options,
                        ));
                    }
                }

                from.get_or_insert(format);

                // Requests that gated before the mark may still be running. Their writes are
                // fenced on the format the mark replaced and so fail, but they may still read
                // what the steps are about to change.
                std::thread::sleep(options.wait);

                (mark, migration, 0)
            }
            FormatState::Upgrading { from: marked_from, to, owner, step, .. } => {
                if !options.takeover {
                    return Err(format!(
                        "Warehouse {} is being upgraded from format {} to format {} by run {}, at \
                        step {}. If that run is dead, run the upgrade again with --takeover and this warehouse's id.",
                        warehouse, marked_from, to, owner, step
                    ));
                }

                let migration = chain
                    .migration_from(marked_from)
                    .filter(|_| to == marked_from + 1 && to <= chain.reads)
                    .ok_or_else(|| {
                        format!(
                            "Warehouse {} is marked as being upgraded from format {} to format {}, \
                            which this version does not do. Take it over with a version that does.",
                            warehouse, marked_from, to
                        )
                    })?;

                if step as usize > migration.steps.len() {
                    return Err(format!(
                        "Warehouse {}'s upgrade to format {} is marked at step {}, past the {} steps \
                        this version has for it. Take it over with the version that marked it.",
                        warehouse,
                        to,
                        step,
                        migration.steps.len()
                    ));
                }

                let mark = FormatState::Upgrading {
                    from: marked_from,
                    to,
                    owner: options.owner.clone(),
                    step,
                    until: past_the_wait(options),
                };

                match store.swap_format(&text, &mark.to_string()) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        return Err(stopped(
                            store,
                            warehouse,
                            error,
                            Closing::Taking { expected: &text, mark: &mark },
                            options,
                        ));
                    }
                }

                from.get_or_insert(marked_from);
                took_over.get_or_insert((to, step));

                // The run taken over may have died before its own wait was out, so requests that
                // gated before its mark may still be running.
                std::thread::sleep(options.wait);

                (mark, migration, step)
            }
        };

        let FormatState::Upgrading { from: marked_from, to, .. } = mark else { unreachable!() };
        let mut mark = mark;

        for (index, run_step) in migration.steps.iter().enumerate().skip(step as usize) {
            let context =
                StepContext { warehouse, refs: store, fence: FormatFence::At(mark.to_string()) };

            if let Err(error) = run_step(&context) {
                let failed = format!(
                    "Warehouse {}: step {} of the upgrade to format {} failed: {}.",
                    warehouse,
                    index + 1,
                    to,
                    error
                );

                // The mark is this run's, so a lapse not taken means another run has moved it
                // since, and that run is the one to finish the upgrade.
                return Err(match lapse(store, &mark, options) {
                    Ok(true) => format!(
                        "{} This run let its hold lapse. The upgrade stays on record; run it again \
                        with --takeover.",
                        failed
                    ),
                    Ok(false) => format!("{} {}", failed, lost_the_mark(warehouse)),
                    Err(lapse) => format!(
                        "{} Letting this run's hold lapse failed too: {}. The upgrade stays on record; \
                        run it again with --takeover.",
                        failed, lapse
                    ),
                });
            }

            steps_run += 1;

            let next = FormatState::Upgrading {
                from: marked_from,
                to,
                owner: options.owner.clone(),
                step: index as u32 + 1,
                until: (options.now)().saturating_add(MARK_LEASE),
            };

            match store.swap_format(&mark.to_string(), &next.to_string()) {
                Ok(true) => {}
                Ok(false) => return Err(lost_the_mark(warehouse)),
                Err(error) => {
                    return Err(stopped(
                        store,
                        warehouse,
                        error,
                        Closing::Holding { held: &mark, wrote: Some(&next) },
                        options,
                    ));
                }
            }

            mark = next;
        }

        match store.swap_format(&mark.to_string(), &FormatState::At(to).to_string()) {
            Ok(true) => {}
            Ok(false) => return Err(lost_the_mark(warehouse)),
            Err(error) => {
                return Err(stopped(
                    store,
                    warehouse,
                    error,
                    Closing::Holding { held: &mark, wrote: None },
                    options,
                ));
            }
        }
    }
}

/// The lease a run sets when it marks or takes over: past the wait it is about to sleep, by
/// [`MARK_LEASE`].
fn past_the_wait(options: &UpgradeOptions) -> u64 {
    let wait = options.wait.as_secs() + u64::from(options.wait.subsec_nanos() > 0);
    (options.now)().saturating_add(wait).saturating_add(MARK_LEASE)
}

/// `mark` held until now: the state every closing swap writes, so that even its own late landing
/// leaves no lease of this run's live past the clocks' skew.
fn lapsed(mark: &FormatState, options: &UpgradeOptions) -> FormatState {
    match mark {
        FormatState::Upgrading { from, to, owner, step, .. } => FormatState::Upgrading {
            from: *from,
            to: *to,
            owner: owner.clone(),
            step: *step,
            until: (options.now)(),
        },
        other => other.clone(),
    }
}

/// End this run's own lease on `mark`: swap it for the same mark held until now. Whether the swap
/// was taken: one not taken leaves whatever is on record, which is not this mark.
fn lapse<S: FormatStore>(
    store: &S,
    mark: &FormatState,
    options: &UpgradeOptions,
) -> Result<bool, SwapError> {
    store.swap_format(&mark.to_string(), &lapsed(mark, options).to_string())
}

/// What a swap that answered an error was doing, which decides the closing swaps after it.
enum Closing<'a> {
    /// The swap expected `held`, the mark this run holds, and wrote `wrote` over it: the next
    /// step's mark at an advance, or no mark at the stamp.
    Holding { held: &'a FormatState, wrote: Option<&'a FormatState> },
    /// The swap wrote this run's `mark` over `expected`, a state that is not this run's: a format
    /// when marking, or the mark another run left when taking over.
    Taking { expected: &'a str, mark: &'a FormatState },
}

/// The error a run returns when a swap of its own answered `error`, after its closing swaps.
///
/// First, the failed write's condition is taken away: a swap from the state that write expected
/// to this run's own mark held until now. Once that is taken, no attempt of the failed write can
/// land, since its condition no longer holds. When the run held the expected mark, that swap is the
/// lapse of its hold, made whatever the error; when the expected state was not this run's, it is
/// made only when the store could not confirm the write's fate, since a busy or failed swap wrote
/// nothing and the warehouse is left as it was. Then, when the first swap was not taken or answered
/// an error, a mark the failed write wrote is lapsed. Lapsing that mark first would lose to an
/// attempt that lands after the lapse looked. A mark another run left is ended only by the
/// takeover itself, held until now.
///
/// This is the one place a failed swap's next step is written, since only the run knows what it
/// wrote before: a closing swap taken leaves this run's lapsed mark on record, which only
/// `--takeover` moves. With none taken, the state on record is the one the run started from, the
/// failed swap's own, another run's mark, or, when a closing swap answered an error, this run's
/// mark still live, and a run of the upgrade reads it and says what is left.
fn stopped<S: FormatStore>(
    store: &S,
    warehouse: &str,
    error: SwapError,
    closing: Closing,
    options: &UpgradeOptions,
) -> String {
    let (takeaway, written) = match closing {
        Closing::Holding { held, wrote } => {
            (Some((held.to_string(), held)), wrote.map(|mark| (mark.to_string(), mark)))
        }
        Closing::Taking { expected, mark } => match &error {
            SwapError::Unconfirmed(_) => {
                (Some((expected.to_string(), mark)), Some((mark.to_string(), mark)))
            }
            _ => (None, None),
        },
    };
    let swaps: Vec<(String, &FormatState)> = takeaway.into_iter().chain(written).collect();
    let mut failures = String::new();

    for (expected, own) in swaps {
        let left = lapsed(own, options);

        match store.swap_format(&expected, &left.to_string()) {
            Ok(true) => {
                let cause = match &error {
                    SwapError::Unconfirmed(cause) => cause.trim_end_matches('.').to_string(),
                    known => known.to_string(),
                };

                return format!(
                    "Warehouse {}: writing the format item failed: {}.{} This run let its hold lapse, leaving \"{}\" \
                    on record, so the upgrade stays on record; run it again with --takeover.",
                    warehouse, cause, failures, left
                );
            }
            Ok(false) => {}
            Err(failed) => failures.push_str(&format!(
                " Writing \"{}\" to let this run's hold lapse failed too: {}.",
                left, failed
            )),
        }
    }

    format!(
        "Warehouse {}: writing the format item failed: {}.{} Run the upgrade again: it reads the state on \
        record and says what is left.",
        warehouse, error, failures
    )
}

fn lost_the_mark(warehouse: &str) -> String {
    format!(
        "Warehouse {}: another run took this upgrade over, so this one stopped. That run finishes it.",
        warehouse
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{MemoryRefStore, SwapFault};
    use crate::store::{
        CasOutcome, ExpectedHead, OfficePrecondition, RedactionsPrecondition, RefHead,
    };
    use forklift_core::util::pallet_utils::PalletNamespace;
    use std::sync::Mutex;

    const HEAD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEAD_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// The time the fixed test clock reads: separates from every lease, wait and step the tests
    /// write.
    const T: u64 = 1_000_000;

    fn options(owner: &str, takeover: bool) -> UpgradeOptions {
        UpgradeOptions {
            owner: owner.to_string(),
            takeover,
            wait: Duration::ZERO,
            now: Box::new(|| T),
        }
    }

    /// A chain from format 1 to 3, two migrations of one step each, that does nothing.
    fn two_migrations<'a>(steps: &'a [AwsUpgradeStep<'a>]) -> [AwsMigration<'a>; 2] {
        [AwsMigration { steps }, AwsMigration { steps }]
    }

    fn lift(
        refs: &dyn RefStore,
        fence: &FormatFence,
        expected: ExpectedHead,
        new: &str,
    ) -> CasOutcome {
        refs.compare_and_set_head(
            PalletNamespace::User,
            "main",
            expected,
            new,
            OfficePrecondition::NotConsumed,
            RedactionsPrecondition::NotConsumed,
            None,
            None,
            None,
            fence,
            "t",
        )
        .expect("the fake does not fail")
    }

    fn store_at(state: Option<&str>) -> MemoryRefStore {
        let store = MemoryRefStore::new();
        store.set_format(state);
        store
    }

    #[test]
    fn a_state_parses_only_from_the_text_it_prints() {
        for text in ["1", "2>3 abc 0 0", "1>2 owner 4 1780000000"] {
            assert_eq!(
                FormatState::parse(text).map(|state| state.to_string()).as_deref(),
                Some(text)
            );
        }

        assert_eq!(
            FormatState::parse("1>2 owner 4 1780000000"),
            Some(FormatState::Upgrading {
                from: 1,
                to: 2,
                owner: "owner".into(),
                step: 4,
                until: 1_780_000_000
            })
        );

        // The four-field mark of builds before the lease is refused, never guessed live or lapsed.
        for text in [
            "",
            "01",
            "1 ",
            "+1",
            "1>2",
            "1>2 owner",
            "1>2 owner 0",
            "1>2  0 5",
            "1>2 owner 0 x",
            "1>2 owner 0 05",
            "1>2 owner 0 -5",
            "1>2 owner 0 5 x",
            "x",
        ] {
            assert_eq!(FormatState::parse(text), None, "{:?}", text);
        }
    }

    #[test]
    fn an_empty_partition_is_stamped_by_its_first_write() {
        let store = store_at(None);
        let fence = gate(&store).unwrap();

        assert_eq!(fence, FormatFence::Stamp(AWS_FORMAT.to_string()));
        assert_eq!(lift(&store, &fence, ExpectedHead::Unborn, HEAD_A), CasOutcome::Committed);
        assert_eq!(store.read_format().unwrap(), Some(AWS_FORMAT.to_string()));
        assert_eq!(gate(&store).unwrap(), FormatFence::At(AWS_FORMAT.to_string()));
    }

    #[test]
    fn a_second_first_writer_finds_the_stamp_and_writes_under_it() {
        let store = store_at(None);
        let mut fences = Vec::new();
        let outcome = fenced(
            &store,
            |fence| {
                fences.push(fence.clone());

                // Another first writer commits between this request's gate and its write.
                if fences.len() == 1 {
                    let theirs = gate(&store).unwrap();
                    assert_eq!(
                        lift(&store, &theirs, ExpectedHead::Unborn, HEAD_A),
                        CasOutcome::Committed
                    );
                }

                Ok(lift(&store, fence, ExpectedHead::At(HEAD_A), HEAD_B))
            },
            |outcome| *outcome == CasOutcome::FormatMoved,
        )
        .unwrap();

        assert_eq!(outcome, CasOutcome::Committed);
        let current = AWS_FORMAT.to_string();
        assert_eq!(fences, vec![FormatFence::Stamp(current.clone()), FormatFence::At(current)]);
        assert_eq!(
            store.get_head(PalletNamespace::User, "main").unwrap(),
            RefHead::Live(HEAD_B.into())
        );
    }

    #[test]
    fn stored_data_without_a_format_is_refused_not_stamped() {
        let store = store_at(None);
        let fence = FormatFence::At(AWS_FORMAT.to_string());

        store.set_format(Some(&AWS_FORMAT.to_string()));
        assert_eq!(lift(&store, &fence, ExpectedHead::Unborn, HEAD_A), CasOutcome::Committed);
        store.set_format(None);

        let refusal = gate(&store).unwrap_err();
        assert_eq!((refusal.status.as_u16(), refusal.retry_after_seconds), (409, None));
        assert!(refusal.message.contains("records no format"), "{}", refusal.message);
        assert_eq!(store.read_format().unwrap(), None);
    }

    /// Every refusal no wait is known to end is a `409` with no `Retry-After`. Revert: answer any of
    /// them `503` → red.
    #[test]
    fn the_gate_refuses_every_state_but_this_format() {
        let (now, next) = (AWS_FORMAT, AWS_FORMAT + 1);
        let live = epoch_now() + MARK_LEASE;
        for (state, says) in [
            ("1".to_string(), format!("older than format {}", now)),
            (format!("{}", now - 1), format!("older than format {}", now)),
            (format!("{}", next), format!("newer than format {}", now)),
            (format!("{}>{} run 0 1", now, next), "may have stopped".to_string()),
            (
                format!("{}>{} run 0 {}", now, next, live),
                format!("being upgraded from format {} to format {} by a version", now, next),
            ),
            (format!("{}>{} run 0", now, next), "cannot read".to_string()),
            ("one".to_string(), "cannot read".to_string()),
        ] {
            let refusal = gate(&store_at(Some(&state))).unwrap_err();

            assert_eq!(
                (refusal.status.as_u16(), refusal.retry_after_seconds),
                (409, None),
                "{}",
                state
            );
            assert!(refusal.message.contains(&says), "{}: {}", state, refusal.message);
        }
    }

    /// The verifier's judgment refuses what the gate refuses of a format item, and passes a
    /// warehouse without one, which it cannot tell a new one from, and which holds no withheld item.
    /// Mutation: pass a warehouse in another format → red.
    #[test]
    fn the_verifiers_judgment_refuses_every_format_item_but_this_formats() {
        for state in [None, Some(AWS_FORMAT.to_string())] {
            assert!(refuse_unserved(&store_at(state.as_deref())).is_ok(), "{:?}", state);
        }

        for state in [
            (AWS_FORMAT - 1).to_string(),
            (AWS_FORMAT + 1).to_string(),
            format!("{}>{} owner 0 99999999999", AWS_FORMAT - 1, AWS_FORMAT),
            "not a format".to_string(),
        ] {
            assert!(refuse_unserved(&store_at(Some(&state))).is_err(), "{}", state);
        }
    }

    /// A `503` with `Retry-After` goes out only while a live lease holds on a step this chain does,
    /// the first one included, whose target is older than the format the chain reads. A step the
    /// chain does not do, or a lease that is not later than the gate's clock, is a `409`.
    /// Revert: answer the live arm `409`, judge the lease with `>=`, drop the step test, or narrow
    /// it to a target of the format the chain reads → red.
    #[test]
    fn the_gate_waits_only_on_a_live_lease_over_a_step_its_chain_does() {
        let step = |_: &StepContext| -> Result<(), String> { Ok(()) };
        let steps: [AwsUpgradeStep; 1] = [&step];
        let migrations = two_migrations(&steps);
        let chain = AwsUpgradeChain { reads: 3, migrations: &migrations };
        let live = T + 1;

        for (state, answer, says) in [
            (
                format!("1>2 run 0 {}", live),
                (503, Some(30)),
                "Try again once the upgrade has finished",
            ),
            (
                format!("2>3 run 1 {}", live),
                (503, Some(30)),
                "Try again once the upgrade has finished",
            ),
            (
                format!("0>1 run 0 {}", live),
                (409, None),
                "by a version this deployment does not match",
            ),
            (
                format!("3>4 run 0 {}", live),
                (409, None),
                "by a version this deployment does not match",
            ),
            (
                format!("1>3 run 0 {}", live),
                (409, None),
                "by a version this deployment does not match",
            ),
            (format!("1>2 run 0 {}", T), (409, None), "may have stopped"),
        ] {
            let refusal = gate_for(&store_at(Some(&state)), &chain, T).unwrap_err();

            assert_eq!((refusal.status.as_u16(), refusal.retry_after_seconds), answer, "{}", state);
            assert!(refusal.message.contains(says), "{}: {}", state, refusal.message);
        }

        let refusal =
            gate_for(&store_at(Some(&format!("1>2 run 0 {}", T))), &chain, T).unwrap_err();
        assert!(
            refusal.message.contains(&format!("ran out at {}", T))
                && refusal.message.contains("--takeover"),
            "{}",
            refusal.message
        );
    }

    /// Format 1 shared its object keys between warehouses, and format 2 recorded no object's kind,
    /// so this build's chain reaches neither, while format 3 is sent to its operator's upgrade.
    /// Revert: send format 1 or 2 to the upgrade, or drop the migration from format 3 → red.
    #[test]
    fn formats_1_and_2_are_sent_to_be_made_again_and_format_3_to_the_upgrade() {
        for older in ["1", "2"] {
            let refusal = gate(&store_at(Some(older))).unwrap_err();

            assert_eq!(refusal.status.as_u16(), 409, "{}", older);
            assert!(
                refusal.message.contains("Make it again under a new id"),
                "{}",
                refusal.message
            );
            assert!(
                refusal.message.contains("format 3 is the oldest one upgraded"),
                "{}",
                refusal.message
            );
            assert!(!refusal.message.contains("operator has to upgrade"), "{}", refusal.message);
        }

        let refusal = gate(&store_at(Some("3"))).unwrap_err();
        assert_eq!((refusal.status.as_u16(), refusal.retry_after_seconds), (409, None));
        assert!(
            refusal.message.contains("in format 3, older than format 5")
                && refusal.message.contains("Its operator has to upgrade it."),
            "{}",
            refusal.message
        );
        assert_eq!(CHAIN.floor(), 3);
    }

    #[test]
    fn the_gate_sends_an_older_format_to_the_upgrade_only_when_the_chain_reaches_it() {
        let step = |_: &StepContext| -> Result<(), String> { Ok(()) };
        let steps: [AwsUpgradeStep; 1] = [&step];
        let migrations = [AwsMigration { steps: &steps }];
        let chain = AwsUpgradeChain { reads: 3, migrations: &migrations };

        for (state, says) in
            [("2", "operator has to upgrade"), ("1", "format 2 is the oldest one upgraded")]
        {
            let refusal = gate_for(&store_at(Some(state)), &chain, T).unwrap_err();
            assert_eq!(
                (refusal.status.as_u16(), refusal.retry_after_seconds),
                (409, None),
                "{}",
                state
            );
            assert!(refusal.message.contains(says), "{}: {}", state, refusal.message);
        }
    }

    #[test]
    fn a_mark_refuses_a_write_prepared_before_it() {
        let mark = format!("{}>{} run 0 {}", AWS_FORMAT, AWS_FORMAT + 1, epoch_now() + MARK_LEASE);
        let store = store_at(Some(&AWS_FORMAT.to_string()));
        let fence = gate(&store).unwrap();

        store.set_format(Some(&mark));

        assert_eq!(lift(&store, &fence, ExpectedHead::Unborn, HEAD_A), CasOutcome::FormatMoved);
        assert_eq!(store.get_head(PalletNamespace::User, "main").unwrap(), RefHead::Absent);

        let refusal = fenced(
            &store,
            |fence| Ok(lift(&store, fence, ExpectedHead::Unborn, HEAD_A)),
            |outcome| *outcome == CasOutcome::FormatMoved,
        )
        .unwrap_err();
        assert!(refusal.message.contains("being upgraded"), "{}", refusal.message);
        assert_eq!(store.read_format().unwrap(), Some(mark));
    }

    #[test]
    fn a_fence_that_fails_and_reads_back_the_same_is_refused_not_retried() {
        let store = store_at(Some(&AWS_FORMAT.to_string()));
        let mut attempts = 0;

        let refusal = fenced(
            &store,
            |_| {
                attempts += 1;
                Ok(CasOutcome::FormatMoved)
            },
            |outcome| *outcome == CasOutcome::FormatMoved,
        )
        .unwrap_err();

        assert_eq!(attempts, 1);
        assert_eq!(refusal.status.as_u16(), 503);
    }

    /// A chain from format 1 to 2 whose steps record what they ran and lift `main` under the mark.
    fn recording_chain<'a>(steps: &'a [AwsUpgradeStep<'a>]) -> [AwsMigration<'a>; 1] {
        [AwsMigration { steps }]
    }

    #[test]
    fn an_upgrade_marks_runs_every_step_under_the_mark_and_stamps() {
        let store = store_at(Some("1"));
        let seen = Mutex::new(Vec::new());
        let step = |context: &StepContext| -> Result<(), String> {
            seen.lock().unwrap().push(context.fence.clone());
            match lift(context.refs, &context.fence, ExpectedHead::Unborn, HEAD_A) {
                CasOutcome::Committed | CasOutcome::Conflict { .. } => Ok(()),
                other => Err(format!("{:?}", other)),
            }
        };
        let steps: [AwsUpgradeStep; 2] = [&step, &step];
        let migrations = recording_chain(&steps);
        let chain = AwsUpgradeChain { reads: 2, migrations: &migrations };

        let report = upgrade(&store, &chain, "w", &options("me", false)).unwrap();

        assert_eq!(
            report,
            AwsUpgradeReport {
                warehouse: "w".into(),
                from: 1,
                to: 2,
                took_over: None,
                steps_run: 2
            }
        );
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                FormatFence::At(format!("1>2 me 0 {}", T + MARK_LEASE)),
                FormatFence::At(format!("1>2 me 1 {}", T + MARK_LEASE))
            ]
        );
        assert_eq!(store.read_format().unwrap().as_deref(), Some("2"));
        assert_eq!(
            store.get_head(PalletNamespace::User, "main").unwrap(),
            RefHead::Live(HEAD_A.into())
        );
        assert_eq!(upgrade(&store, &chain, "w", &options("again", false)).unwrap().steps_run, 0);
    }

    #[test]
    fn this_builds_chain_has_nothing_to_do_at_its_format() {
        let now = AWS_FORMAT.to_string();
        let store = store_at(Some(&now));
        let report = upgrade(&store, &CHAIN, "w", &options("me", false)).unwrap();

        assert_eq!(
            report.summary(),
            vec![format!(
                "Warehouse w: in format {}, the one this version reads. Nothing to do.",
                now
            )]
        );
        assert_eq!(store.read_format().unwrap(), Some(now));

        for older in ["1", "2"] {
            let store = store_at(Some(older));
            let error = upgrade(&store, &CHAIN, "w", &options("me", false)).unwrap_err();
            assert!(error.contains("Make it again under a new id"), "{}", error);
            assert_eq!(store.read_format().unwrap().as_deref(), Some(older));
        }
    }

    /// A format 3 or 4 warehouse is upgraded to format 5 by one step, which adds the witness of its
    /// withheld item; nothing else but the format item changes.
    ///
    /// Revert: give format 3's migration a step, or drop either migration's or the step → red.
    #[test]
    fn this_builds_chain_upgrades_formats_3_and_4_with_the_witness_step_alone() {
        for from in [3, 4] {
            let store = store_at(Some(&from.to_string()));
            lift(&store, &FormatFence::At(from.to_string()), ExpectedHead::Unborn, HEAD_A);
            store.edit_row(
                &format!("withheld#{}", HEAD_A),
                Some(r#"{"version":1,"statement":"s","withheld_at":1}"#),
            );
            let before = store.items();

            let report = upgrade(&store, &CHAIN, "w", &options("me", false)).unwrap();

            assert_eq!(
                report,
                AwsUpgradeReport {
                    warehouse: "w".into(),
                    from,
                    to: 5,
                    took_over: None,
                    steps_run: 1
                }
            );
            assert_eq!(store.read_format().unwrap().as_deref(), Some("5"));
            assert_eq!(gate(&store).unwrap(), FormatFence::At("5".to_string()));

            let witness = (
                format!("withheld-witness#{}", HEAD_A),
                "state".to_string(),
                r#"{"version":1}"#.to_string(),
            );
            assert!(store.items().contains(&witness), "from {}", from);
            let unchanged = |items: Vec<(String, String, String)>| {
                items
                    .into_iter()
                    .filter(|item| item.0 != "format" && *item != witness)
                    .collect::<Vec<_>>()
            };
            assert_eq!(unchanged(store.items()), unchanged(before), "from {}", from);
        }
    }

    #[test]
    fn a_mark_on_record_is_refused_without_takeover_and_resumed_with_it() {
        let store = store_at(Some("1>2 dead 1 5"));
        let ran = Mutex::new(Vec::new());
        let first = |_: &StepContext| -> Result<(), String> {
            ran.lock().unwrap().push(1);
            Ok(())
        };
        let second = |_: &StepContext| -> Result<(), String> {
            ran.lock().unwrap().push(2);
            Ok(())
        };
        let steps: [AwsUpgradeStep; 2] = [&first, &second];
        let migrations = recording_chain(&steps);
        let chain = AwsUpgradeChain { reads: 2, migrations: &migrations };

        let refusal = upgrade(&store, &chain, "w", &options("me", false)).unwrap_err();
        assert!(refusal.contains("--takeover"), "{}", refusal);
        assert_eq!(store.read_format().unwrap().as_deref(), Some("1>2 dead 1 5"));

        // The run taken over may have died mid-wait, so the takeover waits before its first step.
        let wait = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let report =
            upgrade(&store, &chain, "w", &UpgradeOptions { wait, ..options("me", true) }).unwrap();
        assert!(started.elapsed() >= wait, "the takeover ran its steps without waiting");
        assert_eq!(report.took_over, Some((2, 1)));
        assert_eq!(*ran.lock().unwrap(), vec![2]);
        assert_eq!(store.read_format().unwrap().as_deref(), Some("2"));
    }

    #[test]
    #[should_panic(expected = "no more migrations than there are formats")]
    fn a_chain_longer_than_its_formats_is_refused_loudly() {
        let step = |_: &StepContext| -> Result<(), String> { Ok(()) };
        let steps: [AwsUpgradeStep; 1] = [&step];
        let migrations = [AwsMigration { steps: &steps }, AwsMigration { steps: &steps }];

        AwsUpgradeChain { reads: 1, migrations: &migrations }.floor();
    }

    #[test]
    fn a_stalled_run_cannot_write_once_taken_over() {
        let store = store_at(Some("1"));
        let taken_over = |context: &StepContext| -> Result<(), String> {
            // While this run's step is running, an operator takes the upgrade over.
            store.set_format(Some("1>2 other 0 9"));
            match lift(context.refs, &context.fence, ExpectedHead::Unborn, HEAD_A) {
                CasOutcome::FormatMoved => Err("fenced out".into()),
                other => Err(format!("wrote through a stale mark: {:?}", other)),
            }
        };
        let steps: [AwsUpgradeStep; 1] = [&taken_over];
        let migrations = recording_chain(&steps);
        let chain = AwsUpgradeChain { reads: 2, migrations: &migrations };

        let error = upgrade(&store, &chain, "w", &options("me", false)).unwrap_err();

        assert!(error.contains("fenced out"), "{}", error);
        assert_eq!(store.get_head(PalletNamespace::User, "main").unwrap(), RefHead::Absent);
        assert_eq!(store.read_format().unwrap().as_deref(), Some("1>2 other 0 9"));
    }

    #[test]
    fn a_run_that_loses_its_mark_between_steps_stops() {
        let store = store_at(Some("1"));
        let step = |_: &StepContext| -> Result<(), String> {
            store.set_format(Some("1>2 other 0 9"));
            Ok(())
        };
        let steps: [AwsUpgradeStep; 1] = [&step];
        let migrations = recording_chain(&steps);
        let chain = AwsUpgradeChain { reads: 2, migrations: &migrations };

        let error = upgrade(&store, &chain, "w", &options("me", false)).unwrap_err();

        assert!(error.contains("another run took this upgrade over"), "{}", error);
        assert_eq!(store.read_format().unwrap().as_deref(), Some("1>2 other 0 9"));
    }

    #[test]
    fn a_failed_step_leaves_the_mark_on_record() {
        let store = store_at(Some("1"));
        let step = |_: &StepContext| -> Result<(), String> { Err("disk on fire".into()) };
        let steps: [AwsUpgradeStep; 1] = [&step];
        let migrations = recording_chain(&steps);
        let chain = AwsUpgradeChain { reads: 2, migrations: &migrations };

        let error = upgrade(&store, &chain, "w", &options("me", false)).unwrap_err();

        assert!(error.contains("disk on fire") && error.contains("--takeover"), "{}", error);
        assert!(error.contains("This run let its hold lapse."), "{}", error);
        assert_eq!(store.read_format().unwrap(), Some(format!("1>2 me 0 {}", T)));
        assert_eq!(
            store.format_swaps(),
            vec![format!("1>2 me 0 {}", T + MARK_LEASE), format!("1>2 me 0 {}", T)]
        );

        // The run said it stopped, so the gate does not wait on it.
        let refusal = gate_for(&store, &chain, T).unwrap_err();
        assert_eq!((refusal.status.as_u16(), refusal.retry_after_seconds), (409, None));
        assert!(refusal.message.contains("may have stopped"), "{}", refusal.message);
    }

    /// The lease is set at each write the run already makes, from the run's own clock: past the
    /// wait at the mark and the takeover, by [`MARK_LEASE`] at every step advance, the last one of
    /// each migration included. Revert: drop the renewal at an advance, or the wait from the mark's
    /// lease → red.
    #[test]
    fn every_write_of_a_run_renews_its_lease_from_its_own_clock() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        let step = |_: &StepContext| -> Result<(), String> { Ok(()) };
        let steps: [AwsUpgradeStep; 2] = [&step, &step];
        let migrations = two_migrations(&steps);
        let chain = AwsUpgradeChain { reads: 3, migrations: &migrations };

        // Each read of the clock is 100 seconds later than the last; the wait rounds up to 1.
        let clock = Arc::new(AtomicU64::new(T));
        let ticks = Arc::clone(&clock);
        let now = Box::new(move || ticks.fetch_add(100, Ordering::SeqCst));
        let options =
            UpgradeOptions { wait: Duration::from_millis(1), now, ..options("me", false) };

        let store = store_at(Some("1"));
        upgrade(&store, &chain, "w", &options).unwrap();

        let lease = |tick: u64| T + tick * 100 + MARK_LEASE;
        assert_eq!(
            store.format_swaps(),
            vec![
                format!("1>2 me 0 {}", lease(0) + 1),
                format!("1>2 me 1 {}", lease(1)),
                format!("1>2 me 2 {}", lease(2)),
                "2".to_string(),
                format!("2>3 me 0 {}", lease(3) + 1),
                format!("2>3 me 1 {}", lease(4)),
                format!("2>3 me 2 {}", lease(5)),
                "3".to_string(),
            ]
        );

        // A takeover's mark is leased past its wait too.
        let store = store_at(Some("2>3 dead 1 5"));
        clock.store(T, Ordering::SeqCst);
        upgrade(&store, &chain, "w", &UpgradeOptions { takeover: true, ..options }).unwrap();
        assert_eq!(store.format_swaps()[0], format!("2>3 me 1 {}", lease(0) + 1));
    }

    /// Inside a route the request may already have written, so `fenced`'s refusals say it stopped
    /// before this write, and none promises by `Retry-After` that it changed nothing, which the
    /// gate at a request's start does.
    ///
    /// Revert: drop `in_route`'s removal of `Retry-After` → red on both 503 rows; give `fenced_by`
    /// the request-start form → red on every row.
    #[test]
    fn a_refusal_inside_a_route_says_the_request_stopped_there() {
        let step = |_: &StepContext| -> Result<(), String> { Ok(()) };
        let steps: [AwsUpgradeStep; 1] = [&step];
        let migrations = two_migrations(&steps);
        let chain = AwsUpgradeChain { reads: 3, migrations: &migrations };
        let live = format!("2>3 run 0 {}", T + 1);
        let unmatched = format!("3>4 run 0 {}", T + 1);
        let stopped = "The request stopped before this write; what it wrote before then stays.";
        let unchanged = "Nothing in it was changed.";
        let moved = |outcome: &CasOutcome| *outcome == CasOutcome::FormatMoved;

        // The first gate, before the route's write through it.
        for (state, status, at_start_waits) in [(&live, 503, Some(30)), (&unmatched, 409, None)] {
            let store = store_at(Some(state));
            let refusal = fenced_by(
                &store,
                |refs: &MemoryRefStore| judge(refs, &chain, T),
                |_: &FormatFence| -> HeadResult<CasOutcome> {
                    panic!("a refused gate runs no write")
                },
                moved,
            )
            .unwrap_err();

            assert_eq!(
                (refusal.status.as_u16(), refusal.retry_after_seconds),
                (status, None),
                "{}",
                state
            );
            assert!(
                refusal.message.contains(stopped) && !refusal.message.contains(unchanged),
                "{}",
                refusal.message
            );

            let at_start = gate_for(&store, &chain, T).unwrap_err();
            assert_eq!(
                (at_start.status.as_u16(), at_start.retry_after_seconds),
                (status, at_start_waits),
                "{}",
                state
            );
            assert!(
                at_start.message.contains(unchanged) && !at_start.message.contains(stopped),
                "{}",
                at_start.message
            );
        }

        // The second gate, after a write whose fence a mark moved.
        let store = store_at(Some("3"));
        let refusal = fenced_by(
            &store,
            |refs: &MemoryRefStore| judge(refs, &chain, T),
            |_: &FormatFence| {
                store.set_format(Some(&live));
                Ok(CasOutcome::FormatMoved)
            },
            moved,
        )
        .unwrap_err();

        assert_eq!((refusal.status.as_u16(), refusal.retry_after_seconds), (503, None));
        assert!(
            refusal.message.contains(stopped) && !refusal.message.contains(unchanged),
            "{}",
            refusal.message
        );
    }

    /// A run whose swap answers an error first takes away that write's condition, then lapses the
    /// mark it wrote, so no attempt of the failed write that lands late leaves a live lease of this
    /// run's; it never touches a mark another run left, and names a next step that, followed from
    /// the state it left, finishes the upgrade.
    ///
    /// Revert: take the condition away on every error of a marking or takeover → red on the busy
    /// and before rows; lapse the written mark first, or drop the takeaway after an unconfirmed
    /// marking or takeover → red on the late rows; drop any closing swap → red on its row; tell a
    /// run whose closing swap was taken to run the upgrade again without `--takeover` → red.
    #[test]
    fn a_run_whose_swap_fails_takes_away_its_condition_then_lapses() {
        let step = |_: &StepContext| -> Result<(), String> { Ok(()) };
        let steps: [AwsUpgradeStep; 1] = [&step];
        let migrations = recording_chain(&steps);
        let chain = AwsUpgradeChain { reads: 2, migrations: &migrations };
        let live = T + MARK_LEASE;
        let (before, after, busy, late) =
            (SwapFault::Before, SwapFault::After, SwapFault::Busy, SwapFault::Late(1));
        let dead = "1>2 dead 1 5".to_string();

        // The swaps of a run from "1": the mark, the advance past the one step, the stamp, each
        // followed by the closing swaps a failure makes. A takeover of the dead run's mark resumes
        // past that step, so it swaps its mark, then the stamp.
        for (row, start, takeover, skip, faults, left, lapsed, hops) in [
            ("mark, before", "1", false, 0, vec![before], "1".to_string(), false, 1),
            ("mark, busy", "1", false, 0, vec![busy], "1".to_string(), false, 1),
            ("mark, after", "1", false, 0, vec![after], format!("1>2 me 0 {}", T), true, 1),
            ("mark, lands late", "1", false, 0, vec![late], format!("1>2 me 0 {}", T), true, 1),
            (
                "mark, closing swaps fail",
                "1",
                false,
                0,
                vec![after, before, before],
                format!("1>2 me 0 {}", live),
                false,
                2,
            ),
            ("takeover, before", dead.as_str(), true, 0, vec![before], dead.clone(), false, 2),
            ("takeover, busy", dead.as_str(), true, 0, vec![busy], dead.clone(), false, 2),
            (
                "takeover, after",
                dead.as_str(),
                true,
                0,
                vec![after],
                format!("1>2 me 1 {}", T),
                true,
                1,
            ),
            (
                "takeover, lands late",
                dead.as_str(),
                true,
                0,
                vec![late],
                format!("1>2 me 1 {}", T),
                true,
                1,
            ),
            ("advance, before", "1", false, 1, vec![before], format!("1>2 me 0 {}", T), true, 1),
            ("advance, busy", "1", false, 1, vec![busy], format!("1>2 me 0 {}", T), true, 1),
            ("advance, after", "1", false, 1, vec![after], format!("1>2 me 1 {}", T), true, 1),
            ("advance, lands late", "1", false, 1, vec![late], format!("1>2 me 0 {}", T), true, 1),
            (
                "advance, closing swaps fail",
                "1",
                false,
                1,
                vec![before, before, before],
                format!("1>2 me 0 {}", live),
                false,
                2,
            ),
            // Still in progress, the advance meets the first closing swap as busy and lands once
            // the second has looked: the failed write's condition stayed, so its lease is left live.
            (
                "advance, lands after both",
                "1",
                false,
                1,
                vec![SwapFault::Late(2), busy],
                format!("1>2 me 1 {}", live),
                false,
                2,
            ),
            ("stamp, before", "1", false, 2, vec![before], format!("1>2 me 1 {}", T), true, 1),
            ("stamp, after", "1", false, 2, vec![after], "2".to_string(), false, 1),
            ("stamp, lands late", "1", false, 2, vec![late], format!("1>2 me 1 {}", T), true, 1),
        ] {
            let store = store_at(Some(start));
            store.fail_swaps(skip, &faults);

            let error = upgrade(&store, &chain, "w", &options("me", takeover)).unwrap_err();
            let on_record = store.read_format().unwrap().unwrap();
            let closing_failed = error.contains("failed too");

            assert_eq!(on_record, left, "{}: {}", row, error);
            assert_eq!(
                error.contains("This run let its hold lapse, leaving"),
                lapsed,
                "{}: {}",
                row,
                error
            );
            assert!(
                [
                    "error after it was made",
                    "error before it was written",
                    "failed before it was written",
                    "as busy"
                ]
                .iter()
                .any(|cause| error.contains(cause)),
                "{}: {}",
                row,
                error
            );
            assert_eq!(closing_failed, faults.len() > 1, "{}: {}", row, error);

            // No live lease of this run's is left unless a closing swap failed.
            if !closing_failed {
                assert!(
                    !(on_record.contains(" me ") && on_record.ends_with(&live.to_string())),
                    "{}: {}",
                    row,
                    on_record
                );
            }

            if lapsed {
                assert!(!error.contains("may have landed"), "{}: {}", row, error);
            }

            // Follow what each message says until the upgrade finishes, in as many runs as the
            // state left needs: one, or two where a plain run must first say whose mark holds the
            // warehouse. A message that names --takeover is refused without it, and one that
            // does not names a plain run.
            let mut said = error;

            for _ in 0..hops {
                let takeover = said.contains("--takeover");
                assert!(takeover || said.contains("Run the upgrade again"), "{}: {}", row, said);

                if takeover {
                    let before = store.read_format().unwrap();
                    assert!(
                        upgrade(&store, &chain, "w", &options("me", false)).is_err(),
                        "{}",
                        row
                    );
                    assert_eq!(store.read_format().unwrap(), before, "{}", row);
                }

                match upgrade(&store, &chain, "w", &options("me", takeover)) {
                    Ok(report) => {
                        said = String::new();
                        assert_eq!(report.to, 2, "{}", row);
                        break;
                    }
                    Err(next) => said = next,
                }
            }

            assert!(
                said.is_empty(),
                "{}: following the messages did not finish the upgrade: {}",
                row,
                said
            );
            assert_eq!(store.read_format().unwrap().as_deref(), Some("2"), "{}", row);
        }
    }

    /// A failed step whose lapse fails still names both failures and leaves the mark live; one
    /// whose mark another run moved says that run finishes the upgrade, not to take it over.
    ///
    /// Revert: advise `--takeover` when the failed step's lapse is not taken → red.
    #[test]
    fn a_failed_step_says_what_became_of_its_hold() {
        let store = store_at(Some("1"));
        let step = |_: &StepContext| -> Result<(), String> { Err("disk on fire".into()) };
        let steps: [AwsUpgradeStep; 1] = [&step];
        let migrations = recording_chain(&steps);
        let chain = AwsUpgradeChain { reads: 2, migrations: &migrations };

        // The mark is the first swap; the lapse is the second.
        store.fail_swaps(1, &[SwapFault::Before]);
        let error = upgrade(&store, &chain, "w", &options("me", false)).unwrap_err();

        assert!(
            error.contains("disk on fire")
                && error.contains("Letting this run's hold lapse failed too"),
            "{}",
            error
        );
        assert_eq!(store.read_format().unwrap(), Some(format!("1>2 me 0 {}", T + MARK_LEASE)));

        let store = store_at(Some("1"));
        let taken = |_: &StepContext| -> Result<(), String> {
            store.set_format(Some("1>2 other 0 9"));
            Err("fenced out".into())
        };
        let steps: [AwsUpgradeStep; 1] = [&taken];
        let migrations = recording_chain(&steps);
        let chain = AwsUpgradeChain { reads: 2, migrations: &migrations };

        let error = upgrade(&store, &chain, "w", &options("me", false)).unwrap_err();

        assert!(
            error.contains("fenced out") && error.contains("another run took this upgrade over"),
            "{}",
            error
        );
        assert!(!error.contains("--takeover"), "{}", error);
        assert_eq!(store.read_format().unwrap().as_deref(), Some("1>2 other 0 9"));
    }

    #[test]
    fn an_upgrade_refuses_what_it_cannot_reach() {
        let migrations: [AwsMigration; 0] = [];
        let chain = AwsUpgradeChain { reads: 1, migrations: &migrations };

        for (state, says) in [
            (Some("0"), "no older format is upgraded"),
            (Some("2"), "newer than format 1"),
            (Some("x"), "cannot read"),
            (Some("0>1 dead 0 0"), "which this version does not do"),
            (None, "nothing stored"),
        ] {
            let error = upgrade(&store_at(state), &chain, "w", &options("me", true)).unwrap_err();
            assert!(error.contains(says), "{:?}: {}", state, error);
        }

        let unstamped = store_at(Some("1"));
        lift(&unstamped, &FormatFence::At("1".into()), ExpectedHead::Unborn, HEAD_A);
        unstamped.set_format(None);

        let error = upgrade(&unstamped, &chain, "w", &options("me", false)).unwrap_err();
        assert!(error.contains("records no format"), "{}", error);
    }
}
