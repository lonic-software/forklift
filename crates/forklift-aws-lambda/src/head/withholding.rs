//! Withholding on the AWS head: what a request reads of the withheld items (`crate::withheld`),
//! and how it answers content its host withholds, as the served root does.
//!
//! - Object `GET` and `PUT` answer `451 content_withheld` with the host's statement. An applied
//!   redaction of the same hash wins, since it is for good, and is answered `410`.
//! - `upload-targets` answers it in its withheld list, `missing` never lists it, and `batch`
//!   leaves it out.
//! - The handshake's withheld list names each one with its statement.
//! - A ref update tolerates its absence as a file's content, and the history an anchor adopts does
//!   not tolerate it at all; either refusal says the host withholds it.
//! - A lift commit naming it is refused `451`, and its staged copy deleted, never promoted.
//!
//! An item applies from the moment it is added. It never applies when the store holds its hash
//! as no file's content (a tree, a parcel or a chunk); a request learns which by settling it
//! ([`Head::withholding`]), reading the object once and recording what it is.
//!
//! Only bytes that hash to the withheld hash, under a header this build reads, tell what it is. For
//! any others the record does: a format marker is kept, a hash the chunk ledger holds is a recipe,
//! one whose item says its recipe was deleted is settled as if the object were gone, and one whose
//! item has a chunk-list digest is a recipe. Where nothing tells, the item stays unsettled: it
//! applies, deletes nothing, and is read again by every request until the object is restored or
//! removed, or a record of the kind appears. A guess would either delete the only copy of a
//! recipe, whose chunks then stay served, or withhold every chunk of the warehouse.
//!
//! Settling a recipe records its chunk-list digest, from the bytes it read, and journals it in the
//! chunk ledger in the same transaction, which is what gates its chunks (the chunk gate reads only
//! the ledger, and a chunk request names no recipe). A recipe withheld before the store held it
//! gets its digest from the digest intake instead ([`Head::withheld_intake`]): an uploader that
//! holds it uploads a copy to the store's `intake/` prefix, and the head reads it once, records
//! the digest, and deletes it. So
//! every request that serves or takes objects settles every unsettled item before it answers, and
//! answers `503` only when that does not finish within the request.
//!
//! After settling, such a request with time to spare runs one owed deletion step, never changing
//! its answer ([`Head::withheld_deletion_step`]): staged copies at once, and once the late sweep
//! is due, a blob's canonical copy unless meta or adopted history names it, which a resumable walk
//! decides. Until that walk records it kept, a meta pallet's ref update refuses to newly name it
//! ([`Head::refuse_meta_naming_withheld`]). The handshake reports an item deleted only once
//! every copy is gone, so a kept one reports its deletion owed for good.
//!
//! The cost: one strongly consistent `Query` per such request, reading every item whole. An item
//! is its statement (at most 1000 characters) and a few flags, so a strongly consistent read
//! unit (4 KB) covers about four; a warehouse whose host withholds nothing pays the smallest
//! `Query` there is. Kept as one listing rather than split into a statement item and a progress
//! item, because the split saves bytes, not the round trip, and only pays once a host withholds
//! hundreds of hashes.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use forklift_core::enums::object_type::ObjectType;
use forklift_core::model::remote::{
    ServedWithholding, ServedWithholdingState, WithheldIntakeTarget,
};
use forklift_core::util::authority_utils::Principal;
use forklift_core::util::meta_tree;
use forklift_core::util::object_utils;
use forklift_core::util::pallet_utils::PalletNamespace;
use forklift_core::util::redaction_utils::{HoldingWalk, WalkObjects, WalkProgress, walk_files};
use forklift_core::util::withholding::{self, WithheldSet};

use super::redaction::{
    Budget, Stored, UNDECIDED_RETRY_AFTER_SECONDS, WORK_VERSION, WRITE_ATTEMPTS, decode_work,
    epoch_seconds, late_sweep_due, response_cutoff, stored_as,
};
use super::{Head, require_object_hash};
use crate::error::{HeadError, HeadResult};
use crate::scratch::MirroredObjects;
use crate::store::{IntakeCopy, ItemKey, ItemWrite, ObjectStore, RefStore};
use crate::withheld::{self, Damage, Listed, WithheldItem};

/// Every withheld item of a warehouse, each settled but for one whose kind nothing tells: what one
/// request read.
#[derive(Debug, Clone, Default)]
pub(super) struct Withholding {
    items: Vec<Listed>,
}

impl Withholding {
    /// The content this head withholds, each hash beside its statement: every item that applies.
    pub(super) fn applying(&self) -> WithheldSet {
        applying(&self.items)
    }

    /// Whether the host withholds `hash`: the listing holds an item of it that applies.
    pub(super) fn withholds(&self, hash: &str) -> bool {
        self.items.iter().any(|listed| listed.hash == hash && !listed.item.never_applies)
    }

    /// The `451` for the first of `hashes` this head withholds, if any.
    pub(super) fn refusal(&self, hashes: &[String]) -> Option<HeadError> {
        hashes.iter().find_map(|hash| {
            self.items.iter().find(|listed| listed.hash == *hash && !listed.item.never_applies).map(
                |listed| {
                    HeadError::withheld(withholding::served_refusal(hash, &listed.item.statement))
                },
            )
        })
    }

    /// Whether any item is a recipe not deleted yet, whose chunks the ledger may owe a round.
    pub(super) fn has_recipe(&self) -> bool {
        self.items.iter().any(|listed| {
            listed.item.recipe && !listed.item.recipe_deleted && !listed.item.never_applies
        })
    }

    /// What the handshake reports: each item that applies, with its statement, its deletion owed
    /// until every copy of the content is deleted.
    pub(super) fn served(&self) -> Vec<ServedWithholding> {
        self.items
            .iter()
            .filter(|listed| !listed.item.never_applies)
            .map(|listed| ServedWithholding {
                hash: listed.hash.clone(),
                statement: listed.item.statement.clone(),
                state: match deleted(&listed.item) {
                    true => ServedWithholdingState::Deleted,
                    false => ServedWithholdingState::DeletionOwed,
                },
                chunks: listed.item.chunks.clone(),
            })
            .collect()
    }
}

/// The content `items` withhold, each hash beside its statement and its recorded chunk-list
/// digest: every item that applies, settled or not.
pub(super) fn applying(items: &[Listed]) -> WithheldSet {
    WithheldSet::of(
        items.iter().filter(|listed| !listed.item.never_applies).map(|listed| {
            (listed.hash.clone(), listed.item.statement.clone(), listed.item.digest())
        }),
    )
}

/// The chunk-list digest of the recipe `hash` from `bytes`, the head's own copy of it, when they
/// hash to `hash` and parse as a recipe: a digest is only ever recorded from the recipe's bytes.
/// A recipe that yields none is logged: its entry stays not known, and a chunk-list redaction over
/// the file it names stays undecided on a client.
fn digest_of(hash: &str, bytes: &[u8]) -> Option<String> {
    withholding::recipe_digest(hash, bytes).map_err(|error| eprintln!(
        "forklift-aws-lambda: withheld recipe {} gives no chunk-list digest ({}), so a chunk-list \
        redaction cannot judge the file it names",
        hash, error
    )).ok()
}

/// Whether every copy of the content `item` withholds is deleted: a blob's canonical copy unless
/// kept, every staged copy, and a recipe's object after its chunks.
fn deleted(item: &WithheldItem) -> bool {
    !item.kept && item.swept && item.deleted && (!item.recipe || item.recipe_deleted)
}

/// How long, in seconds, an item whose deletion step failed waits before a request takes it
/// again, leaving the requests between to the other items.
const FAILED_STEP_BACKOFF: u64 = 60;

/// Whether `item` is owed a deletion step at `now`: its staged copies are not swept yet, or its
/// late step is due and not done.
fn owed(item: &WithheldItem, now: u64) -> bool {
    item.settled
        && !item.never_applies
        && item.lease_until.is_none_or(|until| until <= now)
        && (!item.swept || (!item.deleted && now >= late_sweep_due(item.withheld_at)))
}

/// The prefix every work object of the withheld item of `hash` is named under: apart from a
/// redaction's of the same hash, whose late sweep deletes its own prefix.
fn work_prefix(hash: &str) -> String {
    format!("withheld-{}/", hash)
}

/// The name of the work object holding the walk for whether meta or adopted history names the
/// withheld blob `hash`.
fn walk_name(hash: &str) -> String {
    format!("{}keepers", work_prefix(hash))
}

/// The work object holding the walk for a withheld blob's keepers part way: the history heads
/// still to walk after the one `walk` is walking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedKeepers {
    version: u64,
    heads: Vec<String>,
    walk: HoldingWalk,
}

/// What the walk for a withheld blob's keepers found.
enum Keepers {
    /// Meta or adopted history names the blob: its canonical copy stays.
    Named,

    /// Nothing does: its canonical copy may go.
    None,

    /// The walk has not finished within this request, for this reason; it is saved. `failed`
    /// when an object it needs could not be read, rather than the budget running out.
    Stopped { why: String, failed: bool },
}

/// What one deletion step's deletes came to ([`Head::delete_withheld_copies`]).
enum Copies {
    /// The step is done: whether the blob's canonical copy is kept.
    Done(bool),

    /// The walk for its keepers stopped part way; it is saved.
    Stopped,

    /// The item was settled as a blob, or while the store lacked the object, and the canonical copy
    /// the late step was about to delete is a recipe, which landed through a race with the
    /// withhold, or one the chunk ledger holds or whose digest the item has: its digest, if its
    /// bytes give one. The item is settled again as a recipe, and the copy goes on the recipe's
    /// path, after its chunks.
    Recipe(Option<String>),

    /// As [`Copies::Recipe`], but the copy that landed is a tree, a parcel or a chunk, which is
    /// no file's content: the item is settled again as never applying, and the copy stays served.
    NeverApplies,
}

/// What the canonical copy of an item settled while the store lacked the object turned out to be
/// ([`Head::landed_copy`]).
enum Landed {
    /// Still absent, or a blob: the item stands.
    Stands,
    /// A recipe, with its digest if its bytes give one.
    Recipe(Option<String>),
    /// A tree, a parcel or a chunk.
    NoFile,
    /// Bytes that tell no type ([`Stored::Untyped`]).
    Untyped,
}

/// What an item is settled as.
enum Content {
    /// A blob: whether it is settled without a good copy ([`WithheldItem::absent`]).
    Blob { absent: bool },
    /// A recipe.
    Recipe,
    /// A tree, a parcel or a chunk.
    NoFile,
}

/// What a withheld item itself says of content whose stored bytes tell no type ([`recorded`]).
enum Recorded {
    /// A recipe the chunk ledger has finished with.
    Finished,
    /// A recipe.
    Recipe,
    /// Nothing.
    Unknown,
}

/// What `item` says of its content. An item whose recipe is finished usually keeps its digest, so
/// that is asked first: journaled again, damaged bytes would withhold every chunk for a recipe
/// whose chunks are done.
fn recorded(item: &WithheldItem) -> Recorded {
    match (item.recipe_deleted, &item.chunks) {
        (true, _) => Recorded::Finished,
        (false, Some(_)) => Recorded::Recipe,
        (false, None) => Recorded::Unknown,
    }
}

/// What came of recording a recipe's digest before the chunk ledger deletes it
/// ([`Head::fill_withheld_digest`]).
pub(super) enum DigestFill {
    /// The recipe may be deleted. `withheld` is whether there is a withheld item of it, and `digest`
    /// is the recipe's where no item records it yet, for one added while the recipe is deleted.
    MayGo { withheld: bool, digest: Option<String> },

    /// The write lost to another: read the ledger again.
    Lost,
}

/// Whether `item` is owed a chunk-list digest: it applies and records none.
fn digest_owed(item: &WithheldItem) -> bool {
    !item.never_applies && item.chunks.is_none()
}

/// What settling one item found.
enum Settled {
    /// The item, as recorded settled.
    Item(Listed),
    /// Not settled within this request, for this reason.
    Unsettled(String),
}

impl<O: ObjectStore, R: RefStore> Head<O, R> {
    /// Every withheld item, as listed, without settling any: for what only reads the statements,
    /// or the hashes they withhold.
    pub(super) fn withheld_listing(&self) -> HeadResult<Vec<Listed>> {
        withheld::list(&self.refs).map_err(HeadError::internal)
    }

    /// Every withheld item, each settled first but for one whose kind nothing tells: what a request
    /// that serves or takes objects reads before it answers.
    ///
    /// # Returns
    /// * `Ok(Withholding)` - Every item, settled, but for one whose kind nothing tells: that one
    ///   stays unsettled and applies, refusing only its own hash, and journals no recipe.
    /// * `Err(HeadError)`  - The items could not be listed (`500`), or one does not read or is lost
    ///   (a `withheld_damaged` refusal, answered `503`), or one was not settled
    ///   within this request (`503`, with `Retry-After`).
    pub(super) fn withholding(&self) -> HeadResult<Withholding> {
        let mut budget = self.scan_budget();
        let mut withholding = self.settled_withholding(&mut budget)?;

        self.advance_withheld_deletion(&mut withholding, &mut budget);

        Ok(withholding)
    }

    /// [`withholding`](Self::withholding), without the deletion step: for a request that reads it
    /// inside a ref update's scratch scope, where a walk would open its own.
    pub(super) fn settled_withholding(&self, budget: &mut Budget) -> HeadResult<Withholding> {
        let mut items = Vec::new();

        for listed in self.withheld_listing()? {
            if listed.item.settled {
                items.push(listed);
                continue;
            }

            match self.settle(listed, budget)? {
                Settled::Item(listed) => items.push(listed),
                Settled::Unsettled(why) => {
                    return Err(HeadError::retry_after(why, UNDECIDED_RETRY_AFTER_SECONDS));
                }
            }
        }

        Ok(Withholding { items })
    }

    /// Refuse a request naming any of `hashes` this head withholds, with a `451`.
    pub(super) fn refuse_withheld(
        &self,
        withholding: &Withholding,
        hashes: &[String],
    ) -> HeadResult<()> {
        match withholding.refusal(hashes) {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    /// The `451` for `hash`, with the statement its withheld item holds now: for an item added
    /// after this request's listing. An item that does not read, or that is gone since this request
    /// found that it applies, is `withheld_damaged` (`503`).
    pub(super) fn withheld_refusal(&self, hash: &str) -> HeadError {
        match self.withheld_item_again(hash) {
            Ok(listed) => {
                HeadError::withheld(withholding::served_refusal(hash, &listed.item.statement))
            }
            Err(error) => error,
        }
    }

    /// The withheld item of `hash`, if there is one, read with its witness ([`withheld::read`]).
    fn withheld_item(&self, hash: &str) -> HeadResult<Option<Listed>> {
        withheld::read(&self.refs, hash).map_err(HeadError::internal)
    }

    /// The withheld item of `hash`, which this request has already found: gone with its witness is
    /// damage too, since neither is ever removed.
    fn withheld_item_again(&self, hash: &str) -> HeadResult<Listed> {
        self.withheld_item(hash)?
            .ok_or_else(|| HeadError::internal(Damage::Vanished { hash }.refusal()))
    }

    /// Settle `listed`: read what the store holds its hash as, and record it, a recipe journaled
    /// in the chunk ledger in the same transaction. One whose kind nothing tells is returned as it
    /// is, unsettled ([`content_of`](Self::content_of)).
    fn settle(&self, mut listed: Listed, budget: &mut Budget) -> HeadResult<Settled> {
        for _ in 0..WRITE_ATTEMPTS {
            if listed.item.settled {
                return Ok(Settled::Item(listed));
            }

            let hash = listed.hash.clone();

            if !budget.spend() {
                return Ok(Settled::Unsettled(format!(
                    "Whether this warehouse's host withholds {} as a file's content could not be \
                    settled within this request.",
                    hash
                )));
            }

            // A store that cannot be read leaves the item for a later request.
            let bytes = match self.objects.get(&hash) {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Ok(Settled::Unsettled(format!(
                        "Whether this warehouse's host withholds {} as a file's content could not be \
                    settled: {}",
                        hash, error
                    )));
                }
            };

            let next = match self.content_of(&listed, bytes.as_deref())? {
                // A format marker is named by every parcel of its kind, so it is kept from the
                // start, with no walk: no deletion may leave a kind uncreatable.
                Some(Content::Blob { absent }) => WithheldItem {
                    settled: true,
                    absent,
                    kept: listed.item.kept || meta_tree::format_marker_hashes().contains(&hash),
                    ..listed.item.clone()
                },
                // The ledger may have deleted an earlier copy of it before the item was settled.
                Some(Content::Recipe) => WithheldItem {
                    settled: true,
                    recipe: true,
                    recipe_deleted: false,
                    chunks: listed
                        .item
                        .chunks
                        .clone()
                        .or_else(|| bytes.as_deref().and_then(|bytes| digest_of(&hash, bytes))),
                    ..listed.item.clone()
                },
                Some(Content::NoFile) => {
                    WithheldItem { settled: true, never_applies: true, ..listed.item.clone() }
                }
                None => {
                    eprintln!(
                        "forklift-aws-lambda: withheld object {} is damaged, or in a form this build \
                        cannot read, and nothing recorded says what it was. It is refused and kept \
                        until it is restored or removed.",
                        hash
                    );
                    return Ok(Settled::Item(listed));
                }
            };

            let state = withheld::encode(&next);
            let mut writes = vec![ItemWrite {
                key: ItemKey::Withheld(&hash),
                state: &state,
                expected: Some(&listed.stored),
            }];

            // Journaled as of now, not as of the add: no request that started before this one
            // gated the recipe's chunks.
            let ledger = match next.recipe {
                true => Some(
                    super::chunks::journal(
                        &self.refs,
                        &hash,
                        epoch_seconds(std::time::SystemTime::now()),
                    )
                    .map_err(HeadError::internal)?,
                ),
                false => None,
            };
            if let Some((expected, state)) = &ledger {
                writes.push(ItemWrite {
                    key: ItemKey::ChunkLedger,
                    state,
                    expected: expected.as_deref(),
                });
            }

            if self.write_items(&writes, budget)? {
                return Ok(Settled::Item(Listed { hash, stored: state, item: next }));
            }

            // Another request settled it, or a write of unknown fate landed: read it again.
            listed = self.withheld_item_again(&hash)?;
        }

        Ok(Settled::Unsettled(format!(
            "Other requests kept changing the withheld item for {} while this one settled it.",
            listed.hash
        )))
    }

    /// What to settle `listed` as, whose hash the store holds `bytes` under; `None` where nothing
    /// tells. An absent object cannot tell what it was, so its item applies whatever it names, as a
    /// redaction's does: a tree of that hash a lift uploads later is refused, rather than landing
    /// without it. For bytes that tell no type, the record does, in the order the module's comment
    /// gives.
    fn content_of(&self, listed: &Listed, bytes: Option<&[u8]>) -> HeadResult<Option<Content>> {
        let hash = &listed.hash;

        match stored_as(hash, bytes) {
            Stored::Absent => return Ok(Some(Content::Blob { absent: true })),
            Stored::Whole(ObjectType::Blob) => return Ok(Some(Content::Blob { absent: false })),
            Stored::Whole(ObjectType::Recipe) => return Ok(Some(Content::Recipe)),
            Stored::Whole(_) => return Ok(Some(Content::NoFile)),
            Stored::Untyped => {}
        }

        if meta_tree::format_marker_hashes().contains(hash) {
            return Ok(Some(Content::Blob { absent: false }));
        }

        // Asked only now that the bytes were read: the ledger finishes a recipe in a write that
        // changes this item too, so an answer it has overtaken is never recorded.
        if super::chunks::holds(&self.refs, hash).map_err(HeadError::internal)? {
            return Ok(Some(Content::Recipe));
        }

        Ok(match recorded(&listed.item) {
            Recorded::Finished => Some(Content::Blob { absent: true }),
            Recorded::Recipe => Some(Content::Recipe),
            Recorded::Unknown => None,
        })
    }

    /// Run one owed deletion step, for one item of `withholding` owed one, within `budget`:
    /// best effort, as redaction's judge sweeps, so a failure is logged and never answered, and a
    /// request without time to spare skips it.
    /// The listing takes the item as the step wrote it, so the answer reports what is done.
    fn advance_withheld_deletion(&self, withholding: &mut Withholding, budget: &mut Budget) {
        let now = epoch_seconds(SystemTime::now());

        // A step that failed leaves its lease to run out ([`FAILED_STEP_BACKOFF`]), so an item whose
        // step keeps failing never keeps the others from theirs.
        let Some(listed) = withholding.items.iter_mut().find(|listed| owed(&listed.item, now))
        else {
            return;
        };

        if !budget.timely() {
            return;
        }

        match self.withheld_deletion_step(listed, now, budget) {
            Ok(Some(written)) => *listed = written,
            Ok(None) => {}
            Err(error) => eprintln!(
                "forklift-aws-lambda: a deletion step for withheld content {} failed: {}",
                listed.hash, error.message
            ),
        }
    }

    /// One deletion step for `listed`, under a lease its item holds, so two requests never run
    /// one at once; the lease outlasts the request, so one that dies holding it leaves the step to
    /// the first request after it ends.
    ///
    /// - Before [`late_sweep_due`], delete every staged copy. A blob's canonical copy waits for the
    ///   late step, and a recipe's for the chunk ledger, which settling journaled it in.
    /// - Once it is due, no request begun before the withhold is still running: for a blob not
    ///   kept, walk every meta pallet's history and the adopted history for one naming it, saving
    ///   the walk between requests. Named, it is kept; otherwise its canonical copy is deleted.
    ///   But a hash the chunk ledger holds, or a recipe that landed after the item was settled, is
    ///   settled again as a recipe, whatever names it: its digest, if it has one, and its
    ///   chunk ledger entry go in the same write, and the next step takes the recipe's path.
    ///   Either is for good: a meta ref update never comes to name content that is neither
    ///   ([`Head::refuse_meta_naming_withheld`]). Then delete every staged copy again, every response
    ///   bundle written before [`response_cutoff`], and the item's work objects.
    ///
    /// # Returns
    /// * `Ok(Some(Listed))` - The item as the step wrote it.
    /// * `Ok(None)`         - Another request holds the step, or the item moved.
    /// * `Err(HeadError)`   - A read, a write or a delete failed: the step stays owed.
    fn withheld_deletion_step(
        &self,
        listed: &Listed,
        now: u64,
        budget: &mut Budget,
    ) -> HeadResult<Option<Listed>> {
        let hash = &listed.hash;
        let until = budget.lease_until(now);
        let leased = WithheldItem { lease_until: Some(until), ..listed.item.clone() };
        let leased_state = withheld::encode(&leased);

        if !self.write_items(
            &[ItemWrite {
                key: ItemKey::Withheld(hash),
                state: &leased_state,
                expected: Some(&listed.stored),
            }],
            budget,
        )? {
            return Ok(None);
        }

        let late = now >= late_sweep_due(leased.withheld_at);
        let deleted = self.delete_withheld_copies(hash, &leased, late, budget);
        let next = match &deleted {
            Ok(Copies::Done(kept)) => WithheldItem {
                swept: true,
                kept: *kept,
                deleted: late,
                lease_until: None,
                ..leased.clone()
            },
            Ok(Copies::Stopped) => WithheldItem { lease_until: None, ..leased.clone() },
            // The next step owed takes the recipe's path; until then nothing deletes the copy.
            Ok(Copies::Recipe(digest)) => WithheldItem {
                recipe: true,
                recipe_deleted: false,
                absent: false,
                chunks: leased.chunks.clone().or_else(|| digest.clone()),
                lease_until: None,
                ..leased.clone()
            },
            Ok(Copies::NeverApplies) => WithheldItem {
                never_applies: true,
                absent: false,
                lease_until: None,
                ..leased.clone()
            },
            // From the failure, not the request's start: a walk may have run for minutes first.
            Err(_) => WithheldItem {
                lease_until: Some(epoch_seconds(SystemTime::now()) + FAILED_STEP_BACKOFF),
                ..leased.clone()
            },
        };

        // Lost, the lease simply runs out, and the first request after it takes the step again.
        let state = withheld::encode(&next);
        let mut writes = vec![ItemWrite {
            key: ItemKey::Withheld(hash),
            state: &state,
            expected: Some(&leased_state),
        }];

        // A recipe re-settled is journaled in the chunk ledger in the same transaction, as
        // settling journals one, so its chunks are gated from the write that records it.
        let ledger = match &deleted {
            // As of the write, not the step's start: a walk may have run for minutes first, and no
            // request before the write gated the recipe's chunks.
            Ok(Copies::Recipe(_)) => Some(
                super::chunks::journal(&self.refs, hash, epoch_seconds(SystemTime::now()))
                    .map_err(HeadError::internal)?,
            ),
            _ => None,
        };
        if let Some((expected, ledger_state)) = &ledger {
            writes.push(ItemWrite {
                key: ItemKey::ChunkLedger,
                state: ledger_state,
                expected: expected.as_deref(),
            });
        }

        let written = self.write_items(&writes, budget);

        // A failed delete is the cause worth reporting, whatever became of the write after it.
        deleted?;
        Ok(written?.then(|| Listed { hash: hash.clone(), stored: state, item: next }))
    }

    /// Delete the copies the store keeps of `hash`, withheld as `item`, for the step
    /// [`withheld_deletion_step`](Self::withheld_deletion_step) describes.
    ///
    /// A hash the chunk ledger holds goes down the recipe's path, whatever its bytes say.
    ///
    /// For an item settled as [`absent`](WithheldItem::absent), it reads the canonical copy's type
    /// before the walk for its keepers and again once the walk is done, whatever it found: a recipe
    /// that a racing upload landed since is never kept or deleted as a blob, so its chunks are
    /// gated and its digest is recorded before any deleter takes its last copy
    /// ([`Copies::Recipe`]), and a tree, a parcel or a chunk is settled as never applying and kept
    /// ([`Copies::NeverApplies`]). Keepers protect only a blob: a recipe goes down the recipe's
    /// path whatever history names it, as one present when the item was settled does. An item
    /// settled as a blob is not read again: a hash is one object's, of one type. For such an
    /// item the type is read before the staged copies are deleted, so a tree, a parcel or a chunk
    /// that landed before the step began is left to the lift that staged it; one landing during
    /// the walk is found only after the staged copies are gone.
    ///
    /// A copy whose bytes tell no type is what the item records: a recipe where it has a digest, or
    /// deleted as a blob where the recipe was finished once already. Where it records neither, the
    /// step fails and the copy stays, until it is restored or removed.
    ///
    /// # Returns
    /// * `Ok(Copies)`     - What the step came to.
    /// * `Err(HeadError)` - A read or a delete failed: the step stays owed.
    fn delete_withheld_copies(
        &self,
        hash: &str,
        item: &WithheldItem,
        late: bool,
        budget: &mut Budget,
    ) -> HeadResult<Copies> {
        if !late {
            self.objects.delete_staged(hash).map_err(HeadError::internal)?;
            return Ok(Copies::Done(item.kept));
        }

        // What the chunk ledger, or a copy that landed since settling, makes of the item, if anything.
        let retyped = || -> HeadResult<Option<Copies>> {
            // Whatever its bytes say: a damaged recipe deleted as a blob would read as lost, which
            // withholds no chunk.
            if super::chunks::holds(&self.refs, hash).map_err(HeadError::internal)? {
                return Ok(Some(Copies::Recipe(self.canonical_recipe(hash)?)));
            }
            if !item.absent {
                return Ok(None);
            }
            match (self.landed_copy(hash)?, recorded(item)) {
                (Landed::Stands, _) | (Landed::Untyped, Recorded::Finished) => Ok(None),
                (Landed::Recipe(digest), _) => Ok(Some(Copies::Recipe(digest))),
                (Landed::NoFile, _) => Ok(Some(Copies::NeverApplies)),
                (Landed::Untyped, Recorded::Recipe) => Ok(Some(Copies::Recipe(None))),
                (Landed::Untyped, Recorded::Unknown) => Err(HeadError::internal(format!(
                    "The copy of {} the store holds is damaged, or in a form this build cannot \
                    read, and nothing recorded says what it was. It is kept until it is restored \
                    or removed.",
                    hash
                ))),
            }
        };

        if !item.kept && !item.recipe {
            if let Some(copies) = retyped()? {
                return Ok(copies);
            }
        }
        self.objects.delete_staged(hash).map_err(HeadError::internal)?;

        let kept = match item.kept || item.recipe {
            true => item.kept,
            false => match self.walk_keepers(hash, budget)? {
                Keepers::Named => {
                    if let Some(copies) = retyped()? {
                        return Ok(copies);
                    }
                    true
                }
                Keepers::None => {
                    if let Some(copies) = retyped()? {
                        return Ok(copies);
                    }

                    self.objects.delete_canonical(hash).map_err(HeadError::internal)?;
                    false
                }
                Keepers::Stopped { why, failed: true } => return Err(HeadError::internal(why)),
                Keepers::Stopped { why, failed: false } => {
                    eprintln!("forklift-aws-lambda: {}", why);
                    return Ok(Copies::Stopped);
                }
            },
        };

        let cutoff =
            SystemTime::UNIX_EPOCH + Duration::from_secs(response_cutoff(item.withheld_at));
        self.objects.delete_responses_before(cutoff).map_err(HeadError::internal)?;
        self.objects.work_delete_under(&work_prefix(hash)).map_err(HeadError::internal)?;

        Ok(Copies::Done(kept))
    }

    /// What the canonical copy of `hash` is now.
    ///
    /// # Returns
    /// * `Err(HeadError)` - It could not be read: nothing is deleted.
    fn landed_copy(&self, hash: &str) -> HeadResult<Landed> {
        let bytes = self.objects.get(hash).map_err(HeadError::internal)?;

        Ok(match stored_as(hash, bytes.as_deref()) {
            Stored::Absent | Stored::Whole(ObjectType::Blob) => Landed::Stands,
            Stored::Whole(ObjectType::Recipe) => {
                Landed::Recipe(bytes.and_then(|bytes| digest_of(hash, &bytes)))
            }
            Stored::Whole(_) => Landed::NoFile,
            Stored::Untyped => Landed::Untyped,
        })
    }

    /// The digest of the recipe `hash` from its canonical copy, if that is a recipe whose bytes
    /// give one. A damaged copy gives none, and is no error: the chunk ledger must still finish a
    /// damaged recipe.
    ///
    /// # Returns
    /// * `Err(HeadError)` - The copy could not be read.
    fn canonical_recipe(&self, hash: &str) -> HeadResult<Option<String>> {
        Ok(match self.landed_copy(hash)? {
            Landed::Recipe(digest) => digest,
            Landed::Stands | Landed::NoFile => None,
            Landed::Untyped => {
                eprintln!(
                    "forklift-aws-lambda: withheld recipe {} is damaged, or in a form this build \
                    cannot read, so it gives no chunk-list digest",
                    hash
                );
                None
            }
        })
    }

    /// Record the chunk-list digest on the withheld item of the recipe `hash`, when the item has
    /// none, from the canonical copy: what the chunk ledger runs before it deletes the recipe. No
    /// other deleter takes a recipe the ledger holds ([`holds`](super::chunks::holds)).
    ///
    /// Every item that applies is filled, settled as a recipe or not: a redaction may have had the
    /// recipe's deletion under way before the hash was withheld, so the item may still be unsettled,
    /// or settled while the store lacked the object. Nothing else of it changes, as with the digest
    /// intake.
    ///
    /// # Returns
    /// * `Ok(DigestFill::MayGo)` - There is no withheld item of the recipe (its digest is returned,
    ///   for one added meanwhile), or it is owed no digest,
    ///   or it records the digest now, or no copy is at hand to take one
    ///   from (the digest stays not known).
    /// * `Ok(DigestFill::Lost)`  - The write lost to another: read the ledger again.
    /// * `Err(HeadError)`        - The item or the copy could not be read, the item was lost, or
    ///   neither it nor a redaction item is there: back off, delete nothing.
    pub(super) fn fill_withheld_digest(
        &self,
        hash: &str,
        budget: &mut Budget,
    ) -> HeadResult<DigestFill> {
        let Some(Listed { stored, item, .. }) = self.withheld_item(hash)? else {
            self.require_redaction_of_recipe(hash)?;
            return Ok(DigestFill::MayGo { withheld: false, digest: self.canonical_recipe(hash)? });
        };

        if !digest_owed(&item) {
            return Ok(DigestFill::MayGo { withheld: true, digest: None });
        }

        let Some(digest) = self.canonical_recipe(hash)? else {
            return Ok(DigestFill::MayGo { withheld: true, digest: None });
        };

        let state = withheld::encode(&WithheldItem { chunks: Some(digest), ..item });
        let written = self.write_items(
            &[ItemWrite { key: ItemKey::Withheld(hash), state: &state, expected: Some(&stored) }],
            budget,
        )?;

        Ok(match written {
            true => DigestFill::MayGo { withheld: true, digest: None },
            false => DigestFill::Lost,
        })
    }

    /// Whether meta history or the trust anchor's adopted history names the blob `hash`: walk the
    /// history of every meta pallet's head, live or deleted, and of the anchor's adopts pin, from
    /// the walk saved by an earlier request, within `budget`, saving it again when it stops part
    /// way. The heads are read once, when the walk starts after [`late_sweep_due`]: a meta ref
    /// update after that newly names no withheld content that is not kept, and every head it
    /// leaves behind is in the history of the head it writes.
    fn walk_keepers(&self, hash: &str, budget: &mut Budget) -> HeadResult<Keepers> {
        let name = walk_name(hash);
        let saved = self
            .objects
            .work_get(&name)
            .map_err(HeadError::internal)?
            .and_then(|bytes| decode_work::<SavedKeepers>(&bytes));

        let (mut heads, mut walk) = match saved {
            Some(saved) => (saved.heads, Some(saved.walk)),
            None => (self.history_heads()?, None),
        };

        let scratch = self.scratch().map_err(HeadError::internal)?;
        let stepped: Result<Option<bool>, String> = scratch.scoped(|| {
            let objects = MirroredObjects::new(&self.objects);

            loop {
                let current = match &mut walk {
                    Some(current) => current,
                    None => match heads.pop() {
                        Some(head) => walk.insert(HoldingWalk::of_history(&head)),
                        None => return Ok(Some(false)),
                    },
                };

                if !budget.spend() {
                    return Ok(None);
                }

                match current.step_for_hash(hash, &objects)? {
                    WalkProgress::Names => return Ok(Some(true)),
                    WalkProgress::Clear => walk = None,
                    WalkProgress::Going => {}
                }
            }
        });

        let (why, failed) = match stepped {
            Ok(Some(true)) => return Ok(Keepers::Named),
            Ok(Some(false)) => return Ok(Keepers::None),
            Ok(None) => (
                format!(
                    "The walk for whether meta history names withheld content {} has not finished yet.",
                    hash
                ),
                false,
            ),
            Err(why) => (
                format!(
                    "Whether meta history names withheld content {} cannot be told yet: {}",
                    hash, why
                ),
                true,
            ),
        };

        // A walk the budget stopped between heads resumes at the next one. A stop is never read
        // as a finished walk: with nothing left to save, the next request walks again.
        let walk = match walk {
            Some(walk) => walk,
            None => match heads.pop() {
                Some(head) => HoldingWalk::of_history(&head),
                None => return Ok(Keepers::Stopped { why, failed }),
            },
        };
        let bytes = serde_json::to_vec(&SavedKeepers { version: WORK_VERSION, heads, walk })
            .map_err(|error| {
                HeadError::internal(format!("encoding a withheld item's walk failed: {}", error))
            })?;
        self.objects.work_put(&name, &bytes).map_err(HeadError::internal)?;

        Ok(Keepers::Stopped { why, failed })
    }

    /// Every head whose history may name content a meta cell is verified by: each meta pallet's,
    /// live or deleted, and the trust anchor's adopts pin, each once.
    fn history_heads(&self) -> HeadResult<Vec<String>> {
        let listing = self.refs.list_refs().map_err(HeadError::internal)?;
        let mut heads: Vec<String> = listing
            .live
            .iter()
            .chain(&listing.tombstones)
            .filter(|(pallet, _)| pallet.namespace == PalletNamespace::Meta)
            .map(|(_, head)| head.clone())
            .collect();

        if let Some((anchor, _)) = self.refs.get_trust().map_err(HeadError::internal)? {
            heads.extend(anchor.adopts);
        }

        heads.sort();
        heads.dedup();

        Ok(heads)
    }

    /// Refuse a meta pallet's update to `new_head` from `old_head` that newly names withheld
    /// content the late step may still delete: content no item records kept, as a file of a tree
    /// in the parcels from `new_head` back to `old_head`, that `old_head`'s own tree does not name.
    /// With no old head, nothing is named. Read before the ref is written, so a meta history never
    /// comes to rest on a copy a sweep deletes. Its old head is meta history the late walk finds,
    /// so the content its tree names stays named. Content only the old head's history names, not
    /// its tree, is refused too if the update names it again, until the walk records it kept;
    /// the update need not, so the pallet is never wedged by what its history once named. A
    /// format marker is never refused: it is kept from settling, settled or not. An item added
    /// after this listing is not late yet, and this request ends before it is.
    ///
    /// # Returns
    /// * `Ok(())`         - The update newly names no such content.
    /// * `Err(HeadError)` - It does (`451`, with the host's statement), or the items or an object
    ///   could not be read (`500`; a withheld item that does not read is
    ///   `withheld_damaged`, answered `503`).
    pub(super) fn refuse_meta_naming_withheld(
        &self,
        new_head: &str,
        old_head: Option<&str>,
        objects: &dyn WalkObjects,
    ) -> HeadResult<()> {
        let listing = self.withheld_listing()?;
        let guarded: HashMap<&str, &str> = listing
            .iter()
            .filter(|listed| !listed.item.never_applies && !listed.item.kept)
            .filter(|listed| !meta_tree::format_marker_hashes().contains(&listed.hash))
            .map(|listed| (listed.hash.as_str(), listed.item.statement.as_str()))
            .collect();

        if guarded.is_empty() {
            return Ok(());
        }

        let mut trees: HashSet<String> = HashSet::new();
        let mut named: HashSet<String> = HashSet::new();

        if let Some(old_head) = old_head {
            let root = objects.load_parcel(old_head).map_err(HeadError::internal)?.tree_hash;
            walk_files(&root, objects, &mut trees, &mut |file| {
                if guarded.contains_key(file) {
                    named.insert(file.to_string());
                }
                None::<()>
            })
            .map_err(HeadError::internal)?;
        }

        let mut parcels: HashSet<String> = HashSet::new();
        let mut pending = vec![new_head.to_string()];

        while let Some(parcel) = pending.pop() {
            if Some(parcel.as_str()) == old_head || !parcels.insert(parcel.clone()) {
                continue;
            }

            let parcel = objects.load_parcel(&parcel).map_err(HeadError::internal)?;
            let found = walk_files(&parcel.tree_hash, objects, &mut trees, &mut |file| {
                guarded
                    .get(file)
                    .filter(|_| !named.contains(file))
                    .map(|statement| (file.to_string(), statement.to_string()))
            })
            .map_err(HeadError::internal)?;

            if let Some((hash, statement)) = found {
                return Err(HeadError::withheld(withholding::served_refusal(&hash, &statement)));
            }

            pending.extend(parcel.parents);
        }

        Ok(())
    }

    /// `POST /v1/withheld/{hash}/recipe/target` — where an uploader sends its copy of the withheld
    /// recipe `hash` for the digest intake: a presigned `PUT` to the store's intake key, or no URL
    /// when the head needs none, because it withholds no such hash as a file's content or records
    /// its digest already.
    pub fn withheld_intake_target(
        &self,
        caller: &Principal,
        hash: &str,
    ) -> HeadResult<WithheldIntakeTarget> {
        self.require_uploader(caller)?;
        require_object_hash(hash)?;

        if !self.intake_owed(hash)? {
            return Ok(WithheldIntakeTarget { url: None });
        }

        let url = self.objects.intake_target(hash).map_err(HeadError::internal)?;

        Ok(WithheldIntakeTarget { url: Some(url) })
    }

    /// `POST /v1/withheld/{hash}/recipe` — record the chunk-list digest of the withheld recipe
    /// `hash` from the copy an uploader sent to its intake target. The copy is read once and
    /// deleted, whatever it holds, and nothing of it is kept or promoted: the digest is computed
    /// only from bytes that hash to `hash` and parse as a recipe, so the copy proves itself and
    /// the uploader is not trusted for it. A head that needs no digest answers as having taken it.
    ///
    /// # Errors
    /// * `422` - No copy was sent, it is larger than an object may be, or it is not the recipe.
    /// * `503` - Every write lost a race with another request, or the withheld item or its witness is
    ///   lost or damaged (`withheld_damaged`).
    pub fn withheld_intake(&self, caller: &Principal, hash: &str) -> HeadResult<()> {
        self.require_uploader(caller)?;
        require_object_hash(hash)?;

        let copy = self
            .objects
            .take_intake(hash, object_utils::MAX_OBJECT_BYTES as u64)
            .map_err(HeadError::internal)?;

        if !self.intake_owed(hash)? {
            return Ok(());
        }

        let bytes = match copy {
            IntakeCopy::Bytes(bytes) => bytes,
            IntakeCopy::Absent => {
                return Err(HeadError::unprocessable(format!(
                    "No copy of the withheld recipe {} was sent to its intake target.",
                    hash
                )));
            }
            IntakeCopy::Oversized => {
                return Err(HeadError::unprocessable(format!(
                    "The copy of the withheld recipe {} sent to its intake target is larger than an object may be.",
                    hash
                )));
            }
        };

        let digest = withholding::recipe_digest(hash, &bytes).map_err(|error| {
            HeadError::unprocessable(format!(
                "The copy sent for the withheld recipe {} gives no chunk-list digest: {}",
                hash, error
            ))
        })?;

        let mut budget = self.scan_budget();

        for _ in 0..WRITE_ATTEMPTS {
            let Listed { stored, item, .. } = self.withheld_item_again(hash)?;

            // Another request recorded it, or settled the item as naming no file's content.
            if !digest_owed(&item) {
                return Ok(());
            }

            let state = withheld::encode(&WithheldItem { chunks: Some(digest.clone()), ..item });
            if self.write_items(
                &[ItemWrite {
                    key: ItemKey::Withheld(hash),
                    state: &state,
                    expected: Some(&stored),
                }],
                &mut budget,
            )? {
                return Ok(());
            }
        }

        Err(HeadError::service_unavailable(format!(
            "The digest of the withheld recipe {} was not recorded: other requests kept changing its item.",
            hash
        )))
    }

    /// Whether there is a withheld item of `hash` that the digest intake owes a digest.
    fn intake_owed(&self, hash: &str) -> HeadResult<bool> {
        Ok(self.withheld_item(hash)?.is_some_and(|listed| digest_owed(&listed.item)))
    }

    /// The withheld item of `hash`, if there is one, as it is stored and as it is to be written once
    /// its recipe object has been deleted, with `digest` where it is owed one. `found` is whether
    /// this request has already found the item.
    ///
    /// # Returns
    /// * `Ok(Option<(stored, state)>)` - `None` when there is no withheld item of `hash`, and this
    ///   request found none.
    /// * `Err(HeadError)`              - The item could not be read, or was lost or is damaged.
    pub(super) fn withheld_recipe_deleted(
        &self,
        hash: &str,
        found: bool,
        digest: Option<&str>,
    ) -> HeadResult<Option<(String, String)>> {
        let listed = match found {
            true => Some(self.withheld_item_again(hash)?),
            false => self.withheld_item(hash)?,
        };

        Ok(listed.map(|Listed { stored, mut item, .. }| {
            if digest_owed(&item) {
                item.chunks = digest.map(str::to_string);
            }
            item.recipe_deleted = true;
            (stored, withheld::encode(&item))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{MemoryObjectStore, MemoryRefStore};
    use crate::store::TransientCause;
    use forklift_core::error::{RefusalCode, frames_code};

    /// An unsettled withheld item, and its witness.
    const ITEM: &str = r#"{"version":1,"statement":"s","withheld_at":1}"#;
    const WITNESS: &str = r#"{"version":1}"#;

    /// A small recipe: its hash, and its object's bytes.
    fn a_recipe() -> (String, Vec<u8>) {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::model::recipe::{Recipe, RecipeChunk};

        let object = LooseObjectBuilder::build_recipe(&Recipe {
            content_hash: "c".repeat(64),
            total_size: 1,
            chunks: vec![RecipeChunk { hash: "d".repeat(64), size: 1 }],
        });
        (object.hash, object.content)
    }

    fn rows(hash: &str) -> (String, String) {
        (format!("withheld#{}", hash), format!("withheld-witness#{}", hash))
    }

    /// A head over a served warehouse that holds these two rows of `hash`.
    fn head_with(
        hash: &str,
        item: Option<&str>,
        witness: Option<&str>,
    ) -> Head<MemoryObjectStore, MemoryRefStore> {
        head_over("main", hash, item, witness)
    }

    /// As [`head_with`], its one pallet `pallet`, whose head parcel is lost.
    fn head_over(
        pallet: &str,
        hash: &str,
        item: Option<&str>,
        witness: Option<&str>,
    ) -> Head<MemoryObjectStore, MemoryRefStore> {
        let refs = MemoryRefStore::from_items(&[
            ("format".to_string(), "state".to_string(), crate::format::AWS_FORMAT.to_string()),
            (format!("pallet#{}", pallet), "head".to_string(), "a".repeat(64)),
        ])
        .expect("a served store");
        let (item_row, witness_row) = rows(hash);
        for (row, state) in [(item_row, item), (witness_row, witness)] {
            if state.is_some() {
                refs.edit_row(&row, state);
            }
        }
        Head::new(MemoryObjectStore::new(), refs)
    }

    fn assert_damaged(refused: &HeadError, says: &str) {
        assert!(frames_code(&refused.message, RefusalCode::WithheldDamaged), "{}", refused.message);
        assert!(refused.message.contains(says), "{}", refused.message);
    }

    /// A withheld item lost in the middle of a request, with its witness or without it, is refused
    /// as damage at every read that misses it: the one for an item found to apply, and the ones
    /// after a write that did not land, of the settling and of the digest intake. Never an uncoded
    /// failure, and never an answer that the work is done.
    /// Mutations: give `withheld_item_again` an unframed error → red; answer the intake's second
    /// read as done when the item is gone → red.
    #[test]
    fn an_item_lost_in_the_middle_of_a_request_is_refused_as_damage() {
        let (hash, bytes) = a_recipe();
        let (item, witness) = rows(&hash);

        for (lost, says) in [
            (vec![item.as_str()], "though the witness"),
            (
                vec![item.as_str(), witness.as_str()],
                "is missing from it now, and so is its witness",
            ),
        ] {
            let head = || head_with(&hash, Some(ITEM), Some(WITNESS));

            let settling = head();
            let listed = settling.withheld_listing().expect("a listing").remove(0);
            assert_eq!(
                settling.withheld_refusal(&hash).status,
                crate::error::Status::UnavailableForLegalReasons
            );
            settling.refs.lose_at_next_write(&lost);
            match settling.settle(listed, &mut settling.scan_budget()) {
                Ok(_) => panic!("a lost item was settled"),
                Err(refused) => assert_damaged(&refused, says),
            }
            assert_damaged(&settling.withheld_refusal(&hash), says);

            let intake = head();
            intake.objects.land_intake(&hash, bytes.clone());
            intake.refs.lose_at_next_write(&lost);
            assert_damaged(
                &intake
                    .withheld_intake(&Principal::Static, &hash)
                    .expect_err("no digest was recorded"),
                says,
            );
        }
    }

    /// Plant a ledger entry with the deletion of the recipe `hash` due, and, if `redacted`, its
    /// applied redaction.
    fn deleting(head: &Head<MemoryObjectStore, MemoryRefStore>, hash: &str, redacted: bool) {
        if redacted {
            head.refs.edit_row(
                &format!("redaction#{}", hash),
                Some(&crate::head::redaction_record(true, &[], Some(1))),
            );
        }
        head.refs.edit_row("chunk-ledger", Some(&deleting_ledger(hash, 1)));
    }

    fn deleting_ledger(hash: &str, due: u64) -> String {
        format!(
            r#"{{"version":1,"recipes":{{"{}":{{"state":"recipe_deleting","applied_at":1,"next_round_after":{},"settled_round":1,"refusals":0}}}}}}"#,
            hash, due
        )
    }

    fn row(head: &Head<MemoryObjectStore, MemoryRefStore>, key: ItemKey<'_>) -> String {
        head.refs.get_item(key).expect("reads").expect("an item")
    }

    /// A withheld item lost between the recipe's deletion and the record of it is refused as damage,
    /// though a redaction item stands for the recipe, and the ledger keeps its entry: whether the
    /// fill found the item, or only the record's own read, one added after the fill.
    /// Mutations: forget that the fill found the item → red; forget that the record's own read did
    /// → red.
    #[test]
    fn a_withheld_item_lost_while_its_recipe_is_deleted_is_refused_as_damage() {
        let (hash, bytes) = a_recipe();
        let (item, witness) = rows(&hash);
        let known = format!(
            r#"{{"version":1,"statement":"s","withheld_at":1,"chunks":"{}"}}"#,
            "e".repeat(64)
        );

        for (lost, says) in [
            (vec![item.as_str()], "though the witness"),
            (
                vec![item.as_str(), witness.as_str()],
                "is missing from it now, and so is its witness",
            ),
        ] {
            let head = head_with(&hash, Some(&known), Some(WITNESS));
            head.objects.put_verified(&hash, &bytes).expect("the recipe");
            deleting(&head, &hash, true);

            head.refs.lose_at_next_write(&lost);
            assert_damaged(&head.advance_round().expect_err("lost"), says);
            assert_eq!(
                row(&head, ItemKey::ChunkLedger),
                deleting_ledger(&hash, 1),
                "the deletion stays owed"
            );
        }

        // The fill's own write is the first; the record reads the item only after the loss.
        let filled = head_with(&hash, Some(ITEM), Some(WITNESS));
        filled.refs.lose_after_writes(1, &[&item, &witness]);

        // The record's first write finds the item added; its second is refused, and then it is lost.
        let added = head_with(&hash, None, None);
        added.refs.race_next_write(&[(&item, ITEM), (&witness, WITNESS)]);
        added.refs.refuse_next_writes(&[TransientCause::Contended, TransientCause::Contended]);
        added.refs.lose_after_writes(2, &[&item, &witness]);

        for (case, head) in [("found by the fill", filled), ("added after it", added)] {
            head.objects.put_verified(&hash, &bytes).expect("the recipe");
            deleting(&head, &hash, true);

            let Err(lost) = head.advance_round() else {
                panic!("{}: the loss was passed over", case)
            };
            assert_damaged(&lost, "is missing from it now, and so is its witness");
            assert_eq!(row(&head, ItemKey::ChunkLedger), deleting_ledger(&hash, 1), "{}", case);
        }
    }

    /// A withhold added while the recipe is deleted, after the read that found none, has the digest
    /// recorded from the copy read before the deletion.
    /// Mutation: carry no digest from the fill → red.
    #[test]
    fn a_withhold_added_while_its_recipe_is_deleted_records_the_digest() {
        let (hash, bytes) = a_recipe();
        let (item, witness) = rows(&hash);
        let head = head_with(&hash, None, None);
        head.objects.put_verified(&hash, &bytes).expect("the recipe");
        deleting(&head, &hash, true);

        head.refs.race_next_write(&[(&item, ITEM), (&witness, WITNESS)]);
        head.refs.refuse_next_writes(&[TransientCause::Contended]);
        head.advance_round().expect("a round");

        assert!(!head.objects.exists(&hash).expect("exists"));
        let kept = withheld::read(&head.refs, &hash).expect("reads").expect("an item").item;
        assert_eq!(kept.chunks, Some(withholding::recipe_digest(&hash, &bytes).expect("a digest")));
        assert!(kept.recipe_deleted, "{:?}", kept);
    }

    /// A deletion that another request journaled the recipe over, settling its item from a read
    /// before the deletion, is not recorded: neither item says the recipe is deleted, and the ledger keeps the entry.
    /// Mutations: take whatever entry the ledger holds off it → red; write the items apart from the
    /// ledger → red.
    #[test]
    fn a_recipe_journaled_again_while_it_is_deleted_stays_owed() {
        let (hash, bytes) = a_recipe();
        let (item, _) = rows(&hash);
        let digest = "e".repeat(64);
        let known =
            format!(r#"{{"version":1,"statement":"s","withheld_at":1,"chunks":"{}"}}"#, digest);
        let settled = format!(
            r#"{{"version":1,"statement":"s","withheld_at":1,"settled":true,"recipe":true,"chunks":"{}"}}"#,
            digest
        );
        let head = head_with(&hash, Some(&known), Some(WITNESS));
        head.objects.put_verified(&hash, &bytes).expect("the recipe");
        deleting(&head, &hash, true);
        let redaction = row(&head, ItemKey::Redaction(&hash));

        // Due far ahead, so that this request does not take the new entry up as well.
        let again = deleting_ledger(&hash, 99_999_999_999);
        head.refs.race_next_write(&[(&item, &settled), ("chunk-ledger", &again)]);
        head.advance_round().expect("a round");

        assert_eq!(row(&head, ItemKey::ChunkLedger), again);
        assert_eq!(row(&head, ItemKey::Withheld(&hash)), settled);
        assert_eq!(row(&head, ItemKey::Redaction(&hash)), redaction);
    }

    /// The verifier's step leaves a recipe the ledger holds to it, though the redaction item says the
    /// deletion is done: a withhold settled since owes it again. Off the ledger it leaves one the
    /// ledger finished with to a late sweep still owed, which journals it again, and deletes one
    /// after that sweep.
    /// Mutations: judge by the redaction item before the ledger → red; off the ledger, delete one
    /// once the item says `recipe_deleted` → red.
    #[test]
    fn a_recipe_owed_again_is_the_ledgers_though_its_redaction_is_done() {
        let (hash, bytes) = a_recipe();
        // The ledger may finish the recipe before the redaction's late sweep runs.
        let finished = r#"{"version":2,"scan_complete":true,"holders":[],"applied_at":1,"swept":true,"recipe":true,"recipe_deleted":true}"#;
        let done = r#"{"version":2,"scan_complete":true,"holders":[],"applied_at":1,"swept":true,"recipe":true,"recipe_deleted":true,"deleted":true}"#;

        for (held, item, copies) in [
            (true, done, crate::head::AppliedCopies::CanonicalKept),
            (false, finished, crate::head::AppliedCopies::CanonicalKept),
            (false, done, crate::head::AppliedCopies::Deleted),
        ] {
            let head = head_with(&hash, Some(ITEM), Some(WITNESS));
            head.objects.put_verified(&hash, &bytes).expect("the recipe");
            head.refs.edit_row(&format!("redaction#{}", hash), Some(item));

            if held {
                let listed = head.withheld_listing().expect("a listing").remove(0);
                assert!(matches!(
                    head.settle(listed, &mut head.scan_budget()).expect("settles"),
                    Settled::Item(_)
                ));
            }

            let step = crate::head::delete_if_redaction_applied(
                &head.objects,
                &head.refs,
                "lift-1",
                &hash,
            );
            assert_eq!(step, Ok(copies), "held by the ledger: {}, {}", held, item);
            let kept = copies == crate::head::AppliedCopies::CanonicalKept;
            assert_eq!(head.objects.exists(&hash).expect("exists"), kept);
        }
    }

    /// Settling an item as a recipe whose deletion the ledger has under way changes its entry's
    /// bytes, and not its state: its chunks are done, and a round that looked for them in a deleted
    /// object would never end.
    /// Mutations: leave the entry as it is → red; journal it afresh as owed → red.
    #[test]
    fn settling_a_recipe_being_deleted_changes_its_ledger_entry() {
        let (hash, bytes) = a_recipe();
        let head = head_with(&hash, Some(ITEM), Some(WITNESS));
        head.objects.put_verified(&hash, &bytes).expect("the recipe");
        deleting(&head, &hash, true);

        let listed = head.withheld_listing().expect("a listing").remove(0);
        assert!(matches!(
            head.settle(listed, &mut head.scan_budget()).expect("settles"),
            Settled::Item(_)
        ));
        assert_eq!(row(&head, ItemKey::ChunkLedger), deleting_ledger(&hash, 2));
    }

    /// A recipe the store holds when its item is settled, or settled again by the late step, is
    /// journaled and owed, though the ledger deleted an earlier copy of it before then: the
    /// handshake never calls it deleted, and still runs its chunk rounds.
    /// Mutation: keep `recipe_deleted` in either arm → red.
    #[test]
    fn a_recipe_that_lands_again_is_owed_again() {
        let (hash, bytes) = a_recipe();
        let unsettled = r#"{"version":1,"statement":"s","withheld_at":1,"swept":true,"deleted":true,"recipe_deleted":true}"#;
        let absent = r#"{"version":1,"statement":"s","withheld_at":1,"settled":true,"absent":true,"swept":true,"recipe_deleted":true}"#;

        for (case, item) in
            [("unsettled", unsettled), ("settled while the store lacked it", absent)]
        {
            let head = head_with(&hash, Some(item), Some(WITNESS));
            head.objects.put_verified(&hash, &bytes).expect("the recipe");

            let listed = head.withheld_listing().expect("a listing").remove(0);
            let mut budget = head.scan_budget();
            let listed = match listed.item.settled {
                true => head
                    .withheld_deletion_step(&listed, epoch_seconds(SystemTime::now()), &mut budget)
                    .expect("a step")
                    .expect("written"),
                false => match head.settle(listed, &mut budget).expect("settles") {
                    Settled::Item(listed) => listed,
                    Settled::Unsettled(why) => panic!("{}: {}", case, why),
                },
            };

            let ledger =
                head.refs.get_item(ItemKey::ChunkLedger).expect("ledger").expect("a ledger");
            assert!(ledger.contains(&hash), "{}: {}", case, ledger);
            let withholding = Withholding { items: vec![listed] };
            assert!(withholding.has_recipe(), "{}: its rounds run", case);
            assert_eq!(
                withholding.served()[0].state,
                ServedWithholdingState::DeletionOwed,
                "{}",
                case
            );
        }
    }

    /// A hash the chunk ledger holds is settled again as a recipe by the late step, and not deleted
    /// as a blob is, though its bytes were damaged into one; an intact recipe's digest is recorded.
    // Revert: do not ask the ledger → the damaged one is deleted → red. Revert: ask only after the
    // walk for its keepers → the walk fails → red. Revert: record no digest → red.
    #[test]
    fn the_late_step_deletes_no_recipe_the_ledger_holds() {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::model::blob::Blob;

        let (hash, intact) = a_recipe();
        let blob = LooseObjectBuilder::build_blob(&Blob { content: "in its place".into() }).content;
        let digest = withholding::recipe_digest(&hash, &intact).expect("a digest");
        let item = r#"{"version":1,"statement":"s","withheld_at":1,"settled":true,"swept":true}"#;

        // A walk for its keepers would fail on `@office`'s lost head, so none may be taken.
        for (held, pallet, bytes, chunks) in [
            (true, "main", &blob, None),
            (true, "@office", &blob, None),
            (true, "@office", &intact, Some(digest)),
            (false, "main", &blob, None),
        ] {
            let head = head_over(pallet, &hash, Some(item), Some(WITNESS));
            head.objects.damage(&hash, bytes);
            if held {
                deleting(&head, &hash, true);
            }

            let listed = head.withheld_listing().expect("a listing").remove(0);
            let now = epoch_seconds(SystemTime::now());
            let stepped = head
                .withheld_deletion_step(&listed, now, &mut head.scan_budget())
                .expect("a step")
                .expect("written")
                .item;

            assert_eq!(head.objects.exists(&hash).expect("exists"), held);
            assert_eq!((stepped.recipe, stepped.deleted), (held, !held));
            assert_eq!(stepped.chunks, chunks);
        }
    }

    /// Bytes that are not the ones a hash names: one reads as a blob, one as nothing.
    fn damaged() -> [Vec<u8>; 2] {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::model::blob::Blob;

        let blob = LooseObjectBuilder::build_blob(&Blob { content: "in its place".into() }).content;
        [blob, b"no header at all".to_vec()]
    }

    /// The one item `head` lists, settled as far as it can be.
    fn settled(head: &Head<MemoryObjectStore, MemoryRefStore>) -> Listed {
        let listed = head.withheld_listing().expect("a listing").remove(0);
        match head.settle(listed, &mut head.scan_budget()).expect("settles") {
            Settled::Item(listed) => listed,
            Settled::Unsettled(why) => panic!("{}", why),
        }
    }

    /// Whether the chunk ledger of `head` holds `hash`.
    fn journaled(head: &Head<MemoryObjectStore, MemoryRefStore>, hash: &str) -> bool {
        crate::head::chunks::holds(&head.refs, hash).expect("the ledger")
    }

    /// A damaged object is settled as what is recorded of its hash: a format marker is kept, one the
    /// chunk ledger holds is a recipe whatever the item says, one whose recipe was finished is
    /// absent, and one with a digest is a recipe. One nothing is recorded of stays as it is, until
    /// the object is removed.
    // Revert: do not ask for a marker → red. Revert: do not ask the ledger → red. Revert: ask the
    // item before the ledger → red. Revert: ask for the digest before `recipe_deleted` → red.
    // Revert: do not ask for the digest → red.
    #[test]
    fn a_damaged_object_is_settled_as_what_is_recorded_of_its_hash() {
        let (recipe, _) = a_recipe();
        let marker = meta_tree::format_marker_hashes()[0].clone();
        let plain = WithheldItem::new("s", 1);
        let known = WithheldItem { chunks: Some("e".repeat(64)), ..plain.clone() };
        let finished = WithheldItem { recipe_deleted: true, ..known.clone() };
        let as_recipe = |item: &WithheldItem| WithheldItem {
            settled: true,
            recipe: true,
            recipe_deleted: false,
            ..item.clone()
        };
        let kept = WithheldItem { settled: true, kept: true, ..plain.clone() };
        let gone = WithheldItem { settled: true, absent: true, ..finished.clone() };

        // The hash, its item, whether the ledger holds it, what it is settled as, and whether the
        // ledger holds it then.
        for (case, hash, item, held, expected, holds) in [
            ("a format marker", &marker, &plain, false, kept, false),
            ("on the ledger", &recipe, &plain, true, as_recipe(&plain), true),
            ("on the ledger again", &recipe, &finished, true, as_recipe(&finished), true),
            ("its recipe finished", &recipe, &finished, false, gone, false),
            ("its digest known", &recipe, &known, false, as_recipe(&known), true),
            ("nothing recorded", &recipe, &plain, false, plain.clone(), false),
        ] {
            for bytes in damaged() {
                let head = head_with(hash, Some(&withheld::encode(item)), Some(WITNESS));
                head.objects.damage(hash, &bytes);
                if held {
                    deleting(&head, hash, false);
                }

                assert_eq!(settled(&head).item, expected, "{}", case);
                let stored = head.withheld_listing().expect("a listing").remove(0);
                assert_eq!(stored.item, expected, "{}", case);
                assert_eq!(journaled(&head, hash), holds, "{}", case);
                assert!(head.objects.exists(hash).expect("exists"), "{}", case);

                if !expected.settled {
                    head.objects.delete_canonical(hash).expect("removed by the operator");
                    let item = settled(&head).item;
                    assert!(item.settled && item.absent && !item.recipe, "{:?}", item);
                }
            }
        }
    }

    /// The late step of an item settled as absent takes a damaged copy for what the item records:
    /// one of a finished recipe is deleted and journals nothing, and one with a digest is settled
    /// again as a recipe. One nothing is recorded of fails the step before the walk for its keepers,
    /// and stays. A finished recipe restored before the step is journaled again.
    // Revert: take a damaged copy for a blob → the last two rows are deleted → red. Revert: settle a
    // finished recipe as present → the restored one is deleted → red. Revert: ask for the digest
    // before `recipe_deleted` → red. Revert: type the copy by its header → red.
    #[test]
    fn the_late_step_takes_a_damaged_copy_for_what_its_item_records() {
        let (hash, intact) = a_recipe();
        let [blob, _] = damaged();
        let plain = WithheldItem::new("s", 1);
        let known = WithheldItem { chunks: Some("e".repeat(64)), ..plain.clone() };
        let finished = WithheldItem { recipe_deleted: true, ..known.clone() };

        // A walk for its keepers would fail on `@office`'s lost head, so none may be taken there.
        // The item, what the store holds as it is settled and as the step runs, whether the step
        // fails, whether the item is a recipe after it, and whether the copy stays.
        for (case, pallet, item, first, then, fails, recipe, stays) in [
            ("finished", "main", &finished, Some(&blob), &blob, false, false, false),
            ("finished, restored", "@office", &finished, Some(&blob), &intact, false, true, true),
            ("its digest known since", "@office", &known, None, &blob, false, true, true),
            ("nothing recorded", "@office", &plain, None, &blob, true, false, true),
        ] {
            let head = head_over(pallet, &hash, Some(&withheld::encode(item)), Some(WITNESS));
            if let Some(bytes) = first {
                head.objects.damage(&hash, bytes);
            }
            let listed = settled(&head);
            assert!(listed.item.absent, "{}: {:?}", case, listed.item);
            head.objects.damage(&hash, then);

            let now = epoch_seconds(SystemTime::now());
            let stepped = head.withheld_deletion_step(&listed, now, &mut head.scan_budget());
            let after = head.withheld_listing().expect("a listing").remove(0).item;

            assert_eq!((after.recipe, after.deleted), (recipe, !stays), "{}: {:?}", case, after);
            assert_eq!(after.recipe_deleted, !recipe && item.recipe_deleted, "{}", case);
            assert_eq!(after.chunks, item.chunks, "{}", case);
            assert_eq!(journaled(&head, &hash), recipe, "{}", case);
            assert_eq!(head.objects.exists(&hash).expect("exists"), stays, "{}", case);
            match stepped {
                Ok(written) => assert!(!fails && written.is_some(), "{}", case),
                Err(error) => {
                    assert!(
                        fails && error.message.contains("nothing recorded"),
                        "{}",
                        error.message
                    );
                    assert!(after.lease_until.is_some_and(|until| until > now), "{:?}", after);
                }
            }
        }
    }

    /// The chunk ledger finishes a damaged withheld recipe: its object goes, its item says so with
    /// no digest, and its entry leaves.
    // Revert: make a damaged copy an error in `canonical_recipe` → it backs off → red.
    #[test]
    fn the_chunk_ledger_finishes_a_damaged_recipe() {
        let (hash, _) = a_recipe();

        for bytes in damaged() {
            let head = head_with(&hash, Some(ITEM), Some(WITNESS));
            head.objects.damage(&hash, &bytes);
            deleting(&head, &hash, false);

            head.advance_round().expect("a round");

            assert!(!head.objects.exists(&hash).expect("exists"));
            assert!(!journaled(&head, &hash));
            let item = head.withheld_listing().expect("a listing").remove(0).item;
            assert!(item.recipe_deleted && item.chunks.is_none(), "{:?}", item);
        }
    }

    /// The digest intake refuses a hash whose item is lost, at both its endpoints, where a hash
    /// never withheld needs no digest.
    /// Mutation: read the item alone in `intake_owed` → red.
    #[test]
    fn the_digest_intake_refuses_a_lost_item() {
        let (hash, _) = a_recipe();

        let lost = head_with(&hash, None, Some(WITNESS));
        assert_damaged(
            &lost.withheld_intake_target(&Principal::Static, &hash).expect_err("lost"),
            "though the witness",
        );
        assert_damaged(
            &lost.withheld_intake(&Principal::Static, &hash).expect_err("lost"),
            "though the witness",
        );

        let never = head_with(&hash, None, None);
        assert_eq!(
            never.withheld_intake_target(&Principal::Static, &hash).expect("not withheld").url,
            None
        );
        never.withheld_intake(&Principal::Static, &hash).expect("not withheld");
    }

    /// The chunk ledger deletes a journaled recipe only once its withheld item, settled or not, has
    /// the digest, or a redaction item stands for it with no withheld one. While a row of the two is
    /// lost, or no item names the recipe at all, it keeps the recipe and backs off.
    /// Mutations: fill only an item settled as a recipe → the unsettled one loses its digest → red;
    /// read the item alone → the recipe goes over a lost item → red; drop
    /// `require_redaction_of_recipe` → the recipe goes with nothing to record it → red; have
    /// `holds` pass over a recipe the ledger is deleting → the verifier's step deletes it → red.
    #[test]
    fn the_chunk_ledger_deletes_no_recipe_before_its_digest_is_recorded() {
        let (hash, bytes) = a_recipe();
        let digest = withholding::recipe_digest(&hash, &bytes).expect("a digest");
        let absent = r#"{"version":1,"statement":"s","withheld_at":1,"settled":true,"absent":true,"swept":true}"#;

        // The rows, whether a redaction item stands, and whether the recipe may go.
        for (case, item, witness, redacted, goes) in [
            ("unsettled", Some(ITEM), Some(WITNESS), true, true),
            ("settled while the store lacked it", Some(absent), Some(WITNESS), true, true),
            ("never withheld, redacted", None, None, true, true),
            ("the item lost", None, Some(WITNESS), true, false),
            ("the witness lost", Some(ITEM), None, true, false),
            ("no item at all", None, None, false, false),
        ] {
            let head = head_with(&hash, item, witness);
            head.objects.put_verified(&hash, &bytes).expect("the recipe");
            deleting(&head, &hash, redacted);

            // The staging verifier's step for an event delivered late leaves it to the ledger, the
            // redaction's late sweep done as it is by then.
            if redacted {
                let swept = r#"{"version":2,"scan_complete":true,"holders":[],"applied_at":1,"swept":true,"recipe":true,"deleted":true}"#;
                head.refs.edit_row(&format!("redaction#{}", hash), Some(swept));
                let left = crate::head::delete_if_redaction_applied(
                    &head.objects,
                    &head.refs,
                    "lift-1",
                    &hash,
                );
                assert_eq!(left, Ok(crate::head::AppliedCopies::CanonicalKept), "{}", case);
                assert!(head.objects.exists(&hash).expect("exists"), "{}", case);
            }

            head.advance_round().unwrap_or_else(|refused| panic!("{}: {}", case, refused.message));

            assert_eq!(head.objects.exists(&hash).expect("exists"), !goes, "{}", case);
            let ledger =
                head.refs.get_item(ItemKey::ChunkLedger).expect("ledger").expect("a ledger");
            assert_eq!(ledger.contains(&hash), !goes, "{}: {}", case, ledger);
            assert_eq!(ledger.contains(r#""refusals":1"#), !goes, "{}: {}", case, ledger);

            if goes && item.is_some() {
                let kept = withheld::read(&head.refs, &hash).expect("reads").expect("an item").item;
                assert_eq!(kept.chunks.as_deref(), Some(digest.as_str()), "{}", case);
                assert!(
                    kept.recipe_deleted && !kept.recipe,
                    "{}: nothing else changes: {:?}",
                    case,
                    kept
                );
            }
        }
    }
}
