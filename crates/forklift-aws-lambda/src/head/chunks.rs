//! Deleting the chunks of an applied redaction's recipe on the AWS head (FORK-411).
//!
//! A recipe's chunks may be shared with any other file, in any version of any pallet's history, so
//! a chunk is deleted only once a census of everything the warehouse still names finds no other
//! recipe naming it. The AWS head has no lock over its writers, so the census runs in fenced
//! rounds instead, and a round deletes only what its census found unnamed while the fence held.
//!
//! # The ledger
//!
//! One item (`chunk-ledger`) journals every applied recipe whose deletion is not done, written in
//! the same transaction as the redaction item that learns its content is a recipe. Each entry
//! runs through three states:
//!
//! 1. `owed`: its chunks have not been deleted yet. Until a round deletes them, every chunk of it
//!    is withheld from serving, also after a round whose deletes S3 refused.
//! 2. `late`: a round deleted its chunks. One more round, due once every presigned upload of the
//!    content has expired, deletes any chunk such an upload landed after the first.
//! 3. `recipe_deleting`: its chunks are done; the recipe object itself goes, with no fence and no
//!    census, once a withheld recipe's item records its chunk-list digest (or no copy is left to
//!    take one from). The redaction and withheld items then record `recipe_deleted`, and the entry
//!    leaves the ledger, in one transaction.
//!
//! A recipe whose delete S3 refused keeps its state, and its next round backs off from an hour,
//! doubling to a day. So does one whose object is lost or damaged, for which no census is taken:
//! what a damaged one lists may be another file's. While a damaged one is `owed`, nothing tells its
//! chunks from others, so every chunk object is withheld. A request that read the list before the
//! damage may still go by it ([`RECIPE_CHUNKS`]).
//!
//! # The fence
//!
//! One item (`chunk-fence`) holds the round: a version that only increases, the phase, when the
//! round started, and the round's recipes, read from the fence alone for the rest of the round.
//! No item reads as `down` at version 0.
//!
//! 1. **Announced.** A request that finds the fence down and a ledger entry due raises it. While
//!    a round runs, no promotion writes a chunk of one of its recipes, but for a recipe that gives
//!    no chunk list. A promotion that read the fence down ends within one invocation, so the census
//!    waits that out first: nothing it judges can still be landing.
//! 2. **Census.** Every ref update commits on the fence's exact bytes, so one that read it before
//!    the census began fails its commit, and none starts while the census or the delete runs.
//!    The census walks every pallet's whole history, tombstones and meta pallets included, and the
//!    head every unmerged haul proposes, and records which of the round's chunks some recipe that
//!    is not applied names. It resumes across invocations from a work object.
//! 3. **Deleting.** The finished census is frozen with a write that never replaces an existing
//!    object, and the deleter deletes, under a lease on the fence, every round chunk it found
//!    unnamed. It settles each recipe, then lowers the fence.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use forklift_core::enums::object_type::ObjectType;
use forklift_core::util::file_utils::{Decided, ReadFault};
use forklift_core::util::haul_utils::{self, HAUL_PALLET_NAME};
use forklift_core::util::object_utils;
use forklift_core::util::pallet_utils::PalletNamespace;
use forklift_core::util::withholding as withholding_utils;

use super::Head;
use super::redaction::{
    Budget, INVOCATION_CEILING, LATE_SWEEP_MARGIN, epoch_seconds, late_sweep_due,
};
use super::withholding::DigestFill;
use crate::error::{HeadError, HeadResult};
use crate::scratch::{Mirror, materialize_state, read_mirrored};
use crate::store::{ItemKey, ItemWrite, ObjectStore, RefStore};

/// The version of the fence item this build writes and reads.
const FENCE_VERSION: u64 = 1;

/// The version of the ledger item this build writes and reads.
const LEDGER_VERSION: u64 = 1;

/// The version of a round's census work objects this build writes and reads.
const CENSUS_VERSION: u64 = 1;

/// How long an announced round waits before its census starts, in seconds: past every promotion
/// that read the fence down before the round started.
pub(super) const ROUND_WAIT: u64 = INVOCATION_CEILING + LATE_SWEEP_MARGIN;

const _: () = assert!(ROUND_WAIT >= 900 + 60, "a round waits out an invocation and a margin");

/// How long after a refused delete its recipe is next due, in seconds, doubled per refusal.
const REFUSAL_BACKOFF: u64 = 3_600;

/// The longest a refused recipe waits for its next round, in seconds.
const REFUSAL_BACKOFF_CAP: u64 = 86_400;

/// How many of one request's fence or ledger writes may lose to another before it leaves the round
/// to a later request.
const ROUND_ATTEMPTS: usize = 8;

/// The `Retry-After` of a ref update refused while a round's census or delete runs, in seconds.
pub const ROUND_RETRY_AFTER_SECONDS: u32 = 30;

/// The phase of a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Down,
    Announced,
    Census,
    Deleting,
}

/// The fence item's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fence {
    /// [`FENCE_VERSION`].
    version: u64,

    /// The latest round's number; 0 before the first.
    round: u64,

    phase: Phase,

    /// When the round was announced, in seconds since the Unix epoch.
    started: u64,

    /// The round's recipes; empty while down.
    recipes: Vec<String>,

    /// Until when one request holds the round's delete, in seconds since the Unix epoch.
    lease_until: Option<u64>,
}

impl Fence {
    /// The fence no item stands for.
    fn none() -> Fence {
        Fence {
            version: FENCE_VERSION,
            round: 0,
            phase: Phase::Down,
            started: 0,
            recipes: Vec::new(),
            lease_until: None,
        }
    }

    /// The same round's fence, lowered.
    fn lowered(&self) -> Fence {
        Fence {
            phase: Phase::Down,
            started: 0,
            recipes: Vec::new(),
            lease_until: None,
            ..self.clone()
        }
    }
}

/// Where one recipe's deletion stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Owed,
    Late,
    RecipeDeleting,
}

/// One recipe's ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    state: State,

    /// When the redaction applied, in seconds since the Unix epoch.
    applied_at: u64,

    /// When its next round, or its recipe's deletion, is due, in seconds since the Unix epoch.
    next_round_after: u64,

    /// The last round that settled it; `None` before the first.
    settled_round: Option<u64>,

    /// How many of its rounds in a row ended with its chunks still owed: S3 refused a delete, no
    /// census could be taken, or it gave no chunk list.
    refusals: u32,
}

/// The ledger item's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    /// [`LEDGER_VERSION`].
    version: u64,

    recipes: BTreeMap<String, Journal>,
}

/// One object a census has still to read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Node {
    Parcel(String),
    Tree(String),
    Recipe(String),
}

impl Node {
    fn hash(&self) -> &str {
        match self {
            Node::Parcel(hash) | Node::Tree(hash) | Node::Recipe(hash) => hash,
        }
    }
}

/// A census part way, saved between invocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Census {
    version: u64,
    frontier: Vec<Node>,
    visited: BTreeSet<String>,
    named: BTreeSet<String>,
}

/// A finished census, frozen: the round chunks nothing else names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frozen {
    version: u64,
    unnamed: BTreeSet<String>,
}

/// How a content route treats a chunk an applied recipe names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withheld {
    /// Not served yet: whether something else names it is not decided (`503`).
    Unavailable,

    /// Served as absent: the round's frozen census found nothing else naming it (`404`).
    Absent,
}

/// How far one call of [`Head::run_census`] got.
enum CensusRun {
    Frozen,
    Stopped,

    /// It could not be taken, over these of the round's recipes.
    Failed {
        why: String,
        recipes: Vec<String>,
    },
}

/// What the store holds as a recipe's chunk list.
enum ChunkList {
    Listed(Arc<Vec<String>>),

    /// No list: the object is absent, or whole and no recipe, or `damaged`: its bytes do not match
    /// its hash, or this build cannot read them. `why` says which.
    Unlisted {
        why: String,
        damaged: bool,
    },
}

/// The chunk lists of recipes read so far, by recipe hash. A recipe is content-addressed, so an
/// entry is never stale.
static RECIPE_CHUNKS: OnceLock<Mutex<HashMap<String, Arc<Vec<String>>>>> = OnceLock::new();

/// The work object a round's census is saved in.
fn census_name(round: u64) -> String {
    format!("chunks/census-{}", round)
}

/// The work object a round's finished census is frozen in.
fn frozen_name(round: u64) -> String {
    format!("chunks/census-{}-final", round)
}

/// `stored`, the item `what`, as a `T` of `version`.
///
/// # Returns
/// * `Err(String)` - It is of a version this build does not read, or does not parse: never read as
///   no round, or nothing owed.
fn decode<T: for<'de> Deserialize<'de>>(
    what: &str,
    stored: &str,
    version: u64,
) -> Result<T, String> {
    let found = serde_json::from_str::<serde_json::Value>(stored)
        .ok()
        .and_then(|value| value.get("version").and_then(serde_json::Value::as_u64));

    if found != Some(version) {
        return Err(format!(
            "The {} item is of a version this build does not read ({}), so the deletion of redacted \
            chunks cannot go on. Update the deployment to a build that reads it.",
            what,
            found.map_or("none".to_string(), |found| found.to_string())
        ));
    }

    serde_json::from_str(stored)
        .map_err(|error| format!("The {} item cannot be read: {}", what, error))
}

fn encode<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value)
        .map_err(|error| format!("encoding a chunk deletion item failed: {}", error))
}

/// The fence item's bytes, `None` when there is none, and what they say.
fn read_fence<R: RefStore + ?Sized>(refs: &R) -> Result<(Option<String>, Fence), String> {
    match refs.get_item(ItemKey::ChunkFence)? {
        Some(stored) => {
            let fence = decode("chunk-fence", &stored, FENCE_VERSION)?;
            Ok((Some(stored), fence))
        }
        None => Ok((None, Fence::none())),
    }
}

/// The ledger item's bytes, `None` when there is none, and what they say.
fn read_ledger<R: RefStore + ?Sized>(refs: &R) -> Result<(Option<String>, Ledger), String> {
    match refs.get_item(ItemKey::ChunkLedger)? {
        Some(stored) => {
            let ledger = decode("chunk-ledger", &stored, LEDGER_VERSION)?;
            Ok((Some(stored), ledger))
        }
        None => Ok((None, Ledger { version: LEDGER_VERSION, recipes: BTreeMap::new() })),
    }
}

/// The ledger item's state holding one entry of each kind, and a fence item's in the middle of a
/// round, exactly as this build writes them: what the AWS format fixture freezes.
pub fn fixture_items(recipes: [&str; 3]) -> Result<(String, String), String> {
    let entry = |state, settled_round| Journal {
        state,
        applied_at: 1_780_000_001,
        next_round_after: 1_780_000_961,
        settled_round,
        refusals: 1,
    };
    let ledger = Ledger {
        version: LEDGER_VERSION,
        recipes: BTreeMap::from([
            (recipes[0].to_string(), entry(State::Owed, None)),
            (recipes[1].to_string(), entry(State::Late, Some(1))),
            (recipes[2].to_string(), entry(State::RecipeDeleting, Some(2))),
        ]),
    };
    let fence = Fence {
        version: FENCE_VERSION,
        round: 3,
        phase: Phase::Deleting,
        started: 1_780_000_100,
        recipes: vec![recipes[0].to_string()],
        lease_until: Some(1_780_000_200),
    };

    Ok((encode(&ledger)?, encode(&fence)?))
}

/// Whether the ledger and fence items, if any, read back.
pub fn items_read<R: RefStore + ?Sized>(refs: &R) -> Result<(), String> {
    read_ledger(refs)?;
    read_fence(refs)?;
    Ok(())
}

/// The chunk list of the recipe `hash`, from bytes checked against it.
///
/// # Returns
/// * `Err(String)` - The store could not be asked, which says nothing of the recipe.
fn recipe_chunks<O: ObjectStore + ?Sized>(objects: &O, hash: &str) -> Result<ChunkList, String> {
    let cache = RECIPE_CHUNKS.get_or_init(|| Mutex::new(HashMap::new()));

    if let Some(chunks) = cache.lock().map_err(|error| error.to_string())?.get(hash) {
        return Ok(ChunkList::Listed(Arc::clone(chunks)));
    }

    let chunks = match super::stored_recipe_chunks(hash, objects.get(hash)) {
        Ok(chunks) => Arc::new(chunks),
        Err((why, ReadFault::Untold)) => return Err(why),
        Err((why, fault)) => {
            let damaged =
                !matches!(fault, ReadFault::Decided(Decided::Absent | Decided::OtherKind));
            return Ok(ChunkList::Unlisted { why, damaged });
        }
    };
    cache.lock().map_err(|error| error.to_string())?.insert(hash.to_string(), Arc::clone(&chunks));

    Ok(ChunkList::Listed(chunks))
}

/// Recipes' chunk lists by recipe, and the recipes the store gives no list for, each with why.
type ChunkLists = (HashMap<String, Arc<Vec<String>>>, BTreeMap<String, String>);

/// The chunk lists of `recipes`.
fn round_chunks<O: ObjectStore + ?Sized>(
    objects: &O,
    recipes: &[String],
) -> Result<ChunkLists, String> {
    let mut lists = HashMap::new();
    let mut unlisted = BTreeMap::new();

    for recipe in recipes {
        match recipe_chunks(objects, recipe)? {
            ChunkList::Listed(chunks) => {
                lists.insert(recipe.clone(), chunks);
            }
            ChunkList::Unlisted { why, .. } => {
                unlisted.insert(recipe.clone(), why);
            }
        }
    }

    Ok((lists, unlisted))
}

/// The ledger entry and its write that journal the recipe `hash`, applied at `applied_at`, as owed
/// and due at once: what the write recording that its redaction applied, or that its content is a
/// recipe, carries in the same transaction. A recipe already journaled keeps its state. One whose
/// object is being deleted has that made due a second later, so that its entry differs from what
/// the deleting request read: that request then takes no entry off that an item settled meanwhile,
/// from a read before the deletion, relies on ([`Head::record_recipe_deleted`]).
///
/// # Returns
/// * `Ok((expected, state))` - The ledger's bytes as read, and as they are to be written.
pub(super) fn journal<R: RefStore + ?Sized>(
    refs: &R,
    hash: &str,
    applied_at: u64,
) -> Result<(Option<String>, String), String> {
    let (stored, mut ledger) = read_ledger(refs)?;

    ledger
        .recipes
        .entry(hash.to_string())
        .and_modify(|journal| {
            if journal.state == State::RecipeDeleting {
                journal.next_round_after = journal.next_round_after.saturating_add(1);
            }
        })
        .or_insert(Journal {
            state: State::Owed,
            applied_at,
            next_round_after: applied_at,
            settled_round: None,
            refusals: 0,
        });

    Ok((stored, encode(&ledger)?))
}

/// Whether the ledger holds the applied recipe `hash`, its chunks done or not. Then no other caller
/// deletes it: the ledger does, once a withheld recipe's digest is recorded. Off the ledger, a
/// promotion that writes it again has it deleted, as a blob's is, or left to a late sweep still owed.
///
/// A copy written after the ledger's own deletion of the object would be left with nothing to
/// delete it: until its late sweep, or after that the next upload of `hash`, if it is redacted, for
/// good if it is only withheld and its item is settled as a recipe.
/// While the content stays refused, no promotion writes one: each checks within its own
/// invocation, and every one that checked before the content was refused has ended by
/// [`late_sweep_due`], which comes before a recipe is `recipe_deleting`. A withheld item lost with
/// its witness and added again is a gap in that refusal.
pub(super) fn holds<R: RefStore + ?Sized>(refs: &R, hash: &str) -> Result<bool, String> {
    Ok(read_ledger(refs)?.1.recipes.contains_key(hash))
}

/// Whether a promotion of `hash` must be refused now: a round is running, and `hash` is a chunk of
/// one of its recipes. What the staging verifier and a lift commit read before they promote.
///
/// # Returns
/// * `Err(String)` - The fence, or a round recipe, could not be read.
pub fn refuses_promotion<O: ObjectStore + ?Sized, R: RefStore + ?Sized>(
    objects: &O,
    refs: &R,
    hashes: &[String],
) -> Result<Option<String>, String> {
    let (_, fence) = read_fence(refs)?;

    if fence.phase == Phase::Down {
        return Ok(None);
    }

    let (lists, _) = round_chunks(objects, &fence.recipes)?;
    let chunks: HashSet<&String> = lists.values().flat_map(|chunks| chunks.iter()).collect();

    Ok(hashes.iter().find(|hash| chunks.contains(hash)).cloned())
}

/// Which of `hashes` are chunks an applied recipe names that must not be served as usual:
///
/// - every chunk of a recipe no round has deleted the chunks of yet, and of a recipe in the
///   running round, is unavailable;
/// - once the round's census is frozen, a chunk of one of its recipes is absent when the census
///   found nothing else naming it, and served when it found something;
/// - while a recipe no round has deleted the chunks of yet is damaged, every chunk object is
///   unavailable: any of them may be one of its chunks.
///
/// A recipe whose chunks a round has deleted is served as usual between rounds: a later head may
/// name its chunks legitimately. Unavailable wins over absent.
pub fn withheld<O: ObjectStore + ?Sized, R: RefStore + ?Sized>(
    objects: &O,
    refs: &R,
    hashes: &[String],
) -> Result<HashMap<String, Withheld>, String> {
    let (_, ledger) = read_ledger(refs)?;
    let mut answer = HashMap::new();

    if !ledger.recipes.values().any(|journal| journal.state != State::RecipeDeleting) {
        return Ok(answer);
    }

    // The round that froze a census deletes it as it lowers the fence: a census found missing
    // under a fence read deleting is read again under the fence as it now stands.
    let (_, mut fence) = read_fence(refs)?;
    let mut unnamed = None;
    for attempt in 0..ROUND_ATTEMPTS {
        if fence.phase != Phase::Deleting {
            break;
        }

        match read_frozen(objects, fence.round) {
            Ok(frozen) => {
                unnamed = Some(frozen);
                break;
            }
            Err(error) => {
                let (_, now) = read_fence(refs)?;
                if now == fence || attempt + 1 == ROUND_ATTEMPTS {
                    return Err(error);
                }
                fence = now;
            }
        }
    }
    let round: &[String] = if fence.phase == Phase::Down { &[] } else { &fence.recipes };

    // Owed until a round has deleted its chunks: one whose deletes S3 refused stays owed, and its
    // chunks withheld, though that round has settled it.
    let unsettled = ledger
        .recipes
        .iter()
        .filter(|(_, journal)| journal.state == State::Owed)
        .map(|(recipe, _)| recipe);
    let withheld: BTreeSet<&String> = unsettled.chain(round.iter()).collect();
    let wanted: HashSet<&str> = hashes.iter().map(String::as_str).collect();
    let mut owes_unlisted = false;

    for recipe in withheld {
        let chunks = match recipe_chunks(objects, recipe)? {
            ChunkList::Listed(chunks) => chunks,
            ChunkList::Unlisted { why, damaged } => {
                if damaged && ledger.recipes.get(recipe).is_some_and(|it| it.state == State::Owed) {
                    eprintln!(
                        "forklift-aws-lambda: no chunk is served while redacted or withheld recipe {} \
                        cannot be read: {}",
                        recipe, why
                    );
                    owes_unlisted = true;
                }
                continue;
            }
        };
        let frozen = unnamed.as_ref().filter(|_| round.contains(recipe));

        for chunk in chunks.iter().filter(|chunk| wanted.contains(chunk.as_str())) {
            let verdict = match frozen {
                Some(unnamed) if unnamed.contains(chunk) => Withheld::Absent,
                Some(_) => continue,
                None => Withheld::Unavailable,
            };

            let entry = answer.entry(chunk.clone()).or_insert(verdict);
            if verdict == Withheld::Unavailable {
                *entry = Withheld::Unavailable;
            }
        }
    }

    if owes_unlisted {
        let chunks =
            objects.kinds(hashes)?.into_iter().filter(|(_, kind)| *kind == Some(ObjectType::Chunk));
        answer.extend(chunks.map(|(chunk, _)| (chunk, Withheld::Unavailable)));
    }

    Ok(answer)
}

/// The frozen census of `round`.
///
/// # Returns
/// * `Err(String)` - It is missing, of another version, or does not parse: a fence that says
///   deleting is only ever written after it.
fn read_frozen<O: ObjectStore + ?Sized>(
    objects: &O,
    round: u64,
) -> Result<BTreeSet<String>, String> {
    let bytes = objects
        .work_get(&frozen_name(round))?
        .ok_or_else(|| format!("The frozen census of chunk round {} is missing.", round))?;
    let stored = String::from_utf8(bytes)
        .map_err(|_| format!("The frozen census of chunk round {} is not text.", round))?;

    Ok(decode::<Frozen>("frozen census", &stored, CENSUS_VERSION)?.unnamed)
}

/// How long a recipe refused `refusals` times in a row waits for its next round, in seconds.
fn backoff(refusals: u32) -> u64 {
    REFUSAL_BACKOFF.saturating_mul(1 << refusals.saturating_sub(1).min(16)).min(REFUSAL_BACKOFF_CAP)
}

/// The `503` a ref update answers while a round's census or delete runs.
fn round_running() -> HeadError {
    HeadError::retry_after(
        "The chunks of a redacted or withheld file are being deleted in this warehouse, and no pallet \
        head moves until that is done. Try again shortly.",
        ROUND_RETRY_AFTER_SECONDS,
    )
}

/// The `503` a promotion of `hash` answers while a round runs over its recipe.
pub(super) fn promotion_refused(hash: &str) -> HeadError {
    HeadError::retry_after(
        format!(
            "Object {} is a chunk of a redacted or withheld file whose chunks are being deleted in this \
            warehouse, so it is not stored until that is done. Try again shortly.",
            hash
        ),
        ROUND_RETRY_AFTER_SECONDS,
    )
}

impl<O: ObjectStore, R: RefStore> Head<O, R> {
    /// Refuse a read of `hash` while it is a chunk an applied recipe names that is withheld
    /// ([`withheld`]): `503` while undecided, after advancing the round, and `404` once absent.
    pub(super) fn refuse_withheld_chunk(&self, hash: &str) -> HeadResult<()> {
        let withheld = withheld(&self.objects, &self.refs, &[hash.to_string()])
            .map_err(HeadError::internal)?;

        match withheld.get(hash) {
            None => Ok(()),
            Some(Withheld::Absent) => {
                Err(HeadError::not_found(format!("No object {} exists.", hash)))
            }
            Some(Withheld::Unavailable) => {
                self.advance_round_logged();

                Err(HeadError::retry_after(
                    format!(
                        "Object {} is or may be a chunk of a redacted or withheld file, and whether this \
                        warehouse may serve it is not decided yet, so it is not served. Try again later.",
                        hash
                    ),
                    ROUND_RETRY_AFTER_SECONDS,
                ))
            }
        }
    }

    /// The same head, with an announced round's census waiting `seconds` instead of
    /// [`ROUND_WAIT`], so a test can run a whole round in one request.
    pub fn with_chunk_round_wait(self, seconds: u64) -> Head<O, R> {
        Head { chunk_round_wait: seconds, ..self }
    }

    /// The fence bytes a ref update's commit is conditioned on, read before its closure audit;
    /// `None` when there is no fence item. While a round's census or delete runs, the update spends
    /// its invocation advancing the round, and answers `503` unless that lowered the fence.
    pub(super) fn chunk_fence_for_update(&self) -> HeadResult<Option<String>> {
        let (stored, fence) = read_fence(&self.refs).map_err(HeadError::internal)?;

        if !matches!(fence.phase, Phase::Census | Phase::Deleting) {
            return Ok(stored);
        }

        self.advance_round_logged();

        let (stored, fence) = read_fence(&self.refs).map_err(HeadError::internal)?;
        match fence.phase {
            Phase::Census | Phase::Deleting => Err(round_running()),
            Phase::Down | Phase::Announced => Ok(stored),
        }
    }

    /// The `503` a ref update answers when the fence moved after its audit.
    pub(super) fn chunk_fence_moved(&self) -> HeadError {
        round_running()
    }

    /// [`advance_round`](Self::advance_round), as best effort: a failure is logged, never answered.
    pub(super) fn advance_round_logged(&self) {
        if let Err(error) = self.advance_round() {
            eprintln!(
                "forklift-aws-lambda: advancing the redacted-chunk round failed: {}",
                error.message
            );
        }
    }

    /// Take the chunk deletion as far as this request's budget goes: finish every recipe object
    /// that is due, start a round when a recipe is due one, and run the running round's phase.
    pub(super) fn advance_round(&self) -> HeadResult<()> {
        let mut budget = self.scan_budget();

        for _ in 0..ROUND_ATTEMPTS {
            if !budget.timely() {
                return Ok(());
            }

            let (stored, fence) = read_fence(&self.refs).map_err(HeadError::internal)?;
            let now = epoch_seconds(SystemTime::now());

            match fence.phase {
                Phase::Down => {
                    let (ledger_stored, ledger) =
                        read_ledger(&self.refs).map_err(HeadError::internal)?;

                    if self.finish_recipes(ledger_stored.as_deref(), &ledger, now, &mut budget)? {
                        continue;
                    }

                    let due: Vec<String> = ledger
                        .recipes
                        .iter()
                        .filter(|(_, journal)| {
                            journal.state != State::RecipeDeleting
                                && journal.next_round_after <= now
                        })
                        .map(|(recipe, _)| recipe.clone())
                        .collect();

                    if due.is_empty() {
                        return Ok(());
                    }

                    let next = Fence {
                        round: fence.round + 1,
                        phase: Phase::Announced,
                        started: now,
                        recipes: due,
                        ..Fence::none()
                    };
                    self.write_fence(&next, stored.as_deref(), &mut budget)?;
                }
                Phase::Announced => {
                    if now < fence.started.saturating_add(self.chunk_round_wait) {
                        return Ok(());
                    }

                    let next = Fence { phase: Phase::Census, ..fence };
                    self.write_fence(&next, stored.as_deref(), &mut budget)?;
                }
                Phase::Census => match self.run_census(&fence, &mut budget)? {
                    CensusRun::Frozen => {
                        let next = Fence { phase: Phase::Deleting, ..fence };
                        self.write_fence(&next, stored.as_deref(), &mut budget)?;
                    }
                    CensusRun::Stopped => return Ok(()),
                    CensusRun::Failed { why, recipes } => {
                        eprintln!(
                            "forklift-aws-lambda: chunk round {} stopped: its census could not be taken: {}",
                            fence.round, why
                        );

                        if self.back_off(&recipes, now, &mut budget)? {
                            self.write_fence(&fence.lowered(), stored.as_deref(), &mut budget)?;
                        }
                    }
                },
                Phase::Deleting => {
                    if fence.lease_until.is_some_and(|until| until > now) {
                        return Ok(());
                    }

                    let until = budget.lease_until(now);
                    let leased = Fence { lease_until: Some(until), ..fence };

                    if !self.write_fence(&leased, stored.as_deref(), &mut budget)? {
                        continue;
                    }
                    let leased_stored = encode(&leased).map_err(HeadError::internal)?;

                    // Out of time part way, the lease runs out and the next request after it
                    // deletes again: every delete is idempotent, and a settled recipe is not
                    // settled twice.
                    if !self.delete_round(&leased, now, &mut budget)? {
                        return Ok(());
                    }

                    if self.write_fence(&leased.lowered(), Some(&leased_stored), &mut budget)? {
                        for name in [census_name(leased.round), frozen_name(leased.round)] {
                            if let Err(error) = self.objects.work_delete(&name) {
                                eprintln!(
                                    "forklift-aws-lambda: a chunk census work object was not deleted: {}",
                                    error
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Delete the object of the first recipe the ledger has due in `recipe_deleting`, record it
    /// deleted on its items, redaction and withheld, and take it off the ledger. A withheld recipe whose item
    /// records no digest has it recorded from the canonical copy first
    /// ([`Head::fill_withheld_digest`]). A refused delete, or a fill that cannot read or finds the
    /// item lost, deletes nothing more and backs off. A loss found only after the deletion, or a
    /// redaction item that does not read, is an error and leaves the entry due.
    ///
    /// # Returns
    /// * `Ok(bool)` - Whether it wrote anything: read the ledger again.
    fn finish_recipes(
        &self,
        stored: Option<&str>,
        ledger: &Ledger,
        now: u64,
        budget: &mut Budget,
    ) -> HeadResult<bool> {
        let Some((recipe, journal)) = ledger.recipes.iter().find(|(_, journal)| {
            journal.state == State::RecipeDeleting && journal.next_round_after <= now
        }) else {
            return Ok(false);
        };

        let mut next = ledger.clone();

        // A withheld recipe's digest is recorded before its last copy goes, so a later chunk-list
        // redaction can still judge the file it names; a fill that lost its write reads again.
        let deleted = match self.fill_withheld_digest(recipe, budget) {
            Ok(DigestFill::MayGo { withheld, digest }) => self
                .objects
                .delete_staged(recipe)
                .and_then(|()| self.objects.delete_canonical(recipe))
                .map(|()| (withheld, digest)),
            Ok(DigestFill::Lost) => return Ok(true),
            Err(error) => Err(error.message),
        };
        match deleted {
            Ok((withheld, digest)) => {
                self.record_recipe_deleted(recipe, journal, withheld, digest.as_deref(), budget)?
            }
            Err(error) => {
                eprintln!(
                    "forklift-aws-lambda: redacted or withheld recipe {} was not deleted: {}",
                    recipe, error
                );

                let refusals = journal.refusals.saturating_add(1);
                next.recipes.insert(
                    recipe.clone(),
                    Journal {
                        refusals,
                        next_round_after: now + backoff(refusals),
                        ..journal.clone()
                    },
                );
                self.write_ledger(&next, stored, budget)?;
            }
        }

        Ok(true)
    }

    /// Record that the object of `recipe` has been deleted, on its redaction item and its withheld
    /// one, whichever there are, and take it off the ledger, in one transaction: no item says so
    /// while the ledger still owes the deletion, nor is one left `deletion_owed` with nothing to do
    /// it. Nothing is recorded once the entry is no longer `journal`, the one the deletion was run
    /// for: another request finished it, or backed it off, or settled an item that relies on it
    /// ([`journal`](self::journal)).
    ///
    /// `withheld` is whether this request found the withheld item before the deletion, and `digest`
    /// the recipe's, taken before it for an item added since. It is written only with this record.
    /// When such an item is added after the last read here, or the entry has changed, or every write
    /// is lost, the digest carried here is lost with it: an item that got none another way has none
    /// until an uploader sends the recipe.
    ///
    /// # Returns
    /// * `Ok(())`         - It is recorded, or left to a later request: read the ledger again.
    /// * `Err(HeadError)` - Neither item exists, the withheld one was lost or is damaged, or one
    ///   could not be read or written.
    fn record_recipe_deleted(
        &self,
        recipe: &str,
        journal: &Journal,
        withheld: bool,
        digest: Option<&str>,
        budget: &mut Budget,
    ) -> HeadResult<()> {
        let mut withheld = withheld;

        for _ in 0..ROUND_ATTEMPTS {
            let (stored, mut ledger) = read_ledger(&self.refs).map_err(HeadError::internal)?;
            if ledger.recipes.get(recipe) != Some(journal) {
                return Ok(());
            }
            ledger.recipes.remove(recipe);
            let state = encode(&ledger).map_err(HeadError::internal)?;

            let redaction_item = self.redaction_recipe_deleted(recipe)?;
            let withheld_item = self.withheld_recipe_deleted(recipe, withheld, digest)?;
            withheld |= withheld_item.is_some();

            let mut writes = vec![ItemWrite {
                key: ItemKey::ChunkLedger,
                state: &state,
                expected: stored.as_deref(),
            }];
            for (key, item) in [
                (ItemKey::Redaction(recipe), &redaction_item),
                (ItemKey::Withheld(recipe), &withheld_item),
            ] {
                if let Some((expected, state)) = item {
                    writes.push(ItemWrite { key, state, expected: Some(expected) });
                }
            }
            if writes.len() == 1 {
                return Err(super::redaction::unnamed_recipe(recipe));
            }

            if self.write_items(&writes, budget)? {
                return Ok(());
            }
        }

        Ok(())
    }

    /// Back off each of `recipes` as a refused delete does, after a round that could not finish.
    ///
    /// # Returns
    /// * `Ok(bool)` - Whether the ledger was written.
    fn back_off(&self, recipes: &[String], now: u64, budget: &mut Budget) -> HeadResult<bool> {
        let (stored, mut ledger) = read_ledger(&self.refs).map_err(HeadError::internal)?;

        for recipe in recipes {
            if let Some(journal) = ledger.recipes.get_mut(recipe) {
                journal.refusals = journal.refusals.saturating_add(1);
                journal.next_round_after = now + backoff(journal.refusals);
            }
        }

        self.write_ledger(&ledger, stored.as_deref(), budget)
    }

    /// Take the census of the round `fence` holds as far as `budget` goes, saving it on the way
    /// out, and freeze it once finished. None is taken of a round with a recipe that gives no chunk
    /// list, and only that recipe is backed off: a round without it, under another number, then
    /// shares no saved census with a request that still has the list.
    fn run_census(&self, fence: &Fence, budget: &mut Budget) -> HeadResult<CensusRun> {
        if self.objects.work_get(&frozen_name(fence.round)).map_err(HeadError::internal)?.is_some()
        {
            return Ok(CensusRun::Frozen);
        }

        let (lists, unlisted) =
            round_chunks(&self.objects, &fence.recipes).map_err(HeadError::internal)?;
        if !unlisted.is_empty() {
            let (recipes, why): (Vec<_>, Vec<_>) = unlisted.into_iter().unzip();
            return Ok(CensusRun::Failed { why: why.join(" "), recipes });
        }
        let failed = |why| Ok(CensusRun::Failed { why, recipes: fence.recipes.clone() });
        let wanted: BTreeSet<String> =
            lists.values().flat_map(|chunks| chunks.iter().cloned()).collect();
        // A recipe redacted or withheld is no root's to keep: neither is ever taken back.
        let applied = withholding_utils::removed_from(
            &self.applied_set().map_err(HeadError::internal)?,
            &super::withholding::applying(&self.withheld_listing()?),
        );

        let mut census = match self.saved_census(fence.round)? {
            Some(census) => census,
            None => match self.census_roots() {
                Ok(frontier) => Census {
                    version: CENSUS_VERSION,
                    frontier,
                    visited: BTreeSet::new(),
                    named: BTreeSet::new(),
                },
                Err(why) => return failed(why),
            },
        };

        let scratch = self.scratch().map_err(HeadError::internal)?;
        let walked = scratch.scoped(|| -> Result<bool, String> {
            while census.named.len() < wanted.len() {
                let Some(node) = census.frontier.pop() else {
                    break;
                };

                if census.visited.contains(node.hash()) {
                    continue;
                }

                if !budget.spend() {
                    census.frontier.push(node);
                    return Ok(false);
                }

                census.visited.insert(node.hash().to_string());

                // One the store lacks is absent, as core's live set treats it: what it alone names
                // is named by nothing that can be read.
                match node {
                    Node::Parcel(hash) => {
                        let Some(parcel) =
                            read_mirrored(&self.objects, &hash, object_utils::load_parcel)?
                        else {
                            continue;
                        };
                        let parcel = parcel?;
                        census.frontier.push(Node::Tree(parcel.tree_hash));
                        census.frontier.extend(parcel.parents.into_iter().map(Node::Parcel));
                    }
                    Node::Tree(hash) => {
                        let Some(tree) =
                            read_mirrored(&self.objects, &hash, object_utils::load_tree_shared)?
                        else {
                            continue;
                        };
                        let tree = tree?;
                        census.frontier.extend(
                            tree.get_subtrees()
                                .map(|(_, subtree)| Node::Tree(subtree.hash.clone())),
                        );
                        census.frontier.extend(
                            tree.get_files()
                                .filter(|(_, file)| {
                                    file.item_type.is_chunked() && !applied.contains(&file.hash)
                                })
                                .map(|(_, file)| Node::Recipe(file.hash.clone())),
                        );
                    }
                    Node::Recipe(hash) => {
                        let Some(chunks) =
                            read_mirrored(&self.objects, &hash, object_utils::recipe_chunk_hashes)?
                        else {
                            continue;
                        };
                        census
                            .named
                            .extend(chunks?.into_iter().filter(|chunk| wanted.contains(chunk)));
                    }
                }
            }

            Ok(true)
        });

        let done = match walked {
            Ok(done) => done,
            Err(why) => return failed(why),
        };

        if !done {
            let bytes = encode(&census).map_err(HeadError::internal)?;
            self.objects
                .work_put(&census_name(fence.round), bytes.as_bytes())
                .map_err(HeadError::internal)?;

            return Ok(CensusRun::Stopped);
        }

        let unnamed = wanted.difference(&census.named).cloned().collect();
        let frozen =
            encode(&Frozen { version: CENSUS_VERSION, unnamed }).map_err(HeadError::internal)?;
        // One already there was frozen by another request from the same census: the deleter reads
        // only that one.
        self.objects
            .work_create(&frozen_name(fence.round), frozen.as_bytes())
            .map_err(HeadError::internal)?;

        Ok(CensusRun::Frozen)
    }

    /// The census of `round` an earlier request saved part way. It holds no verdict, so one this
    /// build cannot read is taken again, never read as some other progress.
    fn saved_census(&self, round: u64) -> HeadResult<Option<Census>> {
        let Some(bytes) =
            self.objects.work_get(&census_name(round)).map_err(HeadError::internal)?
        else {
            return Ok(None);
        };

        let read = String::from_utf8(bytes)
            .map_err(|_| "it is not text".to_string())
            .and_then(|stored| decode::<Census>("chunk census", &stored, CENSUS_VERSION));

        Ok(read
            .map_err(|why| {
                eprintln!(
                    "forklift-aws-lambda: the saved census of chunk round {} is taken again: {}",
                    round, why
                )
            })
            .ok())
    }

    /// Where a census starts: every pallet's head, live or a tombstone, meta pallets' included,
    /// and the head every haul not yet merged proposes, which no ref may hold.
    fn census_roots(&self) -> Result<Vec<Node>, String> {
        let listing = self.refs.list_refs()?;
        let mut roots: Vec<Node> = listing
            .live
            .iter()
            .chain(listing.tombstones.iter())
            .map(|(_, head)| Node::Parcel(head.clone()))
            .collect();

        if let Some(head) = self.refs.get_head(PalletNamespace::Meta, HAUL_PALLET_NAME)?.live() {
            let scratch = self.scratch()?;
            let proposed = scratch.scoped(|| {
                materialize_state(&self.objects, head, &mut Mirror::default())
                    .map_err(|error| error.message)?;
                haul_utils::unmerged_haul_heads_at(head)
            })?;

            roots.extend(proposed.into_iter().map(Node::Parcel));
        }

        Ok(roots)
    }

    /// Delete every chunk the frozen census of the round `fence` holds found unnamed, its canonical
    /// object and every staged copy, then settle each of the round's recipes on the ledger.
    ///
    /// # Returns
    /// * `Ok(bool)` - Whether the round is settled; `false` when time ran out first.
    fn delete_round(&self, fence: &Fence, now: u64, budget: &mut Budget) -> HeadResult<bool> {
        let unnamed = read_frozen(&self.objects, fence.round).map_err(HeadError::internal)?;
        let (lists, mut refused) =
            round_chunks(&self.objects, &fence.recipes).map_err(HeadError::internal)?;

        for (recipe, why) in &refused {
            eprintln!(
                "forklift-aws-lambda: the chunks of redacted recipe {} in chunk round {} cannot be found: {}",
                recipe, fence.round, why
            );
        }

        for chunk in &unnamed {
            if !budget.timely() {
                return Ok(false);
            }

            if let Err(error) = self
                .objects
                .delete_staged(chunk)
                .and_then(|()| self.objects.delete_canonical(chunk))
            {
                eprintln!(
                    "forklift-aws-lambda: redacted chunk {} was not deleted: {}",
                    chunk, error
                );

                for (recipe, chunks) in &lists {
                    if chunks.contains(chunk) {
                        refused.entry(recipe.clone()).or_insert(error.clone());
                    }
                }
            }
        }

        for _ in 0..ROUND_ATTEMPTS {
            let (stored, mut ledger) = read_ledger(&self.refs).map_err(HeadError::internal)?;

            for recipe in &fence.recipes {
                let Some(journal) = ledger.recipes.get_mut(recipe) else {
                    continue;
                };

                if journal.settled_round.is_some_and(|settled| settled >= fence.round) {
                    continue;
                }

                journal.settled_round = Some(fence.round);

                if refused.contains_key(recipe) {
                    journal.refusals = journal.refusals.saturating_add(1);
                    journal.next_round_after = now + backoff(journal.refusals);
                    continue;
                }

                journal.refusals = 0;
                match journal.state {
                    State::Owed => {
                        journal.state = State::Late;
                        journal.next_round_after = late_sweep_due(journal.applied_at);
                    }
                    State::Late | State::RecipeDeleting => {
                        journal.state = State::RecipeDeleting;
                        journal.next_round_after = now;
                    }
                }
            }

            if self.write_ledger(&ledger, stored.as_deref(), budget)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Write `fence` as the fence item, on condition that it still holds `expected`.
    fn write_fence(
        &self,
        fence: &Fence,
        expected: Option<&str>,
        budget: &mut Budget,
    ) -> HeadResult<bool> {
        let state = encode(fence).map_err(HeadError::internal)?;

        self.write_items(&[ItemWrite { key: ItemKey::ChunkFence, state: &state, expected }], budget)
    }

    /// Write `ledger` as the ledger item, on condition that it still holds `expected`.
    fn write_ledger(
        &self,
        ledger: &Ledger,
        expected: Option<&str>,
        budget: &mut Budget,
    ) -> HeadResult<bool> {
        let state = encode(ledger).map_err(HeadError::internal)?;

        self.write_items(
            &[ItemWrite { key: ItemKey::ChunkLedger, state: &state, expected }],
            budget,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Status;
    use crate::memory::{MemoryObjectStore, MemoryRefStore};
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::model::blob::Blob;
    use forklift_core::model::chunk::Chunk;
    use forklift_core::model::recipe::{Recipe, RecipeChunk};

    /// A head over a served warehouse that names nothing, whose rounds wait for nothing.
    fn an_empty_head() -> Head<MemoryObjectStore, MemoryRefStore> {
        let format = crate::format::AWS_FORMAT.to_string();
        let refs = MemoryRefStore::from_items(&[("format".into(), "state".into(), format)])
            .expect("a served store");

        Head::new(MemoryObjectStore::new(), refs).with_chunk_round_wait(0)
    }

    /// Store a chunk of `text`, and give its hash.
    fn a_chunk(head: &Head<MemoryObjectStore, MemoryRefStore>, text: &str) -> String {
        let chunk = LooseObjectBuilder::build_chunk(&Chunk { content: text.as_bytes().to_vec() });
        head.objects.put_verified(&chunk.hash, &chunk.content).expect("a chunk");
        chunk.hash
    }

    /// The recipe of a file of the one chunk `hash`: its own hash, and its bytes.
    fn a_recipe_of(hash: &str) -> (String, Vec<u8>) {
        let recipe = LooseObjectBuilder::build_recipe(&Recipe {
            content_hash: hash.to_string(),
            total_size: 1,
            chunks: vec![RecipeChunk { hash: hash.to_string(), size: 1 }],
        });
        (recipe.hash, recipe.content)
    }

    /// An entry due now, whose late round is not.
    fn due(state: State) -> Journal {
        let applied_at = epoch_seconds(SystemTime::now());
        Journal { state, applied_at, next_round_after: 1, settled_round: None, refusals: 0 }
    }

    /// Plant `entries` as the whole ledger.
    fn plant_ledger(
        head: &Head<MemoryObjectStore, MemoryRefStore>,
        entries: impl IntoIterator<Item = (String, Journal)>,
    ) {
        let recipes = entries.into_iter().collect();
        let ledger = encode(&Ledger { version: LEDGER_VERSION, recipes }).expect("a ledger");
        head.refs.edit_row("chunk-ledger", Some(&ledger));
    }

    /// A recipe damaged in place decides nothing: no round deletes what its bytes list, and while
    /// its own chunks are owed every chunk object is withheld, and nothing else is. Like a lost one,
    /// it is backed off alone, and the next round takes the other recipes. Mended, its chunks are
    /// deleted, and a whole object that is no recipe withholds nothing.
    // Revert: parse the bytes without checking them → the blob is deleted → red. Revert: pass a
    // damaged recipe over as an absent one → its chunk is served → red. Revert: withhold whatever
    // the kind → the blob is refused → red. Revert: back off the whole round → the other recipe's
    // chunk stays → red. Revert: take the census without the unlisted recipe → the others go in its
    // round → red. Revert: count a whole object of another kind as damaged → the unrelated chunk is
    // refused at the end → red.
    #[test]
    fn a_recipe_without_its_chunk_list_deletes_nothing_and_holds_up_no_other() {
        for (case, state, damaged, withheld) in [
            ("another list", State::Owed, true, true),
            ("no recipe", State::Owed, true, true),
            ("another list, late", State::Late, true, false),
            ("lost", State::Owed, false, false),
        ] {
            let head = an_empty_head();
            let blob = LooseObjectBuilder::build_blob(&Blob { content: case.into() });
            head.objects.put_verified(&blob.hash, &blob.content).expect("a blob");
            let own = a_chunk(&head, &format!("{}: its own", case));
            let others = a_chunk(&head, &format!("{}: the other's", case));
            let kept = a_chunk(&head, &format!("{}: unrelated", case));
            let (recipe, bytes) = a_recipe_of(&own);
            let (other, other_bytes) = a_recipe_of(&others);
            head.objects.put_verified(&other, &other_bytes).expect("a recipe");
            if damaged {
                let listing = a_recipe_of(&blob.hash).1;
                head.objects.damage(&recipe, if case == "no recipe" { b"none" } else { &listing });
            }
            plant_ledger(&head, [(recipe.clone(), due(state)), (other.clone(), due(State::Owed))]);

            head.advance_round().unwrap_or_else(|failed| panic!("{}: {}", case, failed.message));

            let stored = |hash: &str| head.objects.exists(hash).expect("exists");
            assert!(stored(&blob.hash), "{}: a blob the damage lists is kept", case);
            assert!(stored(&own) && !stored(&others), "{}: only the other's chunk goes", case);
            let fence = read_fence(&head.refs).expect("a fence").1;
            assert_eq!(
                (fence.phase, fence.round),
                (Phase::Down, 2),
                "{}: a round of its own",
                case
            );
            let ledger = read_ledger(&head.refs).expect("a ledger").1.recipes;
            assert_eq!((ledger[&recipe].state, ledger[&recipe].refusals), (state, 1), "{}", case);
            assert_eq!(ledger[&other].state, State::Late, "{}", case);

            for chunk in [&own, &kept] {
                match head.object_get(chunk) {
                    Ok(_) => assert!(!withheld, "{}: a chunk is served", case),
                    Err(refused) => {
                        assert!(withheld, "{}: {}", case, refused.message);
                        assert_eq!(refused.status, Status::ServiceUnavailable, "{}", case);
                    }
                }
            }
            assert!(head.object_get(&blob.hash).is_ok(), "{}: a blob is served", case);
            let asked = [own.clone(), blob.hash.clone()];
            let listed = head.missing(&asked).expect("missing");
            assert_eq!(listed, asked[..usize::from(withheld)], "{}", case);

            head.objects.damage(&recipe, &bytes);
            let no_recipe = (blob.hash.clone(), due(State::Owed));
            plant_ledger(&head, [(recipe.clone(), due(state)), no_recipe]);
            head.advance_round().unwrap_or_else(|failed| panic!("{}: {}", case, failed.message));
            assert!(!stored(&own), "{}: mended, its chunk is deleted", case);
            assert!(head.object_get(&kept).is_ok(), "{}: and the others are served", case);
        }
    }

    /// A recipe damaged after its round's census keeps its deletion owed, and the round still ends.
    /// Until then another chunk is withheld while the recipe is `owed`, and served while `late`.
    // Revert: fail the delete over it → the fence stays up → red. Revert: settle it as deleted →
    // it is `late` → red. Revert: withhold over a `late` recipe too → the other chunk is refused →
    // red.
    #[test]
    fn a_recipe_damaged_after_its_census_stays_owed_and_the_round_ends() {
        let head = an_empty_head();
        let own = a_chunk(&head, "found unnamed before the damage");
        let (recipe, _) = a_recipe_of(&own);
        head.objects.damage(&recipe, b"none");
        let kept = a_chunk(&head, "unrelated to the damage");
        let fence = Fence {
            round: 1,
            phase: Phase::Deleting,
            recipes: vec![recipe.clone()],
            ..Fence::none()
        };
        head.refs.edit_row("chunk-fence", Some(&encode(&fence).expect("a fence")));
        let frozen = Frozen { version: CENSUS_VERSION, unnamed: BTreeSet::from([own.clone()]) };
        let frozen = encode(&frozen).expect("a census");
        head.objects.work_create(&frozen_name(1), frozen.as_bytes()).expect("a census");

        for (state, served) in [(State::Late, true), (State::Owed, false)] {
            plant_ledger(&head, [(recipe.clone(), due(state))]);
            let asked = std::slice::from_ref(&kept);
            let refused = withheld(&head.objects, &head.refs, asked).expect("the gate");
            assert_eq!(refused.is_empty(), served, "{:?}", state);
        }

        head.advance_round().expect("the round ends");

        assert!(!head.objects.exists(&own).expect("exists"), "its census had decided");
        assert_eq!(read_fence(&head.refs).expect("a fence").1.phase, Phase::Down);
        let ledger = read_ledger(&head.refs).expect("a ledger").1.recipes;
        assert_eq!((ledger[&recipe].state, ledger[&recipe].refusals), (State::Owed, 1));
    }

    #[test]
    fn a_refused_recipe_backs_off_from_an_hour_doubling_to_a_day() {
        assert_eq!(backoff(1), 3_600);
        assert_eq!(backoff(2), 7_200);
        assert_eq!(backoff(5), 57_600);
        assert_eq!(backoff(6), 86_400);
        assert_eq!(backoff(u32::MAX), 86_400);
    }

    #[test]
    fn an_item_of_another_version_is_refused_never_read_as_nothing_owed() {
        for stored in [r#"{"version":2,"recipes":{}}"#, r#"{"recipes":{}}"#, "not json"] {
            assert!(
                decode::<Ledger>("chunk-ledger", stored, LEDGER_VERSION).is_err(),
                "{} was read",
                stored
            );
        }

        let unknown = r#"{"version":1,"round":0,"phase":"down","started":0,"recipes":[],"lease_until":null,"x":1}"#;
        assert!(decode::<Fence>("chunk-fence", unknown, FENCE_VERSION).is_err());

        let current = r#"{"version":1,"round":3,"phase":"census","started":5,"recipes":["r"],"lease_until":null}"#;
        assert_eq!(
            decode::<Fence>("chunk-fence", current, FENCE_VERSION).unwrap().phase,
            Phase::Census
        );
    }
}
