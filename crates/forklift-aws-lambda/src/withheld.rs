//! What the host of an AWS warehouse withholds: one DynamoDB item per hash, `withheld#<hash>`, in
//! the warehouse's partition ([`ItemKey::Withheld`]).
//!
//! Withholding is a takedown on the host's own authority, as on a served root
//! (`forklift_core::util::withholding`): the host lists a file's content hash with a statement,
//! for the head to stop serving and taking it, whatever names it. Each item is a versioned JSON
//! record of the statement, when the hash was withheld, and how far withholding it has got. The
//! operator writes it with `forklift-aws-withhold` ([`add`]). [`list`] reads every item with one
//! strongly consistent `Query`, so the head, listing them on each request it gates, sees a withhold
//! on the next request, with nothing to poll (`head::withholding`).
//!
//! Beside each item stands its witness, `withheld-witness#<hash>`
//! ([`ItemKey::WithheldWitness`]), a record of nothing but its own version. An add writes the two
//! in one transaction and nothing removes either, so an item lost from the table leaves its witness
//! alone, and a listing refuses the warehouse rather than serve what its host withheld. A lost
//! witness leaves the item alone, which is refused the same way. Losing both cannot be told from
//! never having withheld the hash. A warehouse from before the witness gets one for each item it
//! holds when it is upgraded ([`write_missing_witnesses`]).
//!
//! A row that cannot be read, or of a kind or a version this build does not know, fails every
//! listing, loudly, and is never written over ([`Damage`] lists the ways): a head that cannot tell
//! what its host withholds must never serve as if it withheld nothing.
//!
//! The operator's role reads no object, so [`add`] cannot tell what the store holds the hash as.
//! That is the head's to settle from the store, and an item whose hash the store holds as a tree,
//! a parcel or a chunk, which is no file's content, never applies.

use std::collections::BTreeMap;
use std::time::SystemTime;

use forklift_core::error::{CoreError, RefusalCode, append_to_message};
use forklift_core::util::{object_utils, withholding};
use serde::{Deserialize, Serialize};

use crate::aws::dynamo::{ENTITY_WITHHELD_PREFIX, ENTITY_WITNESS_PREFIX};
use crate::format::{self, StepContext};
use crate::store::{
    FormatFence, ItemKey, ItemWrite, ItemsRead, RedactionWrite, RefStore, TransientCause,
};

/// The version of the withheld item this build writes and reads.
pub const ITEM_VERSION: u64 = 1;

/// The version of the witness this build writes and reads.
pub const WITNESS_VERSION: u64 = 1;

/// How many of [`add`]'s attempts, or of [`write_missing_witnesses`]'s in a row, may lose a race
/// or end with their fate unknown before it gives up.
const WRITE_ATTEMPTS: usize = 8;

/// How long [`add`] pauses after its first write refused as transient; each later pause doubles
/// it, so the pauses between the eight attempts add up to about 13 seconds.
const TRANSIENT_PAUSE: std::time::Duration = std::time::Duration::from_millis(100);

/// How often one [`list`] may read again, whether the listing or the two rows of a hash, and one
/// [`read`] the two rows of its hash, before it gives up.
const LIST_RETRIES: usize = 6;

/// How long [`list`] and [`read`] pause after their first read cancelled by a conflict; each later
/// pause is longer, so that the pauses of one listing or read never add up to more than about 1.6
/// seconds of the request waiting on it.
const LIST_PAUSE: std::time::Duration = std::time::Duration::from_millis(25);

/// How many witnesses [`write_missing_witnesses`] writes in one transaction. DynamoDB takes at most
/// 100 actions in one, and the format's is among them.
const WITNESS_BATCH: usize = 50;

/// A withheld item's record. The fields past the statement are written by the head as it carries
/// the withholding out, each only once true (or, for the lease, while held), so the record an
/// operator adds holds the statement and the time alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithheldItem {
    /// [`ITEM_VERSION`].
    pub version: u64,

    /// The host's statement: one plain line of at most
    /// [`withholding::STATEMENT_MAX_CHARS`] characters, carried by every refusal and handshake.
    pub statement: String,

    /// When the hash was withheld, in seconds since the Unix epoch.
    pub withheld_at: u64,

    /// Whether a request has read what the store holds the hash as, and recorded it below.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub settled: bool,

    /// Whether the store lacked the object when the item was settled, or held a damaged copy of a
    /// recipe already deleted once: it was settled as a blob with no good copy read. Kept after the
    /// late step deletes a blob that landed since, or that damaged copy. A whole recipe, tree,
    /// parcel or chunk the late step finds is settled again as what it is, which clears this; so is
    /// a hash the chunk ledger holds, or a damaged copy of a recipe this item has the digest of.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub absent: bool,

    /// Whether the store holds the hash as no file's content (a tree, a parcel or a chunk), so the
    /// withholding never applies and the object stays served.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub never_applies: bool,

    /// Whether the content was a recipe when it was settled or the late step ran: by the stored
    /// object, or, where that is damaged, because the chunk ledger held it or this item had its
    /// digest. The write that sets it journals the recipe in the chunk ledger in the same
    /// transaction.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recipe: bool,

    /// Whether a blob's canonical copy is kept, for good: it is a meta kind's format marker, or the
    /// late step's walk found meta history or the adopted history naming it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kept: bool,

    /// Whether the first deletion step has deleted every staged copy. A blob's canonical object
    /// waits for the late step, and a recipe's for the chunk ledger.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub swept: bool,

    /// For a recipe, the digest of its ordered chunk list that a chunk-list redaction compares
    /// (`forklift_core::util::withholding::recipe_digest`), taken from the head's own copy of the
    /// recipe while it held one: by settling, by the deletion step's re-settle of an item as a
    /// recipe, or by the chunk ledger before it deletes the recipe; or
    /// from the copy an uploader sent the digest intake, which is read once and never kept.
    /// Absent while no copy was at hand, and for content the store holds as a blob: read as not
    /// known. The intake records it on any item that applies and has none, and changes nothing
    /// else of it: an item settled while the store lacked the object is not settled as a recipe
    /// by it, since the store holds no copy for the chunk ledger to read. Once recorded it is
    /// never taken off or replaced, also after the recipe is deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunks: Option<String>,

    /// Whether the recipe's object has been deleted, after its chunks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recipe_deleted: bool,

    /// Whether the late step is done: every staged copy deleted again, every response bundle that
    /// may hold the content, the item's work objects, and a blob's canonical object unless it is
    /// kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,

    /// Until when, in seconds since the Unix epoch, one request holds the deletion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until: Option<u64>,
}

impl WithheldItem {
    /// The record an operator adds: `statement`, withheld at `withheld_at`, nothing yet done.
    pub fn new(statement: &str, withheld_at: u64) -> WithheldItem {
        WithheldItem {
            version: ITEM_VERSION,
            statement: statement.to_string(),
            withheld_at,
            settled: false,
            absent: false,
            never_applies: false,
            recipe: false,
            kept: false,
            swept: false,
            chunks: None,
            recipe_deleted: false,
            deleted: false,
            lease_until: None,
        }
    }

    /// What is known of the chunk list of the content this item withholds.
    pub fn digest(&self) -> withholding::ChunkDigest {
        match &self.chunks {
            Some(digest) => withholding::ChunkDigest::Known(digest.clone()),
            None => withholding::ChunkDigest::Unknown,
        }
    }
}

/// A witness's record: that a hash was withheld, which its key names, and nothing more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    /// [`WITNESS_VERSION`].
    version: u64,
}

/// The state every witness this build writes holds.
pub fn encode_witness() -> String {
    serde_json::to_string(&Witness { version: WITNESS_VERSION }).expect("a witness always encodes")
}

/// One withheld item as [`list`] and [`read`] read it: its hash, the exact bytes it is stored as
/// (what a write conditions on), and its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub hash: String,
    pub stored: String,
    pub item: WithheldItem,
}

/// Which of the two rows a hash the host withholds has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Row {
    Item,
    Witness,
}

impl Row {
    /// What a refusal calls the row.
    fn name(self) -> &'static str {
        match self {
            Row::Item => "withheld item",
            Row::Witness => "witness of the withheld item",
        }
    }

    /// The version of the row's record this build writes and reads.
    fn version(self) -> u64 {
        match self {
            Row::Item => ITEM_VERSION,
            Row::Witness => WITNESS_VERSION,
        }
    }
}

/// Every way a row about withholding can be damaged. The deployment guide has a mend for each, for
/// an item and for a witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Damage<'a> {
    /// The row of `hash` is gone while its other row is there.
    Lost { row: Row, hash: &'a str },
    /// The item of `hash`, which this request had read or listed, is gone on a later read, and its
    /// witness with it.
    Vanished { hash: &'a str },
    /// The row at sort key `entity` carries no state that is a string.
    Stateless { entity: &'a str },
    /// The row's record cannot be read, `why` saying what is wrong with it.
    Unreadable { row: Row, hash: &'a str, why: String },
    /// The row's record has a version higher than the one this build reads. A newer build may have
    /// written it, or the number itself is damaged: nothing in the row tells the two apart.
    HigherVersion { row: Row, hash: &'a str, version: u64 },
    /// The sort key `entity` is an item's or a witness's, and names no object hash.
    NoHash { entity: &'a str },
    /// The sort key `entity` is neither an item's nor a witness's.
    UnknownKind { entity: &'a str },
}

impl Damage<'_> {
    /// The refusal for this damage: a `withheld_damaged` framed refusal. The entrypoint logs it and
    /// answers a fixed text in its place. No step: what mends a row is an edit of the table, which
    /// only its operator can make.
    pub(crate) fn refusal(&self) -> String {
        const UNTOLD: &str = "so what this warehouse's host withholds cannot be told";
        const NEWER: &str = "If a newer build ever served this warehouse, deploy that build; the \
            deployment guide says what to do if none did. Nothing was written over it.";

        framed(match self {
            Damage::Lost { row, hash } => {
                let standing = match row {
                    Row::Item => Row::Witness,
                    Row::Witness => Row::Item,
                };
                format!(
                    "The {} for {} is missing from the warehouse's table, though the {} is there. \
                    The two are written together and never removed, so one was lost, {}. The one that \
                    is left was not written over.",
                    row.name(),
                    hash,
                    standing.name(),
                    UNTOLD
                )
            }
            Damage::Vanished { hash } => format!(
                "The withheld item for {} was in the warehouse's table earlier in this request, and is \
                missing from it now, and so is its witness. Neither is ever removed, so both were lost, \
                {}. No later request can tell.",
                hash, UNTOLD
            ),
            Damage::Stateless { entity } => format!(
                "The item {} carries no state this build can read, {}. Nothing was written over it.",
                entity.escape_debug(),
                UNTOLD
            ),
            Damage::Unreadable { row, hash, why } => format!(
                "The {} for {} cannot be read ({}), {}. Nothing was written over it.",
                row.name(),
                hash,
                why,
                UNTOLD
            ),
            Damage::HigherVersion { row, hash, version } => format!(
                "The {} for {} has version {}, higher than the {} this build reads, {}. {}",
                row.name(),
                hash,
                version,
                row.version(),
                UNTOLD,
                NEWER
            ),
            Damage::NoHash { entity } => format!(
                "The item {} is keyed by no object hash, {}. Nothing was written over it.",
                entity.escape_debug(),
                UNTOLD
            ),
            Damage::UnknownKind { entity } => format!(
                "The item {} is of a kind this build does not know, {}. {}",
                entity.escape_debug(),
                UNTOLD,
                NEWER
            ),
        })
    }
}

/// `detail` framed as a `withheld_damaged` refusal. Only [`Damage::refusal`] frames one, so every
/// such refusal about a row is of a kind the enum lists.
fn framed(detail: String) -> String {
    CoreError::refusal(RefusalCode::WithheldDamaged, detail, "").into()
}

/// The record `stored` holds, for the `row` of `hash`. Its version is judged first and on its own,
/// so a record with none is refused for that, and one of a higher version is never called unreadable.
fn read_record<'a, T: serde::de::DeserializeOwned>(
    row: Row,
    hash: &'a str,
    stored: &str,
) -> Result<T, Damage<'a>> {
    let unreadable = |why: String| Damage::Unreadable { row, hash, why };
    let value: serde_json::Value =
        serde_json::from_str(stored).map_err(|error| unreadable(error.to_string()))?;

    let Some(version) = value.get("version") else {
        return Err(unreadable("it has no version".to_string()));
    };

    match version.as_u64() {
        None => {
            return Err(unreadable(format!("its version, {}, is not a version number", version)));
        }
        Some(version) if version > row.version() => {
            return Err(Damage::HigherVersion { row, hash, version });
        }
        Some(version) if version < row.version() => {
            return Err(unreadable(format!(
                "its version, {}, is lower than any this build reads",
                version
            )));
        }
        Some(_) => {}
    }

    // From the text and not from `value`, which has already dropped a field given twice.
    serde_json::from_str(stored).map_err(|error| unreadable(error.to_string()))
}

/// Check that `stored` is a witness this build reads, for the witness of `hash`.
///
/// # Returns
/// * `Ok(())`      - It is.
/// * `Err(String)` - A `withheld_damaged` refusal ([`Damage`]): the record is of a higher version,
///   or cannot be read.
fn check_witness(hash: &str, stored: &str) -> Result<(), String> {
    read_record::<Witness>(Row::Witness, hash, stored)
        .map(|_| ())
        .map_err(|damage| damage.refusal())
}

/// The record `stored` holds, for the withheld item of `hash`.
///
/// # Returns
/// * `Ok(WithheldItem)` - The record.
/// * `Err(String)`      - A `withheld_damaged` refusal ([`Damage`]): the record is of a higher
///   version, or cannot be read.
pub fn decode(hash: &str, stored: &str) -> Result<WithheldItem, String> {
    let item: WithheldItem =
        read_record(Row::Item, hash, stored).map_err(|damage| damage.refusal())?;

    let unreadable = |why: String| Damage::Unreadable { row: Row::Item, hash, why }.refusal();

    // Every add checks its statement, so only a record edited by hand holds one it would refuse. A
    // client leaves withheld content out of a transfer only when the statement passes this check, so
    // a record read with a bad one would fail every fetch of the history that names the hash.
    withholding::checked_statement(&item.statement).map_err(unreadable)?;

    // A digest that is not a digest's form is refused, never read as none: it would reopen a
    // judgement the head already made.
    if let Some(digest) = &item.chunks {
        withholding::checked_digest(digest).map_err(unreadable)?;
    }

    Ok(item)
}

/// Whether the host withholds `hash` as a file's content, by its own item: what the staging
/// verifier and a lift commit read before they promote a staged copy. An item not settled yet
/// applies; one settled as naming no file's content does not.
///
/// # Returns
/// * `Ok(bool)`    - Whether an item of `hash` applies; `false` when there is none.
/// * `Err(String)` - As [`read`].
pub fn applies<R: RefStore + ?Sized>(refs: &R, hash: &str) -> Result<bool, String> {
    Ok(read(refs, hash)?.is_some_and(|listed| !listed.item.never_applies))
}

/// The withheld item of `hash`, read together with its witness, so that a lost one is told from a
/// hash the host never withheld.
///
/// As with [`list`], the warehouse's format is not judged here: the caller has done it.
///
/// # Returns
/// * `Ok(Some(Listed))` - The item, as stored and decoded.
/// * `Ok(None)`         - The hash has neither row.
/// * `Err(String)`      - A `withheld_damaged` refusal ([`Damage`]) when only one of the two rows is
///   there, or either carries no state or a record that cannot be read. A
///   plain error when the rows could not be read, or kept changing.
pub fn read<R: RefStore + ?Sized>(refs: &R, hash: &str) -> Result<Option<Listed>, String> {
    read_with(refs, hash, &|retry| std::thread::sleep(LIST_PAUSE * (1 << retry)))
}

/// [`read`], calling `pause` with the retry's index (from 0) before reading again after a read
/// cancelled by a conflict.
fn read_with<R: RefStore + ?Sized>(
    refs: &R,
    hash: &str,
    pause: &dyn Fn(usize),
) -> Result<Option<Listed>, String> {
    for retry in 0..=LIST_RETRIES {
        match refs.get_items_together(both_rows(hash))? {
            ItemsRead::Read(rows) => {
                if let Some(damage) = loss(hash, &rows) {
                    return Err(damage.refusal());
                }

                let [Some(stored), Some(witness)] = rows else {
                    return Ok(None);
                };
                check_witness(hash, &witness)?;
                let item = decode(hash, &stored)?;

                return Ok(Some(Listed { hash: hash.to_string(), stored, item }));
            }
            ItemsRead::Contended if retry < LIST_RETRIES => pause(retry),
            ItemsRead::Contended => {}
        }
    }

    Err(format!(
        "The withheld item for {} kept changing while it was being read, so whether this warehouse's \
        host withholds it could not be told. Try again.",
        hash
    ))
}

/// The keys of the two rows of `hash`, its item's first.
fn both_rows(hash: &str) -> [ItemKey<'_>; 2] {
    [ItemKey::Withheld(hash), ItemKey::WithheldWitness(hash)]
}

/// The loss that `rows`, read together for the keys of [`both_rows`], show: one of the two alone.
fn loss<'a>(hash: &'a str, rows: &[Option<String>; 2]) -> Option<Damage<'a>> {
    match rows {
        [Some(_), None] => Some(Damage::Lost { row: Row::Witness, hash }),
        [None, Some(_)] => Some(Damage::Lost { row: Row::Item, hash }),
        [Some(_), Some(_)] | [None, None] => None,
    }
}

/// The record as the JSON the item stores.
pub fn encode(item: &WithheldItem) -> String {
    serde_json::to_string(item).expect("a withheld item always encodes")
}

/// Every withheld item of the warehouse behind `refs`, sorted by hash.
///
/// The listing is one `Query`, which may see one row of an add in flight without the other. So a
/// hash whose item or witness stands alone there is only suspected, and its two rows are read again
/// together: one of them alone in that read is damage, and otherwise the listing is read again.
///
/// The warehouse's format is not judged here: the caller has done it, as the head's gate does, or
/// calls [`list_served`]. In a format before the witness every item would read as damaged.
///
/// # Returns
/// * `Ok(Vec<Listed>)` - Each item and its record.
/// * `Err(String)`     - A `withheld_damaged` refusal ([`Damage`]) when a row about withholding is
///   of no kind this build knows, is keyed by no object hash, carries no state
///   or a record that cannot be read ([`decode`]), or when a hash has an item
///   or a witness and not both. A plain error when the rows could not be read,
///   or kept changing. Never a partial listing.
pub fn list<R: RefStore + ?Sized>(refs: &R) -> Result<Vec<Listed>, String> {
    list_with(refs, &|retry| std::thread::sleep(LIST_PAUSE * (1 << retry)))
}

/// [`list`] for a caller no gate stands before, such as an operator's command: it judges the
/// warehouse's format first, and lists nothing of one this build does not serve.
///
/// # Returns
/// * `Ok(Vec<Listed>)` - As [`list`]; empty for a warehouse that holds nothing yet.
/// * `Err(String)`     - The format's refusal ([`format::judgment`]), or [`list`]'s.
pub fn list_served<R: RefStore + ?Sized>(refs: &R) -> Result<Vec<Listed>, String> {
    format::judgment(refs, format::at_start).map_err(|error| error.message)?;
    list(refs)
}

/// [`list`], calling `pause` with the retry's index (from 0) before reading again after a read
/// cancelled by a conflict.
fn list_with<R: RefStore + ?Sized>(refs: &R, pause: &dyn Fn(usize)) -> Result<Vec<Listed>, String> {
    // The hash whose rows are to be read together next; none while the listing is.
    let mut suspect: Option<String> = None;

    for retry in 0..=LIST_RETRIES {
        let Some(hash) = &suspect else {
            match read_listing(refs)? {
                Listing::Whole(listed) => return Ok(listed),
                Listing::Suspect(hash) => suspect = Some(hash),
            }
            continue;
        };

        match refs.get_items_together(both_rows(hash))? {
            ItemsRead::Read(rows) => match loss(hash, &rows) {
                Some(damage) => return Err(damage.refusal()),
                None => suspect = None,
            },
            ItemsRead::Contended if retry < LIST_RETRIES => pause(retry),
            ItemsRead::Contended => {}
        }
    }

    Err("What this warehouse's host withholds kept changing while it was being listed, so it could \
        not be told. Try again."
        .to_string())
}

/// What one read of the listing shows.
enum Listing {
    /// Every item has its witness and every witness its item.
    Whole(Vec<Listed>),
    /// This hash has one of the two alone, in a read that may have caught an add half way.
    Suspect(String),
}

/// Read the listing once. Every row is judged, so damage of a row alone is refused whatever else
/// the listing shows.
fn read_listing<R: RefStore + ?Sized>(refs: &R) -> Result<Listing, String> {
    // Each hash's item and whether it has a witness, by hash and so sorted.
    let mut rows: BTreeMap<String, (Option<Listed>, bool)> = BTreeMap::new();

    for row in refs.list_withheld()? {
        let entity = &row.entity;
        let (kind, hash) = match (
            entity.strip_prefix(ENTITY_WITNESS_PREFIX),
            entity.strip_prefix(ENTITY_WITHHELD_PREFIX),
        ) {
            (Some(hash), _) => (Row::Witness, hash),
            (None, Some(hash)) => (Row::Item, hash),
            (None, None) => return Err(Damage::UnknownKind { entity }.refusal()),
        };

        if !object_utils::is_object_hash(hash) {
            return Err(Damage::NoHash { entity }.refusal());
        }

        let Some(stored) = row.state else {
            return Err(Damage::Stateless { entity }.refusal());
        };

        let held = rows.entry(hash.to_string()).or_default();

        match kind {
            Row::Witness => {
                check_witness(hash, &stored)?;
                held.1 = true;
            }
            Row::Item => {
                let item = decode(hash, &stored)?;
                held.0 = Some(Listed { hash: hash.to_string(), stored, item });
            }
        }
    }

    let mut listed = Vec::new();

    for (hash, held) in rows {
        match held {
            (Some(item), true) => listed.push(item),
            _ => return Ok(Listing::Suspect(hash)),
        }
    }

    Ok(Listing::Whole(listed))
}

/// Write the witness of every withheld item that has none: the step that takes a warehouse from
/// format 4, which has no witnesses, to format 5.
///
/// The hashes come from the items' keys alone, so an item whose record is damaged is given its
/// witness too and does not hold the upgrade up. Only what is missing is written, so a run that
/// takes over from one that stopped finishes its work.
///
/// # Returns
/// * `Ok(())`      - Every item has its witness.
/// * `Err(String)` - An item is keyed by no object hash, the upgrade's mark moved, the rows could
///   not be read, or the writes kept being refused.
pub fn write_missing_witnesses(context: &StepContext) -> Result<(), String> {
    write_witnesses(context, &|attempt| std::thread::sleep(TRANSIENT_PAUSE * (1 << attempt)))
}

/// [`write_missing_witnesses`], calling `pause` with the count of attempts refused in a row before
/// this one (from 0) before reading again after a write refused as transient.
fn write_witnesses(context: &StepContext, pause: &dyn Fn(usize)) -> Result<(), String> {
    let state = encode_witness();
    let mut refused = 0;

    'read: while refused < WRITE_ATTEMPTS {
        for batch in unwitnessed(context.refs)?.chunks(WITNESS_BATCH) {
            let writes: Vec<ItemWrite<'_>> = batch
                .iter()
                .map(|hash| ItemWrite {
                    key: ItemKey::WithheldWitness(hash),
                    state: &state,
                    expected: None,
                })
                .collect();

            match context.refs.put_items(&writes, &context.fence)? {
                RedactionWrite::Written => refused = 0,
                RedactionWrite::FormatMoved => {
                    return Err(
                        "another run has taken this upgrade over, so nothing more was written"
                            .to_string(),
                    );
                }
                // An earlier write of unknown fate landed after all: read what is still missing.
                RedactionWrite::Moved => {
                    refused += 1;
                    continue 'read;
                }
                RedactionWrite::Transient(_) => {
                    if refused + 1 < WRITE_ATTEMPTS {
                        pause(refused);
                    }
                    refused += 1;
                    continue 'read;
                }
            }
        }

        return Ok(());
    }

    Err("the witnesses of the withheld items kept being refused by the table".to_string())
}

/// The hash of every withheld item with no witness, read off the rows' keys alone.
fn unwitnessed(refs: &dyn RefStore) -> Result<Vec<String>, String> {
    let rows = refs.list_withheld()?;
    let witnessed: std::collections::HashSet<&str> =
        rows.iter().filter_map(|row| row.entity.strip_prefix(ENTITY_WITNESS_PREFIX)).collect();
    let mut missing = Vec::new();

    for hash in rows.iter().filter_map(|row| row.entity.strip_prefix(ENTITY_WITHHELD_PREFIX)) {
        if !object_utils::is_object_hash(hash) {
            return Err(format!(
                "the withheld item keyed by \"{}\" names no object hash; mend it as the deployment \
                guide says for an item with a wrong key",
                hash.escape_debug()
            ));
        }

        if !witnessed.contains(hash) {
            missing.push(hash.to_string());
        }
    }

    Ok(missing)
}

/// What [`add`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// The hash was not withheld, and now is.
    Added,
    /// The hash was withheld already; its statement now is the one given, and nothing else of its
    /// record changed.
    Restated,
    /// The hash was withheld already, with this statement, and no write of this add's had an
    /// unknown fate; its item was not written.
    Unchanged,
    /// The hash is withheld, with this statement, but a write of this add's had an unknown fate:
    /// it may have landed late, so whether this add made the record cannot be told.
    Uncertain,
}

/// Which of a hash's two rows an [`add`] found lost: it stood missing beside the other in a read of
/// one of its attempts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lost {
    /// The witness stood with no item: the record of the withholding was lost.
    pub item: bool,
    /// The item stood with no witness.
    pub witness: bool,
}

impl Lost {
    /// What to tell the operator of an add that succeeded, a sentence or two for each loss it found:
    /// both rows stand again.
    pub fn notes(&self) -> Vec<&'static str> {
        let mut notes = Vec::new();

        if self.item {
            notes.push(
                "The earlier record of withholding it had been lost from the table, and a new one \
                stands in its place. The deployment guide says how to bring back what the lost one \
                recorded, from a state of the table still in point-in-time recovery.",
            );
        }
        if self.witness {
            notes.push("The witness of its record was missing from the table, and is there again.");
        }

        notes
    }
}

/// What an [`add`] that succeeded did, and what it found lost before it did. Both rows stand now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addition {
    pub added: Added,
    pub lost: Lost,
}

/// Withhold `hash` in the warehouse behind `refs`, with the host's `statement`.
///
/// The item and its witness are written in one transaction, each only when it is missing or, for
/// the item, when its statement differs. Each write is conditioned on what was read of its row, its
/// absence for a new one, and on the warehouse's format item, so nothing is ever written over a row
/// another writer changed, nor into a warehouse this build does not serve. A warehouse holding
/// nothing yet is refused, so a misspelt id never makes one.
///
/// Where one of the two rows was lost, the add makes it anew and says so ([`Lost`]).
///
/// # Returns
/// * `Ok(Addition)` - What changed, or that it cannot be told ([`Added::Uncertain`]), and what was
///   found lost.
/// * `Err(String)`  - `hash` is not an object hash, `statement` is not one plain line of at most
///   [`withholding::STATEMENT_MAX_CHARS`], the warehouse is new or in a format
///   this build does not serve, a row held already cannot be read, or the write
///   kept losing races or failing. It says what was found lost, and that a write
///   may have landed when the fate of one is unknown.
pub fn add<R: RefStore + ?Sized>(
    refs: &R,
    hash: &str,
    statement: &str,
) -> Result<Addition, String> {
    let pause = |attempt: usize| std::thread::sleep(TRANSIENT_PAUSE * (1 << attempt));
    add_at(refs, hash, statement, epoch_seconds(SystemTime::now()), &pause)
}

/// What an add learnt on the way, kept across its attempts: a later read cannot show it again once
/// a write of its own has landed.
#[derive(Default)]
struct Learnt {
    /// What a read of any attempt found lost.
    lost: Lost,

    /// Whether a write of this add's had an unknown fate. It stays set: such a write may still
    /// commit after a later one is certainly refused, so a later read that finds the statement in
    /// place cannot tell this add's write from another writer's.
    fate_unknown: bool,
}

impl Learnt {
    /// `error`, saying as well what was found lost and whether a write may have landed. It never
    /// says that a new record stands, which an add that failed cannot know.
    fn told(&self, error: String, hash: &str) -> String {
        let mut error = error;

        if self.lost.item {
            error = append_to_message(
                error,
                &format!(
                    "This command found the withheld item for {} lost: its witness was there without it.",
                    hash
                ),
            );
        }

        if self.lost.witness {
            error = append_to_message(
                error,
                &format!(
                    "This command found the witness of the withheld item for {} lost: the item was there \
                without it.",
                    hash
                ),
            );
        }

        if self.fate_unknown {
            error = append_to_message(
                error,
                "A write of this command's may have landed before this; `list` shows whether the \
                statement is in place.",
            );
        }

        error
    }
}

/// [`add`], withheld at `now`, calling `pause` with the attempt's index (from 0) before reading
/// the rows again after a read or a write refused as transient.
fn add_at<R: RefStore + ?Sized>(
    refs: &R,
    hash: &str,
    statement: &str,
    now: u64,
    pause: &dyn Fn(usize),
) -> Result<Addition, String> {
    if !object_utils::is_object_hash(hash) {
        return Err(format!("\"{}\" is not an object hash.", hash));
    }

    let statement = withholding::checked_statement(statement)?;
    let mut learnt = Learnt::default();

    match add_noting(refs, hash, statement, now, pause, &mut learnt) {
        Ok(added) => Ok(Addition { added, lost: learnt.lost }),
        Err(error) => Err(learnt.told(error, hash)),
    }
}

/// [`add_at`]'s attempts, noting in `learnt` what its answer has to say whichever way they end.
fn add_noting<R: RefStore + ?Sized>(
    refs: &R,
    hash: &str,
    statement: &str,
    now: u64,
    pause: &dyn Fn(usize),
    learnt: &mut Learnt,
) -> Result<Added, String> {
    let witness = encode_witness();

    for attempt in 0..WRITE_ATTEMPTS {
        // Judged before anything is read, on every attempt: in a format before the witness, an item
        // without one is not a loss. The refusal says nothing in the warehouse was changed only
        // while no write of this add's may have landed.
        let fence = match format::judgment(refs, |refusal| match learnt.fate_unknown {
            false => format::at_start(refusal),
            true => refusal,
        })
        .map_err(|refusal| refusal.message)?
        {
            FormatFence::Stamp(_) => return Err(
                "This warehouse holds nothing yet, so nothing was withheld in it: check its id."
                    .to_string(),
            ),
            fence => fence,
        };

        let pause_before_next = || {
            if attempt + 1 < WRITE_ATTEMPTS {
                pause(attempt);
            }
        };

        let (item, witnessed) = match refs.get_items_together(both_rows(hash))? {
            ItemsRead::Read([item, witnessed]) => (item, witnessed),
            ItemsRead::Contended => {
                pause_before_next();
                continue;
            }
        };

        learnt.lost.item |= item.is_none() && witnessed.is_some();
        learnt.lost.witness |= item.is_some() && witnessed.is_none();

        if let Some(stored) = &witnessed {
            check_witness(hash, stored)?;
        }

        let (added, restated) = match &item {
            None => (Added::Added, Some(WithheldItem::new(statement, now))),
            Some(stored) => {
                let held = decode(hash, stored)?;

                match held.statement == statement {
                    true if learnt.fate_unknown => (Added::Uncertain, None),
                    true => (Added::Unchanged, None),
                    false => (
                        Added::Restated,
                        Some(WithheldItem { statement: statement.to_string(), ..held }),
                    ),
                }
            }
        };

        let state = restated.as_ref().map(encode);
        let mut writes = Vec::new();

        if let Some(state) = &state {
            writes.push(ItemWrite {
                key: ItemKey::Withheld(hash),
                state,
                expected: item.as_deref(),
            });
        }
        if witnessed.is_none() {
            writes.push(ItemWrite {
                key: ItemKey::WithheldWitness(hash),
                state: &witness,
                expected: None,
            });
        }
        if writes.is_empty() {
            return Ok(added);
        }

        match refs.put_items(&writes, &fence)? {
            RedactionWrite::Written => return Ok(added),
            // Judge and read again: an upgrade marked the warehouse, another writer changed a row,
            // or an earlier write of this add's of unknown fate landed late.
            RedactionWrite::Moved | RedactionWrite::FormatMoved => {}
            // Read the rows again, after a pause: this write's fate is unknown, or the table is
            // contended or throttled.
            RedactionWrite::Transient(cause) => {
                learnt.fate_unknown |= cause == TransientCause::FateUnknown;
                pause_before_next();
            }
        }
    }

    Err(format!(
        "The withheld item for {} kept changing, or its reads and writes kept failing, so this \
        command gave up. Run the command again.",
        hash
    ))
}

/// `time` in whole seconds since the Unix epoch.
fn epoch_seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryRefStore;

    /// A store of a warehouse in the format this build serves, holding one pallet.
    fn served() -> MemoryRefStore {
        let items = [
            ("format".to_string(), "state".to_string(), format::AWS_FORMAT.to_string()),
            ("pallet#main".to_string(), "head".to_string(), "a".repeat(64)),
        ];
        MemoryRefStore::from_items(&items).expect("a served store")
    }

    fn item_row(hash: &str) -> String {
        format!("withheld#{}", hash)
    }

    fn witness_row(hash: &str) -> String {
        format!("withheld-witness#{}", hash)
    }

    /// A served store that holds the withheld item of `hash` with this state, and its witness.
    fn holding(hash: &str, state: &str) -> MemoryRefStore {
        let refs = served();
        refs.edit_row(&item_row(hash), Some(state));
        refs.edit_row(&witness_row(hash), Some(WITNESS));
        refs
    }

    /// The sort keys of the rows about withholding `refs` holds.
    fn withheld_rows(refs: &MemoryRefStore) -> Vec<String> {
        refs.items()
            .into_iter()
            .map(|(entity, _, _)| entity)
            .filter(|entity| entity.starts_with("withheld"))
            .collect()
    }

    fn is_damaged(refused: &str) -> bool {
        forklift_core::error::frames_code(refused, RefusalCode::WithheldDamaged)
    }

    /// The witness as the format keeps it, and an item's record.
    const WITNESS: &str = r#"{"version":1}"#;
    const ITEM: &str = r#"{"version":1,"statement":"s","withheld_at":1}"#;

    // Revert: write a restate conditioned on absence → it never lands → red. Revert: take the stamp
    // fence → the add makes the empty warehouse → red.
    #[test]
    fn an_add_writes_a_new_item_restates_one_and_never_makes_a_warehouse() {
        let refs = served();
        let hash = "b".repeat(64);

        assert_eq!(
            add_at(&refs, &hash, "  court order 1 ", 7, &|_| {}).unwrap().added,
            Added::Added
        );
        let listed = list(&refs).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].hash, hash);
        assert_eq!(listed[0].item, WithheldItem::new("court order 1", 7));
        assert_eq!(
            withheld_rows(&refs),
            [item_row(&hash), witness_row(&hash)],
            "the two are written together"
        );

        assert_eq!(
            add_at(&refs, &hash, "court order 1", 9, &|_| {}).unwrap().added,
            Added::Unchanged
        );
        assert_eq!(list(&refs).unwrap()[0].item.withheld_at, 7, "nothing was written");

        // A record the head has carried forward keeps its progress, and its digest, when restated.
        let progressed = WithheldItem {
            settled: true,
            swept: true,
            chunks: Some("e".repeat(64)),
            ..WithheldItem::new("court order 1", 7)
        };
        let fence = FormatFence::At(format::AWS_FORMAT.to_string());
        let write = ItemWrite {
            key: ItemKey::Withheld(&hash),
            state: &encode(&progressed),
            expected: Some(&listed[0].stored),
        };
        assert_eq!(refs.put_items(&[write], &fence).unwrap(), RedactionWrite::Written);
        assert_eq!(
            add_at(&refs, &hash, "court order 2", 9, &|_| {}).unwrap().added,
            Added::Restated
        );
        assert_eq!(
            list(&refs).unwrap()[0].item,
            WithheldItem { statement: "court order 2".to_string(), ..progressed }
        );

        let empty = MemoryRefStore::new();
        let refused = add_at(&empty, &hash, "court order 3", 7, &|_| {}).unwrap_err();
        assert!(refused.contains("holds nothing yet"), "{}", refused);
        assert!(empty.items().is_empty(), "nothing was written: {:?}", empty.items());
    }

    // Revert: answer `Unchanged` whenever the statement is in place → the adds that landed with
    // an unknown fate read as made already → red.
    #[test]
    fn an_add_whose_write_had_an_unknown_fate_never_says_it_was_withheld_already() {
        let refs = served();
        let hash = "e".repeat(64);
        let pauses = std::cell::RefCell::new(Vec::new());
        let pause = |attempt: usize| pauses.borrow_mut().push(attempt);

        refs.land_next_writes_unknown(1);
        assert_eq!(
            add_at(&refs, &hash, "court order 1", 7, &pause).unwrap().added,
            Added::Uncertain
        );
        assert_eq!(list(&refs).unwrap()[0].item, WithheldItem::new("court order 1", 7));
        assert_eq!(*pauses.borrow(), vec![0], "one pause, after the write of unknown fate");

        refs.land_next_writes_unknown(1);
        assert_eq!(
            add_at(&refs, &hash, "court order 2", 9, &pause).unwrap().added,
            Added::Uncertain
        );
        assert_eq!(list(&refs).unwrap()[0].item, WithheldItem::new("court order 2", 7));

        assert_eq!(
            add_at(&refs, &hash, "court order 2", 9, &pause).unwrap().added,
            Added::Unchanged
        );
    }

    // A refusal says nothing was changed only while no write of the add's may have landed, at
    // both of the add's gates: over a statement in place, and before its own write.
    // Revert: swap the two forms in `refused` → red on every row.
    #[test]
    fn a_refused_add_says_nothing_changed_only_when_nothing_of_it_can_have_landed() {
        let mark =
            format!("{}>{} operator 0 99999999999", format::AWS_FORMAT, format::AWS_FORMAT + 1);
        let unchanged = "Nothing in it was changed.";
        let landed = "A write of this command's may have landed before this";

        // Its write lands with an unknown fate, and the warehouse is marked before it reads again.
        let refs = served();
        let hash = "f5".repeat(32);
        refs.land_next_writes_unknown(1);
        let refused =
            add_at(&refs, &hash, "court order", 7, &|_| refs.set_format(Some(&mark))).unwrap_err();
        assert!(refused.contains(landed) && !refused.contains(unchanged), "{}", refused);
        assert!(refused.contains("being upgraded"), "{}", refused);

        // It finds its statement in place in a marked warehouse, with no write of its own.
        let refs = served();
        assert_eq!(add_at(&refs, &hash, "court order", 7, &|_| {}).unwrap().added, Added::Added);
        refs.set_format(Some(&mark));
        let refused = add_at(&refs, &hash, "court order", 9, &|_| {}).unwrap_err();
        assert!(refused.contains(unchanged) && !refused.contains(landed), "{}", refused);

        // Its write is refused by the mark before any write of its own.
        let refs = served();
        refs.set_format(Some(&mark));
        let refused = add_at(&refs, &hash, "court order", 7, &|_| {}).unwrap_err();
        assert!(refused.contains(unchanged) && !refused.contains(landed), "{}", refused);

        // Its second write is refused by the mark, after a first of unknown fate that did not land.
        let refs = served();
        refs.refuse_next_writes(&[TransientCause::FateUnknown]);
        let refused =
            add_at(&refs, &hash, "court order", 7, &|_| refs.set_format(Some(&mark))).unwrap_err();
        assert!(refused.contains(landed) && !refused.contains(unchanged), "{}", refused);
        assert!(
            refs.items().iter().all(|(entity, _, _)| !entity.starts_with("withheld")),
            "nothing landed"
        );
    }

    // Revert: count every transient refusal as a write of unknown fate → the throttled add reads
    // as uncertain → red. Revert: forget the unknown fate on a later certain refusal → the add
    // whose first write landed late reads as withheld already → red.
    #[test]
    fn an_add_is_uncertain_only_after_a_write_of_unknown_fate() {
        let refs = served();
        let hash = "a1".repeat(32);
        let theirs = encode(&WithheldItem::new("court order", 3));

        // Throttled; another operator withholds it, with the same statement, during the pause.
        refs.refuse_next_writes(&[TransientCause::Contended]);
        let fence = FormatFence::At(format::AWS_FORMAT.to_string());
        let pause = |_: usize| {
            let writes = [
                ItemWrite { key: ItemKey::Withheld(&hash), state: &theirs, expected: None },
                ItemWrite { key: ItemKey::WithheldWitness(&hash), state: WITNESS, expected: None },
            ];
            assert_eq!(refs.put_items(&writes, &fence).unwrap(), RedactionWrite::Written);
        };
        assert_eq!(add_at(&refs, &hash, "court order", 7, &pause).unwrap().added, Added::Unchanged);

        // Of unknown fate; it lands late, while the next write is refused as contended.
        let hash = "b2".repeat(32);
        let late = encode(&WithheldItem::new("court order", 7));
        refs.refuse_next_writes(&[TransientCause::FateUnknown, TransientCause::Contended]);
        let pause = |attempt: usize| {
            if attempt == 1 {
                refs.race_next_write(&[(&item_row(&hash), &late), (&witness_row(&hash), WITNESS)]);
            }
        };
        assert_eq!(add_at(&refs, &hash, "court order", 7, &pause).unwrap().added, Added::Uncertain);

        // Of unknown fate and not landed, then written: added.
        let hash = "c3".repeat(32);
        refs.refuse_next_writes(&[TransientCause::FateUnknown]);
        assert_eq!(add_at(&refs, &hash, "court order", 7, &|_| {}).unwrap().added, Added::Added);
    }

    // Revert: pause after the last attempt too → an eighth pause → red.
    #[test]
    fn an_add_refused_every_time_pauses_between_attempts_only_and_says_so() {
        let refs = served();
        let pauses = std::cell::RefCell::new(Vec::new());
        refs.refuse_next_writes(&[TransientCause::Contended; WRITE_ATTEMPTS]);

        let refused = add_at(&refs, &"d4".repeat(32), "court order", 7, &|attempt| {
            pauses.borrow_mut().push(attempt)
        })
        .unwrap_err();
        assert!(refused.contains("Run the command again"), "{}", refused);
        assert_eq!(*pauses.borrow(), (0..WRITE_ATTEMPTS - 1).collect::<Vec<_>>());
        assert!(list(&refs).unwrap().is_empty());
    }

    // Revert: answer `Unchanged` before the gate → the add on a warehouse of another format
    // succeeds → red.
    #[test]
    fn an_unchanged_add_still_refuses_a_warehouse_this_build_does_not_serve() {
        let refs = served();
        let hash = "f".repeat(64);
        assert_eq!(add_at(&refs, &hash, "court order", 7, &|_| {}).unwrap().added, Added::Added);

        refs.set_format(Some("999"));
        assert!(add_at(&refs, &hash, "court order", 7, &|_| {}).is_err(), "refused, not unchanged");

        refs.set_format(Some(&format::AWS_FORMAT.to_string()));
        assert_eq!(
            add_at(&refs, &hash, "court order", 7, &|_| {}).unwrap().added,
            Added::Unchanged
        );
    }

    // Revert: skip the statement check → the two-line statement is written.
    #[test]
    fn an_add_refuses_what_is_not_a_hash_or_not_a_statement() {
        let refs = served();
        assert!(
            add_at(&refs, "not-a-hash", "court order", 7, &|_| {})
                .unwrap_err()
                .contains("not an object hash")
        );
        assert!(
            add_at(&refs, &"c".repeat(64), "two\nlines", 7, &|_| {})
                .unwrap_err()
                .contains("one plain line")
        );
        assert!(
            add_at(
                &refs,
                &"c".repeat(64),
                &"x".repeat(withholding::STATEMENT_MAX_CHARS + 1),
                7,
                &|_| {}
            )
            .is_err()
        );
        assert!(list(&refs).unwrap().is_empty());
    }

    // Revert: read any version → the newer item is listed → red.
    #[test]
    fn a_listing_fails_loudly_on_an_item_this_build_cannot_read() {
        let hash = "d".repeat(64);
        let with = |state: &str| holding(&hash, state);

        let newer = with(r#"{"version":2,"statement":"s","withheld_at":1}"#);
        assert!(
            list(&newer).unwrap_err().contains("has version 2, higher than the 1 this build reads")
        );
        let unknown = with(r#"{"version":1,"statement":"s","withheld_at":1,"later":true}"#);
        assert!(list(&unknown).unwrap_err().contains("cannot be read"));
        assert!(add_at(&unknown, &hash, "other", 7, &|_| {}).is_err(), "never written over");
        let bare = with("{}");
        assert!(list(&bare).unwrap_err().contains("cannot be read (it has no version)"));

        let readable = with(r#"{"version":1,"statement":"s","withheld_at":1}"#);
        assert_eq!(list(&readable).unwrap()[0].item, WithheldItem::new("s", 1));
        assert_eq!(list(&readable).unwrap()[0].item.digest(), withholding::ChunkDigest::Unknown);
    }

    /// Every row about withholding that does not read is a `withheld_damaged` refusal (which the
    /// entrypoint answers as a `503` the client never retries), from `list` and, for an item, from
    /// `applies` alike, never a bare message that answers `500`. So is an item with no witness or a
    /// witness with no item, though each half alone reads.
    /// Only a record of a higher version, or a row of an unknown kind, may be a newer build's, so only
    /// those refusals name a build to deploy.
    /// Mutations: read the witness by its key alone; skip a row with no state, or one of a kind this
    /// build does not know; compare the two halves one way only; read an item whose statement an
    /// add would refuse; give a record with no version, or a lower one, the higher version's text →
    /// red on that row.
    #[test]
    fn every_row_about_withholding_that_does_not_read_or_stands_alone_is_withheld_damaged() {
        let hash = "d".repeat(64);
        let (item, witness) = (item_row(&hash), witness_row(&hash));
        type Rows<'a> = Vec<(&'a str, Option<&'a str>)>;

        let newer = r#"{"version":2,"statement":"s","withheld_at":1}"#;
        let lower = r#"{"version":0,"statement":"s","withheld_at":1}"#;
        let unversioned = r#"{"statement":"s","withheld_at":1}"#;
        let misversioned = r#"{"version":"2","statement":"s","withheld_at":1}"#;
        let unparsed = r#"{"version":1,"statement":"s","withheld_at":1,"later":true}"#;
        let bad_digest = r#"{"version":1,"statement":"s","withheld_at":1,"chunks":"ABC"}"#;
        let bad_statement = r#"{"version":1,"statement":"two\nlines","withheld_at":1}"#;
        let whole = |state| vec![(item.as_str(), state), (witness.as_str(), Some(WITNESS))];
        let witnessed = |state| vec![(item.as_str(), Some(ITEM)), (witness.as_str(), state)];
        let beside = |entity| {
            let mut rows = whole(Some(ITEM));
            rows.push((entity, Some(ITEM)));
            rows
        };

        let rows: [(&str, Rows, &str); 22] = [
            ("an item of a higher version", whole(Some(newer)), "has version 2, higher than the 1"),
            (
                "an item of a lower version",
                whole(Some(lower)),
                "cannot be read (its version, 0, is lower",
            ),
            (
                "an item with no version",
                whole(Some(unversioned)),
                "cannot be read (it has no version)",
            ),
            (
                "an item whose version is no number",
                whole(Some(misversioned)),
                "is not a version number",
            ),
            ("an item that does not parse", whole(Some(unparsed)), "cannot be read"),
            ("a digest that is not one", whole(Some(bad_digest)), "is not a chunk-list digest"),
            (
                "a statement an add would refuse",
                whole(Some(bad_statement)),
                "must be one plain line",
            ),
            ("an item with no state", whole(None), "carries no state"),
            (
                "a witness of a higher version",
                witnessed(Some(r#"{"version":2}"#)),
                "has version 2, higher than the 1",
            ),
            (
                "a witness of a lower version",
                witnessed(Some(r#"{"version":0}"#)),
                "cannot be read (its version, 0, is lower",
            ),
            (
                "a witness with no version",
                witnessed(Some("{}")),
                "cannot be read (it has no version)",
            ),
            (
                "a witness whose version is no whole number",
                witnessed(Some(r#"{"version":2.5}"#)),
                "is not a version number",
            ),
            ("a witness that is no JSON", witnessed(Some("version 1")), "cannot be read ("),
            (
                "a witness that does not parse",
                witnessed(Some(r#"{"version":1,"later":true}"#)),
                "cannot be read",
            ),
            ("a witness with no state", witnessed(None), "carries no state"),
            ("neither with a state", vec![(&item, None), (&witness, None)], "carries no state"),
            ("an item keyed by no object hash", beside("withheld#not-a-hash"), "no object hash"),
            (
                "a witness keyed by no object hash",
                beside("withheld-witness#not-a-hash"),
                "no object hash",
            ),
            (
                "a row of an unknown kind",
                beside("withheld-later#x"),
                "of a kind this build does not know",
            ),
            (
                "a row whose kind has no separator",
                beside("withheldlater"),
                "of a kind this build does not know",
            ),
            ("a witness with no item", vec![(&witness, Some(WITNESS))], "The withheld item for"),
            (
                "an item with no witness",
                vec![(&item, Some(ITEM))],
                "The witness of the withheld item for",
            ),
        ];

        for (shape, rows, says) in rows {
            let store = served();
            for (entity, state) in &rows {
                store.edit_row(entity, *state);
            }

            let listed = list_with(&store, &|_| panic!("{}: no read was cancelled", shape))
                .expect_err(shape);
            assert!(is_damaged(&listed) && listed.contains(says), "list, {}: {}", shape, listed);
            let maybe_newer = shape.contains("higher version") || shape.contains("a row ");
            assert_eq!(listed.contains("deploy that build"), maybe_newer, "{}: {}", shape, listed);
            assert!(!says.starts_with("The ") || listed.contains(&hash), "{}: {}", shape, listed);

            if rows[0].0 == item
                && [
                    Some(newer),
                    Some(lower),
                    Some(unversioned),
                    Some(misversioned),
                    Some(unparsed),
                    Some(bad_digest),
                    Some(bad_statement),
                    None,
                ]
                .contains(&rows[0].1)
            {
                let applied = applies(&store, &hash).expect_err(shape);
                assert!(is_damaged(&applied), "applies, {}: {}", shape, applied);
            }
        }

        // A field given twice is no record this build wrote, whichever of the two it would have taken.
        let twice =
            holding(&hash, r#"{"version":1,"statement":"s","statement":"t","withheld_at":1}"#);
        assert!(list(&twice).unwrap_err().contains("cannot be read (duplicate field"));

        // A readable item with its witness is no damage, and no item applies as nothing withheld.
        let readable = holding(&hash, ITEM);
        assert_eq!(list(&readable).map(|listed| listed.len()), Ok(1));
        assert_eq!(applies(&readable, &"e".repeat(64)), Ok(false));
    }

    /// An add in flight is no damage. The listing sees one half of it, and the add's transaction
    /// lands while the listing is being confirmed: before the read of the two halves, which then
    /// sees both. A reader of one half after the other would see the first without the add and the
    /// second with it, whichever it reads first, so each half is seeded alone in turn.
    /// Mutations: judge from the listing alone → red; read the two with two `get_item` calls → red
    /// on one of the halves.
    #[test]
    fn an_add_landing_while_the_listing_is_confirmed_is_no_damage() {
        let hash = "b".repeat(64);

        for seen in [(item_row(&hash), ITEM), (witness_row(&hash), WITNESS)] {
            let refs = served();
            refs.edit_row(&seen.0, Some(seen.1));
            refs.land_during_next_read(&[(&item_row(&hash), ITEM), (&witness_row(&hash), WITNESS)]);

            let listed = list(&refs).unwrap_or_else(|refused| panic!("{}: {}", seen.0, refused));
            assert_eq!(listed.len(), 1, "{}", seen.0);
            assert_eq!(listed[0].item, WithheldItem::new("s", 1), "{}", seen.0);
        }
    }

    /// A read of one hash tells a lost row, on either side, from a hash never withheld, and a row
    /// that does not read from both; an item settled as never applying is read, and does not apply.
    /// Mutations: read the item alone → red on both lone rows; skip `check_witness` → red.
    #[test]
    fn a_read_of_one_hash_tells_a_lost_row_from_one_never_withheld() {
        let hash = "b".repeat(64);
        let never =
            r#"{"version":1,"statement":"s","withheld_at":1,"settled":true,"never_applies":true}"#;

        // The rows, and whether the hash applies; `None` where the read is refused as damage.
        for (case, item, witness, expected) in [
            ("neither row", None, None, Some(false)),
            ("both rows", Some(ITEM), Some(WITNESS), Some(true)),
            ("settled as no file's", Some(never), Some(WITNESS), Some(false)),
            ("the item lost", None, Some(WITNESS), None),
            ("the witness lost", Some(ITEM), None, None),
            ("a witness that does not read", Some(ITEM), Some("{}"), None),
            ("an item that does not read", Some("{}"), Some(WITNESS), None),
        ] {
            let refs = served();
            for (row, state) in [(item_row(&hash), item), (witness_row(&hash), witness)] {
                if state.is_some() {
                    refs.edit_row(&row, state);
                }
            }

            match (applies(&refs, &hash), expected) {
                (Ok(applied), Some(expected)) => assert_eq!(applied, expected, "{}", case),
                (Err(refused), None) => assert!(
                    is_damaged(&refused) && refused.contains(&hash),
                    "{}: {}",
                    case,
                    refused
                ),
                (read, _) => panic!("{}: {:?}", case, read),
            }
            assert_eq!(
                read(&refs, &hash).is_ok_and(|listed| listed.is_some()),
                expected.is_some() && item.is_some(),
                "{}",
                case
            );
        }
    }

    /// An add landing during a read of its hash is seen whole or not at all, and a read cancelled by
    /// conflicts is tried again after a pause; cancelled every time, it is a plain error, since
    /// nothing showed damage.
    /// Mutations: read the two with two `get_item` calls → red; answer the last cancelled read as
    /// never withheld → red.
    #[test]
    fn a_read_of_one_hash_racing_a_write_is_no_damage_and_never_a_guess() {
        let hash = "b".repeat(64);

        let refs = served();
        refs.land_during_next_read(&[(&item_row(&hash), ITEM), (&witness_row(&hash), WITNESS)]);
        assert!(applies(&refs, &hash).expect("no damage"));

        let pauses = std::cell::RefCell::new(Vec::new());
        let pause = |retry: usize| pauses.borrow_mut().push(retry);
        refs.contend_next_reads(LIST_RETRIES);
        assert!(read_with(&refs, &hash, &pause).expect("the last read is answered").is_some());
        assert_eq!(*pauses.borrow(), (0..LIST_RETRIES).collect::<Vec<_>>());

        refs.contend_next_reads(LIST_RETRIES + 1);
        let refused = read_with(&refs, &hash, &|_| {}).unwrap_err();
        assert!(!is_damaged(&refused) && refused.contains("Try again."), "{}", refused);
    }

    /// A confirmation cancelled by conflicts is tried again after a pause; once it was cancelled
    /// every time, the answer is a plain error, since nothing showed damage.
    /// Mutation: call the last cancelled confirmation damage → red.
    #[test]
    fn a_confirmation_cancelled_every_time_is_a_plain_error() {
        let hash = "b".repeat(64);
        let pauses = std::cell::RefCell::new(Vec::new());
        let pause = |retry: usize| pauses.borrow_mut().push(retry);
        let refs = served();
        refs.edit_row(&item_row(&hash), Some(ITEM));

        refs.contend_next_reads(LIST_RETRIES);
        let refused = list_with(&refs, &pause).unwrap_err();
        assert!(!is_damaged(&refused) && refused.contains("Try again."), "{}", refused);
        assert_eq!(*pauses.borrow(), (1..LIST_RETRIES).collect::<Vec<_>>(), "none after the last");

        refs.contend_next_reads(LIST_RETRIES - 1);
        let refused = list_with(&refs, &|_| {}).unwrap_err();
        assert!(is_damaged(&refused), "the last confirmation was answered: {}", refused);
    }

    /// Adding a hash again makes a lost item, or a lost witness, anew and says which was lost; what
    /// stood is left as it was. An add that lost nothing says nothing of a loss.
    /// Mutation: write the item alone → red on the new hash and on the lost witness.
    #[test]
    fn an_add_makes_a_lost_half_anew_and_says_which_was_lost() {
        let hash = "b".repeat(64);
        let (lost_item, lost_witness) =
            (Lost { item: true, witness: false }, Lost { item: false, witness: true });
        let nothing = Lost::default();

        assert!(nothing.notes().is_empty());
        let told = lost_item.notes().concat();
        assert!(
            told.contains("had been lost from the table, and a new one stands")
                && told.contains("point-in-time recovery"),
            "{}",
            told
        );
        assert_eq!(
            lost_witness.notes(),
            ["The witness of its record was missing from the table, and is there again."]
        );

        for (stands, statement, answer, record) in [
            (None, "s", Addition { added: Added::Added, lost: nothing }, WithheldItem::new("s", 7)),
            (
                Some((witness_row(&hash), WITNESS)),
                "s",
                Addition { added: Added::Added, lost: lost_item },
                WithheldItem::new("s", 7),
            ),
            (
                Some((item_row(&hash), ITEM)),
                "s",
                Addition { added: Added::Unchanged, lost: lost_witness },
                WithheldItem::new("s", 1),
            ),
            (
                Some((item_row(&hash), ITEM)),
                "t",
                Addition { added: Added::Restated, lost: lost_witness },
                WithheldItem::new("t", 1),
            ),
        ] {
            let refs = served();
            if let Some((entity, state)) = &stands {
                refs.edit_row(entity, Some(state));
            }

            assert_eq!(
                add_at(&refs, &hash, statement, 7, &|_| {}).unwrap(),
                answer,
                "{:?}",
                stands
            );
            assert_eq!(withheld_rows(&refs), [item_row(&hash), witness_row(&hash)], "{:?}", stands);
            assert_eq!(list(&refs).unwrap()[0].item, record, "{:?}", stands);
            assert_eq!(
                add_at(&refs, &hash, statement, 9, &|_| {}).unwrap(),
                Addition { added: Added::Unchanged, lost: nothing }
            );
        }
    }

    /// An add never writes over a witness, or an item, it cannot read, and writes nothing beside it.
    /// Mutation: take the witness's presence for a witness that reads → red.
    #[test]
    fn an_add_refuses_a_half_it_cannot_read_and_writes_nothing() {
        let hash = "b".repeat(64);
        let (item, witness) = (item_row(&hash), witness_row(&hash));

        for (entity, state) in
            [(&witness, r#"{"version":2}"#), (&witness, "{}"), (&item, r#"{"version":2}"#)]
        {
            let refs = served();
            refs.edit_row(entity, Some(state));
            let before = refs.items();

            let refused = add_at(&refs, &hash, "s", 7, &|_| {}).unwrap_err();
            assert!(is_damaged(&refused), "{} {}: {}", entity, state, refused);
            assert_eq!(refs.items(), before, "{} {}", entity, state);
        }
    }

    /// The deployment guide's headings of the mends, in the order an operator takes them.
    const MENDS: [&str; 5] = [
        "#### A higher version, or an unknown kind of item",
        "#### The witness, lost or damaged",
        "#### The withheld item, lost or damaged, with an earlier copy",
        "#### The withheld item, lost or damaged, with no earlier copy",
        "#### An item with a wrong key",
    ];
    const NEWER_BUILD: usize = 0;
    const WITNESS_MEND: usize = 1;
    const ITEM_FROM_COPY: usize = 2;
    const ITEM_WITHOUT_COPY: usize = 3;
    const WRONG_KEY: usize = 4;

    /// Which of [`MENDS`] the guide has for `damage`. A new kind of damage does not compile until it
    /// is given its mends here.
    fn mends(damage: &Damage) -> Vec<usize> {
        let of = |row: Row| match row {
            Row::Item => vec![ITEM_FROM_COPY, ITEM_WITHOUT_COPY],
            Row::Witness => vec![WITNESS_MEND],
        };

        match damage {
            Damage::Lost { row, .. } | Damage::Unreadable { row, .. } => of(*row),
            Damage::Vanished { .. } => of(Row::Item),
            Damage::Stateless { entity } if entity.starts_with(ENTITY_WITNESS_PREFIX) => {
                of(Row::Witness)
            }
            Damage::Stateless { .. } => of(Row::Item),
            Damage::HigherVersion { row, .. } => [vec![NEWER_BUILD], of(*row)].concat(),
            Damage::NoHash { .. } => vec![WRONG_KEY],
            Damage::UnknownKind { .. } => vec![NEWER_BUILD, WRONG_KEY],
        }
    }

    /// The first `json` block under the guide's heading `heading`, up to the next heading.
    fn json_under<'a>(guide: &'a str, heading: &str) -> &'a str {
        let section = guide.split_once(&format!("\n{}\n", heading)).expect(heading).1;
        let section = section.split("\n###").next().unwrap_or(section);
        section
            .split_once("```json\n")
            .and_then(|(_, rest)| rest.split_once("\n```"))
            .expect(heading)
            .0
    }

    /// The deployment guide has a mend for every kind of damage, and its mends, taken in its order,
    /// end every pair of states the two rows of a hash can be in with at least one row there. The
    /// warehouse refuses at every step until the last, so the content is never served on the way,
    /// and the hash is then listed. The witness and the fresh record are written as the guide gives
    /// them. Not checked: the guide's prose under its headings, and the mend of a row with a wrong
    /// key, which rests on what the operator's own records say.
    /// Mutations: swap two of the guide's mends; misstate its witness, or a field of its fresh
    /// record; let `list` read a row that is lost or damaged → red.
    #[test]
    fn the_guides_mends_never_leave_a_withheld_hash_unrecorded() {
        // A Windows checkout may carry CRLF line endings.
        let guide = &include_str!("../../../docs/DEPLOYMENT.md").replace("\r\n", "\n");
        let mut from = 0;

        for heading in MENDS {
            let line = format!("\n{}\n", heading);
            assert_eq!(guide.matches(&line).count(), 1, "{}", heading);
            let at = guide.find(&line).unwrap();
            assert!(at > from, "\"{}\" stands before the mend it follows", heading);
            from = at;
        }

        let (hash, digest) = ("b".repeat(64), "e".repeat(64));
        let (item_key, witness_key) = (item_row(&hash), witness_row(&hash));
        let good_witness = json_under(guide, MENDS[WITNESS_MEND]);
        let form = json_under(guide, MENDS[ITEM_WITHOUT_COPY]);
        let bare = form.replace(r#","chunks":"<digest>""#, "");
        assert_ne!(bare, form, "the fresh record can carry a digest");
        let filled = |form: &str| {
            form.replace("<statement>", "s").replace("<seconds>", "1").replace("<digest>", &digest)
        };
        let fresh = WithheldItem::new("s", 1);
        let carrying = WithheldItem { chunks: Some(digest.clone()), ..fresh.clone() };

        // Each state a row may stand in and its damage; no state at all for a row that is gone.
        type Standing<'a> = (Option<Option<&'a str>>, Option<Damage<'a>>);
        let states = |row: Row, good: &'static str| -> Vec<Standing<'_>> {
            let entity = match row {
                Row::Item => item_key.as_str(),
                Row::Witness => witness_key.as_str(),
            };
            vec![
                (Some(Some(good)), None),
                (None, Some(Damage::Lost { row, hash: &hash })),
                (Some(None), Some(Damage::Stateless { entity })),
                (
                    Some(Some("{}")),
                    Some(Damage::Unreadable {
                        row,
                        hash: &hash,
                        why: "it has no version".to_string(),
                    }),
                ),
                (
                    Some(Some(r#"{"version":2}"#)),
                    Some(Damage::HigherVersion { row, hash: &hash, version: 2 }),
                ),
            ]
        };
        let mut walked = 0;

        for (item, item_damage) in states(Row::Item, ITEM) {
            for (witness, witness_damage) in states(Row::Witness, WITNESS) {
                let damages: Vec<&Damage> = item_damage.iter().chain(&witness_damage).collect();
                if damages.is_empty() || (item.is_none() && witness.is_none()) {
                    continue;
                }

                // The two mends of an item exclude each other: a copy of it exists or does not.
                for (skipped, record, held) in [
                    (ITEM_WITHOUT_COPY, None, &fresh),
                    (ITEM_FROM_COPY, Some(form), &carrying),
                    (ITEM_FROM_COPY, Some(bare.as_str()), &fresh),
                ] {
                    let shape = format!("{:?} {:?} {:?}", item, witness, record);
                    let refs = served();
                    for (entity, state) in [(&item_key, item), (&witness_key, witness)] {
                        if let Some(state) = state {
                            refs.edit_row(entity, state);
                        }
                    }

                    let mut steps: Vec<usize> =
                        damages.iter().flat_map(|damage| mends(damage)).collect();
                    steps.sort_unstable();
                    steps.dedup();
                    steps.retain(|step| *step != skipped);

                    for step in steps {
                        let refused = list(&refs).expect_err(&shape);
                        assert!(
                            is_damaged(&refused),
                            "{}, before {}: {}",
                            shape,
                            MENDS[step],
                            refused
                        );
                        assert!(
                            damages.iter().any(|damage| damage.refusal() == refused),
                            "{}: {}",
                            shape,
                            refused
                        );

                        match step {
                            WITNESS_MEND => refs.edit_row(&witness_key, Some(good_witness)),
                            ITEM_FROM_COPY => refs.edit_row(&item_key, Some(ITEM)),
                            ITEM_WITHOUT_COPY if item.is_none() => {
                                add_at(&refs, &hash, "s", 1, &|_| {}).expect(&shape);
                            }
                            ITEM_WITHOUT_COPY => {
                                refs.edit_row(&item_key, Some(&filled(record.expect("a form"))))
                            }
                            // No newer build served this table, so nothing is done.
                            _ => assert_eq!(step, NEWER_BUILD, "{}", shape),
                        }
                    }

                    let held = if item_damage.is_none() || item.is_none() { &fresh } else { held };
                    let listed = list(&refs).expect(&shape);
                    assert_eq!((listed.len(), &listed[0].item), (1, held), "{}", shape);
                    walked += 1;
                }
            }
        }

        // Five states of each row, without both good and without both gone.
        assert_eq!(walked, 23 * 3);
    }

    /// What an add found lost is said whichever way it ends: after a write of its own of unknown
    /// fate landed, when no later read shows the loss any more, and when it ends in an error, which
    /// says a write may have landed only when the fate of one is unknown.
    /// Mutations: report what the last read found → red on the first; return the bare error → red on
    /// the others.
    #[test]
    fn a_loss_an_add_found_is_said_however_the_add_ends() {
        let hash = "b".repeat(64);
        let losing = || {
            let refs = served();
            refs.edit_row(&witness_row(&hash), Some(WITNESS));
            refs
        };
        let (found, may_have_landed) =
            (format!("found the withheld item for {} lost", hash), "may have landed");
        let marked = format!("{}>{} operator 0 1", format::AWS_FORMAT, format::AWS_FORMAT + 1);

        let refs = losing();
        refs.land_next_writes_unknown(1);
        let answer = add_at(&refs, &hash, "s", 7, &|_| {}).unwrap();
        assert_eq!(
            answer,
            Addition { added: Added::Uncertain, lost: Lost { item: true, witness: false } }
        );

        // Refused by a mark after a write of unknown fate, and after one that certainly wrote nothing.
        for (cause, landed) in
            [(TransientCause::FateUnknown, true), (TransientCause::Contended, false)]
        {
            let refs = losing();
            refs.refuse_next_writes(&[cause]);
            let refused =
                add_at(&refs, &hash, "s", 7, &|_| refs.set_format(Some(&marked))).unwrap_err();
            assert!(
                refused.contains(&found) && refused.contains("may have stopped"),
                "{:?}: {}",
                cause,
                refused
            );
            assert_eq!(refused.contains(may_have_landed), landed, "{:?}: {}", cause, refused);
        }

        // Given up on, and refused for a row that no longer reads, which keeps its code.
        let refs = losing();
        refs.refuse_next_writes(&[TransientCause::Contended; WRITE_ATTEMPTS]);
        let refused = add_at(&refs, &hash, "s", 7, &|_| {}).unwrap_err();
        assert!(
            refused.contains(&found)
                && refused.contains("gave up")
                && !refused.contains(may_have_landed),
            "{}",
            refused
        );

        let refs = losing();
        refs.refuse_next_writes(&[TransientCause::Contended]);
        let refused =
            add_at(&refs, &hash, "s", 7, &|_| refs.edit_row(&witness_row(&hash), Some("{}")))
                .unwrap_err();
        assert!(is_damaged(&refused) && refused.contains(&found), "{}", refused);
    }

    /// A read cancelled by a conflict is one of the add's attempts, and no write of unknown fate.
    #[test]
    fn an_add_reads_again_after_a_cancelled_read() {
        let (refs, hash) = (served(), "b".repeat(64));
        refs.contend_next_reads(2);
        assert_eq!(
            add_at(&refs, &hash, "s", 7, &|_| {}).unwrap(),
            Addition { added: Added::Added, lost: Lost::default() }
        );

        refs.contend_next_reads(WRITE_ATTEMPTS);
        let refused = add_at(&refs, &hash, "s", 7, &|_| {}).unwrap_err();
        assert!(refused.contains("gave up") && !refused.contains("may have landed"), "{}", refused);
    }

    /// In a format from before the witness an item stands alone and nothing is lost, so the
    /// operator's listing and an add are refused for the format, with no word of damage or a loss.
    /// Mutations: list without judging → red; read before judging → red.
    #[test]
    fn a_warehouse_from_before_the_witness_is_refused_for_its_format() {
        let hash = "b".repeat(64);
        let refs = served();
        refs.edit_row(&item_row(&hash), Some(ITEM));
        refs.set_format(Some("4"));

        for refused in
            [list_served(&refs).unwrap_err(), add_at(&refs, &hash, "t", 7, &|_| {}).unwrap_err()]
        {
            assert!(
                refused.contains("in format 4") && refused.ends_with("Nothing in it was changed."),
                "{}",
                refused
            );
            assert!(!is_damaged(&refused) && !refused.contains("lost"), "{}", refused);
        }

        assert_eq!(
            list_served(&MemoryRefStore::new()),
            Ok(Vec::new()),
            "a warehouse that holds nothing yet"
        );
        assert_eq!(list_served(&holding(&hash, ITEM)).map(|listed| listed.len()), Ok(1));
    }

    /// The step takes the hashes from the items' keys, so a damaged item gets its witness; it
    /// writes only what is missing, and more than one transaction takes when it has to. An item
    /// keyed by no object hash stops it, with nothing written.
    /// Mutations: read the items' states → red; write every witness without reading which stand →
    /// red; write them all in one transaction, or in batches of 100 → red.
    #[test]
    fn the_step_witnesses_every_item_by_its_key_and_writes_only_what_is_missing() {
        let refs = served();
        let mark = "4>5 run 0 1";
        refs.set_format(Some(mark));
        let context =
            StepContext { warehouse: "wh", refs: &refs, fence: FormatFence::At(mark.to_string()) };

        let hashes: Vec<String> = (0..230).map(|index| format!("{:064x}", index)).collect();
        for hash in &hashes {
            refs.edit_row(&item_row(hash), Some(ITEM));
        }
        refs.edit_row(&item_row(&hashes[0]), Some("damaged"));
        refs.edit_row(&item_row(&hashes[1]), None);
        refs.edit_row(&witness_row(&hashes[2]), Some(WITNESS));

        let witnessed = || {
            withheld_rows(&refs)
                .into_iter()
                .filter(|row| row.starts_with("withheld-witness#"))
                .count()
        };

        // One write lands with its fate unknown, and one is refused, each with a pause and a new read.
        let pauses = std::cell::RefCell::new(Vec::new());
        refs.land_next_writes_unknown(1);
        write_witnesses(&context, &|attempt| {
            if pauses.borrow().is_empty() {
                refs.refuse_next_writes(&[TransientCause::Contended]);
            }
            pauses.borrow_mut().push(attempt);
        })
        .unwrap();
        assert_eq!(*pauses.borrow(), [0, 1]);
        assert_eq!(witnessed(), hashes.len());

        // Again, with nothing missing: nothing is written, so no armed refusal is met.
        refs.refuse_next_writes(&[TransientCause::Contended]);
        write_witnesses(&context, &|_| panic!("nothing is written")).unwrap();

        // A write that is refused each time ends in an error, and so does one another run's mark meets.
        refs.edit_row(&item_row(&"f".repeat(64)), Some(ITEM));
        refs.refuse_next_writes(&[TransientCause::Contended; WRITE_ATTEMPTS - 1]);
        assert!(write_witnesses(&context, &|_| {}).unwrap_err().contains("kept being refused"));
        refs.set_format(Some("4>5 other 0 1"));
        assert!(
            write_witnesses(&context, &|_| {})
                .unwrap_err()
                .contains("another run has taken this upgrade over")
        );
        refs.set_format(Some(mark));

        refs.edit_row("withheld#not-a-hash", Some(ITEM));
        let refused = write_witnesses(&context, &|_| {}).unwrap_err();
        assert!(
            refused.contains("\"not-a-hash\" names no object hash")
                && refused.contains("deployment guide"),
            "{}",
            refused
        );
        assert!(
            !refused.contains("delete"),
            "the row may be the last trace of a takedown: {}",
            refused
        );
        assert_eq!(witnessed(), hashes.len(), "nothing more was written");
    }

    // Revert: drop the digest's form check from `decode` → the malformed digest is listed → red.
    #[test]
    fn a_listing_fails_loudly_on_a_digest_that_is_not_one_and_reads_one_that_is() {
        let hash = "d".repeat(64);
        let with = |chunks: &str| {
            let state =
                format!(r#"{{"version":1,"statement":"s","withheld_at":1,"chunks":"{}"}}"#, chunks);
            holding(&hash, &state)
        };

        for malformed in ["", "ABC", &"A".repeat(64), &"a".repeat(63)] {
            assert!(
                list(&with(malformed)).unwrap_err().contains("is not a chunk-list digest"),
                "{:?}",
                malformed
            );
        }

        let digest = "e".repeat(64);
        let listed = list(&with(&digest)).unwrap();
        assert_eq!(listed[0].item.digest(), withholding::ChunkDigest::Known(digest.clone()));
        assert_eq!(
            decode(&hash, &encode(&listed[0].item)).unwrap().chunks,
            Some(digest),
            "it encodes back"
        );
    }
}
