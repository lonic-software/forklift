//! Meta pallets as attributed state trees.
//!
//! A meta pallet works the way the office already does: each parcel's tree is the
//! pallet's complete current state, so reading the state means reading the head parcel's tree
//! and nothing else. The chain is linear (every parcel has at most one parent), and a write
//! stacks one parcel on the head: signed under trust, unsigned in a warehouse that never enrolled.
//!
//! The tree keeps the `.forklift/tracked/` spine (so the content guard still refuses to
//! materialize a meta parcel into a working copy), and under it sit exactly two entries:
//!
//! - `format`, a blob reading `forklift-meta 1 <kind>`;
//! - `cells/`, the state, omitted when empty. A cell is one blob at a pallet-defined path, and
//!   the path is the cell's identity.
//!
//! A cell blob is a TOML envelope: exactly one stamp naming whoever wrote the value — `signer`
//! (a key id) or `operator` (an operator identifier, for a value written without a key) — then
//! `schema` (a short name for the value's shape) and a `[value]` table. The envelope carries no
//! time — the time is the parcel's — so one writer writing one value always produces the same
//! bytes.
//!
//! The stamp is trustworthy only as far as [`verify_meta_content`] makes it: a parcel may add or
//! change only cells stamped with its own attribution — its verified signing key, or, for an
//! unsigned parcel, the operator its own actions name. Over a linear chain that is an induction —
//! every cell at a checked head names the attribution of the parcel that last wrote that path. A
//! key stamp is forge-proof; an operator stamp is only as honest as the operator who declared it.
//!
//! Divergence is reconciled without merge parcels: [`detect_conflicts`] walks base, ours and
//! theirs and names every path both sides changed differently, [`plan_replay`] plans the local
//! side's *net* change since base, and [`replay_meta_pallet`] stacks that plan onto the remote
//! head as one new parcel.
//!
//! Enforcement and sync dispatch on [`meta_rules`], a code-level list of meta pallet names,
//! never on whether a pallet happens to carry a format marker. A name not on the list has no
//! rules here, so nothing admits, replays or reads it as a meta pallet.
use crate::builder::object::loose_object_builder::LooseObjectBuilder;
use crate::enums::dir_entry_type::DirEntryType;
use crate::enums::parcel_action_type::ParcelActionType;
use crate::model::blob::Blob;
use crate::model::operator::Operator;
use crate::model::parcel::Parcel;
use crate::model::parcel_action::ParcelAction;
use crate::model::tree_item::TreeItem;
use crate::util::audit_utils::{self, DistrustBoundaryMemo, SignatureTrust, VerifiedOffice};
use crate::util::cell_value::{MAX_NESTING, Reader, Refusal, Table};
use crate::util::office_utils::{KeyRecord, OfficeState, RevocationReason, TrustAnchor};
use crate::util::pallet_utils::{
    AnchorPrecondition, OfficePrecondition, PalletsPrecondition, RefPreconditions,
};
use crate::util::sign_utils::ParcelSignature;
use crate::util::toml_spelling;
use crate::util::{
    file_utils, haul_utils, kv_utils, manifest_utils, object_utils, office_utils, pallet_utils,
    redaction_utils, sign_utils, tag_utils,
};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

/// The spine every meta tree keeps: `.forklift/tracked/`.
const TREE_NAME_FORKLIFT: &str = ".forklift";
const TREE_NAME_TRACKED: &str = "tracked";

/// The format marker blob, directly under the spine.
const ENTRY_NAME_FORMAT: &str = "format";

/// The state, directly under the spine (omitted when empty).
const TREE_NAME_CELLS: &str = "cells";

/// The format marker's fixed prefix and the one version this build writes and reads.
const FORMAT_PREFIX: &str = "forklift-meta";
const FORMAT_VERSION: u32 = 1;

/// The cell envelope's fields: exactly one of the two stamps, then the schema and the value.
const FIELD_SIGNER: &str = "signer";
const FIELD_OPERATOR: &str = "operator";
const FIELD_SCHEMA: &str = "schema";
const VALUE_HEADER: &str = "[value]\n";

/// Every meta pallet name a remote stores: the office, and the five kinds below. A meta ref
/// update for any other name is refused, so a newer client's new pallet fails loudly against
/// an older remote instead of being stored unchecked.
pub const META_PALLET_NAMES: [&str; 6] = [
    office_utils::OFFICE_PALLET_NAME,
    manifest_utils::MANIFEST_PALLET_NAME,
    haul_utils::HAUL_PALLET_NAME,
    tag_utils::TAGS_PALLET_NAME,
    kv_utils::KV_PALLET_NAME,
    redaction_utils::REDACTIONS_PALLET_NAME,
];

/// The rules of a meta pallet on this substrate, or `None` for the office, which is on its own
/// code.
pub fn meta_rules(name: &str) -> Option<&'static dyn PalletRules> {
    match name {
        kv_utils::KV_PALLET_NAME => Some(&kv_utils::KvRules),
        manifest_utils::MANIFEST_PALLET_NAME => Some(&manifest_utils::ManifestRules),
        tag_utils::TAGS_PALLET_NAME => Some(&tag_utils::TagsRules),
        haul_utils::HAUL_PALLET_NAME => Some(&haul_utils::HaulRules),
        redaction_utils::REDACTIONS_PALLET_NAME => Some(&redaction_utils::RedactionsRules),
        _ => None,
    }
}

/// Refuse a meta pallet name outside [`META_PALLET_NAMES`].
pub fn check_meta_pallet_name(name: &str) -> Result<(), String> {
    if META_PALLET_NAMES.contains(&name) {
        return Ok(());
    }

    Err(format!(
        "@{} is not a meta pallet this forklift knows. It may have been written by a newer \
        forklift; upgrade to sync it.",
        name
    ))
}

/// The kind of a meta pallet, named by its format marker.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MetaKind {
    Kv,
    Manifest,
    Haul,
    Tags,
    Redactions,
}

impl MetaKind {
    const ALL: [MetaKind; 5] =
        [MetaKind::Kv, MetaKind::Manifest, MetaKind::Haul, MetaKind::Tags, MetaKind::Redactions];

    /// The kind's name, as the format marker spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            MetaKind::Kv => "kv",
            MetaKind::Manifest => "manifest",
            MetaKind::Haul => "haul",
            MetaKind::Tags => "tags",
            MetaKind::Redactions => "redactions",
        }
    }

    /// The exact content of this kind's `format` blob.
    pub fn format_marker(&self) -> String {
        format!("{} {} {}", FORMAT_PREFIX, FORMAT_VERSION, self.as_str())
    }
}

/// The blob hash of every kind's format marker: content every parcel of that kind names, so a
/// head that deletes content its history does not name must never delete one of these, or that
/// kind could no longer be created.
pub fn format_marker_hashes() -> &'static [String] {
    static HASHES: OnceLock<Vec<String>> = OnceLock::new();

    HASHES.get_or_init(|| {
        MetaKind::ALL
            .iter()
            .map(|kind| {
                LooseObjectBuilder::build_blob(&Blob { content: kind.format_marker().into_bytes() })
                    .hash
            })
            .collect()
    })
}

/// What a `format` blob says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FormatRead {
    /// A marker this build writes, byte for byte.
    Known(MetaKind),

    /// Anything else (shortened for messages): a newer version, an unknown kind, or bytes
    /// that are no marker at all. Never guessed at.
    Unknown(String),
}

/// Read a `format` blob. The match is exact — no trimming, no case folding — so a marker this
/// build did not write can never be mistaken for one it did.
pub fn parse_format(bytes: &[u8]) -> FormatRead {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => return FormatRead::Unknown("(not UTF-8)".to_string()),
    };

    for kind in MetaKind::ALL {
        if text == kind.format_marker() {
            return FormatRead::Known(kind);
        }
    }

    FormatRead::Unknown(text.chars().take(80).collect())
}

/// Check one component of a cell path: ASCII letters, digits, `.`, `_` and `-` only, and never
/// a leading `.` or `-` (which also rules out `.`, `..` and any nested `.forklift`).
pub fn validate_component(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("A metadata path component may not be empty.".to_string());
    }

    if name.starts_with('.') || name.starts_with('-') {
        return Err(format!(
            "The metadata path component \"{}\" may not begin with \".\" or \"-\".",
            name
        ));
    }

    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
        return Err(format!(
            "The metadata path component \"{}\" may contain only ASCII letters, digits, \".\", \
            \"_\" and \"-\".",
            name
        ));
    }

    Ok(())
}

/// Check a whole cell path (relative to `cells/`, components joined by `/`).
pub fn validate_cell_path(path: &str) -> Result<(), String> {
    path.split('/').try_for_each(validate_component)
}

/// Who a cell names as the writer of its value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Stamp {
    /// The key id of the key that signed the parcel which wrote the value.
    Signer(String),

    /// The operator identifier an unsigned parcel declared: the value was written without a key.
    Operator(String),
}

impl Stamp {
    /// The key id, for a key stamp.
    pub fn key_id(&self) -> Option<&str> {
        match self {
            Stamp::Signer(key_id) => Some(key_id),
            Stamp::Operator(_) => None,
        }
    }

    /// The operator the stamp names: a key's operator as `office` records it (the key id when
    /// the office does not know the key), or the declared identifier.
    pub fn operator_in(&self, office: &OfficeState) -> String {
        match self {
            Stamp::Signer(key_id) => {
                office.find_key(key_id).map(|key| key.operator.clone()).unwrap_or(key_id.clone())
            }
            Stamp::Operator(identifier) => identifier.clone(),
        }
    }
}

/// The most bytes one cell may take, its stamp and schema included: refused where a cell is written
/// and, before it is parsed, where one is read. It is part of the format, since every reader has to
/// accept what any writer may write. It leaves room for the longest `kv.text 1` value
/// ([`crate::util::kv_utils::MAX_VALUE_BYTES`]) with every character escaped, six bytes for one.
pub const MAX_CELL_BYTES: usize = 512 * 1024;

/// A parsed cell envelope.
#[derive(Clone, Debug)]
pub struct CellEnvelope {
    /// Who wrote this value.
    pub stamp: Stamp,

    /// The value's shape, for example `kv.text 1`.
    pub schema: String,

    /// The payload.
    pub value: Table,
}

/// Encode a cell envelope in its one spelling: the stamp line, the `schema` line, then `[value]`
/// and its entries, keys sorted and every nested table written inline (`cell_value`). The same
/// stamp, schema and value therefore always give the same bytes, which is what lets the sync walk
/// read identical cells as agreement and [`parse_cell`] refuse every other spelling.
///
/// A cell over [`MAX_CELL_BYTES`] or nested deeper than [`MAX_NESTING`] is refused, since no reader
/// would accept it.
pub fn encode_cell(stamp: &Stamp, schema: &str, value: &Table) -> Result<Vec<u8>, String> {
    if !value.nests_within(MAX_NESTING) {
        return Err(format!("This metadata entry nests more than {} levels deep.", MAX_NESTING));
    }

    let cell = spell_cell(stamp, schema, value);

    if cell.len() > MAX_CELL_BYTES {
        return Err(format!(
            "This metadata entry takes {} bytes to store; one entry may take at most {} bytes.",
            cell.len(),
            MAX_CELL_BYTES
        ));
    }

    Ok(cell)
}

/// [`encode_cell`] without its limits.
fn spell_cell(stamp: &Stamp, schema: &str, value: &Table) -> Vec<u8> {
    let mut out = String::new();

    match stamp {
        Stamp::Signer(key_id) => toml_spelling::write_string_line(&mut out, FIELD_SIGNER, key_id),
        Stamp::Operator(identifier) => {
            toml_spelling::write_string_line(&mut out, FIELD_OPERATOR, identifier)
        }
    }

    toml_spelling::write_string_line(&mut out, FIELD_SCHEMA, schema);
    out.push_str(VALUE_HEADER);
    value.write_lines(&mut out);

    out.into_bytes()
}

/// Parse a cell envelope, strictly: one stamp, a 64-hex `signer` or a non-empty `operator`, then a
/// non-empty schema, then the value, spelled exactly as [`encode_cell`] writes them. A cell is
/// content named by its hash, so any second spelling of one envelope would be a second cell with the
/// first one's meaning.
///
/// The bytes may come from anyone's remote, so no general TOML parser reads them. A cell over
/// [`MAX_CELL_BYTES`] is refused first, then `cell_value` reads it, and the cell must match what
/// [`encode_cell`] writes for what was read.
pub fn parse_cell(bytes: &[u8]) -> Result<CellEnvelope, String> {
    if bytes.len() > MAX_CELL_BYTES {
        return Err(format!(
            "the cell is {} bytes long; a cell may be at most {} bytes",
            bytes.len(),
            MAX_CELL_BYTES
        ));
    }

    let text = std::str::from_utf8(bytes).map_err(|_| "the cell is not valid UTF-8".to_string())?;
    let envelope = read_envelope(text).map_err(refused_cell)?;

    match &envelope.stamp {
        Stamp::Signer(signer)
            if signer.len() != 64
                || !signer.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) =>
        {
            return Err(format!("the cell's signer \"{}\" is not a key id", signer));
        }
        Stamp::Operator(operator) if operator.is_empty() => {
            return Err("the cell's operator is empty".to_string());
        }
        _ => {}
    }

    if envelope.schema.is_empty() {
        return Err("the cell's schema is empty".to_string());
    }

    // The reader takes a few spellings the writer does not use, such as a needless escape.
    if spell_cell(&envelope.stamp, &envelope.schema, &envelope.value) != bytes {
        return Err(refused_cell(Refusal::AnotherSpelling));
    }

    Ok(envelope)
}

/// Read an envelope's three parts, whatever they hold.
fn read_envelope(text: &str) -> Result<CellEnvelope, Refusal> {
    let mut reader = Reader::new(text);
    let mut string_line = |field: &str| -> Result<Option<String>, Refusal> {
        if !reader.eat(field) {
            return Ok(None);
        }

        reader.expect(" = ")?;
        let text = reader.string()?;
        reader.expect("\n")?;
        Ok(Some(text))
    };

    let stamp = match string_line(FIELD_SIGNER)? {
        Some(key_id) => Stamp::Signer(key_id),
        None => Stamp::Operator(string_line(FIELD_OPERATOR)?.ok_or(Refusal::AnotherSpelling)?),
    };
    let schema = string_line(FIELD_SCHEMA)?.ok_or(Refusal::AnotherSpelling)?;
    reader.expect(VALUE_HEADER)?;

    Ok(CellEnvelope { stamp, schema, value: reader.lines()? })
}

fn refused_cell(refusal: Refusal) -> String {
    match refusal {
        Refusal::AnotherSpelling => "the cell is not spelled the one way Forklift writes it (a signer or an \
            operator, a schema, then its value with the keys sorted and the strings and numbers in their \
            plain form)".to_string(),
        Refusal::TooDeep => format!("the cell nests more than {} levels deep", MAX_NESTING),
    }
}

/// The per-pallet half of the content check, and of reading. Each meta pallet supplies
/// one; the substrate never interprets a cell's value itself.
pub trait PalletRules {
    /// The kind this pallet's format marker must name.
    fn kind(&self) -> MetaKind;

    /// Whether this build understands a cell schema. A cell whose schema it does not is kept
    /// and surfaced as unreadable, never dropped.
    fn knows_schema(&self, schema: &str) -> bool;

    /// The pallet's own rules over one parcel's changes (who may write what, what may never
    /// change). Runs after the substrate's own checks have passed. A rule the read content breaks
    /// is a [`MetaCheckError::Verdict`] ([`broken`]); a store read that failed keeps what its read said (read
    /// cells through [`read_checked_cell`] and [`read_checked_cell_in`]).
    fn check(&self, change: &ParcelChange<'_>) -> Result<(), MetaCheckError>;

    /// The cell path a resolution names, from how the operator spells it (`lower --keep`).
    fn resolution_path(&self, spelled: &str) -> Result<String, String> {
        validate_cell_path(spelled)?;

        Ok(spelled.to_string())
    }

    /// A cell path as the operator spells it — the inverse of [`PalletRules::resolution_path`].
    fn display_path(&self, path: &str) -> String {
        path.to_string()
    }

    /// A readable cell's value, for showing to the operator.
    fn display_value(&self, envelope: &CellEnvelope) -> String {
        envelope.value.to_string()
    }
}

/// One cell path whose blob differs between two trees.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CellChange {
    /// The path, relative to `cells/`.
    pub path: String,

    /// The blob before, or `None` when the path held no cell.
    pub before: Option<String>,

    /// The blob after, or `None` when the cell is gone.
    pub after: Option<String>,
}

/// Why a content check runs, which decides whether rules about the signer's current role apply.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Admission {
    /// New parcels are being admitted to a head: a local write, a replay, or the server moving
    /// its head. A role rule is checked against the office as it stands now.
    Admit,

    /// History a server already admitted is being adopted. A role rule is not checked: the
    /// office may have changed since, and a client does not verify the office's own role rules
    /// either, so re-checking would only wedge every client behind a since-demoted signer.
    Audit,
}

/// Who wrote a parcel, as the content check established it.
#[derive(Clone, Copy)]
pub enum Attribution<'a> {
    /// The office key that signed the parcel, verified.
    Signed(&'a KeyRecord),

    /// The parcel carries no signature: the operator its Author and Stack actions both name.
    /// Only as honest as that operator.
    Declared(&'a str),
}

impl<'a> Attribution<'a> {
    /// The operator the parcel is attributed to: the signing key's operator, or the declared one.
    pub fn operator(&self) -> &'a str {
        match self {
            Attribution::Signed(key) => &key.operator,
            Attribution::Declared(identifier) => identifier,
        }
    }

    /// The stamp every cell the parcel writes must carry.
    fn stamp(&self) -> Stamp {
        match self {
            Attribution::Signed(key) => Stamp::Signer(key.key_id.clone()),
            Attribution::Declared(identifier) => Stamp::Operator(identifier.to_string()),
        }
    }
}

/// Everything a pallet's rules see about one parcel.
pub struct ParcelChange<'a> {
    /// The parcel's hash.
    pub parcel: &'a str,

    /// Who wrote it.
    pub attribution: Attribution<'a>,

    /// The office it was checked against, or `None` in a warehouse that never enrolled.
    pub office: Option<&'a OfficeState>,

    /// The parent's `cells/` tree (`None` for a root parcel or an empty parent).
    pub parent_cells: Option<&'a str>,

    /// The parcel's own `cells/` tree (`None` when empty).
    pub cells: Option<&'a str>,

    /// Every cell the parcel adds, changes or removes, relative to its parent.
    pub changes: &'a [CellChange],

    /// Why the check runs.
    pub admission: Admission,
}

impl<'a> ParcelChange<'a> {
    /// The office a rule about the writer's current role is checked against, with the operator
    /// whose role it is. `None` when no role rule applies: adopted history (a role may have
    /// changed since), no office, or an unsigned parcel — which has no role to check, before
    /// trust or as history from before it.
    pub fn role_check(&self) -> Option<(&'a OfficeState, &'a str)> {
        match (self.admission, self.office, self.attribution) {
            (Admission::Admit, Some(office), Attribution::Signed(key)) => {
                Some((office, &key.operator))
            }
            _ => None,
        }
    }
}

/// One cell as a reader sees it. A bad cell never stops the others from reading.
#[derive(Clone, Debug)]
pub enum CellRead {
    /// A cell this build understands.
    Readable(CellEnvelope),

    /// A well-formed cell whose schema this build does not know — written by a newer forklift.
    Unknown { stamp: Stamp, schema: String },

    /// A cell whose envelope does not parse.
    Malformed(String),
}

/// The state at one head of a meta pallet.
#[derive(Debug)]
pub struct MetaState {
    pub kind: MetaKind,

    /// Every cell, by path relative to `cells/`.
    pub cells: BTreeMap<String, CellRead>,
}

/// One side's value at a tree position. Absence is a value, not an `Option` around one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Entry {
    Absent,
    Blob(String),
    Tree(String),
}

impl Entry {
    fn is_blob(&self) -> bool {
        matches!(self, Entry::Blob(_))
    }
}

/// One loaded tree level: entry name to value.
type Level = BTreeMap<String, Entry>;

/// What the walk decided at one path. Diagnostic: the conflicts list is the verdict.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    /// Ours equals theirs (both absent included): agreement, not descended into.
    TakeIdentical,

    /// Only theirs changed since base.
    TakeTheirs,

    /// Only ours changed since base.
    TakeOurs,

    /// No present side is a cell: descended into.
    Recurse,

    /// Ours and theirs are one cell, theirs re-signed ([`same_cell_re_signed`]): agreement.
    ReSigned,

    /// Both changed, differently.
    Conflict,
}

/// A path both sides changed differently since base, with the three values.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MetaConflict {
    pub path: String,
    pub base: Entry,
    pub ours: Entry,
    pub theirs: Entry,
}

/// The walk's result: every decision it made, and every conflicted path.
pub struct WalkOutcome {
    pub decisions: Vec<(String, Decision)>,
    pub conflicts: Vec<MetaConflict>,
}

/// Which side a resolution keeps at a path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeepSide {
    /// Replay the local value on top of the remote one.
    Ours,

    /// Drop every local change at or beneath the path.
    Theirs,
}

/// Why a replay produced no parcel.
#[derive(Debug)]
pub enum ReplayError {
    /// Paths both sides changed differently, none of them resolved. Nothing is replayed.
    Conflicts(Vec<MetaConflict>),

    /// Anything else: a stale resolution, a cell that cannot honestly be re-signed, a format
    /// this build cannot read, or a store error.
    Refused(String),
}

impl From<String> for ReplayError {
    fn from(message: String) -> Self {
        ReplayError::Refused(message)
    }
}

impl From<MetaCheckError> for ReplayError {
    fn from(error: MetaCheckError) -> Self {
        ReplayError::Refused(error.into())
    }
}

/// One edit to a meta pallet's state.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CellEdit {
    /// Put the (already stored) cell blob at the path.
    Set { path: String, blob: String },

    /// Remove the cell at the path, if there is one.
    Unset { path: String },
}

impl CellEdit {
    fn path(&self) -> &str {
        match self {
            CellEdit::Set { path, .. } | CellEdit::Unset { path } => path,
        }
    }
}

/// Encode and store a cell, and return the edit that sets it.
pub fn set_cell(
    path: &str,
    stamp: &Stamp,
    schema: &str,
    value: &Table,
) -> Result<CellEdit, String> {
    Ok(CellEdit::Set {
        path: path.to_string(),
        blob: store_blob(&encode_cell(stamp, schema, value)?)?,
    })
}

/// Signs a parcel hash.
type SignParcel<'a> = dyn Fn(&str) -> Result<ParcelSignature, String> + 'a;

/// Who signs a new meta parcel. Injected, so a write never assumes where the private key is.
pub struct MetaSigner<'a> {
    /// The id of the signing key; every cell a parcel writes must carry it.
    pub key_id: String,

    sign: Box<SignParcel<'a>>,
}

impl<'a> MetaSigner<'a> {
    /// Sign with a private key stored on this machine.
    pub fn local(key_id: &str) -> MetaSigner<'static> {
        let owned = key_id.to_string();

        MetaSigner {
            key_id: key_id.to_string(),
            sign: Box::new(move |hash| sign_utils::sign_parcel_hash(&owned, hash)),
        }
    }

    /// Sign with any function of the parcel hash.
    pub fn new(
        key_id: &str,
        sign: impl Fn(&str) -> Result<ParcelSignature, String> + 'a,
    ) -> MetaSigner<'a> {
        MetaSigner { key_id: key_id.to_string(), sign: Box::new(sign) }
    }
}

/// Who writes a meta parcel, by the trust state of the warehouse writing it.
pub enum MetaWriter<'a> {
    /// The warehouse holds trust: the parcel is signed, and checked against the verified office.
    Signed { office: Box<VerifiedOffice>, signer: MetaSigner<'a> },

    /// The warehouse never enrolled (no anchor, an unborn office): the parcel carries no
    /// signature and its cells are stamped with the writing operator.
    Unsigned,
}

impl<'a> MetaWriter<'a> {
    /// The verified office, for a signed writer.
    pub fn office(&self) -> Option<&VerifiedOffice> {
        match self {
            MetaWriter::Signed { office, .. } => Some(office),
            MetaWriter::Unsigned => None,
        }
    }

    /// The stamp the cells this writer writes for `actor` carry.
    pub fn stamp(&self, actor: &Operator) -> Stamp {
        match self {
            MetaWriter::Signed { signer, .. } => Stamp::Signer(signer.key_id.clone()),
            MetaWriter::Unsigned => Stamp::Operator(actor.identifier.clone()),
        }
    }

    /// The operator a parcel this writer stacks for `actor` is attributed to: the signing key's
    /// operator in the office, or the actor itself when unsigned.
    pub fn operator(&self, actor: &Operator) -> Result<String, String> {
        match self {
            MetaWriter::Signed { office, signer } => office
                .find_key(&signer.key_id)
                .map(|key| key.operator.clone())
                .ok_or(format!("The signing key {} is not tracked in the office.", signer.key_id)),
            MetaWriter::Unsigned => Ok(actor.identifier.clone()),
        }
    }

    /// The preconditions a head this writer moves lands under: the office it was judged against
    /// still standing, or — unsigned — still no anchor and still no office, so a concurrent
    /// enroll refuses the unsigned write rather than landing it under trust.
    pub fn preconditions(&self) -> RefPreconditions {
        match self {
            MetaWriter::Signed { office, .. } => office.preconditions(),
            MetaWriter::Unsigned => RefPreconditions {
                office: OfficePrecondition::At(None),
                anchor: AnchorPrecondition::Absent,
                pallets: PalletsPrecondition::NotConsumed,
            },
        }
    }

    fn signer(&self) -> Option<&MetaSigner<'a>> {
        match self {
            MetaWriter::Signed { signer, .. } => Some(signer),
            MetaWriter::Unsigned => None,
        }
    }

    fn office_state(&self) -> Option<&OfficeState> {
        self.office().map(|office| &office.state)
    }
}

/// The hash of the empty tree, which reads as absence everywhere in this module.
fn empty_tree_hash() -> &'static str {
    static EMPTY: OnceLock<String> = OnceLock::new();

    EMPTY.get_or_init(|| {
        LooseObjectBuilder::build_tree(&TreeItem::new(
            String::new(),
            String::new(),
            DirEntryType::Tree,
        ))
        .hash
    })
}

/// Canonical absence: an empty subtree is the same value as no subtree, so two writers that
/// leave and prune an emptied subject agree.
fn normalize(entry: Entry) -> Entry {
    match entry {
        Entry::Tree(hash) if hash == empty_tree_hash() => Entry::Absent,
        other => other,
    }
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() { name.to_string() } else { format!("{}/{}", path, name) }
}

fn at_or_under(path: &str, prefix: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn root_entry(hash: Option<&str>) -> Entry {
    hash.map_or(Entry::Absent, |hash| Entry::Tree(hash.to_string()))
}

fn store_blob(bytes: &[u8]) -> Result<String, String> {
    let mut object = LooseObjectBuilder::build_blob(&Blob { content: bytes.to_vec() });
    object.store()?;

    Ok(object.hash)
}

fn store_level(level: &Level) -> Result<String, String> {
    let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);

    for (name, entry) in level {
        match entry {
            Entry::Blob(hash) => {
                tree.add_child(TreeItem::new(name.clone(), hash.clone(), DirEntryType::Normal))
            }
            Entry::Tree(hash) => {
                tree.add_child(TreeItem::new(name.clone(), hash.clone(), DirEntryType::Tree))
            }
            Entry::Absent => {}
        }
    }

    let mut object = LooseObjectBuilder::build_tree(&tree);
    object.store()?;

    Ok(object.hash)
}

/// Load one level of a cells tree. Every name must be a valid component and every file a
/// plain cell blob. `strict` (the content check) also refuses an explicit empty subtree, which
/// a writer must prune instead.
fn load_level(path: &str, hash: &str, strict: bool) -> Result<Level, String> {
    load_level_checked(path, hash, strict).map_err(String::from)
}

/// [`load_level`], whose error says whether it is a verdict on the tree.
fn load_level_checked(path: &str, hash: &str, strict: bool) -> Result<Level, MetaCheckError> {
    let tree = object_utils::load_tree_faulted(hash).map_err(MetaCheckError::of_read)?;
    let mut level = Level::new();
    let at = |name: &str, why: String| {
        MetaCheckError::Verdict(format!("At {}: {}", join(path, name), why))
    };

    for (name, item) in tree.get_subtrees() {
        validate_component(name).map_err(|why| at(name, why))?;

        if strict && item.hash == empty_tree_hash() {
            return Err(MetaCheckError::Verdict(format!(
                "{} is an empty subtree, which must be pruned instead.",
                join(path, name)
            )));
        }

        level.insert(name.clone(), Entry::Tree(item.hash.clone()));
    }

    for (name, item) in tree.get_files() {
        validate_component(name).map_err(|why| at(name, why))?;

        if item.item_type != DirEntryType::Normal {
            return Err(MetaCheckError::Verdict(format!(
                "{} is a {:?} entry, not a cell.",
                join(path, name),
                item.item_type
            )));
        }

        level.insert(name.clone(), Entry::Blob(item.hash.clone()));
    }

    Ok(level)
}

/// The level beneath an entry: its tree's, or nothing for a cell or an absence.
fn level_of<E>(
    path: &str,
    entry: &Entry,
    load: &mut dyn FnMut(&str, &str) -> Result<Level, E>,
) -> Result<Level, E> {
    match entry {
        Entry::Tree(hash) => load(path, hash),
        _ => Ok(Level::new()),
    }
}

fn union_names<'a>(levels: &[&'a Level]) -> BTreeSet<&'a String> {
    levels.iter().flat_map(|level| level.keys()).collect()
}

/// The value at a path in a cells tree.
/// Whether a `cells/` tree read with [`cells_at`] holds anything at a path: a cell or a directory.
pub fn holds_entry(cells: Option<&str>, path: &str) -> Result<bool, String> {
    Ok(!matches!(resolve_entry(cells, path)?, Entry::Absent))
}

fn resolve_entry(cells: Option<&str>, path: &str) -> Result<Entry, String> {
    resolve_entry_checked(cells, path).map_err(String::from)
}

/// [`resolve_entry`], whose error says whether it is a verdict on the tree.
fn resolve_entry_checked(cells: Option<&str>, path: &str) -> Result<Entry, MetaCheckError> {
    let mut current = normalize(root_entry(cells));
    let mut walked = String::new();

    for component in path.split('/').filter(|component| !component.is_empty()) {
        current = match &current {
            Entry::Tree(hash) => {
                load_level_checked(&walked, hash, false)?.remove(component).unwrap_or(Entry::Absent)
            }
            _ => Entry::Absent,
        };

        walked = join(&walked, component);
        current = normalize(current);
    }

    Ok(current)
}

/// Every cell path whose blob differs between `before` and `after`, at cell granularity: a
/// subtree with the same hash on both sides is never descended into. A cell replaced by a
/// subtree (or the reverse) is the cell's removal plus every cell of the subtree.
fn diff_entries<E>(
    path: &str,
    before: Entry,
    after: Entry,
    load: &mut dyn FnMut(&str, &str) -> Result<Level, E>,
    out: &mut Vec<CellChange>,
) -> Result<(), E> {
    let before = normalize(before);
    let after = normalize(after);

    if before == after {
        return Ok(());
    }

    if !matches!(before, Entry::Tree(_)) && !matches!(after, Entry::Tree(_)) {
        out.push(CellChange {
            path: path.to_string(),
            before: blob_hash(&before),
            after: blob_hash(&after),
        });
        return Ok(());
    }

    if let Entry::Blob(hash) = &before {
        out.push(CellChange { path: path.to_string(), before: Some(hash.clone()), after: None });
    }

    let before_level = level_of(path, &before, load)?;
    let after_level = level_of(path, &after, load)?;

    for name in union_names(&[&before_level, &after_level]) {
        diff_entries(
            &join(path, name),
            before_level.get(name).cloned().unwrap_or(Entry::Absent),
            after_level.get(name).cloned().unwrap_or(Entry::Absent),
            load,
            out,
        )?;
    }

    if let Entry::Blob(hash) = &after {
        out.push(CellChange { path: path.to_string(), before: None, after: Some(hash.clone()) });
    }

    Ok(())
}

fn blob_hash(entry: &Entry) -> Option<String> {
    match entry {
        Entry::Blob(hash) => Some(hash.clone()),
        _ => None,
    }
}

/// The net change from one cells tree to another.
pub fn net_diff(before: Option<&str>, after: Option<&str>) -> Result<Vec<CellChange>, String> {
    let mut changes = Vec::new();
    diff_entries(
        "",
        root_entry(before),
        root_entry(after),
        &mut |path, hash| load_level(path, hash, false),
        &mut changes,
    )?;

    Ok(changes)
}

/// Apply edits to a cells tree, returning the new tree (`None` when it ends up empty). Only the
/// spine above an edited path is rebuilt — every other subtree keeps its hash — and emptied
/// subtrees are pruned. A path may be named once; setting a cell where a subtree is, or
/// beneath a cell, is refused.
pub fn apply_edits(cells: Option<&str>, edits: &[CellEdit]) -> Result<Option<String>, String> {
    let mut seen = BTreeSet::new();

    for edit in edits {
        validate_cell_path(edit.path())?;

        if !seen.insert(edit.path()) {
            return Err(format!("The cell {} is edited twice in one write.", edit.path()));
        }
    }

    let split: Vec<Vec<&str>> = edits.iter().map(|edit| edit.path().split('/').collect()).collect();
    let refs: Vec<(&[&str], &CellEdit)> = split.iter().map(Vec::as_slice).zip(edits).collect();

    apply_level("", cells.map(str::to_string), &refs)
}

fn apply_level(
    path: &str,
    hash: Option<String>,
    edits: &[(&[&str], &CellEdit)],
) -> Result<Option<String>, String> {
    let mut level = match &hash {
        Some(hash) => load_level(path, hash, false)?,
        None => Level::new(),
    };

    let mut groups: BTreeMap<&str, Vec<(&[&str], &CellEdit)>> = BTreeMap::new();

    for (components, edit) in edits {
        groups.entry(components[0]).or_default().push((&components[1..], *edit));
    }

    for (name, group) in groups {
        let child_path = join(path, name);
        let mut current = normalize(level.remove(name).unwrap_or(Entry::Absent));

        // Unsets of this exact path first, then everything beneath it, then sets of it: a cell
        // can become a subtree (unset, then fill) and a subtree a cell (empty, then set) in
        // one write.
        for (rest, edit) in &group {
            if rest.is_empty() && matches!(edit, CellEdit::Unset { .. }) {
                if let Entry::Tree(_) = current {
                    return Err(format!(
                        "{} holds cells beneath it; it is not itself a cell to unset.",
                        child_path
                    ));
                }

                current = Entry::Absent;
            }
        }

        let deeper: Vec<(&[&str], &CellEdit)> =
            group.iter().filter(|(rest, _)| !rest.is_empty()).cloned().collect();

        // Unsetting beneath a cell removes nothing, as unsetting any absent path does.
        let only_unsets = deeper.iter().all(|(_, edit)| matches!(edit, CellEdit::Unset { .. }));

        if !deeper.is_empty() && !(only_unsets && matches!(current, Entry::Blob(_))) {
            let subtree = match &current {
                Entry::Blob(_) => {
                    return Err(format!(
                        "{} is a cell, so nothing can be set beneath it.",
                        child_path
                    ));
                }
                Entry::Tree(hash) => Some(hash.clone()),
                Entry::Absent => None,
            };

            current = match apply_level(&child_path, subtree, &deeper)? {
                Some(hash) => Entry::Tree(hash),
                None => Entry::Absent,
            };
        }

        for (rest, edit) in &group {
            if let (true, CellEdit::Set { blob, .. }) = (rest.is_empty(), edit) {
                if let Entry::Tree(_) = current {
                    return Err(format!(
                        "{} holds cells beneath it, so it cannot itself be a cell.",
                        child_path
                    ));
                }

                current = Entry::Blob(blob.clone());
            }
        }

        if current != Entry::Absent {
            level.insert(name.to_string(), current);
        }
    }

    level.retain(|_, entry| normalize(entry.clone()) != Entry::Absent);

    if level.is_empty() {
        return Ok(None);
    }

    Ok(Some(store_level(&level)?))
}

/// A meta tree's spine, read.
struct Spine {
    /// The `format` blob's hash.
    format: String,

    /// The `cells/` tree, if any.
    cells: Option<String>,
}

/// Why a tree is not a meta tree.
enum SpineFault {
    /// No format marker at all — the shape every pallet written before this format has.
    NoFormat,

    /// A marker, but a spine this build never writes.
    Malformed(String),
}

fn read_spine(tree_hash: &str) -> Result<Result<Spine, SpineFault>, MetaCheckError> {
    let root = object_utils::load_tree_faulted(tree_hash).map_err(MetaCheckError::of_read)?;

    // An older forklift's meta parcel held its records under `.forklift/tracked/`, or nothing
    // at all for a join. Only those shapes read as older; any other tree is a corrupt spine.
    if entry_count(&root) == 0 {
        return Ok(Err(SpineFault::NoFormat));
    }

    let no_spine =
        || Ok(Err(SpineFault::Malformed("its tree has no .forklift/tracked/ spine".to_string())));

    let Some(forklift) = subtree_named(&root, TREE_NAME_FORKLIFT) else {
        return no_spine();
    };
    let forklift = object_utils::load_tree_faulted(&forklift).map_err(MetaCheckError::of_read)?;

    let Some(tracked) = subtree_named(&forklift, TREE_NAME_TRACKED) else {
        return no_spine();
    };
    let tracked = object_utils::load_tree_faulted(&tracked).map_err(MetaCheckError::of_read)?;

    let Some((_, format)) =
        tracked.get_files().find(|(name, _)| name.as_str() == ENTRY_NAME_FORMAT)
    else {
        if subtree_named(&tracked, ENTRY_NAME_FORMAT).is_some() {
            return Ok(Err(SpineFault::Malformed(
                "its format marker is a subtree, not a blob".to_string(),
            )));
        }

        if entry_count(&root) != 1 || entry_count(&forklift) != 1 {
            return Ok(Err(SpineFault::Malformed(
                "its tree holds entries besides .forklift/tracked/".to_string(),
            )));
        }

        return Ok(Err(SpineFault::NoFormat));
    };

    if entry_count(&root) != 1 || entry_count(&forklift) != 1 {
        return Ok(Err(SpineFault::Malformed(
            "its tree holds entries besides .forklift/tracked/".to_string(),
        )));
    }

    if format.item_type != DirEntryType::Normal {
        return Ok(Err(SpineFault::Malformed("its format marker is not a plain blob".to_string())));
    }

    let cells = subtree_named(&tracked, TREE_NAME_CELLS);

    if entry_count(&tracked) != 1 + usize::from(cells.is_some()) {
        return Ok(Err(SpineFault::Malformed(
            "its tree holds entries besides the format marker and cells/".to_string(),
        )));
    }

    if cells.as_deref() == Some(empty_tree_hash()) {
        return Ok(Err(SpineFault::Malformed(
            "its cells/ tree is empty and must be omitted".to_string(),
        )));
    }

    Ok(Ok(Spine { format: format.hash.clone(), cells }))
}

fn subtree_named(tree: &TreeItem, name: &str) -> Option<String> {
    tree.get_subtrees().find(|(entry, _)| entry.as_str() == name).map(|(_, item)| item.hash.clone())
}

fn entry_count(tree: &TreeItem) -> usize {
    tree.get_subtrees().count() + tree.get_files().count()
}

/// Read a parcel's spine as a pallet of the expected kind, refusing the whole pallet loudly on
/// anything this build cannot read. It never falls back.
fn read_pallet_spine(
    pallet: &str,
    parcel_hash: &str,
    expected: MetaKind,
) -> Result<Spine, MetaCheckError> {
    let parcel = object_utils::load_parcel_faulted(parcel_hash).map_err(MetaCheckError::of_read)?;

    let spine = match read_spine(&parcel.tree_hash)? {
        Ok(spine) => spine,
        // The spine is the envelope every build finds its format marker in, so a newer format
        // stays inside it: a tree that is no spine, or an older forklift's shape with no marker,
        // is a verdict on the pallet (no build reads it), never a newer build's.
        Err(SpineFault::NoFormat) => {
            return Err(MetaCheckError::Verdict(format!(
                "The meta pallet @{} has no format marker at {}: it was written by an older forklift, \
            and this one cannot read it.",
                pallet, parcel_hash
            )));
        }
        Err(SpineFault::Malformed(why)) => {
            return Err(MetaCheckError::Verdict(format!(
                "The meta pallet @{} is malformed at {}: {}.",
                pallet, parcel_hash, why
            )));
        }
    };

    check_format(pallet, parcel_hash, &spine, expected)?;

    Ok(spine)
}

fn check_format(
    pallet: &str,
    parcel_hash: &str,
    spine: &Spine,
    expected: MetaKind,
) -> Result<(), MetaCheckError> {
    match parse_format(
        &object_utils::load_blob_faulted(&spine.format).map_err(MetaCheckError::of_read)?.content,
    ) {
        FormatRead::Known(kind) if kind == expected => Ok(()),
        FormatRead::Known(kind) => Err(MetaCheckError::Verdict(format!(
            "The meta pallet @{} holds {} metadata at {}, not {}.",
            pallet,
            kind.as_str(),
            parcel_hash,
            expected.as_str()
        ))),
        FormatRead::Unknown(marker) => Err(MetaCheckError::Newer(format!(
            "The meta pallet @{} is in the format \"{}\" at {}, which this forklift does not know: \
            it was written by a newer forklift.",
            pallet, marker, parcel_hash
        ))),
    }
}

/// Refuse a value table holding any field outside `allowed`.
pub fn value_fields_only(table: &Table, allowed: &[&str]) -> Result<(), String> {
    match table.iter().find(|(field, _)| !allowed.contains(field)) {
        Some((field, _)) => Err(format!("has an unexpected field \"{}\"", field)),
        None => Ok(()),
    }
}

/// A value table's string field, which must be present.
pub fn value_string(table: &Table, field: &str) -> Result<String, String> {
    value_optional_string(table, field)?.ok_or(format!("has no {} field", field))
}

/// A value table's string field, `None` when absent. A present field that is not a string is
/// an error, never an absence.
pub fn value_optional_string(table: &Table, field: &str) -> Result<Option<String>, String> {
    match table.get(field) {
        Some(value) => value
            .as_str()
            .map(|text| Some(text.to_string()))
            .ok_or(format!("has a {} field that is not a string", field)),
        None => Ok(None),
    }
}

/// A value table's integer field, which must be present.
pub fn value_integer(table: &Table, field: &str) -> Result<i64, String> {
    match table.get(field) {
        Some(value) => {
            value.as_integer().ok_or(format!("has a {} field that is not an integer", field))
        }
        None => Err(format!("has no {} field", field)),
    }
}

/// Read the state at a head, tolerantly per cell: an unknown schema or a malformed envelope is
/// reported as that cell's row and never stops the rest. A missing, unknown or mismatched
/// format refuses the whole pallet.
pub fn read_meta_state(
    pallet: &str,
    head: &str,
    rules: &dyn PalletRules,
) -> Result<MetaState, String> {
    let spine = read_pallet_spine(pallet, head, rules.kind())?;
    let mut cells = BTreeMap::new();

    if let Some(root) = &spine.cells {
        collect_cells("", root, rules, &mut cells)?;
    }

    Ok(MetaState { kind: rules.kind(), cells })
}

/// [`read_meta_state`] at the pallet's local head; `None` while the pallet is unborn.
pub fn read_meta_head(pallet: &str, rules: &dyn PalletRules) -> Result<Option<MetaState>, String> {
    match pallet_utils::get_meta_pallet_head(pallet)? {
        Some(head) => read_meta_state(pallet, &head, rules).map(Some),
        None => Ok(None),
    }
}

/// The cell at one path at a head, or `None` when the path holds no cell. Only the path's own
/// levels are loaded.
pub fn read_cell(
    pallet: &str,
    head: &str,
    rules: &dyn PalletRules,
    path: &str,
) -> Result<Option<CellRead>, String> {
    let spine = read_pallet_spine(pallet, head, rules.kind())?;

    read_cell_in(spine.cells.as_deref(), path, rules)
}

/// The `cells/` tree at a head (`None` when the state is empty).
pub fn cells_at(
    pallet: &str,
    head: &str,
    rules: &dyn PalletRules,
) -> Result<Option<String>, String> {
    Ok(read_pallet_spine(pallet, head, rules.kind())?.cells)
}

/// Read one stored cell blob as [`read_meta_state`] would.
pub fn read_cell_blob(blob: &str, rules: &dyn PalletRules) -> Result<CellRead, String> {
    Ok(classify_cell(&object_utils::load_blob(blob)?.content, rules))
}

/// The cell at a path in a `cells/` tree read with [`cells_at`], or `None` when none is there.
pub fn read_cell_in(
    cells: Option<&str>,
    path: &str,
    rules: &dyn PalletRules,
) -> Result<Option<CellRead>, String> {
    read_checked_cell_in(cells, path, rules).map_err(String::from)
}

/// [`read_cell_in`] for a [`PalletRules::check`]: a failed read keeps what the store's answer
/// says of the object, and bytes that read but are not a tree or a blob are a verdict.
pub fn read_checked_cell_in(
    cells: Option<&str>,
    path: &str,
    rules: &dyn PalletRules,
) -> Result<Option<CellRead>, MetaCheckError> {
    match resolve_entry_checked(cells, path)? {
        Entry::Blob(blob) => {
            let blob = object_utils::load_blob_faulted(&blob).map_err(MetaCheckError::of_read)?;

            Ok(Some(classify_cell(&blob.content, rules)))
        }
        _ => Ok(None),
    }
}

/// A changed cell's envelope for a [`PalletRules::check`]: a failed read keeps what the store's
/// answer says of the blob, and a blob that is not a cell is a verdict.
pub fn read_checked_cell(blob: &str) -> Result<CellEnvelope, MetaCheckError> {
    let blob = object_utils::load_blob_faulted(blob).map_err(MetaCheckError::of_read)?;

    parse_cell(&blob.content).map_err(MetaCheckError::Verdict)
}

/// One parcel that changed a cell, as [`cell_history`] reports it.
#[derive(Debug)]
pub struct CellHistoryEntry {
    /// The parcel that changed the cell.
    pub parcel: String,

    /// The cell after the parcel, or `None` when the parcel removed it.
    pub after: Option<CellRead>,
}

/// Every parcel from `head` back to the pallet's root that changed the cell at `path`, newest
/// first. It walks the whole chain, so it runs only when asked for.
pub fn cell_history(
    pallet: &str,
    head: &str,
    rules: &dyn PalletRules,
    path: &str,
) -> Result<Vec<CellHistoryEntry>, String> {
    let mut history = Vec::new();
    let mut cursor = Some(head.to_string());
    let mut newer: Option<(String, Entry)> = None;

    while let Some(hash) = cursor {
        let parcel = object_utils::load_parcel(&hash)?;

        if parcel.parents.len() > 1 {
            return Err(format!(
                "Parcel {} on @{} has {} parents, but a meta pallet is linear.",
                hash,
                pallet,
                parcel.parents.len()
            ));
        }

        let entry =
            resolve_entry(read_pallet_spine(pallet, &hash, rules.kind())?.cells.as_deref(), path)?;

        if let Some((child, child_entry)) = newer.take() {
            if child_entry != entry {
                history.push(history_entry(child, &child_entry, rules)?);
            }
        }

        cursor = parcel.parents.first().cloned();
        newer = Some((hash, entry));
    }

    if let Some((root, entry)) = newer {
        if entry != Entry::Absent {
            history.push(history_entry(root, &entry, rules)?);
        }
    }

    Ok(history)
}

fn history_entry(
    parcel: String,
    entry: &Entry,
    rules: &dyn PalletRules,
) -> Result<CellHistoryEntry, String> {
    let after = match entry {
        Entry::Blob(blob) => Some(classify_cell(&object_utils::load_blob(blob)?.content, rules)),
        _ => None,
    };

    Ok(CellHistoryEntry { parcel, after })
}

fn collect_cells(
    path: &str,
    hash: &str,
    rules: &dyn PalletRules,
    out: &mut BTreeMap<String, CellRead>,
) -> Result<(), String> {
    for (name, entry) in load_level(path, hash, false)? {
        let child = join(path, &name);

        match entry {
            Entry::Tree(subtree) => collect_cells(&child, &subtree, rules, out)?,
            Entry::Blob(blob) => {
                let bytes = object_utils::load_blob(&blob)?.content;
                out.insert(child, classify_cell(&bytes, rules));
            }
            Entry::Absent => {}
        }
    }

    Ok(())
}

fn classify_cell(bytes: &[u8], rules: &dyn PalletRules) -> CellRead {
    match parse_cell(bytes) {
        Ok(envelope) if rules.knows_schema(&envelope.schema) => CellRead::Readable(envelope),
        Ok(envelope) => CellRead::Unknown { stamp: envelope.stamp, schema: envelope.schema },
        Err(why) => CellRead::Malformed(why),
    }
}

/// Store a meta tree: the spine, the given format marker and the cells.
pub(crate) fn store_meta_tree(format_marker: &[u8], cells: Option<&str>) -> Result<String, String> {
    let mut tracked = Level::new();
    tracked.insert(ENTRY_NAME_FORMAT.to_string(), Entry::Blob(store_blob(format_marker)?));

    if let Some(cells) = cells {
        tracked.insert(TREE_NAME_CELLS.to_string(), Entry::Tree(cells.to_string()));
    }

    let forklift =
        Level::from([(TREE_NAME_TRACKED.to_string(), Entry::Tree(store_level(&tracked)?))]);
    let root =
        Level::from([(TREE_NAME_FORKLIFT.to_string(), Entry::Tree(store_level(&forklift)?))]);

    store_level(&root)
}

/// Build and store one parcel over a tree, signed when a signer is given. It does not move any
/// head.
pub(crate) fn stack_meta_parcel(
    tree_hash: String,
    parents: Vec<String>,
    actor: &Operator,
    description: &str,
    signer: Option<&MetaSigner>,
) -> Result<String, String> {
    let timestamp = Utc::now();

    let parcel = Parcel {
        tree_hash,
        parents,
        actions: vec![
            ParcelAction {
                operator: actor.clone(),
                action: ParcelActionType::Author,
                description: None,
                timestamp,
            },
            ParcelAction {
                operator: actor.clone(),
                action: ParcelActionType::Stack,
                description: None,
                timestamp,
            },
        ],
        description: Some(description.to_string()),
    };

    let mut object = LooseObjectBuilder::build_parcel(&parcel);
    object.store()?;

    let Some(signer) = signer else {
        return Ok(object.hash);
    };

    let signature = (signer.sign)(&object.hash)?;

    if signature.key_id != signer.key_id {
        return Err(format!(
            "The meta parcel was to be signed with key {}, but key {} signed it.",
            signer.key_id, signature.key_id
        ));
    }

    sign_utils::store_parcel_signature(&object.hash, &signature)?;

    Ok(object.hash)
}

/// Apply edits to a meta pallet's local head and stack the result as one parcel by `writer`,
/// then move the head. The new parcel passes [`verify_meta_content`] before the head moves, so a
/// write can never leave a head its own reader would refuse — and the head moves only while the
/// trust state it was checked against still stands ([`MetaWriter::preconditions`]), so a key
/// retired, a re-genesis in another bay, or an enroll meanwhile refuses the write rather than
/// landing one. Writes edit only the paths they name: every other cell, including ones this
/// build cannot read, is carried through byte for byte. The caller holds the warehouse lock.
///
/// # Returns
/// * `Ok(Some(hash))` - The new head.
/// * `Ok(None)`       - The edits changed nothing, so nothing was stacked.
/// * `Err(String)`    - If the head cannot be read, an edit is refused, the parcel fails
///   the content check, or the head or the trust state moved meanwhile.
pub fn stack_meta_edits(
    pallet: &str,
    rules: &dyn PalletRules,
    writer: &MetaWriter,
    edits: &[CellEdit],
    actor: &Operator,
    description: &str,
) -> Result<Option<String>, String> {
    let head = pallet_utils::get_meta_pallet_head(pallet)?;

    let cells = match &head {
        Some(head) => read_pallet_spine(pallet, head, rules.kind())?.cells,
        None => None,
    };

    let new_cells = apply_edits(cells.as_deref(), edits)?;

    if new_cells == cells {
        return Ok(None);
    }

    let tree = store_meta_tree(rules.kind().format_marker().as_bytes(), new_cells.as_deref())?;
    let parcel = stack_meta_parcel(
        tree,
        head.iter().cloned().collect(),
        actor,
        description,
        writer.signer(),
    )?;

    verify_meta_content(
        pallet,
        rules,
        writer.office_state(),
        &[],
        Admission::Admit,
        head.as_deref(),
        &parcel,
    )?;
    pallet_utils::update_meta_pallet_head(
        pallet,
        head.as_deref(),
        &parcel,
        &writer.preconditions(),
    )?;

    Ok(Some(parcel))
}

/// Why the content check refused: a verdict on the checked parcels' own history, or a refusal
/// that says nothing of them. An error the check does not classify converts as the second, so
/// only what is stated as a verdict is told as one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaCheckError {
    /// A named check judged the checked parcels' own history: an object of theirs the store
    /// decided about, a tree or cell that reads whole and is not what the format needs, a rule
    /// broken, a signature that decodes and does not verify. Only those checks build one; a
    /// refusal none of them gave is never a verdict.
    Verdict(String),

    /// What the check needs reads whole but is in a format or version this build does not know:
    /// a newer Forklift may have written it, so it is no verdict on the checked parcels, and a
    /// build that knows it judges it.
    Newer(String),

    /// What the checked parcels are checked against, the trust state, refuses as `gap` says,
    /// while the store reads whole: no verdict on the parcels, and nothing a rerun or a reread
    /// changes until that state is settled.
    Trust(String, TrustGap),

    /// It says nothing of the checked parcels: the store could not be read (an environment error,
    /// a pack index heal rebuilds, an absence left undecided), or what they are checked against
    /// (the office chain, a trust or distrust boundary) could not be read or resolved. Any error
    /// not stated as a verdict is this one.
    Untold(String),
}

/// How the trust state a meta pallet is checked against refuses, read whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustGap {
    /// The trust file holds an anchor, but the office is unborn.
    OfficeUnborn,

    /// The office exists, but no trust file holds its anchor.
    AnchorLost,

    /// The office chain does not verify against the anchor: a signature or a key proof that does
    /// not verify, a parcel that oversteps its signer's privileges, a parcel of it the store
    /// decided about, or a signature of it that reads damaged.
    ChainRefused,
}

impl MetaCheckError {
    /// A failed object read, as what the store's answer says of the object.
    pub(crate) fn of_read((message, fault): (String, file_utils::ReadFault)) -> MetaCheckError {
        match fault {
            file_utils::ReadFault::Decided(_) => MetaCheckError::Verdict(message),
            file_utils::ReadFault::Newer => MetaCheckError::Newer(message),
            file_utils::ReadFault::Untold => MetaCheckError::Untold(message),
        }
    }

    /// The same refusal, its message rewritten and its kind kept.
    pub fn map_message(self, rewrite: impl FnOnce(String) -> String) -> MetaCheckError {
        match self {
            MetaCheckError::Verdict(message) => MetaCheckError::Verdict(rewrite(message)),
            MetaCheckError::Newer(message) => MetaCheckError::Newer(rewrite(message)),
            MetaCheckError::Trust(message, gap) => MetaCheckError::Trust(rewrite(message), gap),
            MetaCheckError::Untold(message) => MetaCheckError::Untold(rewrite(message)),
        }
    }

    /// The refusal, phrased for the user.
    pub fn message(&self) -> &str {
        match self {
            MetaCheckError::Verdict(message)
            | MetaCheckError::Newer(message)
            | MetaCheckError::Trust(message, _)
            | MetaCheckError::Untold(message) => message,
        }
    }
}

/// A pallet's rules refusing a parcel of verified, parsed history: a [`MetaCheckError::Verdict`]. Its
/// callers are the rule checks, each over data the check already read whole.
pub(crate) fn broken(message: String) -> MetaCheckError {
    MetaCheckError::Verdict(message)
}

impl From<String> for MetaCheckError {
    fn from(message: String) -> MetaCheckError {
        MetaCheckError::Untold(message)
    }
}

impl From<MetaCheckError> for String {
    fn from(error: MetaCheckError) -> String {
        match error {
            MetaCheckError::Verdict(message)
            | MetaCheckError::Newer(message)
            | MetaCheckError::Trust(message, _)
            | MetaCheckError::Untold(message) => message,
        }
    }
}

impl std::fmt::Display for MetaCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

/// The content check: every parcel from `old_head` (exclusive; `None` checks from the root) to
/// `new_head` must
///
/// - (a) have at most one parent, and descend from `old_head`;
/// - (b) be attributed by the trust state `office` stands for. With an office, it carries a
///   signature that verifies against its key in the office and, if that key is revoked, lies
///   inside the revocation's distrust boundary — or it carries none and is history from before
///   trust: reachable from `legacy_boundary`, the anchor's boundary, by exact ancestry. With no
///   office — a warehouse that never enrolled — it carries no signature. An unsigned parcel's
///   Author and Stack actions name one operator;
/// - (c) stamp every cell it adds or changes, relative to its parent (the empty tree for a
///   root), with that attribution: the signing key, or the declared operator;
/// - (d) keep its parent's format marker, which must be the one these rules name;
/// - (e) write only envelopes that parse, in a canonical tree (valid names, plain cell blobs,
///   no empty subtrees);
/// - (f) satisfy the pallet's own rules.
///
/// Only subtrees whose hash differs from the parent's at the same path are examined. A subtree
/// is never skipped because the same hash was verified somewhere else: a copy to a new path is
/// a change, and its stamps must be the copier's.
///
/// `old_head` is a head that already passed this check. A writer checking the parcel it just
/// signed passes an empty `legacy_boundary`: nothing it stacks under an office is pre-trust.
///
/// A refusal is [`MetaCheckError::Verdict`] only where a named check judged the parcels checked.
pub fn verify_meta_content(
    pallet: &str,
    rules: &dyn PalletRules,
    office: Option<&OfficeState>,
    legacy_boundary: &[String],
    admission: Admission,
    old_head: Option<&str>,
    new_head: &str,
) -> Result<(), MetaCheckError> {
    let verdict = MetaCheckError::Verdict;

    let mut chain: Vec<(String, Parcel)> = Vec::new();
    let mut cursor = new_head.to_string();

    loop {
        if Some(cursor.as_str()) == old_head {
            break;
        }

        let parcel = object_utils::load_parcel_faulted(&cursor).map_err(MetaCheckError::of_read)?;

        if parcel.parents.len() > 1 {
            return Err(verdict(format!(
                "Parcel {} on @{} has {} parents. A meta pallet is linear: every parcel has at \
                most one parent.",
                cursor,
                pallet,
                parcel.parents.len()
            )));
        }

        let parent = parcel.parents.first().cloned();
        chain.push((cursor, parcel));

        match parent {
            Some(parent) => cursor = parent,
            None if old_head.is_some() => {
                return Err(verdict(format!(
                    "The new @{} head {} does not descend from the current head {}.",
                    pallet,
                    new_head,
                    old_head.unwrap()
                )));
            }
            None => break,
        }
    }

    chain.reverse();

    let mut parent_spine = match (old_head, chain.is_empty()) {
        (Some(old_head), false) => Some(read_pallet_spine(pallet, old_head, rules.kind())?),
        _ => None,
    };

    let mut distrust_boundaries = DistrustBoundaryMemo::new();
    let mut legacy = LegacyHistory::new(legacy_boundary);

    for (hash, parcel) in &chain {
        let attribution = match office {
            Some(office) => {
                match verify_meta_signature(pallet, hash, office, &mut distrust_boundaries)? {
                    Some(key) => Attribution::Signed(key),
                    None if legacy.admits(pallet, hash)? => {
                        declared_operator(pallet, hash, parcel)?
                    }
                    None => return Err(unsigned_after_trust(pallet, hash)),
                }
            }
            None => declared_attribution(pallet, hash, parcel)?,
        };
        let stamp = attribution.stamp();

        let spine = match read_spine(&parcel.tree_hash)? {
            Ok(spine) => spine,
            // Verdicts, as `read_pallet_spine` judges them: a newer format stays inside the spine.
            Err(SpineFault::NoFormat) => {
                return Err(verdict(format!(
                    "Parcel {} on @{} has no format marker.",
                    hash, pallet
                )));
            }
            Err(SpineFault::Malformed(why)) => {
                return Err(verdict(format!(
                    "Parcel {} on @{} is malformed: {}.",
                    hash, pallet, why
                )));
            }
        };

        if let Some(parent) = &parent_spine {
            if parent.format != spine.format {
                return Err(verdict(format!(
                    "Parcel {} on @{} changes the pallet's format marker. A meta pallet keeps \
                    its format for its whole history.",
                    hash, pallet
                )));
            }
        }

        check_format(pallet, hash, &spine, rules.kind())?;

        let parent_cells = parent_spine.as_ref().and_then(|parent| parent.cells.clone());
        let mut changes = Vec::new();

        // The walk's own refusals are verdicts on the tree; a level that failed to load keeps
        // what its read said.
        diff_entries(
            "",
            root_entry(parent_cells.as_deref()),
            root_entry(spine.cells.as_deref()),
            &mut |path, hash| load_level_checked(path, hash, true),
            &mut changes,
        )
        .map_err(|error| {
            error.map_message(|why| format!("Parcel {} on @{} is malformed: {}", hash, pallet, why))
        })?;

        for change in &changes {
            let Some(after) = &change.after else { continue };

            let cell = object_utils::load_blob_faulted(after).map_err(MetaCheckError::of_read)?;
            let envelope = parse_cell(&cell.content).map_err(|why| {
                verdict(format!(
                    "Parcel {} on @{} writes a malformed cell at {}: {}.",
                    hash, pallet, change.path, why
                ))
            })?;

            if envelope.stamp != stamp {
                return Err(verdict(format!(
                    "Parcel {} on @{} writes the cell {} stamped {}, but the parcel is {}. A \
                    parcel may only write cells stamped with its own writer.",
                    hash,
                    pallet,
                    change.path,
                    describe_stamp(&envelope.stamp),
                    describe_writer(&attribution)
                )));
            }
        }

        rules
            .check(&ParcelChange {
                parcel: hash,
                attribution,
                office,
                parent_cells: parent_cells.as_deref(),
                cells: spine.cells.as_deref(),
                changes: &changes,
                admission,
            })
            .map_err(|error| {
                error.map_message(|why| {
                    format!("Parcel {} on @{} breaks a rule of the pallet: {}", hash, pallet, why)
                })
            })?;

        parent_spine = Some(spine);
    }

    Ok(())
}

/// The content check for a meta pallet's update, by the store's trust state. With an anchor and
/// an office, the office chain must verify against the anchor and the pallet's new parcels
/// against that office, unsigned ones only inside the anchor's boundary. With neither — a store
/// that never enrolled — the new parcels must be unsigned. An anchor without an office, or an office without an anchor, refuses rather than
/// skipping the check. Returns the verified office, if there is one.
pub fn verify_meta_update(
    pallet: &str,
    rules: &dyn PalletRules,
    admission: Admission,
    anchor: Option<&TrustAnchor>,
    office_head: Option<&str>,
    old_head: Option<&str>,
    new_head: &str,
) -> Result<Option<OfficeState>, MetaCheckError> {
    // The office and the trust state are not the pallet's own history, so their refusals say
    // nothing of its parcels.
    let office = match (anchor, office_head) {
        (Some(anchor), Some(office_head)) => {
            Some(audit_utils::verify_office_chain_memoized(anchor, office_head).map_err(
                |error| match error {
                    audit_utils::OfficeChainError::Newer(message) => MetaCheckError::Newer(message),
                    audit_utils::OfficeChainError::Unreadable(
                        message,
                        audit_utils::ChainFault::Untold,
                    ) => MetaCheckError::Untold(message),
                    // The store decided about part of the office chain, or holds a signature of it
                    // damaged: nothing of the pallet is unread, and the office's history does not verify.
                    audit_utils::OfficeChainError::Unreadable(
                        message,
                        audit_utils::ChainFault::Decided(_),
                    )
                    | audit_utils::OfficeChainError::SignatureDamaged(message)
                    | audit_utils::OfficeChainError::Inauthentic(message)
                    | audit_utils::OfficeChainError::Unauthorized { message, .. } => {
                        MetaCheckError::Trust(message, TrustGap::ChainRefused)
                    }
                },
            )?)
        }
        (None, None) => None,
        (Some(_), None) => {
            return Err(MetaCheckError::Trust(
                format!(
                    "@{} cannot be checked: trust is established but the office is unborn. Lift the \
            office before syncing it.",
                    pallet
                ),
                TrustGap::OfficeUnborn,
            ));
        }
        (None, Some(_)) => {
            return Err(MetaCheckError::Trust(
                format!(
                    "@{} cannot be checked: the office exists but its trust anchor is missing.",
                    pallet
                ),
                TrustGap::AnchorLost,
            ));
        }
    };

    let boundary = anchor.map(|anchor| anchor.boundary.as_slice()).unwrap_or(&[]);
    verify_meta_content(pallet, rules, office.as_ref(), boundary, admission, old_head, new_head)?;

    Ok(office)
}

/// The unsigned parcels a store under an office still admits: those reachable from the anchor's
/// boundary, the history from before trust — the rule `verify_pallet_history` applies to user
/// pallets, by exact ancestry and never by time. The closure is collected only once an unsigned
/// parcel turns up, so an all-signed update never pays for it.
struct LegacyHistory<'b> {
    boundary: &'b [String],

    /// The parcels reachable from the boundary, and the first reference the walk found absent.
    reachable: Option<(HashSet<String>, Option<String>)>,
}

impl<'b> LegacyHistory<'b> {
    fn new(boundary: &'b [String]) -> LegacyHistory<'b> {
        LegacyHistory { boundary, reachable: None }
    }

    /// Whether the boundary reaches the unsigned parcel `hash`, so that it is history from before
    /// trust. A walk that cannot resolve the boundary says nothing of the parcel.
    fn admits(&mut self, pallet: &str, hash: &str) -> Result<bool, MetaCheckError> {
        Ok(self.reaches(pallet, hash)?)
    }

    /// Whether the boundary reaches the parcel `hash`. A walk that crossed an absent reference
    /// refuses instead of answering.
    fn reaches(&mut self, pallet: &str, hash: &str) -> Result<bool, String> {
        if self.reachable.is_none() {
            let (reachable, gaps) =
                audit_utils::collect_reachable_present_noting_gaps(self.boundary)?;
            self.reachable = Some((reachable, gaps.into_iter().next()));
        }

        let (reachable, gap) = self.reachable.as_ref().expect("collected above");

        if reachable.contains(hash) {
            return Ok(true);
        }

        // A walk that crossed an absent reference cannot tell this parcel is outside: the missing
        // object may be what would have put it inside.
        if let Some(missing) = gap {
            return Err(format!(
                "Parcel {} on @{} carries no signature, and this store cannot resolve the trust \
                boundary (boundary parcel {} is not present locally), so it cannot tell whether \
                the parcel predates trust. Verify against a store with the full history.",
                hash, pallet, missing
            ));
        }

        Ok(false)
    }
}

/// Whether a meta pallet's parcels from `old_head` (exclusive; `None` from the root) to `new_head`
/// hold one with no signature that `legacy_boundary`, the anchor's boundary, does not reach:
/// history written here before trust that the anchor does not vouch for. A store under an office
/// refuses such a parcel, so only a replay that signs its cells can bring it to one.
pub fn holds_unvouched_parcels(
    pallet: &str,
    legacy_boundary: &[String],
    old_head: Option<&str>,
    new_head: &str,
) -> Result<bool, String> {
    let mut legacy = LegacyHistory::new(legacy_boundary);
    let mut cursor = Some(new_head.to_string());

    while let Some(hash) = cursor {
        if Some(hash.as_str()) == old_head {
            break;
        }

        if sign_utils::load_raw_parcel_signature(&hash)?.is_none()
            && !legacy.reaches(pallet, &hash)?
        {
            return Ok(true);
        }

        cursor = object_utils::load_parcel(&hash)?.parents.first().cloned();
    }

    Ok(false)
}

/// Rule (b) for a store that never enrolled: the parcel carries no signature, and its Author and
/// Stack actions — every action it has — name one operator, who it is attributed to.
fn declared_attribution<'p>(
    pallet: &str,
    hash: &str,
    parcel: &'p Parcel,
) -> Result<Attribution<'p>, MetaCheckError> {
    // Only a signature that decodes says the parcel was signed: damaged bytes beside it, which a
    // restore mends, say nothing of the parcel.
    let signature = sign_utils::load_raw_parcel_signature(hash)?
        .map(|bytes| sign_utils::decode_stored_parcel_signature_classified(&bytes, hash))
        .transpose()
        .map_err(|refused| match refused {
            sign_utils::SignatureDecode::Newer(message) => MetaCheckError::Newer(message),
            sign_utils::SignatureDecode::Damaged(message) => MetaCheckError::Untold(message),
        })?;
    if signature.is_some() {
        return Err(MetaCheckError::Verdict(format!(
            "Parcel {} on @{} is signed, but this warehouse has no office to verify a key against. \
            Until trust is established, a meta parcel carries no signature.",
            hash, pallet
        )));
    }

    declared_operator(pallet, hash, parcel)
}

/// An unsigned parcel's attribution: the one operator its Author and Stack actions — every
/// action it has — name.
fn declared_operator<'p>(
    pallet: &str,
    hash: &str,
    parcel: &'p Parcel,
) -> Result<Attribution<'p>, MetaCheckError> {
    let authored =
        parcel.actions.iter().any(|action| matches!(action.action, ParcelActionType::Author));
    let stacked =
        parcel.actions.iter().any(|action| matches!(action.action, ParcelActionType::Stack));
    let identifier =
        parcel.actions.first().map(|action| action.operator.identifier.as_str()).unwrap_or("");

    if identifier.is_empty()
        || !authored
        || !stacked
        || parcel.actions.iter().any(|action| action.operator.identifier != identifier)
    {
        return Err(MetaCheckError::Verdict(format!(
            "Parcel {} on @{} carries no signature, and its Author and Stack actions do not name \
            one operator, so it cannot be attributed to anyone.",
            hash, pallet
        )));
    }

    Ok(Attribution::Declared(identifier))
}

/// The refusal of parcel `hash` on `pallet`, which carries no signature in this store and was
/// stacked after trust was established. Nothing the store keeps beside a parcel says it was
/// signed, and its cells do not settle it either: history a warehouse wrote before it took trust
/// from a remote is stamped by its operator and unsigned until a lift re-signs it. So it is no
/// verdict on the parcel, and its refusal names the restore.
fn unsigned_after_trust(pallet: &str, hash: &str) -> MetaCheckError {
    MetaCheckError::Untold(sign_utils::signature_missing(format!(
        "Parcel {} on @{} was stacked after trust was established and carries no signature in \
        this store",
        hash, pallet
    )))
}

/// A cell's stamp, for a refusal.
fn describe_stamp(stamp: &Stamp) -> String {
    match stamp {
        Stamp::Signer(key_id) => format!("with key {}", key_id),
        Stamp::Operator(identifier) => format!("unsigned by operator {}", identifier),
    }
}

/// A parcel's attribution, for a refusal.
fn describe_writer(attribution: &Attribution) -> String {
    match attribution {
        Attribution::Signed(key) => format!("signed with key {}", key.key_id),
        Attribution::Declared(identifier) => {
            format!("unsigned, written by operator {}", identifier)
        }
    }
}

/// Rule (b): the parcel's signature verifies against its key in the office, and a revoked key
/// signed it inside the revocation's distrust boundary. Returns the verified key, or `None` for a
/// parcel with no signature, which only the trust boundary can admit. The caller has already
/// loaded the parcel's body, so only the signature is read here.
fn verify_meta_signature<'o>(
    pallet: &str,
    hash: &str,
    office: &'o OfficeState,
    distrust_boundaries: &mut DistrustBoundaryMemo,
) -> Result<Option<&'o KeyRecord>, MetaCheckError> {
    // A signature or a boundary the store cannot give says nothing of the parcel; only what
    // reads is judged, as the office chain's walk judges its own.
    let signature = sign_utils::load_raw_parcel_signature(hash)?
        .map(|bytes| sign_utils::decode_stored_parcel_signature_classified(&bytes, hash))
        .transpose()
        .map_err(|refused| match refused {
            sign_utils::SignatureDecode::Newer(message) => MetaCheckError::Newer(message),
            // Damage to the signature beside a parcel is no verdict on the parcel: a byte that
            // reads as another version, or a sidecar a restore mends, says nothing of history.
            sign_utils::SignatureDecode::Damaged(message) => MetaCheckError::Untold(message),
        })?;
    // Only a signature that decodes, under a key the office tracks, and does not verify against it
    // is a verdict on the parcel; one whose bytes or key do not decode as one says nothing of it,
    // as a damaged signature does not.
    let trust = match signature {
        None => SignatureTrust::Unsigned,
        Some(signature) => match office.find_key(&signature.key_id) {
            None => SignatureTrust::UnknownKey { key_id: signature.key_id },
            Some(key) => match sign_utils::verify_parcel_signature(
                &key.public_key,
                hash,
                &signature.signature,
            ) {
                Err(why) => {
                    return Err(MetaCheckError::Untold(format!(
                        "The signature of parcel {} on @{} cannot be checked against key {}: {}",
                        hash, pallet, signature.key_id, why
                    )));
                }
                Ok(false) => {
                    return Err(MetaCheckError::Verdict(format!(
                        "The signature of parcel {} does not verify against key {}. The warehouse may \
                    have been tampered with.",
                        hash, signature.key_id
                    )));
                }
                Ok(true) if key.is_active() => {
                    SignatureTrust::Verified { key_id: signature.key_id }
                }
                Ok(true) => SignatureTrust::SignedRevoked { key_id: signature.key_id },
            },
        },
    };
    match trust {
        SignatureTrust::Verified { key_id } => Ok(Some(
            office
                .find_key(&key_id)
                .expect("the office holds the key the signature verified against"),
        )),

        SignatureTrust::SignedRevoked { key_id } => {
            let key = office
                .find_key(&key_id)
                .expect("the office holds the key the signature verified against");

            if distrust_boundaries.vouched(key, hash)? {
                return Ok(Some(key));
            }

            if let Some(missing) = distrust_boundaries.unresolved_head(key)? {
                return Err(MetaCheckError::Untold(format!(
                    "Parcel {} on @{} is signed with revoked key {}: this store cannot resolve \
                    the revocation's distrust boundary (boundary parcel {} is not present \
                    locally), so it cannot tell whether this parcel predates the revocation. \
                    Verify against a store with the full history.",
                    hash, pallet, key_id, missing
                )));
            }

            Err(MetaCheckError::Verdict(format!(
                "Parcel {} on @{} is signed with key {}, which is revoked, and the parcel is \
                outside the revocation's distrust boundary. The key's holder kept signing after \
                the revocation, or the warehouse has been tampered with.",
                hash, pallet, key_id
            )))
        }

        SignatureTrust::Unsigned => Ok(None),

        SignatureTrust::UnknownKey { key_id } => Err(MetaCheckError::Verdict(format!(
            "Parcel {} on @{} is signed with key {}, which the office does not track.",
            hash, pallet, key_id
        ))),
    }
}

/// The three-tree walk over `cells/` trees: every path both sides changed differently since
/// `base` (`None` is the empty tree). It compares entry hashes, and never descends into a subtree
/// both sides agree on. It loads a cell only where two cells would otherwise conflict, to ask
/// whether they are one cell re-signed ([`same_cell_re_signed`], under `office`). It names
/// conflicts; it resolves none.
pub fn detect_conflicts(
    base: Option<&str>,
    ours: Option<&str>,
    theirs: Option<&str>,
    office: Option<&OfficeState>,
) -> Result<WalkOutcome, String> {
    detect_conflicts_with(base, ours, theirs, office, &mut |path, hash| {
        load_level(path, hash, false)
    })
}

fn detect_conflicts_with(
    base: Option<&str>,
    ours: Option<&str>,
    theirs: Option<&str>,
    office: Option<&OfficeState>,
    load: &mut dyn FnMut(&str, &str) -> Result<Level, String>,
) -> Result<WalkOutcome, String> {
    let mut outcome = WalkOutcome { decisions: Vec::new(), conflicts: Vec::new() };
    walk_entry(
        "",
        root_entry(base),
        root_entry(ours),
        root_entry(theirs),
        office,
        load,
        &mut outcome,
    )?;

    Ok(outcome)
}

/// Whether the local cell `ours` and the remote cell `theirs` are one cell re-signed: the same
/// schema and value, `theirs` signed by a key `office` tracks, and both stamps resolving to the
/// same operator — the rule [`restamp_for_replay`] re-signs by, so a cell a replay re-signed
/// matches its local original, written without a key or under a key since rotated. A key
/// revoked as compromised resolves to no operator, and a cell that cannot be loaded or does not
/// parse matches nothing, so the walk reports the conflict it would without this rule.
pub fn same_cell_re_signed(ours: &str, theirs: &str, office: &OfficeState) -> Result<bool, String> {
    let cell = |hash: &str| {
        object_utils::load_blob(hash).ok().and_then(|blob| parse_cell(&blob.content).ok())
    };
    let (Some(ours), Some(theirs)) = (cell(ours), cell(theirs)) else {
        return Ok(false);
    };

    if !matches!(theirs.stamp, Stamp::Signer(_)) {
        return Ok(false);
    }

    let (Some(ours_operator), Some(theirs_operator)) =
        (re_signable_operator(&ours.stamp, office), re_signable_operator(&theirs.stamp, office))
    else {
        return Ok(false);
    };

    Ok(ours_operator == theirs_operator
        && ours.schema == theirs.schema
        && ours.value == theirs.value)
}

/// The operator a cell's stamp lets a replay re-sign for: the one an unsigned cell declares, or
/// the owner of a key `office` tracks that was not revoked as compromised.
fn re_signable_operator<'a>(stamp: &'a Stamp, office: &'a OfficeState) -> Option<&'a str> {
    match stamp {
        Stamp::Operator(identifier) => Some(identifier),
        Stamp::Signer(key_id) => office
            .find_key(key_id)
            .filter(|key| !matches!(key.revocation_reason, Some(RevocationReason::Compromise)))
            .map(|key| key.operator.as_str()),
    }
}

/// [`same_cell_re_signed`] over two entries: both cells, and one cell re-signed. Without an office
/// nothing is re-signed, so entries match only by hash.
fn same_entry_re_signed(
    ours: &Entry,
    theirs: &Entry,
    office: Option<&OfficeState>,
) -> Result<bool, String> {
    match (ours, theirs, office) {
        (Entry::Blob(ours), Entry::Blob(theirs), Some(office)) => {
            same_cell_re_signed(ours, theirs, office)
        }
        _ => Ok(false),
    }
}

/// The walk at one position. Rows apply in order; the first match wins.
///
/// | base | ours | theirs | decision |
/// |---|---|---|---|
/// | any | X | X (both absent included) | take, not descended |
/// | B | B | X | take theirs |
/// | B | X | B | take ours |
/// | no present side is a cell | | | recurse |
/// | B | X | X re-signed | agreement |
/// | B | X | Y | conflict |
///
/// The re-signed row ([`same_cell_re_signed`], under `office`) is the only one that loads a
/// cell: a local cell a replay already re-signed onto the remote, whose head move then failed,
/// is the same change, not a conflict with itself.
///
/// The recurse row asks that no *present* side be a cell, rather than that both ours and
/// theirs be subtrees: an absent side (or one emptied to absence) must still be descended into,
/// so that a delete-versus-modify, or a prune-versus-leave, is decided at the exact path and not
/// one level too coarse. It is not a superset of "both are subtrees": a cell in base that both
/// sides turned into different subtrees is a conflict at the cell's path, never a blend of the
/// two subtrees. Do not widen it with an `||`.
fn walk_entry(
    path: &str,
    base: Entry,
    ours: Entry,
    theirs: Entry,
    office: Option<&OfficeState>,
    load: &mut dyn FnMut(&str, &str) -> Result<Level, String>,
    outcome: &mut WalkOutcome,
) -> Result<(), String> {
    let base = normalize(base);
    let ours = normalize(ours);
    let theirs = normalize(theirs);

    if ours == theirs {
        outcome.decisions.push((path.to_string(), Decision::TakeIdentical));
        return Ok(());
    }

    if base == ours {
        outcome.decisions.push((path.to_string(), Decision::TakeTheirs));
        return Ok(());
    }

    if base == theirs {
        outcome.decisions.push((path.to_string(), Decision::TakeOurs));
        return Ok(());
    }

    if !base.is_blob() && !ours.is_blob() && !theirs.is_blob() {
        outcome.decisions.push((path.to_string(), Decision::Recurse));

        let base_level = level_of(path, &base, load)?;
        let ours_level = level_of(path, &ours, load)?;
        let theirs_level = level_of(path, &theirs, load)?;

        for name in union_names(&[&base_level, &ours_level, &theirs_level]) {
            walk_entry(
                &join(path, name),
                base_level.get(name).cloned().unwrap_or(Entry::Absent),
                ours_level.get(name).cloned().unwrap_or(Entry::Absent),
                theirs_level.get(name).cloned().unwrap_or(Entry::Absent),
                office,
                load,
                outcome,
            )?;
        }

        return Ok(());
    }

    if same_entry_re_signed(&ours, &theirs, office)? {
        outcome.decisions.push((path.to_string(), Decision::ReSigned));
        return Ok(());
    }

    outcome.decisions.push((path.to_string(), Decision::Conflict));
    outcome.conflicts.push(MetaConflict { path: path.to_string(), base, ours, theirs });

    Ok(())
}

/// Plan a replay at the tree level: the local side's net change from `base` to `ours`, as
/// changes to apply on `theirs`. All three are `cells/` trees (`None` is empty).
///
/// A set-then-unset on the local side is no net change, so it can never overwrite a value the
/// remote wrote meanwhile; and every path replayed is one the walk examined. Conflicts refuse
/// the whole replay unless `keep` resolves each of them:
///
/// - `Theirs` drops every local change at or beneath the path, so it also resolves every
///   conflict there. It is accepted on any path with a conflict or a local change at or beneath
///   it — the way to abandon a local edit, or a whole subtree of them.
/// - `Ours` must name a conflicted path exactly, and makes the result there ours's whole value.
///   For a subtree that means re-signing each cell in it that differs from theirs, so one
///   stamped by another operator refuses (`restamp_for_replay`), as any restore of their cell
///   would; `Theirs` is always the way out.
///
/// A `keep` naming a path it cannot apply to is refused, so a stale resolution never passes
/// silently. A local cell theirs already holds re-signed (under `office`, see
/// [`same_cell_re_signed`]) is no change to replay.
pub fn plan_net_changes(
    base: Option<&str>,
    ours: Option<&str>,
    theirs: Option<&str>,
    office: Option<&OfficeState>,
    keep: &BTreeMap<String, KeepSide>,
) -> Result<Vec<CellChange>, ReplayError> {
    let walk = detect_conflicts(base, ours, theirs, office)?;
    let local = net_diff(base, ours)?;

    for (path, side) in keep {
        validate_cell_path(path)?;

        if let Some(other) = keep.keys().find(|other| *other != path && at_or_under(path, other)) {
            return Err(ReplayError::Refused(format!(
                "The resolutions for {} and {} overlap; resolve each path once.",
                other, path
            )));
        }

        match side {
            KeepSide::Ours if !walk.conflicts.iter().any(|conflict| conflict.path == *path) => {
                return Err(ReplayError::Refused(format!(
                    "{} is not in conflict, so there is no remote value to keep ours over.",
                    path
                )));
            }
            KeepSide::Theirs
                if !walk.conflicts.iter().any(|conflict| at_or_under(&conflict.path, path))
                    && !local.iter().any(|change| at_or_under(&change.path, path)) =>
            {
                return Err(ReplayError::Refused(format!(
                    "{} has no local change and no conflict at or beneath it, so there is nothing \
                    to resolve.",
                    path
                )));
            }
            _ => {}
        }
    }

    let unresolved: Vec<MetaConflict> = walk
        .conflicts
        .into_iter()
        .filter(|conflict| {
            !keep.iter().any(|(path, side)| {
                *path == conflict.path
                    || (*side == KeepSide::Theirs && at_or_under(&conflict.path, path))
            })
        })
        .collect();

    if !unresolved.is_empty() {
        return Err(ReplayError::Conflicts(unresolved));
    }

    let mut changes = Vec::new();

    for change in local {
        if keep.keys().any(|path| at_or_under(&change.path, path)) {
            continue;
        }

        let ours_now = resolve_entry(ours, &change.path)?;
        let theirs_now = resolve_entry(theirs, &change.path)?;

        // Both sides already agree here: nothing to replay.
        if ours_now == theirs_now || same_entry_re_signed(&ours_now, &theirs_now, office)? {
            continue;
        }

        if theirs_now != resolve_entry(base, &change.path)? {
            return Err(ReplayError::Refused(format!(
                "{} changed on both sides, yet the walk named no conflict there. This is a bug; \
                nothing was replayed.",
                change.path
            )));
        }

        changes.push(change);
    }

    for (path, side) in keep {
        if *side == KeepSide::Ours {
            diff_entries(
                path,
                resolve_entry(theirs, path)?,
                resolve_entry(ours, path)?,
                &mut |path, hash| load_level(path, hash, false),
                &mut changes,
            )?;
        }
    }

    Ok(changes)
}

/// The `--keep` flags of the one `forklift lower` that drops the local changes at the cell paths
/// `dropped` of the meta pallet `name` and repeats this run's other resolutions (`keep`), in that
/// order. Every drop a command prints is built here: run without one of the resolutions, it would
/// bring back the conflict that resolution settled.
///
/// A resolution is given once per path and never again beneath it ([`plan_net_changes`]), so a
/// drop beneath a resolution becomes "theirs" at the resolution's own path: under "ours", keeping
/// ours there would keep the dropped change. That drops every local change there, which
/// [`DropKeeps::widened`] names. A resolution at or beneath a drop is replaced by it.
pub fn drop_keeps(
    name: &str,
    rules: &dyn PalletRules,
    keep: &BTreeMap<String, KeepSide>,
    dropped: &[String],
) -> DropKeeps {
    let mut drops: Vec<String> = Vec::new();
    let mut widened: Vec<String> = Vec::new();

    for asked in dropped {
        let path = keep.keys().find(|resolved| at_or_under(asked, resolved)).unwrap_or(asked);

        if path != asked {
            let spelled = format!("@{}:{}", name, rules.display_path(path));

            if !widened.contains(&spelled) {
                widened.push(spelled);
            }
        }

        if !drops.contains(path) {
            drops.push(path.clone());
        }
    }

    // A drop beneath another one is part of it, and would overlap it.
    let covered = |path: &str| drops.iter().any(|other| other != path && at_or_under(path, other));
    let drops: Vec<&String> = drops.iter().filter(|path| !covered(path)).collect();

    let flag = |path: &str, side: KeepSide| {
        format!(
            "--keep @{}:{}={}",
            name,
            rules.display_path(path),
            match side {
                KeepSide::Ours => "ours",
                KeepSide::Theirs => "theirs",
            }
        )
    };

    let flags = drops
        .iter()
        .map(|path| flag(path, KeepSide::Theirs))
        .chain(
            keep.iter()
                .filter(|(path, _)| !drops.iter().any(|drop| at_or_under(path, drop)))
                .map(|(path, side)| flag(path, *side)),
        )
        .collect();

    DropKeeps { flags, widened }
}

/// A printed drop ([`drop_keeps`]).
#[derive(Debug, PartialEq, Eq)]
pub struct DropKeeps {
    /// The `--keep` flags of the one `forklift lower` that drops.
    pub flags: Vec<String>,

    /// The resolved paths, as `@<pallet>:<path>`, that a drop beneath them moved up to: the drop
    /// takes every local change there, not only the one asked for.
    pub widened: Vec<String>,
}

impl DropKeeps {
    /// The flags, as one argument string.
    pub fn args(&self) -> String {
        self.flags.join(" ")
    }

    /// The drop's one parenthetical ([`drop_note`]): what it drops beyond the paths asked for,
    /// `also` and then the paths it moved up to.
    pub fn note(&self, also: &[String]) -> String {
        drop_note(also, &self.widened)
    }
}

/// " (which <also>, and also drops every local change at <widened>)" for a printed drop, with
/// either part alone when the other is empty, and nothing when both are: one parenthetical, however
/// many things a drop takes beyond the paths it names.
pub fn drop_note(also: &[String], widened: &[String]) -> String {
    let mut parts: Vec<String> = also.to_vec();

    if !widened.is_empty() {
        parts.push(format!("also drops every local change at {}", widened.join(" and ")));
    }

    match parts.is_empty() {
        true => String::new(),
        false => format!(" (which {})", parts.join(", and ")),
    }
}

/// Turn planned changes into edits stamped by `writer` for `actor`, re-stamping each replayed
/// cell. A cell already carrying the writer's stamp is replayed as it is. A signed writer
/// re-signs any other stamp only when it resolves, in this office, to the signer's own operator:
/// a cell that operator wrote without a key, or one signed by their key that is active or was
/// revoked for retirement — so neither enrolling nor a key rotation wedges a replay. A cell
/// stamped by another operator, by a key revoked as compromised, or — for an unsigned writer —
/// by anyone else at all, cannot honestly be re-stamped, and is refused by path.
pub fn restamp_for_replay(
    changes: &[CellChange],
    writer: &MetaWriter,
    actor: &Operator,
) -> Result<Vec<CellEdit>, String> {
    let own = writer.stamp(actor);
    let mut edits = Vec::new();

    let signing = match writer {
        MetaWriter::Signed { office, signer } => Some((office, &signer.key_id)),
        MetaWriter::Unsigned => None,
    };

    for change in changes {
        let Some(blob) = &change.after else {
            edits.push(CellEdit::Unset { path: change.path.clone() });
            continue;
        };

        let envelope = parse_cell(&object_utils::load_blob(blob)?.content)
            .map_err(|why| format!("The cell {} cannot be replayed: {}.", change.path, why))?;

        if envelope.stamp == own {
            edits.push(CellEdit::Set { path: change.path.clone(), blob: blob.clone() });
            continue;
        }

        let Some((office, signer_key_id)) = signing else {
            return Err(format!(
                "The cell {} is stamped {}, so it cannot be re-stamped by {}. Keep theirs at this \
                path to discard the local change.",
                change.path,
                describe_stamp(&envelope.stamp),
                describe_own(&own)
            ));
        };

        let current = office
            .find_key(signer_key_id)
            .ok_or(format!("The signing key {} is not tracked in the office.", signer_key_id))?;

        match &envelope.stamp {
            Stamp::Operator(identifier) if *identifier != current.operator => {
                return Err(format!(
                    "The cell {} was written without a key by another operator ({}), so it cannot \
                    be re-signed under your key. Keep theirs at this path to discard the local \
                    change.",
                    change.path, identifier
                ));
            }
            Stamp::Operator(_) => {}
            Stamp::Signer(key_id) => {
                let stamp = office.find_key(key_id).ok_or(format!(
                    "The cell {} is stamped with key {}, which the office does not track, so it \
                    cannot be re-signed. Keep theirs at this path to discard the local change.",
                    change.path, key_id
                ))?;

                if stamp.operator != current.operator {
                    return Err(format!(
                        "The cell {} was written by another operator (key {}), so it cannot be \
                        re-signed under your key. Keep theirs at this path to discard the local \
                        change.",
                        change.path, key_id
                    ));
                }

                if matches!(stamp.revocation_reason, Some(RevocationReason::Compromise)) {
                    return Err(format!(
                        "The cell {} is stamped with key {}, which was revoked as compromised, so \
                        it cannot be re-signed. Keep theirs at this path to discard the local \
                        change.",
                        change.path, key_id
                    ));
                }
            }
        }

        // A signer stamp can be longer than the operator stamp it replaces.
        let restamped = encode_cell(&own, &envelope.schema, &envelope.value).map_err(|why| format!(
            "The cell {} cannot be re-signed under your key. {} Keep theirs at this path to discard \
            the local change.",
            change.path, why
        ))?;

        edits.push(CellEdit::Set { path: change.path.clone(), blob: store_blob(&restamped)? });
    }

    Ok(edits)
}

/// A writer's own stamp, for a refusal.
fn describe_own(stamp: &Stamp) -> String {
    match stamp {
        Stamp::Signer(key_id) => format!("your key {}", key_id),
        Stamp::Operator(identifier) => format!("you (operator {}) without a key", identifier),
    }
}

/// What a replay of the local net change onto a remote head would apply, planned before
/// anything is signed.
pub struct ReplayPlan {
    theirs: Option<String>,
    theirs_cells: Option<String>,
    changes: Vec<CellChange>,
}

impl ReplayPlan {
    /// Whether the remote head already holds everything the replay would apply, so there is
    /// nothing to sign: the local side can simply move to it.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// The cells the replay would apply over the remote head.
    pub fn changes(&self) -> &[CellChange] {
        &self.changes
    }

    /// The remote head's `cells/` tree the plan was made over; `None` when it has none.
    pub fn theirs_cells(&self) -> Option<&str> {
        self.theirs_cells.as_deref()
    }
}

/// Plan the replay of the local net change since `base` (the chains' common ancestor, `None`
/// when they share none) onto the remote head `theirs` (see [`plan_net_changes`]), or onto
/// nothing when the remote holds no head yet. `office` is the trust the cells are compared
/// under (see [`same_cell_re_signed`]). Needs no signing key, so a resolution that drops every
/// local change never needs one.
///
/// # Returns
/// * `Ok(ReplayPlan)` - The changes to apply, possibly none.
/// * `Err(..)`        - Unresolved conflicts, or a refusal.
pub fn plan_replay(
    pallet: &str,
    rules: &dyn PalletRules,
    base: Option<&str>,
    ours: &str,
    theirs: Option<&str>,
    office: Option<&OfficeState>,
    keep: &BTreeMap<String, KeepSide>,
) -> Result<ReplayPlan, ReplayError> {
    let base_cells = match base {
        Some(base) => read_pallet_spine(pallet, base, rules.kind())?.cells,
        None => None,
    };
    let ours_cells = read_pallet_spine(pallet, ours, rules.kind())?.cells;
    let theirs_cells = match theirs {
        Some(theirs) => read_pallet_spine(pallet, theirs, rules.kind())?.cells,
        None => None,
    };

    let changes = plan_net_changes(
        base_cells.as_deref(),
        ours_cells.as_deref(),
        theirs_cells.as_deref(),
        office,
        keep,
    )?;

    Ok(ReplayPlan { theirs: theirs.map(str::to_string), theirs_cells, changes })
}

/// Stack a planned replay onto its remote head as one parcel by `writer` whose only parent is
/// that head — or, when the remote holds no head, as a root parcel holding the local cells,
/// which may be none: a pallet whose every local cell was kept as theirs still gets a signed
/// head to replace the unvouched one. The local parcels themselves never leave the clone. The
/// new parcel passes [`verify_meta_content`] against the head before it is returned; no head
/// moves.
///
/// # Returns
/// * `Ok(Some(hash))` - The replayed parcel.
/// * `Ok(None)`       - The remote head already holds the local net change; nothing to replay.
/// * `Err(..)`        - A refusal.
pub fn replay_meta_pallet(
    pallet: &str,
    rules: &dyn PalletRules,
    writer: &MetaWriter,
    plan: &ReplayPlan,
    actor: &Operator,
    description: &str,
) -> Result<Option<String>, ReplayError> {
    let theirs = plan.theirs.as_deref();
    let theirs_cells = &plan.theirs_cells;

    let edits = restamp_for_replay(&plan.changes, writer, actor)?;
    let new_cells = apply_edits(theirs_cells.as_deref(), &edits)?;

    if theirs.is_some() && new_cells == *theirs_cells {
        return Ok(None);
    }

    let tree = store_meta_tree(rules.kind().format_marker().as_bytes(), new_cells.as_deref())?;
    let parcel = stack_meta_parcel(
        tree,
        theirs.into_iter().map(str::to_string).collect(),
        actor,
        description,
        writer.signer(),
    )?;

    verify_meta_content(
        pallet,
        rules,
        writer.office_state(),
        &[],
        Admission::Admit,
        theirs,
        &parcel,
    )
    .map_err(|why| {
        format!(
            "{} An operator the office lets make this change can make it instead{}.",
            why,
            if theirs.is_some() {
                ", or keep theirs at the refused path to discard the local change"
            } else {
                ""
            }
        )
    })?;

    Ok(Some(parcel))
}

/// The newest parcel two linear chains share, or `None` when they share none.
///
/// The two chains are walked a parcel at a time, in turn, so heads that forked recently stop at
/// the fork instead of loading both histories to their roots. What two linear chains share is
/// one suffix, and each walk enters it at the fork, so the first parcel either walk reaches that
/// the other has already passed is the fork itself.
///
/// Linearity is checked only on the parcels walked, down to the fork. Below it, both chains are
/// the history a head was verified with when it was adopted (`verify_meta_content`).
pub fn linear_common_ancestor(a: &str, b: &str) -> Result<Option<String>, String> {
    let mut cursors = [Some(a.to_string()), Some(b.to_string())];
    let mut seen: [HashSet<String>; 2] = [HashSet::new(), HashSet::new()];

    while cursors.iter().any(Option::is_some) {
        for side in 0..2 {
            let Some(hash) = cursors[side].take() else { continue };

            if seen[1 - side].contains(&hash) {
                return Ok(Some(hash));
            }

            let parcel = object_utils::load_parcel(&hash)?;

            if parcel.parents.len() > 1 {
                return Err(format!(
                    "Parcel {} has {} parents, but a meta pallet is linear.",
                    hash,
                    parcel.parents.len()
                ));
            }

            cursors[side] = parcel.parents.first().cloned();
            seen[side].insert(hash);
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::cell_value::Value;
    use ed25519_dalek::{Signer, SigningKey};

    const PALLET: &str = "kv";
    const TEXT: &str = "kv.text 1";

    /// A fresh warehouse root for one test, entered as the active storage-root scope for its
    /// lifetime.
    struct Scratch {
        _scope: crate::globals::StorageRootScope,
        root: std::path::PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Scratch {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "forklift-meta-tree-test-{}-{}-{}",
                name,
                std::process::id(),
                id
            ));
            let _ = crate::util::file_utils::remove_dir_all(&root);
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let scope = crate::globals::StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            Scratch { _scope: scope, root }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = crate::util::file_utils::remove_dir_all(&self.root);
        }
    }

    /// Kv-shaped rules for the substrate's tests: one known schema, and one pallet rule — a
    /// cell under `locked/` may be set once and never changed or removed.
    struct TestRules;

    impl PalletRules for TestRules {
        fn kind(&self) -> MetaKind {
            MetaKind::Kv
        }

        fn knows_schema(&self, schema: &str) -> bool {
            schema == TEXT
        }

        fn check(&self, change: &ParcelChange<'_>) -> Result<(), MetaCheckError> {
            match change
                .changes
                .iter()
                .find(|c| c.path.starts_with("locked/") && c.before.is_some())
            {
                Some(locked) => Err(broken(format!("{} is locked once set", locked.path))),
                None => Ok(()),
            }
        }
    }

    /// An office key: the signing half, and an active record for an operator.
    struct Key {
        signing: SigningKey,
        record: KeyRecord,
    }

    impl Key {
        fn new(operator: &str, seed: u8) -> Key {
            let signing = SigningKey::from_bytes(&[seed; 32]);
            let public = signing.verifying_key();
            let key_id = sign_utils::key_id_for_public_key(public.as_bytes());

            let record = KeyRecord {
                key_id: key_id.clone(),
                operator: operator.to_string(),
                public_key: sign_utils::to_hex(public.as_bytes()),
                issued_at: 1,
                retired_at: None,
                revocation_reason: None,
                distrust_boundary: Vec::new(),
                authorized_by: key_id,
                endorsement: "00".repeat(64),
                proof_of_possession: "00".repeat(64),
            };

            Key { signing, record }
        }

        fn id(&self) -> &str {
            &self.record.key_id
        }

        fn signer(&self) -> MetaSigner<'_> {
            let key_id = self.record.key_id.clone();

            MetaSigner::new(&self.record.key_id, move |hash: &str| {
                Ok(ParcelSignature {
                    key_id: key_id.clone(),
                    signature: self.signing.sign(hash.as_bytes()).to_bytes().to_vec(),
                })
            })
        }

        /// This key's record, revoked for `reason` with the given distrust boundary.
        fn revoked(&self, reason: RevocationReason, boundary: Vec<String>) -> KeyRecord {
            let mut record = self.record.clone();
            record.retired_at = Some(2);
            record.revocation_reason = Some(reason);
            record.distrust_boundary = boundary;

            record
        }
    }

    fn office(keys: &[&KeyRecord]) -> OfficeState {
        OfficeState { users: Vec::new(), keys: keys.iter().map(|key| (*key).clone()).collect() }
    }

    fn actor(identifier: &str) -> Operator {
        Operator { identifier: identifier.to_string() }
    }

    fn text(content: &str) -> Table {
        let mut table = Table::new();
        table.insert("text", content);

        table
    }

    /// The stamp of a cell written under `key_id`.
    fn key_stamp(key_id: &str) -> Stamp {
        Stamp::Signer(key_id.to_string())
    }

    /// Store a `kv.text 1` cell stamped with `key_id`.
    fn cell(key_id: &str, content: &str) -> String {
        store_blob(&encode_cell(&key_stamp(key_id), TEXT, &text(content)).unwrap()).unwrap()
    }

    fn set(path: &str, blob: &str) -> CellEdit {
        CellEdit::Set { path: path.to_string(), blob: blob.to_string() }
    }

    fn unset(path: &str) -> CellEdit {
        CellEdit::Unset { path: path.to_string() }
    }

    /// A cells tree holding exactly these path → blob pairs.
    fn cells(entries: &[(&str, &str)]) -> Option<String> {
        let edits: Vec<CellEdit> = entries.iter().map(|(path, blob)| set(path, blob)).collect();

        apply_edits(None, &edits).unwrap()
    }

    /// A signed kv parcel over `cells` with any parents and format marker, built without the
    /// content check and without moving a head — the shape a hostile writer can produce. The
    /// actor names the signing key, so two signers forging the same content within one clock tick
    /// make two parcels: a parcel carries one signature.
    fn forge(parents: &[&str], format: &str, cells: Option<&str>, signer: &MetaSigner) -> String {
        let tree = store_meta_tree(format.as_bytes(), cells).unwrap();

        stack_meta_parcel(
            tree,
            parents.iter().map(|parent| parent.to_string()).collect(),
            &actor(&format!("forger-{}", signer.key_id)),
            "forged",
            Some(signer),
        )
        .unwrap()
    }

    fn kv() -> String {
        MetaKind::Kv.format_marker()
    }

    /// The cells tree of a parcel.
    fn cells_of(parcel: &str) -> Option<String> {
        read_pallet_spine(PALLET, parcel, MetaKind::Kv).unwrap().cells
    }

    fn verify(office: &OfficeState, old_head: Option<&str>, new_head: &str) -> Result<(), String> {
        verify_meta_content(
            PALLET,
            &TestRules,
            Some(office),
            &[],
            Admission::Admit,
            old_head,
            new_head,
        )
        .map_err(String::from)
    }

    fn write(
        office: &OfficeState,
        key: &Key,
        edits: &[CellEdit],
    ) -> Result<Option<String>, String> {
        stack_meta_edits(
            PALLET,
            &TestRules,
            &signed_writer(office, key),
            edits,
            &actor(&key.record.operator),
            "write",
        )
    }

    /// A writer signing as `key` under `office`, as a client with established trust.
    fn signed_writer<'a>(office: &OfficeState, key: &'a Key) -> MetaWriter<'a> {
        MetaWriter::Signed {
            office: Box::new(VerifiedOffice::unconditioned(office.clone())),
            signer: key.signer(),
        }
    }

    fn signer_of(read: &CellRead) -> &str {
        match read {
            CellRead::Readable(envelope) => envelope.stamp.key_id().expect("a signed cell"),
            other => panic!("expected a readable cell, got {:?}", other),
        }
    }

    // --- The three-tree walk, ported case by case from the spike's matrix. These run on real
    // object-store trees; `merge` replays ours's net change onto theirs at the tree level, so
    // what the spike asserted about its merged tree is asserted here about the replay result.

    fn blob(content: &str) -> String {
        store_blob(content.as_bytes()).unwrap()
    }

    fn b(hash: &str) -> Entry {
        Entry::Blob(hash.to_string())
    }

    fn t(hash: &str) -> Entry {
        Entry::Tree(hash.to_string())
    }

    fn old_tracked_spine(tracked: &str) -> String {
        tree(&[("tracked", t(tracked))])
    }

    fn tree(entries: &[(&str, Entry)]) -> String {
        store_level(
            &entries.iter().map(|(name, entry)| (name.to_string(), entry.clone())).collect(),
        )
        .unwrap()
    }

    fn keep_of(keep: &[(&str, KeepSide)]) -> BTreeMap<String, KeepSide> {
        keep.iter().map(|(path, side)| (path.to_string(), *side)).collect()
    }

    fn merge(
        base: Option<&str>,
        ours: &str,
        theirs: &str,
        keep: &[(&str, KeepSide)],
    ) -> Result<Option<String>, ReplayError> {
        let changes = plan_net_changes(base, Some(ours), Some(theirs), None, &keep_of(keep))?;
        let edits: Vec<CellEdit> = changes
            .into_iter()
            .map(|change| match change.after {
                Some(blob) => CellEdit::Set { path: change.path, blob },
                None => CellEdit::Unset { path: change.path },
            })
            .collect();

        Ok(apply_edits(Some(theirs), &edits)?)
    }

    fn conflict_paths(result: Result<Option<String>, ReplayError>) -> Vec<String> {
        match result {
            Err(ReplayError::Conflicts(conflicts)) => {
                conflicts.into_iter().map(|c| c.path).collect()
            }
            Err(ReplayError::Refused(why)) => panic!("expected conflicts, got a refusal: {}", why),
            Ok(_) => Vec::new(),
        }
    }

    fn at(root: &Option<String>, path: &str) -> Entry {
        resolve_entry(root.as_deref(), path).unwrap()
    }

    fn decision_at(outcome: &WalkOutcome, path: &str) -> Option<Decision> {
        outcome.decisions.iter().find(|(p, _)| p == path).map(|(_, decision)| *decision)
    }

    /// Case 1: unrelated chains (no base) writing different subjects both survive.
    #[test]
    fn case1_disjoint_no_base_first_sync() {
        let _scratch = Scratch::new("case1");
        let open = blob("open");

        let ours = tree(&[("ab", t(&tree(&[("ab11", t(&tree(&[("status", b(&open))])))])))]);
        let theirs = tree(&[("cd", t(&tree(&[("cd22", t(&tree(&[("status", b(&open))])))])))]);

        let merged = merge(None, &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "ab/ab11/status"), b(&open));
        assert_eq!(at(&merged, "cd/cd22/status"), b(&open));
    }

    /// Case 2: both sides changed a cell to the same value — agreement, not a conflict.
    #[test]
    fn case2_identical_convergence() {
        let _scratch = Scratch::new("case2");
        let (draft, open) = (blob("draft"), blob("open"));

        let base = tree(&[("status", b(&draft))]);
        let ours = tree(&[("status", b(&open))]);
        let theirs = tree(&[("status", b(&open))]);

        let merged = merge(Some(&base), &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "status"), b(&open));
    }

    /// Case 3: only ours changed — ours is replayed.
    #[test]
    fn case3_one_sided_change() {
        let _scratch = Scratch::new("case3");
        let (draft, open) = (blob("draft"), blob("open"));

        let base = tree(&[("status", b(&draft))]);
        let ours = tree(&[("status", b(&open))]);
        let theirs = tree(&[("status", b(&draft))]);

        let merged = merge(Some(&base), &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "status"), b(&open));
    }

    /// Case 4: both changed differently — a named conflict, and no value manufactured.
    #[test]
    fn case4_both_changed_different_conflict() {
        let _scratch = Scratch::new("case4");
        let (draft, open, closed) = (blob("draft"), blob("open"), blob("closed"));

        let base = tree(&[("status", b(&draft))]);
        let ours = tree(&[("status", b(&open))]);
        let theirs = tree(&[("status", b(&closed))]);

        assert_eq!(conflict_paths(merge(Some(&base), &ours, &theirs, &[])), vec!["status"]);
    }

    /// Case 5: delete versus modify — a conflict at the cell's own path.
    #[test]
    fn case5_delete_vs_modify_conflict() {
        let _scratch = Scratch::new("case5");
        let (draft, open) = (blob("draft"), blob("open"));

        let base = tree(&[("status", b(&draft))]);
        let ours = tree(&[("status", b(&open))]);
        let theirs = tree(&[]);

        assert_eq!(conflict_paths(merge(Some(&base), &ours, &theirs, &[])), vec!["status"]);
    }

    /// Case 6: a one-sided delete propagates.
    #[test]
    fn case6_one_sided_delete_takes() {
        let _scratch = Scratch::new("case6");
        let draft = blob("draft");

        let base = tree(&[("status", b(&draft))]);
        let ours = tree(&[("status", b(&draft))]);
        let theirs = tree(&[]);

        let merged = merge(Some(&base), &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "status"), Entry::Absent);
    }

    /// Case 7: a one-sided type flip (cell to subtree) is taken whole.
    #[test]
    fn case7_one_sided_type_flip_takes() {
        let _scratch = Scratch::new("case7");
        let (open, noted) = (blob("open"), blob("noted"));
        let alice = tree(&[("alice", b(&noted))]);

        let base = tree(&[("status", b(&open))]);
        let ours = tree(&[("status", b(&open))]);
        let theirs = tree(&[("status", t(&alice))]);

        let merged = merge(Some(&base), &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "status"), t(&alice));
        assert_eq!(at(&merged, "status/alice"), b(&noted));
    }

    /// Case 8: both sides flipped a cell into different subtrees — a conflict at the cell's
    /// path, and keeping ours takes ours's whole subtree, never a blend of the two.
    #[test]
    fn case8_both_sided_type_flip_conflict_then_keep() {
        let _scratch = Scratch::new("case8");
        let (open, a_note, b_note) = (blob("open"), blob("a"), blob("b"));
        let ours_subtree = tree(&[("alice", b(&a_note))]);
        let theirs_subtree = tree(&[("bob", b(&b_note))]);

        let base = tree(&[("status", b(&open))]);
        let ours = tree(&[("status", t(&ours_subtree))]);
        let theirs = tree(&[("status", t(&theirs_subtree))]);

        assert_eq!(conflict_paths(merge(Some(&base), &ours, &theirs, &[])), vec!["status"]);

        let merged = merge(Some(&base), &ours, &theirs, &[("status", KeepSide::Ours)]).unwrap();

        assert_eq!(at(&merged, "status"), t(&ours_subtree));
        assert_eq!(at(&merged, "status/alice"), b(&a_note));
        assert_eq!(at(&merged, "status/bob"), Entry::Absent);
    }

    /// Case 9: a deep subtree both sides agree on is never loaded — asserted on the hashes the
    /// walk asked for, not only on their count.
    #[test]
    fn case9_deep_subtree_short_circuit_never_loads_untouched_sibling() {
        let _scratch = Scratch::new("case9");
        let leaf = blob("unchanged-leaf");
        let mut untouched = tree(&[("leaf", b(&leaf))]);

        for i in 0..4 {
            untouched = tree(&[(&format!("level{}", i), t(&untouched))]);
        }

        let (base_disputed, ours_disputed, theirs_disputed) =
            (blob("base-disputed"), blob("ours-disputed"), blob("theirs-disputed"));

        let base = tree(&[("disputed", b(&base_disputed)), ("untouched", t(&untouched))]);
        let ours = tree(&[("disputed", b(&ours_disputed)), ("untouched", t(&untouched))]);
        let theirs = tree(&[("disputed", b(&theirs_disputed)), ("untouched", t(&untouched))]);

        let mut loaded: Vec<String> = Vec::new();
        let outcome = detect_conflicts_with(
            Some(&base),
            Some(&ours),
            Some(&theirs),
            None,
            &mut |path, hash| {
                loaded.push(hash.to_string());
                load_level(path, hash, false)
            },
        )
        .unwrap();

        let conflicts: Vec<&str> = outcome.conflicts.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(conflicts, vec!["disputed"]);
        assert_eq!(decision_at(&outcome, "untouched"), Some(Decision::TakeIdentical));
        assert!(!loaded.contains(&untouched), "the untouched subtree must never be loaded");
        assert_eq!(loaded.len(), 3, "exactly the three roots are loaded, got {:?}", loaded);
    }

    /// Case 10: disjoint writes colliding in one fan-out bucket are descended into, not
    /// conflicted at, and both survive.
    #[test]
    fn case10_disjoint_writes_sharing_fanout_bucket() {
        let _scratch = Scratch::new("case10");
        let (old, ours_new, theirs_new) = (blob("unchanged"), blob("ours-new"), blob("theirs-new"));
        let ab00 = tree(&[("status", b(&old))]);

        let base_ab = tree(&[("ab00", t(&ab00))]);
        let ours_ab = tree(&[("ab00", t(&ab00)), ("ab11", t(&tree(&[("status", b(&ours_new))])))]);
        let theirs_ab =
            tree(&[("ab00", t(&ab00)), ("ab22", t(&tree(&[("status", b(&theirs_new))])))]);

        let base = tree(&[("ab", t(&base_ab))]);
        let ours = tree(&[("ab", t(&ours_ab))]);
        let theirs = tree(&[("ab", t(&theirs_ab))]);

        let outcome = detect_conflicts(Some(&base), Some(&ours), Some(&theirs), None).unwrap();
        assert!(outcome.conflicts.is_empty(), "spurious conflict: {:?}", outcome.conflicts);
        assert_eq!(decision_at(&outcome, "ab"), Some(Decision::Recurse));

        let merged = merge(Some(&base), &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "ab/ab00/status"), b(&old));
        assert_eq!(at(&merged, "ab/ab11/status"), b(&ours_new));
        assert_eq!(at(&merged, "ab/ab22/status"), b(&theirs_new));
    }

    /// Case 11: one side pruned an emptied subject, the other left it as an empty tree — the
    /// same value under canonical absence, so no conflict.
    #[test]
    fn case11_prune_vs_leave_after_unset() {
        let _scratch = Scratch::new("case11");
        let x = blob("x");
        let empty = tree(&[]);

        let base_ab = tree(&[("ab00", t(&tree(&[("status", b(&x))])))]);
        let ours_ab = tree(&[]);
        let theirs_ab = tree(&[("ab00", t(&empty))]);
        assert_ne!(ours_ab, theirs_ab);

        let base = tree(&[("ab", t(&base_ab))]);
        let ours = tree(&[("ab", t(&ours_ab))]);
        let theirs = tree(&[("ab", t(&theirs_ab))]);

        let merged = merge(Some(&base), &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "ab/ab00"), Entry::Absent);
    }

    /// Case 11b: an explicit empty tree on one side, taken by a take row rather than reached
    /// by recursion, must still read as absence.
    #[test]
    fn case11b_explicit_empty_tree_taken_wholesale_must_still_canonicalize() {
        let _scratch = Scratch::new("case11b");
        let (old, new) = (blob("old"), blob("new"));
        let empty = tree(&[]);

        let base_ab = tree(&[("zz00", b(&old))]);
        let ours_ab = tree(&[("zz00", b(&old)), ("ab00", t(&empty))]);
        let theirs_ab = tree(&[("zz00", b(&new))]);

        let base = tree(&[("ab", t(&base_ab))]);
        let ours = tree(&[("ab", t(&ours_ab))]);
        let theirs = tree(&[("ab", t(&theirs_ab))]);

        let outcome = detect_conflicts(Some(&base), Some(&ours), Some(&theirs), None).unwrap();
        assert!(outcome.conflicts.is_empty(), "conflicts: {:?}", outcome.conflicts);
        assert_eq!(decision_at(&outcome, "ab"), Some(Decision::Recurse));

        let merged = merge(Some(&base), &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "ab/ab00"), Entry::Absent);
        assert_eq!(at(&merged, "ab/zz00"), b(&new));
    }

    /// Case 12: prune-versus-leave composed with a bucket collision in the same bucket.
    #[test]
    fn case12_prune_vs_leave_composed_with_bucket_collision() {
        let _scratch = Scratch::new("case12");
        let (x, brand_new) = (blob("x"), blob("brand-new"));
        let empty = tree(&[]);

        let base_ab = tree(&[("ab00", t(&tree(&[("status", b(&x))])))]);
        let ours_ab = tree(&[("ab11", t(&tree(&[("status", b(&brand_new))])))]);
        let theirs_ab = tree(&[("ab00", t(&empty))]);

        let base = tree(&[("ab", t(&base_ab))]);
        let ours = tree(&[("ab", t(&ours_ab))]);
        let theirs = tree(&[("ab", t(&theirs_ab))]);

        let merged = merge(Some(&base), &ours, &theirs, &[]).unwrap();

        assert_eq!(at(&merged, "ab/ab00"), Entry::Absent);
        assert_eq!(at(&merged, "ab/ab11/status"), b(&brand_new));
    }

    /// Termination: a resolved conflict completes, and the same inputs without the resolution
    /// refuse again — nothing is consumed by the earlier attempt.
    #[test]
    fn termination_keep_completes_without_keep_refuses_again() {
        let _scratch = Scratch::new("termination");
        let (draft, open, closed) = (blob("draft"), blob("open"), blob("closed"));

        let base = tree(&[("status", b(&draft))]);
        let ours = tree(&[("status", b(&open))]);
        let theirs = tree(&[("status", b(&closed))]);

        assert_eq!(conflict_paths(merge(Some(&base), &ours, &theirs, &[])), vec!["status"]);

        let merged = merge(Some(&base), &ours, &theirs, &[("status", KeepSide::Ours)]).unwrap();
        assert_eq!(at(&merged, "status"), b(&open));

        assert_eq!(conflict_paths(merge(Some(&base), &ours, &theirs, &[])), vec!["status"]);
    }

    // --- The cell envelope and the format marker.

    #[test]
    fn one_signer_writing_one_value_gives_identical_bytes() {
        let signer = "a".repeat(64);

        let first = encode_cell(&key_stamp(&signer), TEXT, &text("hello")).unwrap();
        assert_eq!(first, encode_cell(&key_stamp(&signer), TEXT, &text("hello")).unwrap());
        assert_ne!(
            first,
            encode_cell(&key_stamp(&"b".repeat(64)), TEXT, &text("hello")).unwrap(),
            "who said it is part of the cell"
        );

        let parsed = parse_cell(&first).unwrap();
        assert_eq!(parsed.stamp, Stamp::Signer(signer.clone()));
        assert_eq!(parsed.schema, TEXT);
        assert_eq!(parsed.value.get("text").and_then(|item| item.as_str()), Some("hello"));

        // Re-encoding a parsed cell reproduces it, so a re-stamp changes only the signer.
        assert_eq!(encode_cell(&parsed.stamp, &parsed.schema, &parsed.value).unwrap(), first);
        assert_eq!(
            parse_cell(&encode_cell(&key_stamp(&signer), TEXT, &Table::new()).unwrap())
                .unwrap()
                .value,
            Table::new()
        );
    }

    /// A random cell value: keys that need quoting and keys that do not, side by side in the order of
    /// their text and not of their spelling, and strings, integers, booleans, arrays and tables nested
    /// in each other, including the characters a string must escape.
    fn random_table(rng: &mut crate::util::fuzz_bytes::Rng, depth: usize) -> Table {
        const KEYS: [&str; 12] = [
            "text",
            "body",
            "opened_at",
            "a b",
            "ü",
            "x-y",
            "head",
            "n_2",
            "",
            "\u{7f}",
            "\"",
            "~",
        ];
        let mut table = Table::new();
        (0..rng.below(5))
            .for_each(|_| table.insert(KEYS[rng.below(KEYS.len())], random_value(rng, depth)));

        table
    }

    fn random_value(rng: &mut crate::util::fuzz_bytes::Rng, depth: usize) -> Value {
        const TEXTS: [&str; 11] = [
            "",
            "hello",
            "two\nlines",
            "quote \" and back \\ slash",
            "tab\there",
            "\u{1}control\u{7f}",
            "ünïcödé",
            "'single'",
            "#not a comment",
            "\u{85}",
            "\r\u{8}\u{c}",
        ];

        match rng.below(if depth < 3 { 7 } else { 5 }) {
            0 | 1 => TEXTS[rng.below(TEXTS.len())].into(),
            2 | 3 => [0, 7, -3, 1_782_205_234, i64::MAX, i64::MIN][rng.below(6)].into(),
            4 => (rng.below(2) == 0).into(),
            5 => (0..rng.below(4)).map(|_| random_value(rng, depth + 1)).collect::<Vec<_>>().into(),
            _ => random_table(rng, depth + 1).into(),
        }
    }

    /// What a cell is by the general definition: TOML that a TOML parser reads as one stamp, a schema
    /// and a value a cell can hold, and that is spelled as Forklift writes that envelope.
    fn cell_by_definition(bytes: &[u8]) -> Option<CellEnvelope> {
        use toml_edit::Item;

        fn value_of(item: &toml_edit::Value) -> Option<Value> {
            Some(match item {
                toml_edit::Value::String(text) => Value::String(text.value().clone()),
                toml_edit::Value::Integer(number) => Value::Integer(*number.value()),
                toml_edit::Value::Boolean(flag) => Value::Boolean(*flag.value()),
                toml_edit::Value::Array(array) => {
                    Value::Array(array.iter().map(value_of).collect::<Option<_>>()?)
                }
                toml_edit::Value::InlineTable(inline) => {
                    let mut table = Table::new();
                    for (key, item) in inline.iter() {
                        table.insert(key, value_of(item)?);
                    }
                    Value::Table(table)
                }
                toml_edit::Value::Float(_) | toml_edit::Value::Datetime(_) => return None,
            })
        }

        fn levels(item: &toml_edit::Value) -> usize {
            match item {
                toml_edit::Value::Array(array) => 1 + array.iter().map(levels).max().unwrap_or(0),
                toml_edit::Value::InlineTable(inline) => {
                    1 + inline.iter().map(|(_, item)| levels(item)).max().unwrap_or(0)
                }
                _ => 0,
            }
        }

        let document: toml_edit::DocumentMut = std::str::from_utf8(bytes).ok()?.parse().ok()?;
        let text = |field: &str| document.get(field).and_then(Item::as_str).map(str::to_string);
        let stamp = match (text("signer"), text("operator")) {
            (Some(key_id), None)
                if key_id.len() == 64
                    && key_id.bytes().all(|b| b"0123456789abcdef".contains(&b)) =>
            {
                Stamp::Signer(key_id)
            }
            (None, Some(operator)) if !operator.is_empty() => Stamp::Operator(operator),
            _ => return None,
        };
        let schema = text("schema").filter(|schema| !schema.is_empty())?;

        // A nested table with a header of its own, or an array of them, is never Forklift's spelling.
        let mut value = Table::new();
        for (key, item) in document.get("value")?.as_table()?.iter() {
            let item = item.as_value().filter(|item| levels(item) <= 32)?;
            value.insert(key, value_of(item)?);
        }

        let envelope = CellEnvelope { stamp, schema, value };
        (bytes.len() <= 524_288
            && spell_cell(&envelope.stamp, &envelope.schema, &envelope.value) == bytes)
            .then_some(envelope)
    }

    /// An envelope's data as `toml_data` words it, walked without the writer under test.
    fn cell_data(envelope: &CellEnvelope) -> String {
        fn of_value(value: &Value) -> String {
            match value {
                Value::String(text) => format!("s{:?}", text),
                Value::Integer(number) => format!("i{}", number),
                Value::Boolean(flag) => format!("b{}", flag),
                Value::Array(values) => {
                    format!("[{}]", values.iter().map(of_value).collect::<Vec<_>>().join(","))
                }
                Value::Table(table) => of_table(table),
            }
        }

        fn of_table(table: &Table) -> String {
            format!(
                "{{{}}}",
                table
                    .iter()
                    .map(|(key, value)| format!("{:?}:{}", key, of_value(value)))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }

        let value = of_table(&envelope.value);
        match &envelope.stamp {
            Stamp::Signer(id) => format!(
                "{{\"schema\":s{:?},\"signer\":s{:?},\"value\":{}}}",
                envelope.schema, id, value
            ),
            Stamp::Operator(id) => format!(
                "{{\"operator\":s{:?},\"schema\":s{:?},\"value\":{}}}",
                id, envelope.schema, value
            ),
        }
    }

    /// `parse_cell` accepts `bytes` exactly when the general definition does, and reads the same data
    /// from them. Answers whether it did.
    fn reads_as_defined(bytes: &[u8]) -> bool {
        let shown = String::from_utf8_lossy(bytes);
        let read = parse_cell(bytes);
        let defined = cell_by_definition(bytes);
        assert_eq!(read.is_ok(), defined.is_some(), "{:?}: {:?}", shown, read);

        if let Ok(read) = &read {
            assert_eq!(
                cell_data(read),
                crate::util::fuzz_bytes::toml_data(&shown).unwrap(),
                "{:?}",
                shown
            );
        }

        read.is_ok()
    }

    /// Any bytes `parse_cell` accepts are exactly what `encode_cell` writes for the envelope they
    /// parsed to. A cell is content named by its hash and signed through its parcel, so a second
    /// spelling of one value would be a second cell carrying the first one's meaning: it would read
    /// as a disagreement in the sync walk, and slip past anything naming the first.
    ///
    /// Each fixture is re-spelled by a rewrite that keeps its data (checked independently with
    /// `toml_data`), damaged at random, or cut short, and every text is also held to what a general
    /// TOML parser makes of it ([`reads_as_defined`]), since the reader is Forklift's own. Revert: let
    /// `parse_cell` accept a cell that does not re-encode to its own bytes → a respelling parses and
    /// the property fails.
    #[test]
    fn every_accepted_cell_is_in_its_canonical_form() {
        use crate::util::fuzz_bytes::{RESPELLINGS, Rng, mutate, respell_toml, toml_data};

        let mut rng = Rng::new(0xCE11_0001);
        let mut respelled: BTreeMap<&str, usize> = BTreeMap::new();

        for _ in 0..12_000 {
            let stamp = if rng.below(2) == 0 {
                key_stamp(&format!("{:064x}", rng.next_u64()))
            } else {
                Stamp::Operator("alice".to_string())
            };
            let schema = ["kv.text 1", "haul.opened 1", "newer.shape 9"][rng.below(3)];
            let fixture = encode_cell(&stamp, schema, &random_table(&mut rng, 0)).unwrap();
            let parsed = parse_cell(&fixture)
                .unwrap_or_else(|e| panic!("{}: {}", String::from_utf8_lossy(&fixture), e));
            assert_eq!(
                encode_cell(&parsed.stamp, &parsed.schema, &parsed.value).unwrap(),
                fixture,
                "a written cell does not round-trip"
            );
            assert!(reads_as_defined(&fixture));

            let text = String::from_utf8(fixture.clone()).unwrap();
            let form = rng.below(8);
            let bytes = if form < 2 {
                let mut bytes = fixture.clone();
                mutate(&mut bytes, &mut rng);
                bytes
            } else if form == 2 {
                fixture[..rng.below(fixture.len())].to_vec()
            } else {
                let (kind, rewritten) = respell_toml(&text, &mut rng);
                if rewritten != text
                    && toml_data(&rewritten).is_some()
                    && toml_data(&rewritten) == toml_data(&text)
                {
                    *respelled.entry(kind).or_default() += 1;
                }
                rewritten.into_bytes()
            };

            reads_as_defined(&bytes);
            let Ok(parsed) = parse_cell(&bytes) else { continue };
            let rebuilt = encode_cell(&parsed.stamp, &parsed.schema, &parsed.value).unwrap();
            assert!(
                rebuilt == bytes,
                "a second spelling of a cell was accepted\n  in : {:?}\n  out: {:?}",
                String::from_utf8_lossy(&bytes),
                String::from_utf8_lossy(&rebuilt)
            );
        }

        // The property is only as strong as the second spellings it was offered.
        for kind in RESPELLINGS {
            assert!(
                respelled.get(kind).copied().unwrap_or(0) >= 20,
                "too few {} respellings: {:?}",
                kind,
                respelled
            );
        }
    }

    #[test]
    fn a_cell_envelope_parses_strictly() {
        let signer = "a".repeat(64);
        let good =
            format!("signer = \"{}\"\nschema = \"{}\"\n[value]\ntext = \"x\"\n", signer, TEXT);
        assert!(parse_cell(good.as_bytes()).is_ok());

        const SPELLING: &str = "the cell is not spelled the one way Forklift writes it (a signer or an operator, \
            a schema, then its value with the keys sorted and the strings and numbers in their plain form)";
        let bad = [
            ("signer = [".to_string(), SPELLING),
            (format!("schema = \"{}\"\n[value]\n", TEXT), SPELLING),
            (
                format!(
                    "signer = \"{}\"\noperator = \"alice\"\nschema = \"{}\"\n[value]\n",
                    signer, TEXT
                ),
                SPELLING,
            ),
            (format!("schema = \"{}\"\nsigner = \"{}\"\n[value]\n", TEXT, signer), SPELLING),
            (
                format!("signer = \"abc\"\nschema = \"{}\"\n[value]\n", TEXT),
                "the cell's signer \"abc\" is not a key id",
            ),
            (
                format!("signer = \"{}\"\nschema = \"{}\"\n[value]\n", "A".repeat(64), TEXT),
                &format!("the cell's signer \"{}\" is not a key id", "A".repeat(64)),
            ),
            (
                format!("operator = \"\"\nschema = \"{}\"\n[value]\n", TEXT),
                "the cell's operator is empty",
            ),
            (format!("signer = \"{}\"\n[value]\n", signer), SPELLING),
            (
                format!("signer = \"{}\"\nschema = \"\"\n[value]\n", signer),
                "the cell's schema is empty",
            ),
            (format!("signer = \"{}\"\nschema = \"{}\"\n", signer, TEXT), SPELLING),
            (format!("signer = \"{}\"\nschema = \"{}\"\nvalue = 1\n", signer, TEXT), SPELLING),
            (
                format!("signer = \"{}\"\nschema = \"{}\"\nat = 1\n[value]\n", signer, TEXT),
                SPELLING,
            ),
            (format!("{}[value]\n", good), SPELLING),
            // What the reader takes and the comparison with the writer refuses.
            (good.replace("text", "\"text\""), SPELLING),
            (good.replace("\"x\"", "\"\\u0078\""), SPELLING),
            (good.replace("\"x\"", "\"\\u001f\""), SPELLING),
            (good.replace("\"x\"", "\"\\u000A\""), SPELLING),
            (good.replace("\"x\"", "007"), SPELLING),
            (good.replace("\"x\"", "-0"), SPELLING),
        ];

        for (cell, why) in bad {
            assert_eq!(parse_cell(cell.as_bytes()).map(drop).unwrap_err(), why, "{:?}", cell);
            assert!(!reads_as_defined(cell.as_bytes()));
        }
    }

    #[test]
    fn a_cell_nested_too_deep_is_neither_written_nor_read() {
        let stamp = Stamp::Operator("alice".to_string());
        let nested = |depth: usize| {
            let mut table = Table::new();
            table
                .insert("a", (0..depth).fold(Value::from(0), |inner, _| Value::Array(vec![inner])));
            table
        };

        let deepest = encode_cell(&stamp, TEXT, &nested(32)).unwrap();
        assert!(reads_as_defined(&deepest));

        assert_eq!(
            encode_cell(&stamp, TEXT, &nested(33)).map(drop).unwrap_err(),
            "This metadata entry nests more than 32 levels deep."
        );
        let deeper = String::from_utf8(deepest).unwrap().replace("[0]", "[[0]]");
        assert_eq!(
            parse_cell(deeper.as_bytes()).map(drop).unwrap_err(),
            "the cell nests more than 32 levels deep"
        );
        assert!(!reads_as_defined(deeper.as_bytes()));
    }

    #[test]
    fn a_cell_over_the_size_limit_is_neither_written_nor_read() {
        // The format's number: a reader with a lower one would refuse what another wrote.
        assert_eq!(MAX_CELL_BYTES, 524_288);

        let stamp = key_stamp(&"a".repeat(64));
        let overhead = encode_cell(&stamp, TEXT, &text("")).unwrap().len();

        let largest = encode_cell(&stamp, TEXT, &text(&"x".repeat(524_288 - overhead))).unwrap();
        assert_eq!(largest.len(), 524_288);
        assert!(parse_cell(&largest).is_ok());

        let why = encode_cell(&stamp, TEXT, &text(&"x".repeat(524_289 - overhead)))
            .map(drop)
            .unwrap_err();
        assert_eq!(
            why,
            "This metadata entry takes 524289 bytes to store; one entry may take at most 524288 bytes."
        );

        let over = String::from_utf8(largest).unwrap().replacen("\"x", "\"xx", 1);
        let why = parse_cell(over.as_bytes()).map(drop).unwrap_err();
        assert_eq!(why, "the cell is 524289 bytes long; a cell may be at most 524288 bytes");

        // The longest custom value fits when its every character is escaped.
        let escaped = text(&"\u{1}".repeat(crate::util::kv_utils::MAX_VALUE_BYTES));
        let bytes = encode_cell(&stamp, TEXT, &escaped).unwrap();
        assert!(parse_cell(&bytes).unwrap().value.to_string() == escaped.to_string());
    }

    #[test]
    fn the_format_marker_matches_exactly() {
        for kind in MetaKind::ALL {
            assert_eq!(parse_format(kind.format_marker().as_bytes()), FormatRead::Known(kind));
        }

        for unknown in [
            "forklift-meta 2 kv",
            "forklift-meta 1 kv\n",
            "forklift-meta 1 KV",
            "forklift-meta 1 notes",
            "",
        ] {
            assert!(
                matches!(parse_format(unknown.as_bytes()), FormatRead::Unknown(_)),
                "{:?}",
                unknown
            );
        }
    }

    #[test]
    fn path_components_are_restricted() {
        for good in ["ab", "v1.2", "a_b-c", "0x"] {
            assert!(validate_component(good).is_ok(), "{}", good);
        }

        for bad in ["", ".", "..", ".forklift", "-x", "a b", "a/b", "é", "a\\b"] {
            assert!(validate_component(bad).is_err(), "{:?}", bad);
        }

        assert!(validate_cell_path("ab/ab01/status").is_ok());
        assert!(validate_cell_path("ab//status").is_err());
    }

    // --- Writes.

    #[test]
    fn a_write_rebuilds_only_the_changed_spine() {
        let _scratch = Scratch::new("write-spine");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);

        let first = write(
            &office,
            &alice,
            &[
                set("ab/ab01/status", &cell(alice.id(), "one")),
                set("cd/cd01/status", &cell(alice.id(), "two")),
            ],
        )
        .unwrap()
        .unwrap();

        let second = write(&office, &alice, &[set("ab/ab02/status", &cell(alice.id(), "three"))])
            .unwrap()
            .unwrap();

        let (before, after) = (cells_of(&first), cells_of(&second));
        assert_eq!(at(&before, "cd"), at(&after, "cd"), "the untouched subtree keeps its hash");
        assert_eq!(at(&before, "ab/ab01"), at(&after, "ab/ab01"));
        assert_ne!(at(&before, "ab"), at(&after, "ab"));

        assert_eq!(object_utils::load_parcel(&second).unwrap().parents, vec![first.clone()]);
        assert_eq!(pallet_utils::get_meta_pallet_head(PALLET).unwrap(), Some(second.clone()));

        // A write that changes nothing stacks nothing.
        let same = cell(alice.id(), "three");
        assert_eq!(write(&office, &alice, &[set("ab/ab02/status", &same)]).unwrap(), None);
        assert_eq!(pallet_utils::get_meta_pallet_head(PALLET).unwrap(), Some(second));
    }

    #[test]
    fn a_write_carries_cells_it_cannot_read_through_byte_for_byte() {
        let _scratch = Scratch::new("write-unknown");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);

        let future =
            store_blob(&encode_cell(&key_stamp(alice.id()), "kv.future 9", &text("?")).unwrap())
                .unwrap();
        write(&office, &alice, &[set("x", &cell(alice.id(), "1")), set("future", &future)])
            .unwrap();
        let head = write(&office, &alice, &[set("y", &cell(alice.id(), "2"))]).unwrap().unwrap();

        assert_eq!(at(&cells_of(&head), "future"), b(&future));

        let state = read_meta_head(PALLET, &TestRules).unwrap().unwrap();
        assert!(
            matches!(&state.cells["future"], CellRead::Unknown { schema, .. } if schema == "kv.future 9")
        );
        assert_eq!(signer_of(&state.cells["x"]), alice.id());
        assert_eq!(signer_of(&state.cells["y"]), alice.id());
    }

    #[test]
    fn edits_refuse_path_clashes_and_allow_type_flips() {
        let _scratch = Scratch::new("edits");
        let x = blob("x");
        let root = cells(&[("subject/key", &x), ("cell", &x)]);

        assert!(
            apply_edits(root.as_deref(), &[set("cell/below", &x)]).is_err(),
            "nothing beneath a cell"
        );
        assert!(
            apply_edits(root.as_deref(), &[set("subject", &x)]).is_err(),
            "a subject is not a cell"
        );
        assert!(
            apply_edits(root.as_deref(), &[unset("subject")]).is_err(),
            "a subject is not a cell to unset"
        );
        assert!(
            apply_edits(root.as_deref(), &[set("a", &x), unset("a")]).is_err(),
            "one edit per path"
        );
        assert!(apply_edits(root.as_deref(), &[set(".hidden", &x)]).is_err(), "a bad component");

        // A cell becomes a subject, and a subject a cell, in one write each.
        let flipped =
            apply_edits(root.as_deref(), &[unset("cell"), set("cell/below", &x)]).unwrap();
        assert_eq!(at(&flipped, "cell/below"), b(&x));

        let back =
            apply_edits(flipped.as_deref(), &[unset("cell/below"), set("cell", &x)]).unwrap();
        assert_eq!(back, root);

        // Emptied subtrees are pruned, all the way up.
        assert_eq!(
            apply_edits(root.as_deref(), &[unset("subject/key"), unset("cell")]).unwrap(),
            None
        );
        assert_eq!(
            apply_edits(root.as_deref(), &[unset("missing/key")]).unwrap(),
            root,
            "unsetting nothing is nothing"
        );
        assert_eq!(
            apply_edits(root.as_deref(), &[unset("cell/below")]).unwrap(),
            root,
            "nor is unsetting beneath a cell"
        );
        assert!(
            apply_edits(root.as_deref(), &[unset("cell/below"), set("cell/other", &x)]).is_err(),
            "a set beneath it still refuses"
        );
    }

    // --- Reads.

    #[test]
    fn reads_are_tolerant_per_cell() {
        let _scratch = Scratch::new("read-cells");
        let alice = Key::new("alice", 1);
        let signer = alice.signer();

        let malformed = blob("signer = [");
        let unknown =
            store_blob(&encode_cell(&key_stamp(alice.id()), "kv.future 9", &text("?")).unwrap())
                .unwrap();
        let root = cells(&[
            ("good", &cell(alice.id(), "ok")),
            ("broken", &malformed),
            ("future", &unknown),
        ]);
        let head = forge(&[], &kv(), root.as_deref(), &signer);

        let state = read_meta_state(PALLET, &head, &TestRules).unwrap();

        assert_eq!(state.cells.len(), 3);
        assert_eq!(signer_of(&state.cells["good"]), alice.id());
        assert!(matches!(&state.cells["broken"], CellRead::Malformed(_)));
        assert!(
            matches!(&state.cells["future"], CellRead::Unknown { schema, .. } if schema == "kv.future 9")
        );
    }

    #[test]
    fn a_format_this_build_cannot_read_refuses_the_whole_pallet() {
        let _scratch = Scratch::new("read-format");
        let alice = Key::new("alice", 1);
        let signer = alice.signer();
        let root = cells(&[("x", &cell(alice.id(), "1"))]);

        // An old-format pallet: the spine, but no marker — whatever sits beneath it.
        let old_tracked = tree(&[("ab", t(&tree(&[("note", b(&blob("old")))])))]);
        let old_tree = tree(&[(".forklift", t(&tree(&[("tracked", t(&old_tracked))])))]);
        let old =
            stack_meta_parcel(old_tree, Vec::new(), &actor("alice"), "old", Some(&signer)).unwrap();
        let error = read_meta_state(PALLET, &old, &TestRules).unwrap_err();
        assert!(error.contains("@kv") && error.contains("older forklift"), "{}", error);

        let newer = forge(&[], "forklift-meta 2 kv", root.as_deref(), &signer);
        let error = read_meta_state(PALLET, &newer, &TestRules).unwrap_err();
        assert!(error.contains("@kv") && error.contains("newer forklift"), "{}", error);

        let tags = forge(&[], &MetaKind::Tags.format_marker(), root.as_deref(), &signer);
        let error = read_meta_state(PALLET, &tags, &TestRules).unwrap_err();
        assert!(error.contains("holds tags metadata"), "{}", error);

        // An older forklift's join parcel had an empty tree.
        let join = stack_meta_parcel(tree(&[]), Vec::new(), &actor("alice"), "join", Some(&signer))
            .unwrap();
        assert!(read_meta_state(PALLET, &join, &TestRules).unwrap_err().contains("older forklift"));

        // Any other shape without a marker is a corrupt spine, not an older forklift's.
        let format_tree = tree(&[("format", t(&tree(&[("x", b(&blob("1")))])))]);
        let corrupt_spines = [
            (
                tree(&[(".forklift", t(&tree(&[("tracked", t(&format_tree))])))]),
                "format marker is a subtree",
            ),
            (tree(&[(".forklift", b(&blob("1")))]), "no .forklift/tracked/ spine"),
            (
                tree(&[(".forklift", t(&tree(&[("tracked", b(&blob("1")))])))]),
                "no .forklift/tracked/ spine",
            ),
            (
                tree(&[("src", t(&tree(&[("main.rs", b(&blob("fn main() {}")))])))]),
                "no .forklift/tracked/ spine",
            ),
            (
                tree(&[(".forklift", t(&old_tracked_spine(&old_tracked))), ("src", b(&blob("1")))]),
                "entries besides",
            ),
        ];

        for (corrupt_tree, why) in corrupt_spines {
            let corrupt = stack_meta_parcel(
                corrupt_tree,
                Vec::new(),
                &actor("alice"),
                "corrupt",
                Some(&signer),
            )
            .unwrap();
            let error = read_meta_state(PALLET, &corrupt, &TestRules).unwrap_err();
            assert!(error.contains(why) && !error.contains("older forklift"), "{}", error);
        }

        // The writer refuses to stack on any of them, too.
        pallet_utils::update_meta_pallet_head(
            PALLET,
            pallet_utils::get_meta_pallet_head(PALLET).unwrap().as_deref(),
            &old,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        let office = office(&[&alice.record]);
        assert!(
            write(&office, &alice, &[set("y", &cell(alice.id(), "2"))])
                .unwrap_err()
                .contains("older forklift")
        );

        let ok = forge(&[], &kv(), root.as_deref(), &signer);
        assert!(read_meta_state(PALLET, &ok, &TestRules).is_ok());
    }

    // --- The content check, rule by rule, each refusal beside the acceptance it borders.

    #[test]
    fn a_signed_chain_of_own_stamps_verifies() {
        let _scratch = Scratch::new("verify-chain");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);

        let first = write(&office, &alice, &[set("a/x", &cell(alice.id(), "1"))]).unwrap().unwrap();
        let second = write(&office, &bob, &[set("b/y", &cell(bob.id(), "2")), unset("a/x")])
            .unwrap()
            .unwrap();

        verify(&office, None, &second).unwrap();
        verify(&office, Some(&first), &second).unwrap();
        verify(&office, Some(&second), &second).unwrap();

        let state = read_meta_state(PALLET, &second, &TestRules).unwrap();
        assert_eq!(state.cells.keys().collect::<Vec<_>>(), vec!["b/y"]);
    }

    #[test]
    fn a_forged_stamp_is_refused() {
        let _scratch = Scratch::new("verify-forged-stamp");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let head = write(&office, &alice, &[set("x", &cell(alice.id(), "1"))]).unwrap().unwrap();
        let base = cells_of(&head).unwrap();

        // Bob writes a value and stamps it as Alice's.
        let forged_cells =
            apply_edits(Some(&base), &[set("z", &cell(alice.id(), "said by alice"))]).unwrap();
        let forged = forge(&[&head], &kv(), forged_cells.as_deref(), &bob.signer());
        let error = verify(&office, Some(&head), &forged).unwrap_err();
        assert!(
            error.contains(" z ") && error.contains(alice.id()) && error.contains(bob.id()),
            "{}",
            error
        );

        // The same write under his own stamp is fine.
        let own_cells =
            apply_edits(Some(&base), &[set("z", &cell(bob.id(), "said by bob"))]).unwrap();
        let own = forge(&[&head], &kv(), own_cells.as_deref(), &bob.signer());
        verify(&office, Some(&head), &own).unwrap();
    }

    #[test]
    fn a_signature_naming_the_right_key_with_invalid_bytes_is_refused() {
        let _scratch = Scratch::new("verify-bad-signature");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let root = cells(&[("x", &cell(alice.id(), "1"))]);

        let parcel = forge(&[], &kv(), root.as_deref(), &alice.signer());
        verify(&office, None, &parcel).unwrap();

        // Alice's key id is public; a signature claiming it proves nothing unless it verifies.
        // A signature is immutable once stored, so the forger replaces the sidecar file itself.
        for bytes in [vec![7u8; 64], bob.signing.sign(parcel.as_bytes()).to_bytes().to_vec()] {
            sign_utils::overwrite_signature_sidecar_for_test(
                &parcel,
                &ParcelSignature { key_id: alice.id().to_string(), signature: bytes },
            );

            let error = verify(&office, None, &parcel).unwrap_err();
            assert!(error.contains("does not verify"), "{}", error);
        }
    }

    #[test]
    fn unsigned_and_unknown_key_parcels_are_refused() {
        let _scratch = Scratch::new("verify-unsigned");
        let (alice, carol) = (Key::new("alice", 1), Key::new("carol", 3));
        let office = office(&[&alice.record]);

        let root = cells(&[("x", &cell(carol.id(), "1"))]);
        let unknown = forge(&[], &kv(), root.as_deref(), &carol.signer());
        let error = verify(&office, None, &unknown).unwrap_err();
        assert!(error.contains("does not track"), "{}", error);

        let tree = store_meta_tree(kv().as_bytes(), root.as_deref()).unwrap();
        let mut object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree,
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        object.store().unwrap();
        let error = verify(&office, None, &object.hash).unwrap_err();
        assert!(error.contains("carries no signature"), "{}", error);
    }

    #[test]
    fn a_revoked_key_signs_only_inside_its_distrust_boundary() {
        let _scratch = Scratch::new("verify-distrust");
        let alice = Key::new("alice", 1);

        let first =
            forge(&[], &kv(), cells(&[("x", &cell(alice.id(), "1"))]).as_deref(), &alice.signer());
        let after_cells = cells(&[("x", &cell(alice.id(), "1")), ("y", &cell(alice.id(), "2"))]);
        let after = forge(&[&first], &kv(), after_cells.as_deref(), &alice.signer());

        for reason in [RevocationReason::Retirement, RevocationReason::Compromise] {
            let revoked = alice.revoked(reason, vec![first.clone()]);
            let office = office(&[&revoked]);

            verify(&office, None, &first).unwrap();

            let error = verify(&office, Some(&first), &after).unwrap_err();
            assert!(error.contains("outside the revocation's distrust boundary"), "{}", error);
            assert!(verify(&office, None, &after).is_err());
        }

        // A boundary this store cannot resolve says so, rather than alleging anything.
        let never = object_utils::hash_object_bytes(b"a boundary head this store never had");
        let office = office(&[&alice.revoked(RevocationReason::Retirement, vec![never.clone()])]);
        let error = verify(&office, None, &first).unwrap_err();
        assert!(error.contains(&never) && error.contains("cannot resolve"), "{}", error);
    }

    #[test]
    fn a_stamp_copied_to_a_new_path_is_refused() {
        let _scratch = Scratch::new("verify-copy-path");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let said = cell(alice.id(), "said by alice");
        let head = write(&office, &alice, &[set("x", &said)]).unwrap().unwrap();

        let copied = forge(
            &[&head],
            &kv(),
            cells(&[("x", &said), ("copy", &said)]).as_deref(),
            &bob.signer(),
        );
        let error = verify(&office, Some(&head), &copied).unwrap_err();
        assert!(error.contains(" copy ") && error.contains(alice.id()), "{}", error);

        // Leaving Alice's cell where it is, unchanged, while adding his own, is fine.
        let beside = forge(
            &[&head],
            &kv(),
            cells(&[("x", &said), ("mine", &cell(bob.id(), "b"))]).as_deref(),
            &bob.signer(),
        );
        verify(&office, Some(&head), &beside).unwrap();
    }

    /// Store a `kv.text 1` cell stamped with the declared operator `operator`, as a warehouse
    /// that never enrolled writes it.
    fn declared_cell(operator: &str, content: &str) -> String {
        store_blob(
            &encode_cell(&Stamp::Operator(operator.to_string()), TEXT, &text(content)).unwrap(),
        )
        .unwrap()
    }

    /// An unsigned kv parcel over `cells` whose actions name `operator`, built without the
    /// content check.
    fn forge_unsigned(parents: &[&str], cells: Option<&str>, operator: &str) -> String {
        let tree = store_meta_tree(kv().as_bytes(), cells).unwrap();

        stack_meta_parcel(
            tree,
            parents.iter().map(|parent| parent.to_string()).collect(),
            &actor(operator),
            "declared",
            None,
        )
        .unwrap()
    }

    /// The content check of a warehouse that never enrolled: no office.
    fn verify_unenrolled(old_head: Option<&str>, new_head: &str) -> Result<(), String> {
        verify_meta_content(PALLET, &TestRules, None, &[], Admission::Admit, old_head, new_head)
            .map_err(String::from)
    }

    #[test]
    fn without_an_office_a_write_is_unsigned_and_stamped_with_its_operator() {
        let _scratch = Scratch::new("unsigned-write");

        let head = stack_meta_edits(
            PALLET,
            &TestRules,
            &MetaWriter::Unsigned,
            &[set("x", &declared_cell("alice", "1"))],
            &actor("alice"),
            "write",
        )
        .unwrap()
        .unwrap();

        verify_unenrolled(None, &head).unwrap();
        assert!(sign_utils::load_raw_parcel_signature(&head).unwrap().is_none());

        let state = read_meta_state(PALLET, &head, &TestRules).unwrap();
        assert!(matches!(&state.cells["x"], CellRead::Readable(envelope)
            if envelope.stamp == Stamp::Operator("alice".to_string())));
        assert_eq!(
            MetaWriter::Unsigned.stamp(&actor("alice")),
            Stamp::Operator("alice".to_string())
        );

        // The writer runs the same check on its own parcel: a cell stamped as someone else
        // refuses before any head moves.
        let error = stack_meta_edits(
            PALLET,
            &TestRules,
            &MetaWriter::Unsigned,
            &[set("y", &declared_cell("bob", "2"))],
            &actor("alice"),
            "write",
        )
        .unwrap_err();
        assert!(error.contains("operator bob") && error.contains("operator alice"), "{}", error);
    }

    #[test]
    fn under_trust_an_unsigned_parcel_is_admitted_only_from_inside_the_boundary() {
        let _scratch = Scratch::new("verify-legacy");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);
        let under = |boundary: &[String], old: Option<&str>, new: &str| {
            verify_meta_content(
                PALLET,
                &TestRules,
                Some(&office),
                boundary,
                Admission::Admit,
                old,
                new,
            )
            .map_err(String::from)
        };

        let first =
            forge_unsigned(&[], cells(&[("x", &declared_cell("alice", "1"))]).as_deref(), "alice");
        let second_cells = apply_edits(
            Some(&cells_of(&first).unwrap()),
            &[set("y", &declared_cell("alice", "2"))],
        )
        .unwrap();
        let second = forge_unsigned(&[&first], second_cells.as_deref(), "alice");

        // Reachable from the boundary: written before the warehouse enrolled.
        under(std::slice::from_ref(&first), None, &first).unwrap();
        under(std::slice::from_ref(&second), None, &second).unwrap();

        // Stacked past it, or with no boundary at all, it was written after trust.
        for (boundary, refused) in [(vec![first.clone()], &second), (Vec::new(), &first)] {
            let error = under(&boundary, None, &second).unwrap_err();
            assert!(
                error.contains(refused.as_str()) && error.contains("after trust was established"),
                "{}",
                error
            );
        }

        // Stamped by its operator, as history written before the warehouse took trust is until a
        // lift re-signs it, it is still no verdict: the coded refusal naming the backup.
        // Mutation: read an operator-stamped unsigned parcel as a verdict → the `let` below
        // panics with a Verdict, red.
        let judged = verify_meta_content(
            PALLET,
            &TestRules,
            Some(&office),
            std::slice::from_ref(&first),
            Admission::Admit,
            None,
            &second,
        );
        let Err(MetaCheckError::Untold(untold)) = judged else {
            panic!("{:?}", judged.map_err(String::from))
        };
        let (code, message, next) = crate::error::deframe(&untold).unwrap();
        assert_eq!(code, "signature_missing", "{}", untold);
        assert!(
            message.contains("carries no signature in this store")
                && message.contains("clone the warehouse again from a remote you trust"),
            "{}",
            message
        );
        assert_eq!(next, "");

        // A signed parcel continues the pre-trust history, leaving its cells as they are.
        let signed_cells =
            apply_edits(Some(&cells_of(&first).unwrap()), &[set("z", &cell(alice.id(), "3"))])
                .unwrap();
        let signed = forge(&[&first], &kv(), signed_cells.as_deref(), &alice.signer());
        under(std::slice::from_ref(&first), Some(&first), &signed).unwrap();
        under(std::slice::from_ref(&first), None, &signed).unwrap();

        // Inside the boundary a parcel is still judged as declared: a cell naming another
        // operator refuses.
        let forged_cells =
            apply_edits(Some(&cells_of(&first).unwrap()), &[set("w", &declared_cell("bob", "4"))])
                .unwrap();
        let forged = forge_unsigned(&[&first], forged_cells.as_deref(), "alice");
        let error = under(std::slice::from_ref(&forged), None, &forged).unwrap_err();
        assert!(error.contains("operator bob"), "{}", error);

        // A boundary this store cannot resolve says so, rather than alleging anything.
        let never = object_utils::hash_object_bytes(b"a boundary head this store never had");
        let error = under(std::slice::from_ref(&never), None, &first).unwrap_err();
        assert!(error.contains(&never) && error.contains("cannot resolve"), "{}", error);
    }

    #[test]
    fn a_declared_cell_naming_another_operator_is_refused() {
        let _scratch = Scratch::new("verify-declared-forged");
        let head =
            forge_unsigned(&[], cells(&[("x", &declared_cell("alice", "1"))]).as_deref(), "alice");
        verify_unenrolled(None, &head).unwrap();
        let base = cells_of(&head).unwrap();

        // Bob writes a value and declares it Alice's.
        let forged_cells =
            apply_edits(Some(&base), &[set("z", &declared_cell("alice", "said by alice"))])
                .unwrap();
        let forged = forge_unsigned(&[&head], forged_cells.as_deref(), "bob");
        let error = verify_unenrolled(Some(&head), &forged).unwrap_err();
        assert!(
            error.contains(" z ")
                && error.contains("operator alice")
                && error.contains("operator bob"),
            "{}",
            error
        );

        // The same write under his own name is fine.
        let own_cells =
            apply_edits(Some(&base), &[set("z", &declared_cell("bob", "said by bob"))]).unwrap();
        let own = forge_unsigned(&[&head], own_cells.as_deref(), "bob");
        verify_unenrolled(Some(&head), &own).unwrap();

        // A parcel whose Author and Stack name different operators is attributed to nobody, so
        // a cell stamped with either one refuses.
        for (stamped, missing) in
            [("alice", None), ("alice", Some(ParcelActionType::Stack)), ("", None)]
        {
            let tree = store_meta_tree(
                kv().as_bytes(),
                cells(&[("x", &declared_cell(stamped, "1"))]).as_deref(),
            );
            let timestamp = Utc::now();
            let action = |identifier: &str, action: ParcelActionType| ParcelAction {
                operator: actor(identifier),
                action,
                description: None,
                timestamp,
            };
            let actions = match (stamped, &missing) {
                (_, Some(_)) => vec![action("alice", ParcelActionType::Author)],
                ("", None) => {
                    vec![action("", ParcelActionType::Author), action("", ParcelActionType::Stack)]
                }
                _ => vec![
                    action("alice", ParcelActionType::Author),
                    action("bob", ParcelActionType::Stack),
                ],
            };
            let mut object = LooseObjectBuilder::build_parcel(&Parcel {
                tree_hash: tree.unwrap(),
                parents: Vec::new(),
                actions,
                description: None,
            });
            object.store().unwrap();

            let error = verify_unenrolled(None, &object.hash).unwrap_err();
            assert!(error.contains("do not name one operator"), "{}", error);
        }
    }

    #[test]
    fn without_an_office_a_signature_or_a_key_stamp_is_refused() {
        let _scratch = Scratch::new("verify-unenrolled-signed");
        let alice = Key::new("alice", 1);

        // A signed parcel: there is no office to verify its key against.
        let signed =
            forge(&[], &kv(), cells(&[("x", &cell(alice.id(), "1"))]).as_deref(), &alice.signer());
        let error = verify_unenrolled(None, &signed).unwrap_err();
        assert!(error.contains("is signed") && error.contains("no office"), "{}", error);

        // An unsigned parcel carrying a key stamp would let anyone claim a key's authority.
        let stamped =
            forge_unsigned(&[], cells(&[("x", &cell(alice.id(), "1"))]).as_deref(), "alice");
        let error = verify_unenrolled(None, &stamped).unwrap_err();
        assert!(
            error.contains(&format!("with key {}", alice.id())) && error.contains("operator alice"),
            "{}",
            error
        );

        // And the other way: under an office, an unsigned parcel and a declared stamp refuse.
        let office = office(&[&alice.record]);
        let declared =
            forge_unsigned(&[], cells(&[("x", &declared_cell("alice", "1"))]).as_deref(), "alice");
        assert!(verify(&office, None, &declared).unwrap_err().contains("carries no signature"));
        let mixed = forge(
            &[],
            &kv(),
            cells(&[("x", &declared_cell("alice", "1"))]).as_deref(),
            &alice.signer(),
        );
        let error = verify(&office, None, &mixed).unwrap_err();
        assert!(
            error.contains("unsigned by operator alice") && error.contains(alice.id()),
            "{}",
            error
        );
    }

    #[test]
    fn a_subtree_copied_to_a_new_subject_is_refused() {
        let _scratch = Scratch::new("verify-copy-subject");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let head = write(&office, &alice, &[set("ab/ab01/status", &cell(alice.id(), "approved"))])
            .unwrap()
            .unwrap();

        // The very subtree hash, verified at ab/ab01, placed again at ab/ab02.
        let subject = at(&cells_of(&head), "ab/ab01");
        let copied = tree(&[("ab", t(&tree(&[("ab01", subject.clone()), ("ab02", subject)])))]);
        let forged = forge(&[&head], &kv(), Some(&copied), &bob.signer());

        let error = verify(&office, Some(&head), &forged).unwrap_err();
        assert!(error.contains("ab/ab02/status"), "{}", error);
    }

    #[test]
    fn a_withdrawn_cell_restored_by_another_signer_is_refused() {
        let _scratch = Scratch::new("verify-restore");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let said = cell(alice.id(), "said by alice");

        write(&office, &alice, &[set("x", &said), set("keep", &cell(alice.id(), "k"))]).unwrap();
        let withdrawn = write(&office, &alice, &[unset("x")]).unwrap().unwrap();
        let restored_cells =
            apply_edits(cells_of(&withdrawn).as_deref(), &[set("x", &said)]).unwrap();

        let by_bob = forge(&[&withdrawn], &kv(), restored_cells.as_deref(), &bob.signer());
        let error = verify(&office, Some(&withdrawn), &by_bob).unwrap_err();
        assert!(error.contains(" x ") && error.contains(alice.id()), "{}", error);

        let by_alice = forge(&[&withdrawn], &kv(), restored_cells.as_deref(), &alice.signer());
        verify(&office, Some(&withdrawn), &by_alice).unwrap();
    }

    #[test]
    fn a_parcel_with_two_parents_is_refused() {
        let _scratch = Scratch::new("verify-two-parents");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);

        let left =
            forge(&[], &kv(), cells(&[("x", &cell(alice.id(), "1"))]).as_deref(), &alice.signer());
        let right =
            forge(&[], &kv(), cells(&[("y", &cell(alice.id(), "2"))]).as_deref(), &alice.signer());
        let both = cells(&[("x", &cell(alice.id(), "1")), ("y", &cell(alice.id(), "2"))]);

        let merged = forge(&[&left, &right], &kv(), both.as_deref(), &alice.signer());
        let error = verify(&office, None, &merged).unwrap_err();
        assert!(error.contains("2 parents"), "{}", error);

        let linear = forge(&[&left], &kv(), both.as_deref(), &alice.signer());
        verify(&office, None, &linear).unwrap();

        // A head that does not descend from the verified one is refused as well.
        let error = verify(&office, Some(&right), &linear).unwrap_err();
        assert!(error.contains("does not descend"), "{}", error);
    }

    #[test]
    fn a_format_change_is_refused() {
        let _scratch = Scratch::new("verify-format");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);
        let root = cells(&[("x", &cell(alice.id(), "1"))]);
        let head = forge(&[], &kv(), root.as_deref(), &alice.signer());

        let tags =
            forge(&[&head], &MetaKind::Tags.format_marker(), root.as_deref(), &alice.signer());
        let error = verify(&office, Some(&head), &tags).unwrap_err();
        assert!(error.contains("changes the pallet's format marker"), "{}", error);

        let newer = forge(&[], "forklift-meta 2 kv", root.as_deref(), &alice.signer());
        assert!(verify(&office, None, &newer).unwrap_err().contains("newer forklift"));
        // A marker this build does not know is no verdict on the parcel; one it knows that is not
        // the pallet's own is.
        let typed = |head: &str| {
            verify_meta_content(
                PALLET,
                &TestRules,
                Some(&office),
                &[],
                Admission::Admit,
                None,
                head,
            )
            .unwrap_err()
        };
        assert!(matches!(typed(&newer), MetaCheckError::Newer(_)), "{:?}", typed(&newer));
        // A newer format stays inside the spine every build finds its marker in, so an older
        // forklift's shape with no marker, and a tree that is no spine, are verdicts: an
        // upgrade would lead nowhere.
        let older = stack_meta_parcel(
            tree(&[]),
            Vec::new(),
            &actor("alice"),
            "join",
            Some(&alice.signer()),
        )
        .unwrap();
        assert!(matches!(typed(&older), MetaCheckError::Verdict(_)), "older: {:?}", typed(&older));
        let unknown_tree = tree(&[(".forklift", b(&blob("1")))]);
        let unknown = stack_meta_parcel(
            unknown_tree,
            Vec::new(),
            &actor("alice"),
            "unknown",
            Some(&alice.signer()),
        )
        .unwrap();
        assert!(
            matches!(typed(&unknown), MetaCheckError::Verdict(_)),
            "no spine: {:?}",
            typed(&unknown)
        );
        // So is a signature in a version this build does not read; one in the version it reads
        // that does not parse is damage to the signature, which says nothing of the parcel either:
        // a damaged version byte reads as any version, and a restored signature mends it.
        let signed = forge(&[], &kv(), root.as_deref(), &alice.signer());
        for (version, newer) in [(2, true), (1, false)] {
            let mut bytes = crate::util::byte_utils::number_to_vlq_bytes(version);
            bytes.push(0xff);
            crate::util::file_utils::write_file_atomically(
                &crate::util::taint_utils::DurablePath::loose_signature(&signed).unwrap(),
                &bytes,
            )
            .unwrap();
            let error = typed(&signed);
            assert_eq!(matches!(error, MetaCheckError::Newer(_)), newer, "{:?}", error);
            assert_eq!(matches!(error, MetaCheckError::Untold(_)), !newer, "{:?}", error);
        }

        let other_kind =
            forge(&[], &MetaKind::Tags.format_marker(), root.as_deref(), &alice.signer());
        assert!(verify(&office, None, &other_kind).unwrap_err().contains("holds tags metadata"));

        let same = forge(
            &[&head],
            &kv(),
            cells(&[("x", &cell(alice.id(), "2"))]).as_deref(),
            &alice.signer(),
        );
        verify(&office, Some(&head), &same).unwrap();
    }

    #[test]
    fn a_malformed_envelope_is_refused() {
        let _scratch = Scratch::new("verify-malformed");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);
        let good = cell(alice.id(), "1");
        let head = forge(&[], &kv(), cells(&[("x", &good)]).as_deref(), &alice.signer());

        let broken = forge(
            &[&head],
            &kv(),
            cells(&[("x", &good), ("bad", &blob("signer = ["))]).as_deref(),
            &alice.signer(),
        );
        let error = verify(&office, Some(&head), &broken).unwrap_err();
        assert!(error.contains("malformed cell at bad"), "{}", error);

        // An unknown schema is not malformed: a newer forklift may write it, and it is kept.
        let future =
            store_blob(&encode_cell(&key_stamp(alice.id()), "kv.future 9", &text("?")).unwrap())
                .unwrap();
        let newer = forge(
            &[&head],
            &kv(),
            cells(&[("x", &good), ("future", &future)]).as_deref(),
            &alice.signer(),
        );
        verify(&office, Some(&head), &newer).unwrap();
    }

    #[test]
    fn a_non_canonical_tree_is_refused() {
        let _scratch = Scratch::new("verify-canonical");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);
        let good = cell(alice.id(), "1");

        let empty_subtree = tree(&[("x", b(&good)), ("ab", t(&tree(&[])))]);
        let parcel = forge(&[], &kv(), Some(&empty_subtree), &alice.signer());
        assert!(verify(&office, None, &parcel).unwrap_err().contains("empty subtree"));

        let empty_cells = forge(&[], &kv(), Some(&tree(&[])), &alice.signer());
        assert!(verify(&office, None, &empty_cells).unwrap_err().contains("must be omitted"));

        let hidden = tree(&[(".hidden", b(&good))]);
        let parcel = forge(&[], &kv(), Some(&hidden), &alice.signer());
        assert!(verify(&office, None, &parcel).unwrap_err().contains(".hidden"));

        let mut executable = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        executable.add_child(TreeItem::new(
            "x".to_string(),
            good.clone(),
            DirEntryType::Executable,
        ));
        let mut object = LooseObjectBuilder::build_tree(&executable);
        object.store().unwrap();
        let parcel = forge(&[], &kv(), Some(&object.hash), &alice.signer());
        assert!(verify(&office, None, &parcel).unwrap_err().contains("not a cell"));

        let mut both = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        both.add_child(TreeItem::new("x".to_string(), good.clone(), DirEntryType::Normal));
        both.add_child(TreeItem::new(
            "x".to_string(),
            tree(&[("y", b(&good))]),
            DirEntryType::Tree,
        ));
        let mut object = LooseObjectBuilder::build_tree(&both);
        object.store().unwrap();
        let parcel = forge(&[], &kv(), Some(&object.hash), &alice.signer());
        // The tree decoder itself refuses a name used twice, so the subtree is never shadowed.
        let error = verify(&office, None, &parcel).unwrap_err();
        assert!(error.contains("more than one entry named \"x\""), "{}", error);

        let canonical = forge(&[], &kv(), cells(&[("x", &good)]).as_deref(), &alice.signer());
        verify(&office, None, &canonical).unwrap();
    }

    #[test]
    fn a_pallet_rule_is_enforced_and_a_refused_write_leaves_the_head() {
        let _scratch = Scratch::new("verify-rule");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);

        let head =
            write(&office, &alice, &[set("locked/x", &cell(alice.id(), "1"))]).unwrap().unwrap();

        let error = write(&office, &alice, &[set("locked/x", &cell(alice.id(), "2"))]).unwrap_err();
        assert!(
            error.contains("breaks a rule") && error.contains("locked/x is locked"),
            "{}",
            error
        );
        assert_eq!(pallet_utils::get_meta_pallet_head(PALLET).unwrap(), Some(head.clone()));

        assert!(write(&office, &alice, &[unset("locked/x")]).is_err());
        write(&office, &alice, &[set("open/y", &cell(alice.id(), "3"))]).unwrap().unwrap();
    }

    // --- Replay.

    /// The keys and chains most replay cases share: a root both sides descend from.
    fn shared_root(office: &OfficeState, writer: &Key) -> String {
        write(office, writer, &[set("seed", &cell(writer.id(), "seed"))]).unwrap().unwrap()
    }

    /// Stack a remote parcel on `parent` (built and signed, never the local head).
    fn remote(parent: &str, key: &Key, edits: &[CellEdit]) -> String {
        let cells = apply_edits(cells_of(parent).as_deref(), edits).unwrap();

        forge(&[parent], &kv(), cells.as_deref(), &key.signer())
    }

    fn replay(
        office: &OfficeState,
        ours: &str,
        theirs: &str,
        keep: &[(&str, KeepSide)],
        signer: &Key,
    ) -> Result<Option<String>, ReplayError> {
        let base = linear_common_ancestor(ours, theirs).unwrap();
        let plan = plan_replay(
            PALLET,
            &TestRules,
            base.as_deref(),
            ours,
            Some(theirs),
            Some(office),
            &keep_of(keep),
        )?;

        replay_meta_pallet(
            PALLET,
            &TestRules,
            &signed_writer(office, signer),
            &plan,
            &actor(&signer.record.operator),
            "replay",
        )
    }

    fn refusal(result: Result<Option<String>, ReplayError>) -> String {
        match result {
            Err(ReplayError::Refused(why)) => why,
            other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn a_local_set_then_unset_never_overwrites_a_concurrent_remote_set() {
        let _scratch = Scratch::new("replay-set-unset");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let root = shared_root(&office, &bob);

        let theirs = remote(&root, &bob, &[set("x", &cell(bob.id(), "remote"))]);

        let set_only =
            write(&office, &alice, &[set("x", &cell(alice.id(), "local"))]).unwrap().unwrap();
        assert_eq!(linear_common_ancestor(&set_only, &theirs).unwrap(), Some(root.clone()));
        assert_eq!(conflict_paths(replay(&office, &set_only, &theirs, &[], &alice)), vec!["x"]);

        let set_then_unset = write(&office, &alice, &[unset("x")]).unwrap().unwrap();
        assert!(replay(&office, &set_then_unset, &theirs, &[], &alice).unwrap().is_none());

        let state = read_meta_state(PALLET, &theirs, &TestRules).unwrap();
        assert_eq!(signer_of(&state.cells["x"]), bob.id());
    }

    #[test]
    fn a_replay_lands_the_local_net_change_on_the_remote_head() {
        let _scratch = Scratch::new("replay-basic");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let root = shared_root(&office, &bob);

        let theirs = remote(&root, &bob, &[set("b", &cell(bob.id(), "remote"))]);
        write(&office, &alice, &[set("a", &cell(alice.id(), "draft"))]).unwrap();
        let ours = write(&office, &alice, &[set("a", &cell(alice.id(), "final")), unset("seed")])
            .unwrap()
            .unwrap();

        let replayed = replay(&office, &ours, &theirs, &[], &alice).unwrap().unwrap();

        assert_eq!(object_utils::load_parcel(&replayed).unwrap().parents, vec![theirs.clone()]);
        verify(&office, None, &replayed).unwrap();

        let state = read_meta_state(PALLET, &replayed, &TestRules).unwrap();
        assert_eq!(state.cells.keys().collect::<Vec<_>>(), vec!["a", "b"]);
        assert_eq!(at(&cells_of(&replayed), "a"), b(&cell(alice.id(), "final")));
    }

    #[test]
    fn a_replay_across_a_key_rotation_re_stamps_and_a_compromised_stamp_refuses() {
        let _scratch = Scratch::new("replay-rotation");
        let (old, new, bob) = (Key::new("alice", 1), Key::new("alice", 4), Key::new("bob", 2));
        let before = office(&[&old.record, &new.record, &bob.record]);
        let root = shared_root(&before, &bob);

        let theirs = remote(&root, &bob, &[set("y", &cell(bob.id(), "remote"))]);
        let ours = write(&before, &old, &[set("x", &cell(old.id(), "local"))]).unwrap().unwrap();

        let rotated = office(&[
            &old.revoked(RevocationReason::Retirement, vec![ours.clone()]),
            &new.record,
            &bob.record,
        ]);
        let replayed = replay(&rotated, &ours, &theirs, &[], &new).unwrap().unwrap();

        let state = read_meta_state(PALLET, &replayed, &TestRules).unwrap();
        assert_eq!(signer_of(&state.cells["x"]), new.id(), "re-stamped under the current key");
        assert_eq!(at(&cells_of(&replayed), "x"), b(&cell(new.id(), "local")));
        assert_eq!(signer_of(&state.cells["y"]), bob.id());

        let compromised = office(&[
            &old.revoked(RevocationReason::Compromise, vec![ours.clone()]),
            &new.record,
            &bob.record,
        ]);
        let why = refusal(replay(&compromised, &ours, &theirs, &[], &new));
        assert!(why.contains("The cell x ") && why.contains("compromised"), "{}", why);
    }

    #[test]
    fn another_operators_cell_is_never_re_signed() {
        let _scratch = Scratch::new("replay-other-operator");
        let (alice, bob, carol) = (Key::new("alice", 1), Key::new("bob", 2), Key::new("carol", 3));
        let office = office(&[&alice.record, &bob.record, &carol.record]);
        let root = shared_root(&office, &bob);

        let theirs = remote(&root, &bob, &[set("y", &cell(bob.id(), "remote"))]);

        // Locally, Carol's write arrived from some other remote, then Alice wrote her own.
        let adopted = remote(&root, &carol, &[set("c", &cell(carol.id(), "carol's"))]);
        pallet_utils::update_meta_pallet_head(
            PALLET,
            pallet_utils::get_meta_pallet_head(PALLET).unwrap().as_deref(),
            &adopted,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        let ours =
            write(&office, &alice, &[set("a", &cell(alice.id(), "alice's"))]).unwrap().unwrap();

        let why = refusal(replay(&office, &ours, &theirs, &[], &alice));
        assert!(why.contains("The cell c ") && why.contains("another operator"), "{}", why);

        // Keeping theirs at that path abandons it, and the rest replays.
        let replayed =
            replay(&office, &ours, &theirs, &[("c", KeepSide::Theirs)], &alice).unwrap().unwrap();
        let state = read_meta_state(PALLET, &replayed, &TestRules).unwrap();
        assert_eq!(state.cells.keys().collect::<Vec<_>>(), vec!["a", "seed", "y"]);
    }

    /// Write `edits` without a key as `operator`, onto the local head.
    fn write_unsigned(operator: &str, edits: &[CellEdit]) -> String {
        stack_meta_edits(
            PALLET,
            &TestRules,
            &MetaWriter::Unsigned,
            edits,
            &actor(operator),
            "write",
        )
        .unwrap()
        .unwrap()
    }

    /// Replay the whole local chain `ours` onto a remote that holds no head.
    fn replay_onto_nothing(
        office: &OfficeState,
        ours: &str,
        keep: &[(&str, KeepSide)],
        signer: &Key,
    ) -> Result<Option<String>, ReplayError> {
        let plan = plan_replay(PALLET, &TestRules, None, ours, None, Some(office), &keep_of(keep))?;

        replay_meta_pallet(
            PALLET,
            &TestRules,
            &signed_writer(office, signer),
            &plan,
            &actor(&signer.record.operator),
            "replay",
        )
    }

    #[test]
    fn a_signed_replay_re_signs_the_writers_own_unsigned_cells_as_a_root_parcel() {
        let _scratch = Scratch::new("replay-own-unsigned");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);

        write_unsigned("alice", &[set("x", &declared_cell("alice", "draft"))]);
        let ours = write_unsigned("alice", &[set("x", &declared_cell("alice", "mine"))]);

        let root = replay_onto_nothing(&office, &ours, &[], &alice).unwrap().unwrap();

        assert!(object_utils::load_parcel(&root).unwrap().parents.is_empty());
        assert!(sign_utils::load_raw_parcel_signature(&root).unwrap().is_some());
        verify(&office, None, &root).unwrap();
        assert_eq!(at(&cells_of(&root), "x"), b(&cell(alice.id(), "mine")));

        // An unsigned writer re-stamps nothing it did not write itself.
        let plan = plan_replay(PALLET, &TestRules, None, &ours, None, None, &keep_of(&[])).unwrap();
        let other = refusal(replay_meta_pallet(
            PALLET,
            &TestRules,
            &MetaWriter::Unsigned,
            &plan,
            &actor("bob"),
            "replay",
        ));
        assert!(other.contains("The cell x ") && other.contains("operator alice"), "{}", other);
    }

    #[test]
    fn another_operators_unsigned_cell_is_never_re_signed_and_keeping_every_cell_leaves_an_empty_root()
     {
        let _scratch = Scratch::new("replay-other-unsigned");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);

        // Locally, Bob's unsigned write arrived first, then Alice wrote her own.
        let adopted =
            forge_unsigned(&[], cells(&[("b", &declared_cell("bob", "his"))]).as_deref(), "bob");
        pallet_utils::update_meta_pallet_head(
            PALLET,
            None,
            &adopted,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        let ours = write_unsigned("alice", &[set("x", &declared_cell("alice", "mine"))]);

        let why = refusal(replay_onto_nothing(&office, &ours, &[], &alice));
        assert!(
            why.contains("The cell b ")
                && why.contains("another operator (bob)")
                && why.contains("Keep theirs"),
            "{}",
            why
        );

        let kept = replay_onto_nothing(&office, &ours, &[("b", KeepSide::Theirs)], &alice)
            .unwrap()
            .unwrap();
        let state = read_meta_state(PALLET, &kept, &TestRules).unwrap();
        assert_eq!(state.cells.keys().collect::<Vec<_>>(), vec!["x"]);

        // Every local change dropped still stacks a signed root, to replace the unvouched head.
        let empty = replay_onto_nothing(
            &office,
            &ours,
            &[("b", KeepSide::Theirs), ("x", KeepSide::Theirs)],
            &alice,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cells_of(&empty), None);
        assert!(sign_utils::load_raw_parcel_signature(&empty).unwrap().is_some());
        verify(&office, None, &empty).unwrap();
    }

    #[test]
    fn a_signing_key_is_looked_up_only_for_a_cell_it_re_signs() {
        let _scratch = Scratch::new("replay-untracked-key");
        let (alice, stale) = (Key::new("alice", 1), Key::new("alice", 5));
        let office = office(&[&alice.record]);

        let unset_only = [CellChange {
            path: "x".to_string(),
            before: Some(cell(alice.id(), "old")),
            after: None,
        }];
        let edits =
            restamp_for_replay(&unset_only, &signed_writer(&office, &stale), &actor("alice"))
                .unwrap();
        assert!(matches!(edits.as_slice(), [CellEdit::Unset { path }] if path == "x"));

        let unsigned = [CellChange {
            path: "x".to_string(),
            before: None,
            after: Some(declared_cell("alice", "mine")),
        }];
        let why = restamp_for_replay(&unsigned, &signed_writer(&office, &stale), &actor("alice"))
            .unwrap_err();
        assert!(why.contains("is not tracked in the office"), "{}", why);
    }

    #[test]
    fn a_cell_that_outgrows_the_limit_when_re_signed_is_refused_with_its_way_out() {
        let _scratch = Scratch::new("replay-outgrown");
        let alice = Key::new("alice", 1);
        let office = office(&[&alice.record]);

        // At the limit under the short operator stamp, over it under a key's.
        let overhead =
            encode_cell(&Stamp::Operator("alice".to_string()), TEXT, &text("")).unwrap().len();
        let full = declared_cell("alice", &"x".repeat(MAX_CELL_BYTES - overhead));

        let changes = [CellChange { path: "x".to_string(), before: None, after: Some(full) }];
        let why = restamp_for_replay(&changes, &signed_writer(&office, &alice), &actor("alice"))
            .unwrap_err();
        assert!(
            why.starts_with(
                "The cell x cannot be re-signed under your key. This metadata entry takes "
            ),
            "{}",
            why
        );
        assert!(why.ends_with("Keep theirs at this path to discard the local change."), "{}", why);
    }

    #[test]
    fn a_cell_the_remote_already_holds_re_signed_is_no_conflict() {
        let _scratch = Scratch::new("replay-re-signed");
        let (old, new, bob) = (Key::new("alice", 1), Key::new("alice", 4), Key::new("bob", 2));
        let before = office(&[&old.record, &bob.record]);

        let ours = write_unsigned("alice", &[set("x", &declared_cell("alice", "mine"))]);

        // A replay landed on the remote, then the local head move failed.
        let theirs = replay_onto_nothing(&before, &ours, &[], &old).unwrap().unwrap();

        assert!(replay(&before, &ours, &theirs, &[], &old).unwrap().is_none());

        // Without an office the walk compares by hash, and the two cells conflict.
        let (ours_cells, theirs_cells) = (cells_of(&ours), cells_of(&theirs));
        let blind =
            detect_conflicts(None, ours_cells.as_deref(), theirs_cells.as_deref(), None).unwrap();
        assert_eq!(blind.conflicts.len(), 1);
        let seen =
            detect_conflicts(None, ours_cells.as_deref(), theirs_cells.as_deref(), Some(&before))
                .unwrap();
        assert!(seen.conflicts.is_empty());
        assert_eq!(decision_at(&seen, "x"), Some(Decision::ReSigned));

        // A cell that cannot be loaded matches nothing: the conflict is reported, not an error.
        let missing = cells(&[("x", &"ab".repeat(32))]);
        let unloaded =
            detect_conflicts(None, ours_cells.as_deref(), missing.as_deref(), Some(&before))
                .unwrap();
        assert_eq!(unloaded.conflicts.len(), 1);

        // Across a rotation the old key still vouches for the same operator.
        let rotated = office(&[
            &old.revoked(RevocationReason::Retirement, vec![theirs.clone()]),
            &new.record,
            &bob.record,
        ]);
        assert!(replay(&rotated, &ours, &theirs, &[], &new).unwrap().is_none());

        // A compromised key, or another operator's key, vouches for nobody: a real conflict.
        let compromised = office(&[
            &old.revoked(RevocationReason::Compromise, vec![theirs.clone()]),
            &new.record,
            &bob.record,
        ]);
        assert!(matches!(
            replay(&compromised, &ours, &theirs, &[], &new),
            Err(ReplayError::Conflicts(_))
        ));

        let bobs =
            forge(&[], &kv(), cells(&[("x", &cell(bob.id(), "mine"))]).as_deref(), &bob.signer());
        assert!(matches!(replay(&before, &ours, &bobs, &[], &old), Err(ReplayError::Conflicts(_))));

        // The same operator's cell with another value is another cell.
        let other =
            forge(&[], &kv(), cells(&[("x", &cell(old.id(), "other"))]).as_deref(), &old.signer());
        assert!(matches!(
            replay(&before, &ours, &other, &[], &old),
            Err(ReplayError::Conflicts(_))
        ));
    }

    #[test]
    fn conflicts_resolve_only_by_an_applicable_keep() {
        let _scratch = Scratch::new("replay-keep");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let root = shared_root(&office, &bob);

        let theirs = remote(&root, &bob, &[set("x", &cell(bob.id(), "remote"))]);
        let ours = write(
            &office,
            &alice,
            &[set("x", &cell(alice.id(), "local")), set("z", &cell(alice.id(), "z"))],
        )
        .unwrap()
        .unwrap();

        match replay(&office, &ours, &theirs, &[], &alice) {
            Err(ReplayError::Conflicts(conflicts)) => {
                assert_eq!(conflicts.len(), 1);
                assert_eq!(conflicts[0].path, "x");
                assert_eq!(conflicts[0].base, Entry::Absent);
                assert_eq!(conflicts[0].ours, b(&cell(alice.id(), "local")));
                assert_eq!(conflicts[0].theirs, b(&cell(bob.id(), "remote")));
            }
            other => panic!("expected a conflict, got {:?}", other.map(|_| ())),
        }

        let kept_ours =
            replay(&office, &ours, &theirs, &[("x", KeepSide::Ours)], &alice).unwrap().unwrap();
        assert_eq!(at(&cells_of(&kept_ours), "x"), b(&cell(alice.id(), "local")));
        assert_eq!(at(&cells_of(&kept_ours), "z"), b(&cell(alice.id(), "z")));

        let kept_theirs =
            replay(&office, &ours, &theirs, &[("x", KeepSide::Theirs)], &alice).unwrap().unwrap();
        assert_eq!(at(&cells_of(&kept_theirs), "x"), b(&cell(bob.id(), "remote")));
        assert_eq!(at(&cells_of(&kept_theirs), "z"), b(&cell(alice.id(), "z")));

        // Stale or misplaced resolutions are refused, never ignored.
        let stale = refusal(replay(
            &office,
            &ours,
            &theirs,
            &[("x", KeepSide::Ours), ("w", KeepSide::Theirs)],
            &alice,
        ));
        assert!(stale.contains("w has no local change and no conflict"), "{}", stale);

        let not_conflicted = refusal(replay(
            &office,
            &ours,
            &theirs,
            &[("x", KeepSide::Ours), ("z", KeepSide::Ours)],
            &alice,
        ));
        assert!(not_conflicted.contains("z is not in conflict"), "{}", not_conflicted);

        let overlapping = refusal(replay(
            &office,
            &ours,
            &theirs,
            &[("x", KeepSide::Ours), ("x/deeper", KeepSide::Theirs)],
            &alice,
        ));
        assert!(overlapping.contains("overlap"), "{}", overlapping);
    }

    #[test]
    fn theirs_at_a_subject_resolves_every_conflict_beneath_it() {
        let _scratch = Scratch::new("replay-keep-subtree");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let root = shared_root(&office, &bob);

        let theirs = remote(
            &root,
            &bob,
            &[set("a/x", &cell(bob.id(), "x")), set("a/y", &cell(bob.id(), "y"))],
        );
        let ours = write(
            &office,
            &alice,
            &[
                set("a/x", &cell(alice.id(), "x local")),
                set("a/y", &cell(alice.id(), "y local")),
                set("z", &cell(alice.id(), "z")),
            ],
        )
        .unwrap()
        .unwrap();

        assert_eq!(
            conflict_paths(replay(&office, &ours, &theirs, &[], &alice)),
            vec!["a/x", "a/y"]
        );

        let kept =
            replay(&office, &ours, &theirs, &[("a", KeepSide::Theirs)], &alice).unwrap().unwrap();
        assert_eq!(at(&cells_of(&kept), "a/x"), b(&cell(bob.id(), "x")));
        assert_eq!(at(&cells_of(&kept), "a/y"), b(&cell(bob.id(), "y")));
        assert_eq!(at(&cells_of(&kept), "z"), b(&cell(alice.id(), "z")));

        // Ours resolves only the path it names, so it never covers a subject's conflicts.
        let ours_above = refusal(replay(&office, &ours, &theirs, &[("a", KeepSide::Ours)], &alice));
        assert!(ours_above.contains("a is not in conflict"), "{}", ours_above);
    }

    #[test]
    fn the_common_ancestor_is_the_fork() {
        let _scratch = Scratch::new("ancestor");
        let alice = Key::new("alice", 1);
        let root = forge(&[], &kv(), None, &alice.signer());
        let mut trunk = root.clone();

        for n in 0..3 {
            trunk = remote(&trunk, &alice, &[set("t", &cell(alice.id(), &n.to_string()))]);
        }

        let left = remote(
            &remote(&trunk, &alice, &[set("l", &cell(alice.id(), "1"))]),
            &alice,
            &[set("l", &cell(alice.id(), "2"))],
        );
        let right = remote(&trunk, &alice, &[set("r", &cell(alice.id(), "1"))]);

        assert_eq!(linear_common_ancestor(&left, &right).unwrap(), Some(trunk.clone()));
        assert_eq!(linear_common_ancestor(&right, &left).unwrap(), Some(trunk.clone()));
        assert_eq!(linear_common_ancestor(&left, &left).unwrap(), Some(left.clone()));
        assert_eq!(linear_common_ancestor(&left, &trunk).unwrap(), Some(trunk.clone()));
        assert_eq!(linear_common_ancestor(&root, &left).unwrap(), Some(root.clone()));

        let unrelated =
            forge(&[], &kv(), cells(&[("u", &cell(alice.id(), "u"))]).as_deref(), &alice.signer());
        assert_eq!(linear_common_ancestor(&left, &unrelated).unwrap(), None);
    }

    // --- The meta pallets' rules, through the content check that admits their parcels.

    /// An office of these keys, enrolling each key's operator with a role.
    fn office_with_roles(keys: &[(&Key, office_utils::Role)]) -> OfficeState {
        let users = keys
            .iter()
            .map(|(key, role)| office_utils::UserRecord {
                identifier: key.record.operator.clone(),
                enrolled_at: 1,
                role: *role,
                pallets: Vec::new(),
                identity_root: key.record.key_id.clone(),
                class: office_utils::IdentityClass::Human,
                supervisor: None,
            })
            .collect();

        OfficeState { users, keys: keys.iter().map(|(key, _)| key.record.clone()).collect() }
    }

    /// Store a `tags.tag 1` cell stamped with `key_id`, pointing at `subject`.
    fn tag_cell(key_id: &str, subject: &str) -> String {
        let mut table = Table::new();
        table.insert("subject", subject);
        table.insert("message", "release");
        table.insert("tagged_at", 7);

        store_blob(&encode_cell(&key_stamp(key_id), tag_utils::TAG_SCHEMA, &table).unwrap())
            .unwrap()
    }

    /// A signed `@tags` parcel on `parents` whose cells are the parent's with `edits` applied.
    fn tags_parcel(parent: Option<&str>, key: &Key, edits: &[CellEdit]) -> String {
        let base = parent
            .and_then(|parent| read_pallet_spine("tags", parent, MetaKind::Tags).unwrap().cells);
        let cells = apply_edits(base.as_deref(), edits).unwrap();
        let parents: Vec<&str> = parent.into_iter().collect();

        forge(&parents, &MetaKind::Tags.format_marker(), cells.as_deref(), &key.signer())
    }

    fn verify_tags(
        office: &OfficeState,
        admission: Admission,
        old_head: Option<&str>,
        new_head: &str,
    ) -> Result<(), String> {
        verify_meta_content(
            "tags",
            &tag_utils::TagsRules,
            Some(office),
            &[],
            admission,
            old_head,
            new_head,
        )
        .map_err(String::from)
    }

    #[test]
    fn a_tag_is_admitted_from_an_admin_and_audited_from_anyone_the_office_knows() {
        let _scratch = Scratch::new("tags-admin");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office_with_roles(&[
            (&alice, office_utils::Role::Admin),
            (&bob, office_utils::Role::Writer),
        ]);
        let subject = "ab".repeat(32);

        let by_admin = tags_parcel(None, &alice, &[set("v1.0", &tag_cell(alice.id(), &subject))]);
        verify_tags(&office, Admission::Admit, None, &by_admin).unwrap();

        let by_writer =
            tags_parcel(Some(&by_admin), &bob, &[set("v1.1", &tag_cell(bob.id(), &subject))]);
        let error =
            verify_tags(&office, Admission::Admit, Some(&by_admin), &by_writer).unwrap_err();
        assert!(error.contains("v1.1") && error.contains("not an admin"), "{}", error);

        // Admitted history is audited without the role rule: a tagger demoted since is no
        // reason to refuse what an admit already took.
        verify_tags(&office, Admission::Audit, Some(&by_admin), &by_writer).unwrap();
    }

    /// Store a `redactions.redaction 1` cell stamped with `key_id`, with `reason`.
    fn redaction_cell(key_id: &str, reason: &str) -> String {
        let mut table = Table::new();
        table.insert("reason", reason);
        table.insert("redacted_at", 7);

        store_blob(
            &encode_cell(&key_stamp(key_id), redaction_utils::REDACTION_SCHEMA, &table).unwrap(),
        )
        .unwrap()
    }

    /// A signed `@redactions` parcel on `parent` whose cells are the parent's with `edits` applied.
    fn redactions_parcel(parent: Option<&str>, key: &Key, edits: &[CellEdit]) -> String {
        let base = parent.and_then(|parent| {
            read_pallet_spine("redactions", parent, MetaKind::Redactions).unwrap().cells
        });
        let cells = apply_edits(base.as_deref(), edits).unwrap();
        let parents: Vec<&str> = parent.into_iter().collect();

        forge(&parents, &MetaKind::Redactions.format_marker(), cells.as_deref(), &key.signer())
    }

    #[test]
    fn a_redaction_is_admitted_once_from_an_admin_and_never_changed_or_removed() {
        let _scratch = Scratch::new("redactions");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office_with_roles(&[
            (&alice, office_utils::Role::Admin),
            (&bob, office_utils::Role::Writer),
        ]);
        let verify = |admission, old: Option<&str>, new: &str| {
            verify_meta_content(
                "redactions",
                &redaction_utils::RedactionsRules,
                Some(&office),
                &[],
                admission,
                old,
                new,
            )
            .map_err(String::from)
        };
        let (first, second) = ("ab".repeat(32), "cd".repeat(32));

        let head =
            redactions_parcel(None, &alice, &[set(&first, &redaction_cell(alice.id(), "leaked"))]);
        verify(Admission::Admit, None, &head).unwrap();

        // A writer may not add one, though admitted history is audited without the role rule.
        let by_writer = redactions_parcel(
            Some(&head),
            &bob,
            &[set(&second, &redaction_cell(bob.id(), "leaked"))],
        );
        let error = verify(Admission::Admit, Some(&head), &by_writer).unwrap_err();
        assert!(error.contains(&second) && error.contains("not an admin"), "{}", error);
        verify(Admission::Audit, Some(&head), &by_writer).unwrap();

        // Once recorded, a redaction is never changed or removed, by anyone.
        let changed = redactions_parcel(
            Some(&head),
            &alice,
            &[set(&first, &redaction_cell(alice.id(), "other"))],
        );
        let removed = redactions_parcel(Some(&head), &alice, &[unset(&first)]);

        for rewrite in [changed, removed] {
            for admission in [Admission::Admit, Admission::Audit] {
                let error = verify(admission, Some(&head), &rewrite).unwrap_err();
                assert!(error.contains("never changed or removed"), "{}", error);
            }
        }

        // The cell path is a full object hash, and the value is strict.
        let misplaced = redactions_parcel(
            Some(&head),
            &alice,
            &[set("secret", &redaction_cell(alice.id(), "leaked"))],
        );
        assert!(
            verify(Admission::Admit, Some(&head), &misplaced)
                .unwrap_err()
                .contains("not a full object hash")
        );

        let unreasoned = redactions_parcel(
            Some(&head),
            &alice,
            &[set(&second, &redaction_cell(alice.id(), ""))],
        );
        assert!(
            verify(Admission::Admit, Some(&head), &unreasoned)
                .unwrap_err()
                .contains("empty reason")
        );
    }

    #[test]
    fn a_meta_chain_names_a_hash_only_an_older_parcel_holds() {
        let _scratch = Scratch::new("redactions-chain");
        let alice = Key::new("alice", 1);
        let held = store_blob(b"held").unwrap();
        let other = store_blob(b"other").unwrap();

        // The root's cells hold the blob; the head removed it, so only history names it.
        let root = forge(&[], &kv(), cells(&[("k", &held)]).as_deref(), &alice.signer());
        let head = forge(&[&root], &kv(), None, &alice.signer());

        assert!(redaction_utils::chain_names("kv", &head, &held).unwrap());
        assert!(redaction_utils::chain_names("kv", &root, &held).unwrap());
        assert!(!redaction_utils::chain_names("kv", &head, &other).unwrap());

        // With a root's tree, then the root itself, gone the walk cannot tell, and says so
        // rather than answer "no". A chain no walk has read yet, so no cache holds its trees.
        let root = forge(&[], &kv(), cells(&[("j", &held)]).as_deref(), &alice.signer());
        let head = forge(&[&root], &kv(), None, &alice.signer());
        let root_tree = object_utils::load_parcel(&root).unwrap().tree_hash;

        for missing in [&root_tree, &root] {
            let (folder, file_name) =
                crate::util::file_utils::get_path_for_object(missing).unwrap();
            crate::util::file_utils::remove_file(std::path::Path::new(&folder).join(file_name))
                .unwrap();
            let error = redaction_utils::chain_names("kv", &head, &other).unwrap_err();
            assert!(
                error.contains(missing.as_str()) && error.contains("cannot be told"),
                "{}",
                error
            );
        }
    }

    #[test]
    fn a_tag_from_before_trust_is_admitted_without_its_role_and_a_signed_one_is_not() {
        let _scratch = Scratch::new("tags-legacy");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office_with_roles(&[
            (&alice, office_utils::Role::Admin),
            (&bob, office_utils::Role::Writer),
        ]);
        let subject = "ab".repeat(32);

        // Bob tagged before the warehouse enrolled, when there were no roles.
        let mut table = Table::new();
        table.insert("subject", subject.as_str());
        table.insert("message", "release");
        table.insert("tagged_at", 7);
        let declared = store_blob(
            &encode_cell(&Stamp::Operator("bob".to_string()), tag_utils::TAG_SCHEMA, &table)
                .unwrap(),
        )
        .unwrap();
        let cells = cells(&[("v1.0", &declared)]);
        let tree =
            store_meta_tree(MetaKind::Tags.format_marker().as_bytes(), cells.as_deref()).unwrap();
        let legacy = stack_meta_parcel(tree, Vec::new(), &actor("bob"), "tag", None).unwrap();

        let boundary = [legacy.clone()];
        verify_meta_content(
            "tags",
            &tag_utils::TagsRules,
            Some(&office),
            &boundary,
            Admission::Admit,
            None,
            &legacy,
        )
        .unwrap();

        // The same writer signing a tag after trust is held to the role rule.
        let signed =
            tags_parcel(Some(&legacy), &bob, &[set("v1.1", &tag_cell(bob.id(), &subject))]);
        let error = verify_meta_content(
            "tags",
            &tag_utils::TagsRules,
            Some(&office),
            &boundary,
            Admission::Admit,
            Some(&legacy),
            &signed,
        )
        .unwrap_err();
        // A rule the parcel breaks is a verdict on it.
        assert!(matches!(error, MetaCheckError::Verdict(_)), "{:?}", error);
        let error = String::from(error);
        assert!(error.contains("v1.1") && error.contains("not an admin"), "{}", error);
    }

    #[test]
    fn a_tag_is_never_changed_or_removed_even_by_its_tagger() {
        let _scratch = Scratch::new("tags-immutable");
        let alice = Key::new("alice", 1);
        let office = office_with_roles(&[(&alice, office_utils::Role::Admin)]);
        let (first, second) = ("ab".repeat(32), "cd".repeat(32));

        let head = tags_parcel(None, &alice, &[set("v1.0", &tag_cell(alice.id(), &first))]);
        verify_tags(&office, Admission::Admit, None, &head).unwrap();

        let added =
            tags_parcel(Some(&head), &alice, &[set("v2.0", &tag_cell(alice.id(), &second))]);
        verify_tags(&office, Admission::Admit, Some(&head), &added).unwrap();

        for admission in [Admission::Admit, Admission::Audit] {
            let moved =
                tags_parcel(Some(&head), &alice, &[set("v1.0", &tag_cell(alice.id(), &second))]);
            let error = verify_tags(&office, admission, Some(&head), &moved).unwrap_err();
            assert!(error.contains("v1.0 already exists"), "{}", error);

            let removed = tags_parcel(Some(&head), &alice, &[unset("v1.0")]);
            let error = verify_tags(&office, admission, Some(&head), &removed).unwrap_err();
            assert!(error.contains("v1.0 already exists"), "{}", error);
        }
    }

    #[test]
    fn a_tag_needs_a_valid_name_and_a_strict_value() {
        let _scratch = Scratch::new("tags-shape");
        let alice = Key::new("alice", 1);
        let office = office_with_roles(&[(&alice, office_utils::Role::Admin)]);

        let nested =
            tags_parcel(None, &alice, &[set("rel/v1", &tag_cell(alice.id(), &"ab".repeat(32)))]);
        assert!(
            verify_tags(&office, Admission::Audit, None, &nested)
                .unwrap_err()
                .contains("not a valid tag name")
        );

        let short = tags_parcel(None, &alice, &[set("v1.0", &tag_cell(alice.id(), "abc"))]);
        assert!(
            verify_tags(&office, Admission::Audit, None, &short)
                .unwrap_err()
                .contains("full parcel hash")
        );
    }

    /// Store a manifest cell of `kind` with only a body, stamped with `key_id`.
    fn note_cell(key_id: &str, kind: manifest_utils::ManifestKind, body: &str) -> String {
        let mut table = Table::new();
        table.insert("body", body);

        store_blob(&encode_cell(&key_stamp(key_id), kind.schema(), &table).unwrap()).unwrap()
    }

    fn note_entry(
        subject: &str,
        kind: manifest_utils::ManifestKind,
        body: &str,
    ) -> manifest_utils::ManifestEntry {
        manifest_utils::ManifestEntry {
            subject: subject.to_string(),
            kind,
            recorded_at: None,
            body: body.to_string(),
            provenance: None,
            delivery: None,
        }
    }

    fn manifest_parcel(parent: Option<&str>, key: &Key, edits: &[CellEdit]) -> String {
        let base = parent.and_then(|parent| {
            read_pallet_spine("manifest", parent, MetaKind::Manifest).unwrap().cells
        });
        let cells = apply_edits(base.as_deref(), edits).unwrap();
        let parents: Vec<&str> = parent.into_iter().collect();

        forge(&parents, &MetaKind::Manifest.format_marker(), cells.as_deref(), &key.signer())
    }

    fn verify_manifest(
        office: &OfficeState,
        old_head: Option<&str>,
        new_head: &str,
    ) -> Result<(), String> {
        verify_meta_content(
            "manifest",
            &manifest_utils::ManifestRules,
            Some(office),
            &[],
            Admission::Admit,
            old_head,
            new_head,
        )
        .map_err(String::from)
    }

    #[test]
    fn a_manifest_entry_sits_only_where_its_signer_and_content_put_it() {
        use manifest_utils::{ManifestKind, cell_path, operator_leaf};

        let _scratch = Scratch::new("manifest-paths");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let subject = "ab".repeat(32);
        let approval = note_entry(&subject, ManifestKind::Approval, "");
        let note = note_entry(&subject, ManifestKind::Note, "lgtm");

        let own = manifest_parcel(
            None,
            &alice,
            &[
                set(
                    &cell_path("alice", &approval),
                    &note_cell(alice.id(), ManifestKind::Approval, ""),
                ),
                set(&cell_path("alice", &note), &note_cell(alice.id(), ManifestKind::Note, "lgtm")),
            ],
        );
        verify_manifest(&office, None, &own).unwrap();
        assert!(cell_path("alice", &approval).ends_with(&operator_leaf("alice")));

        // Bob writing into Alice's directory is refused whatever the cell holds — including a
        // schema this build cannot read, which would otherwise squat the id Alice's note derives.
        let squatted = store_blob(
            &encode_cell(&key_stamp(bob.id()), "manifest.note 2", &text("lgtm")).unwrap(),
        )
        .unwrap();
        for (path, blob) in [
            (cell_path("alice", &approval), note_cell(bob.id(), ManifestKind::Approval, "")),
            (cell_path("alice", &note), note_cell(bob.id(), ManifestKind::Note, "lgtm")),
            (cell_path("alice", &note), squatted),
        ] {
            let parcel = manifest_parcel(None, &bob, &[set(&path, &blob)]);
            let error = verify_manifest(&office, None, &parcel).unwrap_err();
            assert!(error.contains("another operator's directory"), "{}", error);
        }

        // In his own directory: an approval is the directory itself, and a note sits at the id
        // its content derives.
        let below = format!("{}/{}", cell_path("bob", &approval), "cd".repeat(32));
        let nested = manifest_parcel(
            None,
            &bob,
            &[set(&below, &note_cell(bob.id(), ManifestKind::Approval, ""))],
        );
        let error = verify_manifest(&office, None, &nested).unwrap_err();
        assert!(error.contains("not at its signer's own path"), "{}", error);

        let other = note_entry(&subject, ManifestKind::Note, "something else");
        let misplaced = manifest_parcel(
            None,
            &bob,
            &[set(&cell_path("bob", &other), &note_cell(bob.id(), ManifestKind::Note, "lgtm"))],
        );
        let error = verify_manifest(&office, None, &misplaced).unwrap_err();
        assert!(error.contains("not at the id its content derives"), "{}", error);

        let misfiled = manifest_parcel(
            None,
            &bob,
            &[set(&cell_path("bob", &approval), &note_cell(bob.id(), ManifestKind::Note, "lgtm"))],
        );
        let error = verify_manifest(&office, None, &misfiled).unwrap_err();
        assert!(error.contains("holds a note entry under the approval directory"), "{}", error);
    }

    #[test]
    fn a_manifest_entry_is_changed_or_removed_only_by_its_operator() {
        use manifest_utils::{ManifestKind, cell_path};

        let _scratch = Scratch::new("manifest-ownership");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let approval = note_entry(&"ab".repeat(32), ManifestKind::Approval, "");
        let path = cell_path("alice", &approval);

        let head = manifest_parcel(
            None,
            &alice,
            &[set(&path, &note_cell(alice.id(), ManifestKind::Approval, ""))],
        );

        let removed_by_bob = manifest_parcel(Some(&head), &bob, &[unset(&path)]);
        let error = verify_manifest(&office, Some(&head), &removed_by_bob).unwrap_err();
        assert!(error.contains("another operator's directory"), "{}", error);

        let withdrawn = manifest_parcel(Some(&head), &alice, &[unset(&path)]);
        verify_manifest(&office, Some(&head), &withdrawn).unwrap();

        let again = note_cell(alice.id(), ManifestKind::Approval, "again");
        let rewritten = manifest_parcel(Some(&head), &alice, &[set(&path, &again)]);
        verify_manifest(&office, Some(&head), &rewritten).unwrap();
    }

    /// Store a haul cell of `schema` stamped with `key_id`.
    fn haul_cell(key_id: &str, schema: &str, value: &Table) -> String {
        store_blob(&encode_cell(&key_stamp(key_id), schema, value).unwrap()).unwrap()
    }

    fn haul_parcel(parent: Option<&str>, key: &Key, edits: &[CellEdit]) -> String {
        let base = parent
            .and_then(|parent| read_pallet_spine("haul", parent, MetaKind::Haul).unwrap().cells);
        let cells = apply_edits(base.as_deref(), edits).unwrap();
        let parents: Vec<&str> = parent.into_iter().collect();

        forge(&parents, &MetaKind::Haul.format_marker(), cells.as_deref(), &key.signer())
    }

    fn verify_haul(
        office: &OfficeState,
        old_head: Option<&str>,
        new_head: &str,
    ) -> Result<(), String> {
        verify_meta_content(
            "haul",
            &haul_utils::HaulRules,
            Some(office),
            &[],
            Admission::Admit,
            old_head,
            new_head,
        )
        .map_err(String::from)
    }

    fn proposal(opener: &str) -> haul_utils::Opened {
        haul_utils::Opened {
            source: "feature".to_string(),
            target: "main".to_string(),
            title: "Add it".to_string(),
            description: String::new(),
            opener: opener.to_string(),
            opened_at: 100,
        }
    }

    /// A `state` cell: `status` at `head`, stamped with `key`.
    fn state_cell(key: &Key, status: &haul_utils::HaulStatus, head: &str) -> String {
        haul_cell(key.id(), haul_utils::SCHEMA_STATE, &haul_utils::state_value(status, head))
    }

    /// The edits that open `opened` as `key`, open at a head.
    fn open_edits(key: &Key, opened: &haul_utils::Opened) -> Vec<CellEdit> {
        let dir = haul_utils::haul_dir(&opened.id());

        vec![
            set(
                &format!("{}/opened", dir),
                &haul_cell(key.id(), haul_utils::SCHEMA_OPENED, &haul_utils::opened_value(opened)),
            ),
            set(
                &format!("{}/state", dir),
                &state_cell(key, &haul_utils::HaulStatus::Open, &"ab".repeat(32)),
            ),
        ]
    }

    // Revert: drop the merged filter, or skip closed hauls, or skip a state that does not read in
    // unmerged_haul_heads → the heads differ, or the unreadable state reads as no head; in
    // gc_root_sources, tolerate it under FailClosed or refuse it under Tolerate → red.
    #[test]
    fn every_haul_not_yet_merged_roots_its_head_and_an_unreadable_state_refuses() {
        use haul_utils::HaulStatus;

        let _scratch = Scratch::new("haul-heads");
        let alice = Key::new("alice", 1);
        assert!(
            haul_utils::unmerged_haul_heads().unwrap().is_empty(),
            "an unborn @haul proposes nothing"
        );

        let haul =
            |title: &str| haul_utils::Opened { title: title.to_string(), ..proposal("alice") };
        let (open, closed, merged) = ("a1".repeat(32), "c1".repeat(32), "e1".repeat(32));
        let mut edits = Vec::new();

        for (title, status, head) in [
            ("open", HaulStatus::Open, &open),
            ("closed", HaulStatus::Closed, &closed),
            ("merged", HaulStatus::Merged("f1".repeat(32)), &merged),
        ] {
            let dir = haul_utils::haul_dir(&haul(title).id());
            edits.push(set(&format!("{}/state", dir), &state_cell(&alice, &status, head)));
            // A review names a head too, but never one a merge reads.
            edits.push(set(
                &format!("{}/review/{}", dir, "0d".repeat(32)),
                &haul_cell(
                    alice.id(),
                    haul_utils::SCHEMA_REVIEW,
                    &haul_utils::review_value(
                        haul_utils::ReviewVerdict::Approve,
                        "",
                        &"0e".repeat(32),
                        1,
                    ),
                ),
            ));
        }

        let head = haul_parcel(None, &alice, &edits);
        pallet_utils::update_meta_pallet_head(
            "haul",
            None,
            &head,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let mut heads = haul_utils::unmerged_haul_heads().unwrap();
        heads.sort();
        assert_eq!(heads, vec![open.clone(), closed.clone()]);

        // A newer forklift's state may name a head this build cannot see: refused, never skipped.
        let newer = haul_utils::haul_dir(&haul("newer").id());
        let mut value = Table::new();
        value.insert("head", "b1".repeat(32));
        let unreadable = haul_parcel(
            Some(&head),
            &alice,
            &[set(&format!("{}/state", newer), &haul_cell(alice.id(), "haul.state 2", &value))],
        );
        pallet_utils::update_meta_pallet_head(
            "haul",
            Some(&head),
            &unreadable,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let error = haul_utils::unmerged_haul_heads().unwrap_err();
        assert!(error.contains("haul.state 2"), "{}", error);

        // gc and prune refuse on it; heal reads past it and says so.
        use crate::util::{
            bay_utils::BayReadPolicy, office_utils::TrustPinReadPolicy, recovery_utils,
        };
        let refused = recovery_utils::gc_root_sources(
            &[],
            BayReadPolicy::FailClosed,
            TrustPinReadPolicy::FailClosed,
            recovery_utils::NotedIn::Other,
        );
        assert!(refused.err().unwrap_or_default().contains("haul.state 2"));
        let tolerated = recovery_utils::gc_root_sources(
            &[],
            BayReadPolicy::Tolerate,
            TrustPinReadPolicy::Tolerate,
            recovery_utils::NotedIn::Heal,
        )
        .unwrap();
        assert!(
            tolerated.degraded.iter().any(|note| note.contains("haul.state 2")),
            "{:?}",
            tolerated.degraded
        );
    }

    #[test]
    fn a_haul_is_opened_once_in_its_openers_name_with_a_state() {
        use haul_utils::HaulStatus;

        let _scratch = Scratch::new("haul-opened");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office(&[&alice.record, &bob.record]);
        let opened = proposal("alice");
        let dir = haul_utils::haul_dir(&opened.id());
        let state = format!("{}/state", dir);

        let head = haul_parcel(None, &alice, &open_edits(&alice, &opened));
        verify_haul(&office, None, &head).unwrap();

        // Bob cannot open a haul in Alice's name, even at the id it derives.
        let forged = haul_parcel(None, &bob, &open_edits(&bob, &opened));
        let error = verify_haul(&office, None, &forged).unwrap_err();
        assert!(error.contains("names alice as its opener, but is signed by bob"), "{}", error);

        // A proposal sits at the id it derives, and never without a state.
        let mut moved = proposal("alice");
        moved.title = "Something else".to_string();
        let misplaced = haul_parcel(
            None,
            &alice,
            &[
                set(
                    &format!("{}/opened", dir),
                    &haul_cell(
                        alice.id(),
                        haul_utils::SCHEMA_OPENED,
                        &haul_utils::opened_value(&moved),
                    ),
                ),
                set(&state, &state_cell(&alice, &HaulStatus::Open, &"ab".repeat(32))),
            ],
        );
        assert!(
            verify_haul(&office, None, &misplaced)
                .unwrap_err()
                .contains("not at the id its content derives")
        );

        let stateless = haul_parcel(None, &alice, &open_edits(&alice, &opened)[..1]);
        assert!(
            verify_haul(&office, None, &stateless).unwrap_err().contains("opened without a state")
        );

        for born in [HaulStatus::Closed, HaulStatus::Merged("ef".repeat(32))] {
            let mut edits = open_edits(&alice, &opened);
            edits[1] = set(&state, &state_cell(&alice, &born, &"ab".repeat(32)));
            let error = verify_haul(&office, None, &haul_parcel(None, &alice, &edits)).unwrap_err();
            assert!(error.contains("but a haul is opened open"), "{}", error);
        }

        // Once opened, the proposal never changes or goes, and the state never goes.
        let mut retitled = opened.clone();
        retitled.title = "Renamed".to_string();
        let rewritten = haul_parcel(
            Some(&head),
            &alice,
            &[set(
                &format!("{}/opened", dir),
                &haul_cell(
                    alice.id(),
                    haul_utils::SCHEMA_OPENED,
                    &haul_utils::opened_value(&retitled),
                ),
            )],
        );
        assert!(
            verify_haul(&office, Some(&head), &rewritten)
                .unwrap_err()
                .contains("never changed or removed")
        );

        let withdrawn =
            haul_parcel(Some(&head), &alice, &[unset(&format!("{}/opened", dir)), unset(&state)]);
        assert!(verify_haul(&office, Some(&head), &withdrawn).unwrap_err().contains("never"));

        let stateless = haul_parcel(Some(&head), &alice, &[unset(&state)]);
        assert!(
            verify_haul(&office, Some(&head), &stateless).unwrap_err().contains("never removed")
        );

        // Only the opener moves the head — to any parcel; anyone may close at the same head.
        let moved = haul_parcel(
            Some(&head),
            &alice,
            &[set(&state, &state_cell(&alice, &HaulStatus::Open, &"cd".repeat(32)))],
        );
        verify_haul(&office, Some(&head), &moved).unwrap();

        let hijacked = haul_parcel(
            Some(&head),
            &bob,
            &[set(&state, &state_cell(&bob, &HaulStatus::Open, &"cd".repeat(32)))],
        );
        let error = verify_haul(&office, Some(&head), &hijacked).unwrap_err();
        assert!(error.contains("only the haul's opener, alice, moves it"), "{}", error);

        let closed = haul_parcel(
            Some(&head),
            &bob,
            &[set(&state, &state_cell(&bob, &HaulStatus::Closed, &"ab".repeat(32)))],
        );
        verify_haul(&office, Some(&head), &closed).unwrap();

        let closed_elsewhere = haul_parcel(
            Some(&head),
            &bob,
            &[set(&state, &state_cell(&bob, &HaulStatus::Closed, &"cd".repeat(32)))],
        );
        assert!(
            verify_haul(&office, Some(&head), &closed_elsewhere)
                .unwrap_err()
                .contains("only the haul's opener")
        );

        // The rules read the state, so a state of a schema this build does not hold is refused
        // rather than carried: carried, it might read merged where this build cannot tell.
        let newer = haul_parcel(
            Some(&head),
            &alice,
            &[set(&state, &haul_cell(alice.id(), "haul.state 2", &text("x")))],
        );
        assert!(
            verify_haul(&office, Some(&head), &newer)
                .unwrap_err()
                .contains("holds a haul.state 2 value")
        );
        // That is no verdict on the parcel, which a build that knows the schema judges; a schema
        // this build knows in the wrong cell is one.
        let typed = |parcel: &str| {
            verify_meta_content(
                "haul",
                &haul_utils::HaulRules,
                Some(&office),
                &[],
                Admission::Admit,
                Some(&head),
                parcel,
            )
            .unwrap_err()
        };
        assert!(matches!(typed(&newer), MetaCheckError::Newer(_)), "{:?}", typed(&newer));
        let misplaced = haul_parcel(
            Some(&head),
            &alice,
            &[set(&state, &haul_cell(alice.id(), "haul.review 1", &text("x")))],
        );
        assert!(matches!(typed(&misplaced), MetaCheckError::Verdict(_)), "{:?}", typed(&misplaced));
        // A change over a parent whose state is of that schema cannot tell whether the haul was
        // merged: no verdict either.
        let over_newer = haul_parcel(
            Some(&newer),
            &alice,
            &[set(&state, &state_cell(&alice, &HaulStatus::Closed, &"cd".repeat(32)))],
        );
        let error = verify_meta_content(
            "haul",
            &haul_utils::HaulRules,
            Some(&office),
            &[],
            Admission::Admit,
            Some(&newer),
            &over_newer,
        )
        .unwrap_err();
        assert!(
            matches!(&error, MetaCheckError::Newer(message) if message.contains("cannot tell whether the haul was merged")),
            "{:?}",
            error
        );

        // No cell exists in a haul directory without its proposal, nor a cell no rule covers.
        let other = haul_utils::haul_dir(&proposal("bob").id());
        let orphan = haul_parcel(
            Some(&head),
            &bob,
            &[set(
                &format!("{}/state", other),
                &state_cell(&bob, &HaulStatus::Open, &"cd".repeat(32)),
            )],
        );
        assert!(verify_haul(&office, Some(&head), &orphan).unwrap_err().contains("no proposal"));

        let unknown = haul_parcel(
            Some(&head),
            &bob,
            &[set(&format!("{}/label", dir), &haul_cell(bob.id(), "haul.label 1", &text("x")))],
        );
        assert!(
            verify_haul(&office, Some(&head), &unknown)
                .unwrap_err()
                .contains("not a cell this forklift knows")
        );
        assert!(
            matches!(typed(&unknown), MetaCheckError::Newer(_)),
            "a newer forklift's cell: {:?}",
            typed(&unknown)
        );
        assert!(matches!(typed(&orphan), MetaCheckError::Verdict(_)), "{:?}", typed(&orphan));
    }

    #[test]
    fn a_merged_haul_stays_merged_and_reviews_belong_to_their_writers() {
        use haul_utils::HaulStatus;

        let _scratch = Scratch::new("haul-status");
        let (alice, bob) = (Key::new("alice", 1), Key::new("bob", 2));
        let office = office_with_roles(&[
            (&alice, office_utils::Role::Writer),
            (&bob, office_utils::Role::Writer),
        ]);
        let opened = proposal("alice");
        let id = opened.id();
        let dir = haul_utils::haul_dir(&id);
        let state = format!("{}/state", dir);
        let at = "ab".repeat(32);

        let head = haul_parcel(None, &alice, &open_edits(&alice, &opened));

        // Closed and reopened freely, by anyone.
        let closed = haul_parcel(
            Some(&head),
            &bob,
            &[set(&state, &state_cell(&bob, &HaulStatus::Closed, &at))],
        );
        verify_haul(&office, Some(&head), &closed).unwrap();
        let reopened = haul_parcel(
            Some(&closed),
            &bob,
            &[set(&state, &state_cell(&bob, &HaulStatus::Open, &at))],
        );
        verify_haul(&office, Some(&closed), &reopened).unwrap();

        // Merged is final: never reopened, closed, moved or removed, even by the opener.
        let merged = haul_parcel(
            Some(&head),
            &bob,
            &[set(&state, &state_cell(&bob, &HaulStatus::Merged("ef".repeat(32)), &at))],
        );
        verify_haul(&office, Some(&head), &merged).unwrap();

        for edit in [
            set(&state, &state_cell(&alice, &HaulStatus::Open, &at)),
            set(&state, &state_cell(&alice, &HaulStatus::Closed, &at)),
            set(
                &state,
                &state_cell(&alice, &HaulStatus::Merged("ef".repeat(32)), &"cd".repeat(32)),
            ),
            unset(&state),
        ] {
            let undone = haul_parcel(Some(&merged), &alice, &[edit]);
            let error = verify_haul(&office, Some(&merged), &undone).unwrap_err();
            assert!(
                error.contains("a merge is final") || error.contains("never removed"),
                "{}",
                error
            );
        }

        // A merge records the head it merged: no one but the opener records it at another head.
        // That is also what refuses a non-opener's merge replayed over the opener's update, and
        // the refusal says how out: keep theirs, and merge again.
        let elsewhere = haul_parcel(
            Some(&head),
            &bob,
            &[set(
                &state,
                &state_cell(&bob, &HaulStatus::Merged("ef".repeat(32)), &"cd".repeat(32)),
            )],
        );
        let error = verify_haul(&office, Some(&head), &elsewhere).unwrap_err();
        assert!(error.contains("only the haul's opener"), "{}", error);
        assert!(
            error.contains(&format!("keeps theirs at {}/state and runs again", id)),
            "{}",
            error
        );

        // A review sits under its writer's directory and names a full head.
        let review = |key: &Key| {
            haul_cell(
                key.id(),
                haul_utils::SCHEMA_REVIEW,
                &haul_utils::review_value(haul_utils::ReviewVerdict::Approve, "", &at, 1),
            )
        };
        let review_path =
            |operator: &str| format!("{}/review/{}", dir, manifest_utils::operator_leaf(operator));

        let own = haul_parcel(Some(&head), &bob, &[set(&review_path("bob"), &review(&bob))]);
        verify_haul(&office, Some(&head), &own).unwrap();

        let squatted = haul_parcel(Some(&head), &bob, &[set(&review_path("alice"), &review(&bob))]);
        assert!(
            verify_haul(&office, Some(&head), &squatted)
                .unwrap_err()
                .contains("another operator's directory")
        );

        let removed = haul_parcel(Some(&own), &alice, &[unset(&review_path("bob"))]);
        assert!(
            verify_haul(&office, Some(&own), &removed)
                .unwrap_err()
                .contains("another operator's directory")
        );

        // A review of a newer schema is carried.
        let newer = haul_parcel(
            Some(&head),
            &bob,
            &[set(&review_path("bob"), &haul_cell(bob.id(), "haul.review 2", &text("x")))],
        );
        verify_haul(&office, Some(&head), &newer).unwrap();

        // A comment sits at the id its content derives.
        let comment = haul_utils::comment_value("hi", 5);
        let path = haul_utils::comment_path(&id, "bob", &comment);
        let commented = haul_parcel(
            Some(&head),
            &bob,
            &[set(&path, &haul_cell(bob.id(), haul_utils::SCHEMA_COMMENT, &comment))],
        );
        verify_haul(&office, Some(&head), &commented).unwrap();

        let elsewhere = haul_utils::comment_path(&id, "bob", &haul_utils::comment_value("bye", 5));
        let misplaced = haul_parcel(
            Some(&head),
            &bob,
            &[set(&elsewhere, &haul_cell(bob.id(), haul_utils::SCHEMA_COMMENT, &comment))],
        );
        assert!(
            verify_haul(&office, Some(&head), &misplaced)
                .unwrap_err()
                .contains("not at the id its content derives")
        );
    }

    #[test]
    fn a_merge_is_recorded_only_by_a_writer_of_its_target() {
        use haul_utils::HaulStatus;
        use office_utils::Role;

        let _scratch = Scratch::new("haul-merge-writer");
        let keys: Vec<Key> = ["alice", "bob", "carol", "dave", "erin", "frank"]
            .iter()
            .enumerate()
            .map(|(seed, name)| Key::new(name, seed as u8 + 1))
            .collect();
        let [alice, bob, carol, dave, erin, frank] = &keys[..] else { unreachable!() };

        // Frank's key is in the office, but no user record is.
        let mut office = office_with_roles(&[
            (alice, Role::Admin),
            (bob, Role::Writer),
            (carol, Role::Writer),
            (dave, Role::Writer),
            (erin, Role::Reader),
        ]);
        office.users[2].pallets = vec!["main".to_string()];
        office.users[3].pallets = vec!["other".to_string()];
        office.keys.push(frank.record.clone());

        let opened = proposal("alice");
        let state = format!("{}/state", haul_utils::haul_dir(&opened.id()));
        let at = "ab".repeat(32);
        let head = haul_parcel(None, alice, &open_edits(alice, &opened));

        let merge_by = |key: &Key| {
            haul_parcel(
                Some(&head),
                key,
                &[set(&state, &state_cell(key, &HaulStatus::Merged("ef".repeat(32)), &at))],
            )
        };

        // An admin, an unrestricted writer and a writer granted the target record it.
        for key in [alice, bob, carol] {
            verify_haul(&office, Some(&head), &merge_by(key)).unwrap();
        }

        // A writer of other pallets, a reader and an operator with no record do not.
        for (key, why) in [
            (dave, "who may not write it"),
            (erin, "who may not write it"),
            (frank, "who has no user record"),
        ] {
            let merged = merge_by(key);
            let error = verify_haul(&office, Some(&head), &merged).unwrap_err();
            assert!(
                error.contains(&format!(
                    "records a merge into main, but is signed by {}, {}",
                    key.record.operator, why
                )),
                "{}",
                error
            );

            // Adopting what a remote already admitted audits the record, not its writer.
            verify_meta_content(
                "haul",
                &haul_utils::HaulRules,
                Some(&office),
                &[],
                Admission::Audit,
                Some(&head),
                &merged,
            )
            .unwrap();
        }

        // Closing and reopening stay anyone's.
        let closed = haul_parcel(
            Some(&head),
            erin,
            &[set(&state, &state_cell(erin, &HaulStatus::Closed, &at))],
        );
        verify_haul(&office, Some(&head), &closed).unwrap();
        let reopened = haul_parcel(
            Some(&closed),
            frank,
            &[set(&state, &state_cell(frank, &HaulStatus::Open, &at))],
        );
        verify_haul(&office, Some(&closed), &reopened).unwrap();
    }

    /// Store a working parcel on `parents`, kept distinct by `tag`. Ancestry never reads the tree.
    fn work_parcel(parents: &[&str], tag: &str) -> String {
        let parcel = crate::model::parcel::Parcel {
            tree_hash: "0".repeat(64),
            parents: parents.iter().map(|parent| parent.to_string()).collect(),
            actions: vec![],
            description: Some(tag.to_string()),
        };
        let mut object =
            crate::builder::object::loose_object_builder::LooseObjectBuilder::build_parcel(&parcel);
        let hash = object.hash.clone();
        object.store().unwrap();

        hash
    }

    fn set_work_head(pallet: &str, head: &str) {
        let old = pallet_utils::get_pallet_head(pallet).unwrap();
        pallet_utils::tests::update_pallet_head_in_unverified(
            pallet_utils::PalletNamespace::User,
            pallet,
            old.as_deref(),
            head,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
    }

    #[test]
    fn a_merge_record_is_judged_against_what_this_warehouse_holds() {
        use haul_utils::{HaulStatus, MergeProof, Unproven};

        let _scratch = Scratch::new("haul-merge-proof");
        let base = work_parcel(&[], "base");
        let head = work_parcel(&[&base], "feature");
        let merge = work_parcel(&[&base, &head], "merge");

        let haul = |status: HaulStatus| haul_utils::Haul {
            id: proposal("alice").id(),
            opened: proposal("alice"),
            head: head.clone(),
            status,
            reviews: Vec::new(),
            comments: Vec::new(),
            unreadable: Vec::new(),
        };
        let proof = |parcel: &str| {
            haul_utils::merge_proof(&haul(HaulStatus::Merged(parcel.to_string()))).unwrap()
        };

        assert_eq!(
            haul_utils::merge_proof(&haul(HaulStatus::Open)),
            None,
            "only a merge is judged"
        );
        assert_eq!(haul_utils::merge_proof(&haul(HaulStatus::Closed)), None);

        assert_eq!(proof(&merge), MergeProof::Unproven(Unproven::TargetNotHeld));

        set_work_head("main", &base);
        assert_eq!(proof(&merge), MergeProof::Unproven(Unproven::NotOnTarget));

        set_work_head("main", &merge);
        assert_eq!(proof(&merge), MergeProof::Verified);
        assert_eq!(
            (MergeProof::Verified.verdict(), MergeProof::Verified.reason()),
            ("verified", None)
        );

        assert_eq!(proof(&"ef".repeat(32)), MergeProof::Unproven(Unproven::ParcelNotHeld));

        // A parcel that does not contain the haul's head refutes the record, whether ancestry is
        // answered by a plain walk or from the commit graph.
        let unrelated = work_parcel(&[&base], "unrelated");
        assert_eq!(proof(&unrelated), MergeProof::Refuted);
        crate::util::graph_utils::build_from_heads(&[
            unrelated.clone(),
            head.clone(),
            merge.clone(),
        ])
        .unwrap();
        assert_eq!(proof(&unrelated), MergeProof::Refuted);
        assert_eq!(
            (MergeProof::Refuted.verdict(), MergeProof::Refuted.reason()),
            ("refuted", Some("head_not_contained"))
        );

        // A parcel whose history is cut short is never refuted.
        let dangling = work_parcel(&[&"12".repeat(32)], "dangling");
        assert_eq!(proof(&dangling), MergeProof::Unproven(Unproven::HistoryUnreadable));
        assert_eq!(
            MergeProof::Unproven(Unproven::HistoryUnreadable).reason(),
            Some("history_unreadable")
        );
    }

    #[test]
    fn a_haul_lift_holds_a_merge_only_until_the_remote_target_holds_its_parcel() {
        use haul_utils::{HaulStatus, HeldMerge};

        let _scratch = Scratch::new("haul-held");
        let alice = Key::new("alice", 1);
        let opened = proposal("alice");
        let id = opened.id();
        let state = format!("{}/state", haul_utils::haul_dir(&id));
        let at = "ab".repeat(32);

        let base = work_parcel(&[], "base");
        let feature = work_parcel(&[&base], "feature");
        let merge = work_parcel(&[&base, &feature], "merge");
        let later = work_parcel(&[&merge], "later");

        let remote = haul_parcel(None, &alice, &open_edits(&alice, &opened));
        let local = haul_parcel(
            Some(&remote),
            &alice,
            &[set(&state, &state_cell(&alice, &HaulStatus::Merged(merge.clone()), &at))],
        );
        let closed = haul_parcel(
            Some(&remote),
            &alice,
            &[set(&state, &state_cell(&alice, &HaulStatus::Closed, &at))],
        );

        let held = |local: &str, remote_target: Option<&str>| {
            let target = |pallet: &str| {
                (pallet == "main").then(|| remote_target.map(str::to_string)).flatten()
            };
            haul_utils::held_by_lift(local, Some(&remote), &target).unwrap()
        };
        let waiting = vec![HeldMerge {
            haul: id.clone(),
            parcel: merge.clone(),
            target: "main".to_string(),
            on_remote: true,
        }];

        // Through: waiting would not bring the parcel.
        assert!(held(&local, None).is_empty(), "the target is not held here");
        set_work_head("main", &base);
        assert!(held(&local, None).is_empty(), "the parcel is not on the target here");

        // Held: the parcel is on the target here, and the remote's target is not known to hold it.
        set_work_head("main", &later);
        assert_eq!(held(&local, None), waiting, "the remote has no such pallet");
        assert_eq!(
            held(&local, Some(&"cd".repeat(32))),
            waiting,
            "the remote's head is not held here"
        );
        assert_eq!(held(&local, Some(&base)), waiting, "the remote's head lacks the parcel");

        // Through once the remote's target holds it.
        assert!(held(&local, Some(&merge)).is_empty());
        assert!(held(&local, Some(&later)).is_empty());

        // Only a merge waits.
        assert!(held(&closed, None).is_empty());

        // A remote @haul head not held here, or held but off the local history, is a divergence
        // the lift refuses on its own, naming "lower".
        let target = |_: &str| None;
        assert!(
            haul_utils::held_by_lift(&local, Some(&"cd".repeat(32)), &target).unwrap().is_empty()
        );
        assert!(
            haul_utils::held_by_lift(&local, Some(&closed), &target).unwrap().is_empty(),
            "diverged"
        );

        let fresh = vec![HeldMerge { on_remote: false, ..waiting[0].clone() }];
        assert_eq!(
            haul_utils::held_by_lift(&local, None, &target).unwrap(),
            fresh,
            "a remote with no @haul yet"
        );

        // Whether the remote holds the haul is read from the remote's cells, not from
        // the side the changes were judged from: a replay judges them from the common ancestor.
        let remote_cells =
            cells_at(haul_utils::HAUL_PALLET_NAME, &remote, &haul_utils::HaulRules).unwrap();
        let local_cells =
            cells_at(haul_utils::HAUL_PALLET_NAME, &local, &haul_utils::HaulRules).unwrap();
        let no_target = |_: &str| None;
        let from_root = net_diff(None, local_cells.as_deref()).unwrap();
        assert_eq!(
            haul_utils::held_merges(
                &from_root,
                local_cells.as_deref(),
                remote_cells.as_deref(),
                &no_target
            )
            .unwrap(),
            waiting,
            "the remote holds the haul, though the ancestor had none"
        );
        let from_remote = net_diff(remote_cells.as_deref(), local_cells.as_deref()).unwrap();
        assert_eq!(
            haul_utils::held_merges(&from_remote, local_cells.as_deref(), None, &no_target)
                .unwrap(),
            fresh,
            "the remote holds no @haul, though the ancestor held the haul"
        );

        // Dropping keeps the remote's state where it holds the haul, else drops the haul it lacks.
        let none = BTreeMap::new();
        assert_eq!(
            haul_utils::drop_held(&waiting, &none).unwrap(),
            format!(
                "the record with \"forklift lower --keep @haul:{}/state=theirs --confirm\"",
                id
            )
        );
        assert_eq!(
            haul_utils::drop_held(&fresh, &none).unwrap(),
            format!(
                "the record with \"forklift lower --keep @haul:{}=theirs --confirm\" (which drops the haul, not on the remote yet)",
                id
            )
        );

        // Several records drop in one command, since a replay keeping any of them is still held.
        let other = HeldMerge { haul: "ef".repeat(32), on_remote: false, ..waiting[0].clone() };
        let third = HeldMerge { haul: "12".repeat(32), ..other.clone() };
        assert_eq!(
            haul_utils::drop_held(&[waiting[0].clone(), other.clone()], &none).unwrap(),
            format!(
                "the records with \"forklift lower --keep @haul:{}/state=theirs --keep @haul:{}=theirs --confirm\" \
                            (which drops haul efefefefefef, not on the remote yet)",
                id,
                "ef".repeat(32)
            )
        );
        let fourth = HeldMerge { haul: "34".repeat(32), ..other.clone() };
        let resolved = BTreeMap::from([(format!("56/{}/state", "56".repeat(32)), KeepSide::Ours)]);
        assert_eq!(
            haul_utils::drop_held(&[other, third, fourth], &resolved).unwrap(),
            format!(
                "the records with \"forklift lower --keep @haul:{}=theirs --keep @haul:{}=theirs --keep @haul:{}=theirs \
                            --keep @haul:{}/state=ours --confirm\" (which drops hauls efefefefefef, 121212121212 and 343434343434, \
                            not on the remote yet)",
                "ef".repeat(32),
                "12".repeat(32),
                "34".repeat(32),
                "56".repeat(32)
            )
        );
    }

    /// A printed drop repeats every other resolution of the run, and never resolves a path twice:
    /// a resolution a drop covers is replaced by it, and a drop beneath a resolution moves up to
    /// the resolution's path, which the drop then names.
    #[test]
    fn a_drop_repeats_the_other_resolutions_and_resolves_each_path_once() {
        let rules = &haul_utils::HaulRules;
        let (a, b, c) = ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32));
        let path = |haul: &str, rest: &str| format!("{}/{}{}", &haul[..2], haul, rest);
        let drops = |keep: &[(String, KeepSide)], dropped: &[String]| {
            drop_keeps("haul", rules, &keep.iter().cloned().collect(), dropped).flags
        };
        let widened = |keep: &[(String, KeepSide)], dropped: &[String]| {
            drop_keeps("haul", rules, &keep.iter().cloned().collect(), dropped)
        };

        // Revert: leave the run's resolutions out → the drop brings their conflicts back.
        assert_eq!(
            drops(
                &[(path(&b, "/state"), KeepSide::Ours), (path(&c, ""), KeepSide::Theirs)],
                &[path(&a, "/state")]
            ),
            [
                format!("--keep @haul:{}/state=theirs", a),
                format!("--keep @haul:{}/state=ours", b),
                format!("--keep @haul:{}=theirs", c)
            ],
            "a resolution elsewhere is carried"
        );

        // Revert: carry a resolution at the dropped path → that path is resolved twice.
        assert_eq!(
            drops(&[(path(&a, "/state"), KeepSide::Ours)], &[path(&a, "/state")]),
            [format!("--keep @haul:{}/state=theirs", a)],
            "a resolution at the drop is replaced"
        );
        // Revert: count a drop at the resolution's own path as moved up → it names a widening there is not.
        assert_eq!(
            widened(&[(path(&a, "/state"), KeepSide::Ours)], &[path(&a, "/state")]).note(&[]),
            "",
            "a drop at a resolution's path takes no more than asked"
        );

        // Revert: carry a resolution beneath the drop → the two overlap.
        assert_eq!(
            drops(&[(path(&a, "/state"), KeepSide::Ours)], &[path(&a, "")]),
            [format!("--keep @haul:{}=theirs", a)],
            "a resolution beneath the drop is replaced"
        );

        // Revert: keep the drop at its own path beneath "ours" → that resolution is lost, or both
        // overlap, and the conflict it resolved comes back.
        assert_eq!(
            drops(&[(path(&a, ""), KeepSide::Ours)], &[path(&a, "/state"), path(&a, "/opened")]),
            [format!("--keep @haul:{}=theirs", a)],
            "a drop beneath a resolution moves up to its path, once"
        );
        // Revert: say nothing of a drop that moved up → the command drops more than its message names.
        assert_eq!(
            widened(&[(path(&a, ""), KeepSide::Ours)], &[path(&a, "/state"), path(&a, "/opened")])
                .note(&[]),
            format!(" (which also drops every local change at @haul:{})", a),
            "a drop that moved up is named, once"
        );

        // Revert: write a parenthetical per part → a drop that also takes a fresh haul prints two.
        assert_eq!(
            drop_note(
                &["drops the haul, not on the remote yet".to_string()],
                &[format!("@haul:{}", a)]
            ),
            format!(
                " (which drops the haul, not on the remote yet, and also drops every local change at @haul:{})",
                a
            ),
            "one parenthetical for every part"
        );
        assert_eq!(drop_note(&[], &[]), "", "nothing beyond the paths, no note");

        // Revert: keep a drop beneath another drop → the two overlap.
        assert_eq!(
            drops(&[], &[path(&a, "/state"), path(&a, "")]),
            [format!("--keep @haul:{}=theirs", a)],
            "a drop beneath another is part of it"
        );
    }

    #[test]
    fn a_tag_or_entry_this_build_cannot_read_is_listed_beside_the_rest() {
        use manifest_utils::{ManifestKind, cell_path};

        let _scratch = Scratch::new("unreadable-rows");
        let alice = Key::new("alice", 1);
        let office = office_with_roles(&[(&alice, office_utils::Role::Admin)]);
        let subject = "ab".repeat(32);
        let newer = store_blob(
            &encode_cell(&key_stamp(alice.id()), "tags.tag 2", &text("from a newer forklift"))
                .unwrap(),
        )
        .unwrap();

        stack_meta_edits(
            "tags",
            &tag_utils::TagsRules,
            &signed_writer(&office, &alice),
            &[set("v1.0", &tag_cell(alice.id(), &subject)), set("v2.0", &newer)],
            &actor("alice"),
            "tags",
        )
        .unwrap()
        .unwrap();

        let read = tag_utils::read_tags().unwrap();
        assert_eq!(
            read.tags.iter().map(|tag| tag.tag.name.as_str()).collect::<Vec<_>>(),
            vec!["v1.0"]
        );
        assert_eq!(read.unreadable.len(), 1);
        assert_eq!(read.unreadable[0].name, "v2.0");
        assert!(read.unreadable[0].reason.contains("tags.tag 2"), "{}", read.unreadable[0].reason);
        assert!(tag_utils::find_tag("v2.0").unwrap_err().contains("cannot be read"));
        assert_eq!(
            tag_utils::find_tag("v1.0").unwrap().unwrap().tagger,
            alice.id(),
            "no office on disk"
        );

        let note = note_entry(&subject, ManifestKind::Note, "lgtm");
        let newer_path = format!(
            "{}/{}/review/{}",
            &subject[..2],
            subject,
            manifest_utils::operator_leaf("alice")
        );
        let newer = store_blob(
            &encode_cell(&key_stamp(alice.id()), "manifest.review 1", &text("a newer kind"))
                .unwrap(),
        )
        .unwrap();

        stack_meta_edits(
            "manifest",
            &manifest_utils::ManifestRules,
            &signed_writer(&office, &alice),
            &[
                set(&cell_path("alice", &note), &note_cell(alice.id(), ManifestKind::Note, "lgtm")),
                set(&newer_path, &newer),
            ],
            &actor("alice"),
            "manifest",
        )
        .unwrap()
        .unwrap();

        let read = manifest_utils::read_manifest().unwrap();
        assert_eq!(read.entries.len(), 1);
        assert_eq!(read.entries[0].entry.body, "lgtm");
        assert_eq!(read.unreadable.len(), 1);
        assert_eq!(read.unreadable[0].subject.as_deref(), Some(subject.as_str()));
        assert_eq!(read.unreadable[0].path, newer_path);

        // A haul lists, beside its readable cells, a review of a newer schema and a cell name this
        // build does not know — the latter forged, since no rule here admits it.
        let opened = proposal("alice");
        let id = opened.id();
        let dir = haul_utils::haul_dir(&id);
        let mut edits = open_edits(&alice, &opened);
        edits.push(set(
            &format!("{}/label", dir),
            &haul_cell(alice.id(), "haul.label 1", &text("x")),
        ));
        edits.push(set(
            &format!("{}/review/{}", dir, manifest_utils::operator_leaf("alice")),
            &haul_cell(alice.id(), "haul.review 2", &text("x")),
        ));
        let forged = haul_parcel(None, &alice, &edits);
        pallet_utils::update_pallet_head_in(
            pallet_utils::PalletNamespace::Meta,
            "haul",
            pallet_utils::get_pallet_head_in(pallet_utils::PalletNamespace::Meta, "haul")
                .unwrap()
                .as_deref(),
            &forged,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let haul = haul_utils::find_haul(&id[..8]).unwrap();
        let mut unreadable: Vec<&str> =
            haul.unreadable.iter().map(|cell| cell.path.as_str()).collect();
        unreadable.sort();
        assert_eq!(
            unreadable,
            vec![
                format!("{}/label", id),
                format!("{}/review/{}", id, manifest_utils::operator_leaf("alice")),
            ]
        );
        assert!(haul.reviews.is_empty());
        assert!(
            haul_utils::read_hauls().unwrap().stray.is_empty(),
            "a placed cell is the haul's, not stray"
        );
    }
}
