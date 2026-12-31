//! Tags / releases (§9.4d): a named pointer at a parcel, signed once trust is established.
//!
//! A tag marks a parcel — a release, a milestone — with a name. The Forklift twist is the
//! same one the manifest uses: the tag is a cell on a meta pallet (`@tags`, on the meta-tree
//! substrate, `meta_tree`), so who tagged it is the cell's stamp. Under trust that stamp is a
//! signing key, not a self-declared field, and it is **verifiable offline against the office
//! chain**; in a warehouse that never enrolled it is the operator the unsigned parcel declares.
//!
//! A tag sits at `cells/<name>` and holds a `tags.tag 1` value: the subject, the message and
//! when it was tagged. No parcel may change or remove an existing tag, wherever the content check
//! runs, so a tag name is immutable everywhere. And a signed parcel that adds a tag must be signed
//! by an Admin of the office as it stands when the parcel is admitted (the release convention):
//! when a client writes or replays it, and when a remote moves its head. A client adopting history
//! the remote admitted does not re-check the role, so a later demotion never wedges it; that
//! leaves the role, like every office privilege, as the remote enforces it. Without an office
//! there are no roles, so an unsigned tag is checked for none.

use crate::model::operator::Operator;
use crate::util::cell_value::Table;
use crate::util::meta_tree::{
    self, CellChange, CellEnvelope, CellRead, KeepSide, MetaCheckError, MetaKind, MetaWriter,
    PalletRules, ParcelChange, broken,
};
use crate::util::office_utils::{self, OfficeState, Role};
use crate::util::{file_utils, merge_utils, object_utils};
use std::collections::BTreeMap;

/// The name of the tags meta pallet. Lives in the meta namespace, so it is reached as
/// `@tags` and reserves no user pallet name (DESIGN.html §3.3).
pub const TAGS_PALLET_NAME: &str = "tags";

/// The one value schema this build writes and reads.
pub const TAG_SCHEMA: &str = "tags.tag 1";

/// The longest tag name, in bytes.
pub const MAX_TAG_NAME_BYTES: usize = 128;

const FIELD_SUBJECT: &str = "subject";
const FIELD_MESSAGE: &str = "message";
const FIELD_TAGGED_AT: &str = "tagged_at";

/// One tag: a named pointer at a subject parcel. Carries no tagger field — the tagger is the
/// stamp on its cell: a signer, which is forge-proof unlike a self-declared string, or in a
/// warehouse that never enrolled the writer's declared operator.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tag {
    /// The tag name (a release label, e.g. `v1.2.0`). Immutable once created.
    pub name: String,

    /// The parcel the tag points at.
    pub subject: String,

    /// The tag message (may be empty).
    pub message: String,

    /// When the tag was created. Display metadata only — never a security input.
    pub tagged_at: i64,
}

/// A tag together with its authorship: forge-proof when signed, declared when not.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AttributedTag {
    pub tag: Tag,

    /// The operator whose key the cell is stamped with (the key id when the office does not know
    /// that key), or the operator an unsigned cell declares.
    pub tagger: String,

    /// The key id the cell is stamped with, or `None` when the tag was written without a key.
    pub signer: Option<String>,
}

/// A tag cell this build cannot read: a newer schema, or a malformed cell. It is listed, never
/// dropped and never allowed to fail a read of the others.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UnreadableTag {
    /// The tag name — the cell's path.
    pub name: String,

    /// Why it cannot be read.
    pub reason: String,
}

/// Every tag at one head.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct TagsRead {
    /// Every readable tag, by name.
    pub tags: Vec<AttributedTag>,

    /// Every tag cell this build cannot read.
    pub unreadable: Vec<UnreadableTag>,
}

/// Validate a tag name. Tags are flat release labels: one metadata path component (ASCII
/// letters, digits, `.`, `_` and `-`, never starting with `.` or `-`) of at most
/// [`MAX_TAG_NAME_BYTES`] bytes.
pub fn validate_tag_name(name: &str) -> Result<(), String> {
    meta_tree::validate_component(name)
        .map_err(|why| format!("\"{}\" is not a valid tag name: {}", name, why))?;

    if name.len() > MAX_TAG_NAME_BYTES {
        return Err(format!(
            "The tag name \"{}…\" is {} bytes long; a tag name may be at most {} bytes.",
            name.chars().take(32).collect::<String>(),
            name.len(),
            MAX_TAG_NAME_BYTES
        ));
    }

    Ok(())
}

/// Whether `tag`, recorded unsigned by `operator`, fits in one metadata entry
/// ([`meta_tree::MAX_CELL_BYTES`]).
pub fn unsigned_tag_fits(tag: &Tag, operator: &Operator) -> bool {
    meta_tree::encode_cell(&MetaWriter::Unsigned.stamp(operator), TAG_SCHEMA, &tag_value(tag))
        .is_ok()
}

/// A `tags.tag 1` value table.
fn tag_value(tag: &Tag) -> Table {
    let mut table = Table::new();
    table.insert(FIELD_SUBJECT, tag.subject.as_str());
    table.insert(FIELD_MESSAGE, tag.message.as_str());
    table.insert(FIELD_TAGGED_AT, tag.tagged_at);

    table
}

/// Parse a `tags.tag 1` value table, strictly: exactly its three fields, and a subject that is
/// a full parcel hash.
fn parse_value(name: &str, table: &Table) -> Result<Tag, String> {
    meta_tree::value_fields_only(table, &[FIELD_SUBJECT, FIELD_MESSAGE, FIELD_TAGGED_AT])?;

    let subject = meta_tree::value_string(table, FIELD_SUBJECT)?;

    if !object_utils::is_object_hash(&subject) {
        return Err("has a subject that is not a full parcel hash".to_string());
    }

    Ok(Tag {
        name: name.to_string(),
        subject,
        message: meta_tree::value_string(table, FIELD_MESSAGE)?,
        tagged_at: meta_tree::value_integer(table, FIELD_TAGGED_AT)?,
    })
}

/// The pallet rules of `@tags`: one cell per valid name, a strict value, an Admin to add one
/// (checked when a parcel is admitted, not when admitted history is audited), and immutability.
pub struct TagsRules;

impl PalletRules for TagsRules {
    fn kind(&self) -> MetaKind {
        MetaKind::Tags
    }

    fn knows_schema(&self, schema: &str) -> bool {
        schema == TAG_SCHEMA
    }

    fn check(&self, change: &ParcelChange<'_>) -> Result<(), MetaCheckError> {
        for cell in change.changes {
            validate_tag_name(&cell.path).map_err(broken)?;

            if cell.before.is_some() {
                return Err(broken(format!(
                    "the tag {} already exists, and a tag is never changed or removed",
                    cell.path
                )));
            }

            let Some(after) = &cell.after else { continue };

            if let Some((office, operator)) = change.role_check() {
                let is_admin =
                    office.find_user(operator).is_some_and(|user| matches!(user.role, Role::Admin));

                if !is_admin {
                    return Err(broken(format!(
                        "the tag {} is signed by {}, who is not an admin",
                        cell.path, operator
                    )));
                }
            }

            let envelope = meta_tree::read_checked_cell(after)?;

            if envelope.schema == TAG_SCHEMA {
                parse_value(&cell.path, &envelope.value)
                    .map_err(|why| broken(format!("the tag {} {}", cell.path, why)))?;
            }
        }

        Ok(())
    }

    fn resolution_path(&self, spelled: &str) -> Result<String, String> {
        validate_tag_name(spelled)?;

        Ok(spelled.to_string())
    }

    fn display_value(&self, envelope: &CellEnvelope) -> String {
        match meta_tree::value_string(&envelope.value, FIELD_SUBJECT) {
            Ok(subject) => format!("points at {}", subject),
            Err(why) => format!("(unreadable: the value {})", why),
        }
    }
}

/// Create a tag, as one cell on the local `@tags` head stamped by `writer`. The caller holds
/// the warehouse lock; the content check refuses a signer who is not an admin, and a name that
/// already exists.
pub fn record_tag(tag: &Tag, writer: &MetaWriter, actor: &Operator) -> Result<String, String> {
    let description = format!("tag {} {}", tag.name, tag.subject);

    record_tags(std::slice::from_ref(tag), writer, actor, &description)?
        .ok_or(format!("Tag \"{}\" already exists.", tag.name))
}

/// Create several tags, as one parcel on the local `@tags` head stamped by `writer` for `actor`
/// and described by `description`. The caller holds the warehouse lock; the content check refuses
/// as [`record_tag`]'s does, so one refused tag records none of them.
///
/// # Returns
/// * `Ok(Some(hash))` - The new `@tags` head.
/// * `Ok(None)`       - Every tag already stood exactly as given, so nothing was stacked.
/// * `Err(String)`    - If a tag is refused, or the head or the trust state moved meanwhile.
pub fn record_tags(
    tags: &[Tag],
    writer: &MetaWriter,
    actor: &Operator,
    description: &str,
) -> Result<Option<String>, String> {
    let stamp = writer.stamp(actor);
    let mut edits = Vec::with_capacity(tags.len());

    for tag in tags {
        validate_tag_name(&tag.name)?;

        if !object_utils::is_object_hash(&tag.subject) {
            return Err(format!("\"{}\" is not a full parcel hash.", tag.subject));
        }

        edits.push(meta_tree::set_cell(&tag.name, &stamp, TAG_SCHEMA, &tag_value(tag))?);
    }

    meta_tree::stack_meta_edits(TAGS_PALLET_NAME, &TagsRules, writer, &edits, actor, description)
}

/// Read every tag at the local head, attributed through the office (read best-effort, so a
/// tag whose key the local office does not know is attributed by key id) or by the operator an
/// unsigned cell declares, with every cell this build cannot read. An unborn pallet reads as empty.
pub fn read_tags() -> Result<TagsRead, String> {
    let Some(state) = meta_tree::read_meta_head(TAGS_PALLET_NAME, &TagsRules)? else {
        return Ok(TagsRead::default());
    };

    let office = office_utils::read_office_state()
        .unwrap_or(OfficeState { users: Vec::new(), keys: Vec::new() });

    Ok(attribute(state, &office))
}

/// Read every tag at `head`, a head of `@tags` whose parcels are in the local store, attributed
/// through `office` (`None` reads every signed tag by key id) or by the operator an unsigned cell
/// declares, with every cell this build cannot read.
pub fn read_tags_at(head: &str, office: Option<&OfficeState>) -> Result<TagsRead, String> {
    let state = meta_tree::read_meta_state(TAGS_PALLET_NAME, head, &TagsRules)?;
    let empty = OfficeState { users: Vec::new(), keys: Vec::new() };

    Ok(attribute(state, office.unwrap_or(&empty)))
}

fn attribute(state: meta_tree::MetaState, office: &OfficeState) -> TagsRead {
    let mut read = TagsRead::default();

    for (name, cell) in state.cells {
        let parsed = match cell {
            CellRead::Readable(envelope) => parse_value(&name, &envelope.value)
                .map(|tag| (tag, envelope.stamp))
                .map_err(|why| format!("the value {}", why)),
            CellRead::Unknown { schema, .. } => Err(format!(
                "written with the schema \"{}\", which this forklift does not know",
                schema
            )),
            CellRead::Malformed(why) => Err(why),
        };

        match parsed {
            Ok((tag, stamp)) => read.tags.push(AttributedTag {
                tag,
                tagger: stamp.operator_in(office),
                signer: stamp.key_id().map(str::to_string),
            }),
            Err(reason) => read.unreadable.push(UnreadableTag { name, reason }),
        }
    }

    read
}

/// The tag of a name at the local head, or `None` when there is none. A tag cell this build
/// cannot read is an error naming why.
pub fn find_tag(name: &str) -> Result<Option<AttributedTag>, String> {
    validate_tag_name(name)?;

    let read = read_tags()?;

    if let Some(unreadable) = read.unreadable.iter().find(|tag| tag.name == name) {
        return Err(format!("Tag \"{}\" cannot be read: {}.", name, unreadable.reason));
    }

    Ok(read.tags.into_iter().find(|tag| tag.tag.name == name))
}

/// A tag a lift of `@tags` would publish: its name and the parcel it points at.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublishedTag {
    pub name: String,
    pub subject: String,
}

/// The tags among `changes` — the cells an `@tags` lift would publish over the remote's head —
/// each with its subject, for the caller to hold back those whose subject the remote does not
/// hold. A tag this build cannot read is an error: whether the remote holds its parcel cannot be
/// told, so it is never published unchecked.
pub fn published_tags(changes: &[CellChange]) -> Result<Vec<PublishedTag>, String> {
    let mut published = Vec::new();

    for change in changes {
        let Some(after) = &change.after else { continue };
        let tag = match meta_tree::read_cell_blob(after, &TagsRules)? {
            CellRead::Readable(envelope) => parse_value(&change.path, &envelope.value)
                .map_err(|why| format!("the value {}", why)),
            CellRead::Unknown { schema, .. } => Err(format!(
                "written with the schema \"{}\", which this forklift does not know",
                schema
            )),
            CellRead::Malformed(why) => Err(why),
        };
        let tag = tag.map_err(|why| format!(
            "@{} was not lifted: the tag \"{}\" cannot be read ({}), so whether the remote holds its \
             parcel cannot be told",
            TAGS_PALLET_NAME, change.path, why
        ))?;

        published.push(PublishedTag { name: tag.name, subject: tag.subject });
    }

    Ok(published)
}

/// The tags a lift of the local `@tags` head `local_head` over the remote's head `remote_head`
/// would publish ([`published_tags`]). None when the remote's head is not held here, or is held
/// but not in the local head's history: that lift is a divergence, which the lift itself refuses
/// (naming "lower") before anything is published.
pub fn published_by_lift(
    local_head: &str,
    remote_head: Option<&str>,
) -> Result<Vec<PublishedTag>, String> {
    let before = match remote_head {
        Some(remote) if !file_utils::does_object_exist(remote)? => return Ok(Vec::new()),
        Some(remote) if !merge_utils::is_ancestor(remote, local_head)? => return Ok(Vec::new()),
        Some(remote) => meta_tree::cells_at(TAGS_PALLET_NAME, remote, &TagsRules)?,
        None => None,
    };
    let after = meta_tree::cells_at(TAGS_PALLET_NAME, local_head, &TagsRules)?;

    published_tags(&meta_tree::net_diff(before.as_deref(), after.as_deref())?)
}

/// The fact of held tags, for a caller to add its way out to.
pub fn describe_held(held: &[PublishedTag]) -> String {
    let tags: Vec<String> = held
        .iter()
        .map(|tag| format!("{} on {}", tag.name, tag.subject.chars().take(12).collect::<String>()))
        .collect();

    format!(
        "@{} was not lifted: it adds a tag whose parcel the remote is not known to hold ({})",
        TAGS_PALLET_NAME,
        tags.join("; ")
    )
}

/// The cell paths that drop every held tag, in the order of `held`.
pub fn drop_paths(held: &[PublishedTag]) -> Result<Vec<String>, String> {
    held.iter().map(|tag| TagsRules.resolution_path(&tag.name)).collect()
}

/// "the tag" or "the tags", as a drop of `held` names them.
pub fn drop_what(held: &[PublishedTag]) -> &'static str {
    match held.len() {
        1 => "the tag",
        _ => "the tags",
    }
}

/// "The tag(s) with" the one command that drops every held tag and repeats the run's resolutions
/// `keep` ([`meta_tree::drop_keeps`]): keeping the remote's side of each path takes a replay
/// without them. One command, since a replay that drops only some is still held by the rest.
pub fn drop_held(
    held: &[PublishedTag],
    keep: &BTreeMap<String, KeepSide>,
) -> Result<String, String> {
    let keeps = meta_tree::drop_keeps(TAGS_PALLET_NAME, &TagsRules, keep, &drop_paths(held)?);

    Ok(format!(
        "{} with \"forklift lower {} --confirm\"{}",
        drop_what(held),
        keeps.args(),
        keeps.note(&[])
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag() -> Tag {
        Tag {
            name: "v1.0".to_string(),
            subject: "a".repeat(64),
            message: "first".to_string(),
            tagged_at: 7,
        }
    }

    #[test]
    fn a_tag_round_trips_through_its_value() {
        assert_eq!(parse_value("v1.0", &tag_value(&tag())).unwrap(), tag());
    }

    #[test]
    fn a_value_is_parsed_strictly() {
        let mut extra = tag_value(&tag());
        extra.insert("tagger", "mallory");
        assert!(parse_value("v1.0", &extra).unwrap_err().contains("unexpected field \"tagger\""));

        let mut short = tag();
        short.subject = "abc".to_string();
        assert!(parse_value("v1.0", &tag_value(&short)).unwrap_err().contains("full parcel hash"));

        let mut untimed = tag_value(&tag());
        untimed.insert(FIELD_TAGGED_AT, "yesterday");
        assert!(parse_value("v1.0", &untimed).unwrap_err().contains("not an integer"));
    }

    #[test]
    fn a_published_tag_this_build_cannot_read_is_refused() {
        let root =
            std::env::temp_dir().join(format!("forklift-tag-utils-test-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let mut blob = crate::builder::object::loose_object_builder::LooseObjectBuilder::build_blob(
            &crate::model::blob::Blob { content: b"not an envelope".to_vec() },
        );
        blob.store().unwrap();
        let change =
            CellChange { path: "v9".to_string(), before: None, after: Some(blob.hash.clone()) };

        let why = published_tags(&[change]).unwrap_err();
        assert!(
            why.starts_with("@tags was not lifted: the tag \"v9\" cannot be read ("),
            "{}",
            why
        );
        assert!(
            why.ends_with("), so whether the remote holds its parcel cannot be told"),
            "{}",
            why
        );

        drop(scope);
        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn tag_names_are_one_bounded_component() {
        for good in ["v1.2.0", "release_2", "rc-1", "a"] {
            assert!(validate_tag_name(good).is_ok(), "{}", good);
        }

        for bad in ["", "-v1", ".hidden", "a/b", "v 1", "ü", &"t".repeat(MAX_TAG_NAME_BYTES + 1)] {
            assert!(validate_tag_name(bad).is_err(), "{:?} must be refused", bad);
        }

        assert!(validate_tag_name(&"t".repeat(MAX_TAG_NAME_BYTES)).is_ok());
    }
}
