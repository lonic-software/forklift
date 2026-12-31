use crate::cli::ManifestAction;
use crate::commands::{kv, lower};
use crate::output::{self, CommandOutput};
use chrono::Utc;
use forklift_core::error::{sanitize, sanitize_lines};
use forklift_core::util::manifest_utils::{
    self, AttributedEntry, ManifestEntry, ManifestKind, ManifestRead, Provenance, UnreadableEntry,
};
use forklift_core::util::{config_utils, pallet_utils};
use serde::Serialize;

/// Handle the manifest command: signed facts attached to parcels after the fact.
///
/// * `manifest note <rev> -m …`          - attach a signed note to a parcel.
/// * `manifest approve <rev> [-m]`       - record a signed approval of a parcel.
/// * `manifest provenance <rev> --model` - record how a parcel was produced.
/// * `manifest show <rev>`               - show the entries attached to a parcel.
/// * `manifest`                          - list the whole manifest.
/// * `manifest set/get/unset/keys/log`   - keyed values on `@kv` ([`kv`]).
///
/// Authorship is the entry's stamp, so `manifest` needs no author argument — you record as
/// yourself: verifiably under trust, as a declared operator in a warehouse that never enrolled.
///
/// # Arguments
/// * `action` - The subcommand (`None` lists the whole manifest).
///
/// # Returns
/// * `Ok(())`      - If the command was handled.
/// * `Err(String)` - If the trust anchor is lost, the revision is unknown, or an object
///                   could not be read or signed.
pub fn handle_command(action: Option<ManifestAction>) -> Result<(), String> {
    match action {
        Some(ManifestAction::Note { revision, message }) => {
            record(&revision, ManifestKind::Note, message, None)
        }
        Some(ManifestAction::Approve { revision, message }) => {
            record(&revision, ManifestKind::Approval, message.unwrap_or_default(), None)
        }
        Some(ManifestAction::Provenance {
            revision,
            model,
            tool,
            session,
            transcript,
            message,
        }) => {
            let provenance = Provenance { model, tool, session, transcript };
            record(
                &revision,
                ManifestKind::Provenance,
                message.unwrap_or_default(),
                Some(provenance),
            )
        }
        Some(ManifestAction::Show { revision }) => show(&revision),
        Some(ManifestAction::Set { revision, key, value }) => kv::set(&revision, &key, &value),
        Some(ManifestAction::Get { revision, key }) => kv::get(&revision, &key),
        Some(ManifestAction::Unset { revision, key }) => kv::unset(&revision, &key),
        Some(ManifestAction::Keys { revision }) => kv::list(revision.as_deref()),
        Some(ManifestAction::Log { revision, key }) => kv::log(&revision, &key),
        None => list(),
    }
}

/// Record a signed manifest entry about a parcel.
///
/// # Arguments
/// * `revision`   - The parcel the entry is about (a pallet name or a parcel hash).
/// * `kind`       - The kind of entry.
/// * `body`       - The entry message.
/// * `provenance` - The provenance details (only for a provenance entry).
fn record(
    revision: &str,
    kind: ManifestKind,
    body: String,
    provenance: Option<Provenance>,
) -> Result<(), String> {
    // The subject must resolve to an actual parcel; `resolve_revision` verifies that.
    let subject = pallet_utils::resolve_revision(revision)?;

    let actor = config_utils::get_operator()?;
    let writer = lower::writing_meta_writer(&actor, "record manifest entries")?;
    let actor_id = actor.identifier.clone();

    // Only provenance carries a time; identical entries of the other kinds collapse.
    let recorded_at = (kind == ManifestKind::Provenance).then(|| Utc::now().timestamp());

    let entry = ManifestEntry {
        subject: subject.clone(),
        kind,
        recorded_at,
        body: body.clone(),
        provenance: provenance.clone(),
        delivery: None,
    };

    let description =
        format!("Recorded {} of parcel {} by \"{}\".", kind.as_str(), subject, actor_id);

    let head = manifest_utils::record_entry(&entry, &writer, &actor, &description)?;
    let unchanged = head.is_none();

    // The record already stood: the head that holds it.
    let manifest_head = match head {
        Some(head) => Some(head),
        None => pallet_utils::get_meta_pallet_head(manifest_utils::MANIFEST_PALLET_NAME)?,
    };

    output::emit(&Recorded {
        kind: kind.as_str().to_string(),
        subject,
        operator: actor_id,
        body,
        unchanged,
        manifest_head,
    });

    Ok(())
}

/// Show the entries attached to a parcel.
///
/// # Arguments
/// * `revision` - The parcel whose manifest to show.
fn show(revision: &str) -> Result<(), String> {
    let subject = pallet_utils::resolve_revision(revision)?;

    let read = manifest_utils::read_manifest()?;

    output::emit(&ManifestView::of(read, Some(subject)));

    Ok(())
}

/// List the whole manifest (every entry, about every parcel).
fn list() -> Result<(), String> {
    output::emit(&ManifestView::of(manifest_utils::read_manifest()?, None));

    Ok(())
}

/// A newly recorded manifest entry.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct Recorded {
    kind: String,
    subject: String,
    operator: String,
    body: String,

    /// Whether the operator had already recorded exactly this entry, so nothing was written.
    unchanged: bool,

    /// The head of the manifest pallet that holds the entry.
    manifest_head: Option<String>,
}

impl CommandOutput for Recorded {
    fn render_human(&self) {
        if self.unchanged {
            println!(
                "\"{}\" had already recorded this {} of parcel {}.",
                self.operator, self.kind, self.subject
            );
            return;
        }

        print!("Recorded {} of parcel {} by \"{}\".", self.kind, self.subject, self.operator);

        // The body is the operator's own, just recorded; it still prints line by line.
        if self.body.is_empty() {
            println!();
        } else {
            println!(" \"{}\"", sanitize_lines(&self.body));
        }
    }
}

/// The manifest, or the slice of it about one parcel.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct ManifestView {
    /// The parcel the view is scoped to (`null` when listing the whole manifest).
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,

    entries: Vec<EntryView>,

    /// Entries this forklift cannot read — a newer kind or schema, or a malformed cell. Listed,
    /// never dropped.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unreadable: Vec<UnreadableView>,
}

impl ManifestView {
    fn of(read: ManifestRead, subject: Option<String>) -> ManifestView {
        let about = |candidate: Option<&str>| match &subject {
            Some(subject) => candidate == Some(subject.as_str()),
            None => true,
        };

        ManifestView {
            entries: read
                .entries
                .iter()
                .filter(|attributed| about(Some(&attributed.entry.subject)))
                .map(EntryView::from)
                .collect(),
            unreadable: read
                .unreadable
                .iter()
                .filter(|unreadable| about(unreadable.subject.as_deref()))
                .map(UnreadableView::from)
                .collect(),
            subject,
        }
    }
}

/// A manifest cell this forklift cannot read.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct UnreadableView {
    /// The subject, when the cell's path names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,

    /// The cell's path in the pallet.
    path: String,

    /// Why it cannot be read.
    reason: String,
}

impl From<&UnreadableEntry> for UnreadableView {
    fn from(unreadable: &UnreadableEntry) -> Self {
        UnreadableView {
            subject: unreadable.subject.clone(),
            path: unreadable.path.clone(),
            reason: unreadable.reason.clone(),
        }
    }
}

/// One manifest entry in a view, with its author: forge-proof when signed, declared when not.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct EntryView {
    kind: String,
    subject: String,
    author: String,

    /// The key id the entry is stamped with; absent when it was written without a key (in a
    /// warehouse that never enrolled), so its author is only declared.
    #[serde(skip_serializing_if = "Option::is_none")]
    signer: Option<String>,

    /// When a provenance entry was recorded (Unix seconds); only provenance carries a time.
    #[serde(skip_serializing_if = "Option::is_none")]
    recorded_at: Option<i64>,
    body: String,

    /// Provenance fields, present only on a provenance entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transcript: Option<String>,

    /// Delivery fields, present only on a delivery entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trail_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoints: Option<i64>,
}

impl From<&AttributedEntry> for EntryView {
    fn from(attributed: &AttributedEntry) -> Self {
        let provenance = attributed.entry.provenance.as_ref();
        let delivery = attributed.entry.delivery.as_ref();

        EntryView {
            kind: attributed.entry.kind.as_str().to_string(),
            subject: attributed.entry.subject.clone(),
            author: attributed.author.clone(),
            signer: attributed.signer.clone(),
            recorded_at: attributed.entry.recorded_at,
            body: attributed.entry.body.clone(),
            model: provenance.map(|p| p.model.clone()),
            tool: provenance.and_then(|p| p.tool.clone()),
            session: provenance.and_then(|p| p.session.clone()),
            transcript: provenance.and_then(|p| p.transcript.clone()),
            source: delivery.map(|d| d.source.clone()),
            trail_head: delivery.map(|d| d.trail_head.clone()),
            checkpoints: delivery.map(|d| d.checkpoints),
        }
    }
}

impl CommandOutput for ManifestView {
    fn render_human(&self) {
        if self.entries.is_empty() && self.unreadable.is_empty() {
            match &self.subject {
                Some(subject) => println!("No manifest entries for parcel {}.", subject),
                None => println!("The manifest is empty."),
            }
            return;
        }

        if let Some(subject) = &self.subject {
            println!("parcel {}", subject);
        }

        // Every string an entry carries came out of `@manifest` (synced in wholesale, validated by
        // nothing on the way in) or the office, so each is sanitized for the terminal, never for
        // `--json`.
        for entry in &self.entries {
            // When scoped to a subject the parcel is already printed; otherwise show it.
            let where_clause = match self.subject {
                Some(_) => String::new(),
                None => format!("  {}", short(&entry.subject)),
            };

            // A body keeps its line structure: the first line on the entry's row, the rest
            // indented under it.
            let mut body_lines = entry.body.lines();
            let body = match body_lines.next() {
                Some(first) => format!("  \"{}", sanitize(first)),
                None => String::new(),
            };
            let rest: Vec<&str> = body_lines.collect();

            let unsigned = if entry.signer.is_none() { " (unsigned)" } else { "" };

            println!(
                "  {:<10}{}  {}{}{}{}",
                entry.kind,
                where_clause,
                sanitize(&entry.author),
                unsigned,
                body,
                if rest.is_empty() && !body.is_empty() { "\"" } else { "" }
            );

            for (index, line) in rest.iter().enumerate() {
                let close = if index + 1 == rest.len() { "\"" } else { "" };
                println!("             {}{}", sanitize(line), close);
            }

            // Provenance carries the how-it-was-made detail on a second, indented line.
            if let Some(model) = &entry.model {
                let mut detail = format!("model {}", model);

                if let Some(tool) = &entry.tool {
                    detail.push_str(&format!(", tool {}", tool));
                }
                if let Some(session) = &entry.session {
                    detail.push_str(&format!(", session {}", session));
                }
                if let Some(transcript) = &entry.transcript {
                    detail.push_str(&format!(", transcript {}", transcript));
                }

                println!("             {}", sanitize(&detail));
            }

            // Delivery carries the trail reference on a second, indented line.
            if let Some(source) = &entry.source {
                println!(
                    "             {} checkpoint(s) from \"{}\", trail tip {}",
                    entry.checkpoints.unwrap_or(0),
                    sanitize(source),
                    entry.trail_head.as_deref().map(short).unwrap_or_default()
                );
            }
        }

        for unreadable in &self.unreadable {
            println!(
                "  {:<10}  {}  {}",
                "unreadable",
                sanitize(&unreadable.path),
                sanitize(&unreadable.reason)
            );
        }
    }
}

/// A short, [sanitized](sanitize) parcel-hash prefix for display (full hashes stay in `--json`);
/// an entry's subject and trail head are record strings like any other.
fn short(hash: &str) -> String {
    sanitize(&hash.chars().take(12).collect::<String>())
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![
        crate::docgen::OutputSchema::of::<Recorded>(),
        crate::docgen::OutputSchema::of::<ManifestView>(),
    ]
}
