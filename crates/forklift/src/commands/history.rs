use crate::color;
use crate::output::{self, CommandOutput};
use chrono::{DateTime, Utc};
use forklift_core::error::sanitize;
use forklift_core::model::parcel::Parcel;
use forklift_core::util::office_utils::OfficeState;
use forklift_core::util::{object_utils, office_utils, pallet_utils, remote_utils};
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::io::Write;

/// Handle the history command (git's "log"): walk the parcel graph from a revision and
/// print the parcels, newest first.
///
/// * `history`            - The history of the current pallet.
/// * `history <revision>` - The history from the given revision: a pallet name or a
///                          parcel hash (prefix).
///
/// Parcels are ordered by their latest action timestamp; the parents of a consolidation
/// are interleaved the same way (each parcel is printed once).
///
/// Each entry shows its operators' identity classes as recorded (`trust: "recorded"`). There
/// is no class filter here: `query --class` answers "which parcels did agents write" from the
/// verified signer, and a filter of the same name over the recorded identity would read as
/// the same guarantee.
///
/// # Arguments
/// * `revision` - The revision to start from (`None` starts at the current pallet's head).
/// * `limit`    - When set, stop after this many parcels are shown. Because the walk yields
///                parcels newest-first, a limit loads only the newest `limit` parcels and
///                their frontier — not the whole history (git log's default-recency behavior).
/// * `after`    - A pagination cursor (the `next` from a previous `--json` page): an opaque
///                comma-joined list of frontier parcels the walk resumes from. With `-n`,
///                this lets an agent read history in batches.
///
/// # Returns
/// * `Ok(())`      - If the history was printed.
/// * `Err(String)` - If the revision cannot be resolved or a parcel could not be read.
pub async fn handle_command(
    revision: Option<String>,
    limit: Option<usize>,
    after: Option<String>,
    oneline: bool,
) -> Result<(), String> {
    // The terse human form (`--oneline`) prints only the abbreviated hash and subject, so it
    // needs neither display names nor the office. That lets it skip the display-name
    // resolution (a network round-trip) and the office read entirely, which is much of what the
    // verbose walk spends per parcel. It is a human render, so `--json` (the machine format)
    // ignores it.
    let terse = oneline && !output::is_json();

    // Display names, resolved through the configured remote (server-mediated per
    // §8.12): one batched call bounded by the office roster; no remote or any failure
    // falls back to the pseudonymous identifiers (display sugar, never verification).
    let names =
        if terse { BTreeMap::new() } else { remote_utils::resolve_office_display_names().await };

    // The office maps an operator to their signed identity class (§7.1); best-effort, so
    // a warehouse without trust simply shows no classes. Authorship stays forge-proof —
    // this only *reads* the class already recorded. Terse output shows no class, so it never
    // reads the office.
    let office = if terse {
        OfficeState { users: Vec::new(), keys: Vec::new() }
    } else {
        office_utils::read_office_state()
            .unwrap_or(OfficeState { users: Vec::new(), keys: Vec::new() })
    };

    // Seed the walk. `--after` resumes a previous --json page from its frontier (an opaque
    // comma-joined list of parcel hashes); otherwise start from the revision, or the head.
    let seeds: Vec<String> = match &after {
        Some(cursor) => {
            let hashes: Vec<&str> =
                cursor.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
            if hashes.is_empty() {
                return Err("The --after cursor is empty.".to_string());
            }
            hashes.iter().map(|h| pallet_utils::resolve_revision(h)).collect::<Result<_, _>>()?
        }
        None => vec![match revision {
            Some(revision) => pallet_utils::resolve_revision(&revision)?,
            None => {
                let pallet = pallet_utils::read_position()?.pallet;
                pallet_utils::get_pallet_head(&pallet)?.ok_or_else(|| {
                    output::empty_history(format!(
                        "Pallet \"{}\" has nothing stacked yet; there is no history.",
                        pallet
                    ))
                })?
            }
        }],
    };

    // A max-heap on the latest action timestamp yields the parcels newest first, even
    // when a consolidation brings in a second line of history.
    let mut heap: BinaryHeap<(i64, String)> = BinaryHeap::new();
    let mut loaded: HashMap<String, Parcel> = HashMap::new();
    let mut enqueued: HashSet<String> = HashSet::new();

    for seed in seeds {
        if enqueued.insert(seed.clone()) {
            let parcel = object_utils::load_parcel(&seed)?;
            heap.push((latest_action_timestamp(&parcel), seed.clone()));
            loaded.insert(seed, parcel);
        }
    }

    if terse {
        return render_terse(heap, loaded, enqueued, limit);
    }

    // Human output streams entry-by-entry, so a quit pager or a closed `| head` stops the
    // walk and memory stays bounded; --json buffers one page and reports a `next` cursor.
    // Buffered (256KiB) so ~17 `writeln!`s per parcel become one `write` syscall's worth
    // instead of many: history on a large corpus is dominated by syscall count, not bytes.
    let streaming = !output::is_json();
    let mut sink =
        streaming.then(|| std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout().lock()));

    let mut entries: Vec<HistoryEntry> = Vec::new();
    let mut shown: usize = 0;
    let mut reached_limit = false;

    while let Some((_, hash)) = heap.pop() {
        let parcel = loaded.remove(&hash).expect("every heap entry has its parcel loaded");
        let entry = HistoryEntry::of(&hash, &parcel, &names, &office);

        match sink.as_mut() {
            // A write error means the reader (pager / pipe) went away: stop cleanly.
            Some(out) => {
                if entry.render(out, shown == 0).is_err() {
                    return Ok(());
                }
                shown += 1;

                // Flushed every 16 entries (not just at the end): otherwise a reader that
                // goes away (`| head`, a closed pager) is only noticed once the 256KiB
                // buffer fills. A failed flush is a write error like any other: stop
                // cleanly the same way.
                if shown.is_multiple_of(16) && out.flush().is_err() {
                    return Ok(());
                }
            }
            None => {
                entries.push(entry);
                shown += 1;
            }
        }

        // Enqueue parents before the limit check so the frontier (the `next` cursor) is
        // complete when we stop.
        enqueue_parents(&parcel, &mut heap, &mut loaded, &mut enqueued)?;

        if limit.is_some_and(|n| shown >= n) {
            reached_limit = true;
            break;
        }
    }

    if streaming {
        // BufWriter's Drop flushes but swallows any error, so a reader that went away right
        // at the end would otherwise vanish silently: flush explicitly and apply the same
        // "reader gone, stop cleanly" handling as every other write above.
        if let Some(out) = sink.as_mut() {
            let _ = out.flush();
        }
        return Ok(());
    }

    // The next page's cursor is the walk frontier — the parcels enqueued but not yet shown
    // (the heap's remaining hashes). Empty (or no limit hit) ⇒ the history is exhausted.
    let next = (reached_limit && !heap.is_empty()).then(|| {
        let mut frontier: Vec<String> = heap.into_iter().map(|(_, hash)| hash).collect();
        frontier.sort();
        frontier.join(",")
    });

    output::emit(&History { entries, next });

    Ok(())
}

/// The terse walk (`--oneline`): one line per parcel — the abbreviated hash and the
/// description's first line — streamed newest-first. It builds no `HistoryEntry` and never
/// touches the office, so the per-parcel cost is a parcel read and a short write, nothing more.
/// Consumes the seeded walk state (heap/loaded/enqueued).
fn render_terse(
    mut heap: BinaryHeap<(i64, String)>,
    mut loaded: HashMap<String, Parcel>,
    mut enqueued: HashSet<String>,
    limit: Option<usize>,
) -> Result<(), String> {
    /// How many leading hash characters the terse form prints (git abbreviates similarly).
    const ABBREV: usize = 12;

    // Buffered for the same reason as the verbose walk: one line per parcel is a lot of
    // small `write` syscalls on a large history.
    let mut out = std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout().lock());
    let mut shown: usize = 0;

    while let Some((_, hash)) = heap.pop() {
        let parcel = loaded.remove(&hash).expect("every heap entry has its parcel loaded");

        let subject = parcel
            .description
            .as_deref()
            .and_then(|description| description.lines().next())
            .unwrap_or("");
        let abbrev = &hash[..hash.len().min(ABBREV)];
        // A write error means the reader (a pager, a `| head`) went away: stop cleanly.
        if writeln!(out, "{} {}", color::paint(color::YELLOW, abbrev), sanitize(subject)).is_err() {
            return Ok(());
        }
        shown += 1;

        // Flushed every 128 lines: --oneline is one short line per parcel, so the buffer
        // would otherwise take a long walk to fill — same "stop cleanly" handling as a
        // failed write above.
        if shown.is_multiple_of(128) && out.flush().is_err() {
            return Ok(());
        }

        enqueue_parents(&parcel, &mut heap, &mut loaded, &mut enqueued)?;

        if limit.is_some_and(|n| shown >= n) {
            break;
        }
    }

    // See the verbose walk: BufWriter's Drop flush swallows errors, so flush explicitly and
    // apply the same "reader gone, stop cleanly" handling as every write above.
    let _ = out.flush();
    Ok(())
}

/// Enqueue a parcel's parents into the walk (each parcel loaded once, shared history and
/// merges de-duplicated by `enqueued`).
fn enqueue_parents(
    parcel: &Parcel,
    heap: &mut BinaryHeap<(i64, String)>,
    loaded: &mut HashMap<String, Parcel>,
    enqueued: &mut HashSet<String>,
) -> Result<(), String> {
    for parent in &parcel.parents {
        if enqueued.insert(parent.clone()) {
            let parent_parcel = object_utils::load_parcel(parent)?;
            heap.push((latest_action_timestamp(&parent_parcel), parent.clone()));
            loaded.insert(parent.clone(), parent_parcel);
        }
    }
    Ok(())
}

/// The latest action timestamp of a parcel (in Unix seconds) — the moment it was
/// stacked, which is what the history is ordered by.
fn latest_action_timestamp(parcel: &Parcel) -> i64 {
    parcel.actions.iter().map(|action| action.timestamp.timestamp()).max().unwrap_or(0)
}

/// The parcel history: parcels newest first.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct History {
    entries: Vec<HistoryEntry>,

    /// The cursor for the next `--json` page: pass it back as `--after` to resume. Absent
    /// once the history is exhausted. (Only meaningful with `-n`/`--limit`.)
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<String>,
}

/// One parcel in the history.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct HistoryEntry {
    parcel: String,

    /// The parents a consolidation merges (present only for merge parcels).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    consolidates: Vec<String>,

    /// This parcel's parents, in their stored (canonical, base-first) order — always present,
    /// `[]` for a root parcel. Unlike `consolidates` (kept for compatibility, only non-empty on
    /// a merge), this is the graph edge a caller building a DAG needs regardless of parcel kind.
    parents: Vec<String>,

    actions: Vec<HistoryAction>,

    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

/// One authorship/stack action within a parcel.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct HistoryAction {
    action: String,

    /// The pseudonymous operator id (always present — it is what the chain records).
    operator: String,

    /// The resolved display name, when a resolution hook supplied one.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    /// The operator's identity class, when it is not a plain human — so agent,
    /// bot and service authorship is legible in the log.
    #[serde(skip_serializing_if = "Option::is_none")]
    class: Option<String>,

    /// The supervising human of an automated identity, when one is recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    supervisor: Option<String>,

    /// Always "recorded": history reads the identity the parcel itself records (and joins
    /// the office off it) without verifying the signature. `query --class` gives the verified
    /// reading; the tier is stamped here so no consumer can mistake one for the other.
    trust: &'static str,

    /// The action time. Serialized as RFC 3339 (UTC) for `--json`; formatted directly for
    /// the human log, so no timestamp is ever converted to a string and parsed back.
    #[serde(serialize_with = "serialize_rfc3339")]
    timestamp: DateTime<Utc>,
}

/// Serialize a timestamp as RFC 3339 (the machine-output format), without the round-trip
/// through a stored string that the human renderer used to parse back.
fn serialize_rfc3339<S: Serializer>(
    timestamp: &DateTime<Utc>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&timestamp.to_rfc3339())
}

impl HistoryEntry {
    fn of(
        hash: &str,
        parcel: &Parcel,
        names: &BTreeMap<String, String>,
        office: &OfficeState,
    ) -> HistoryEntry {
        let actions = parcel
            .actions
            .iter()
            .map(|action| {
                let identifier = action.operator.identifier.clone();

                // Names come only from the remote's directory (the resolution hook); an operator it
                // does not name has none.
                let name = names.get(&identifier).cloned();

                // The signed office record carries the class and supervisor (§7.1). A human
                // (the default, and the fallback for an operator not in the office) shows
                // neither — only automated authorship is worth calling out.
                let user = office.find_user(&identifier);
                let class = user
                    .map(|user| user.class)
                    .filter(|class| class.is_automated())
                    .map(|class| class.as_str().to_string());
                let supervisor = user.and_then(|user| user.supervisor.clone());

                HistoryAction {
                    action: action.action.get_name_for_peek().to_string(),
                    operator: identifier,
                    name,
                    class,
                    supervisor,
                    trust: "recorded",
                    timestamp: action.timestamp,
                }
            })
            .collect();

        HistoryEntry {
            parcel: hash.to_string(),
            consolidates: if parcel.parents.len() > 1 {
                parcel.parents.clone()
            } else {
                Vec::new()
            },
            parents: parcel.parents.clone(),
            actions,
            description: parcel.description.clone(),
        }
    }
}

impl HistoryEntry {
    /// Render one entry to `out`. A blank line separates entries, so `is_first` suppresses
    /// the leading one. Returns the write result so a streaming caller can stop cleanly when
    /// the reader (a pager, a `| head`) goes away.
    fn render(&self, out: &mut impl Write, is_first: bool) -> std::io::Result<()> {
        if !is_first {
            writeln!(out)?;
        }

        writeln!(out, "{}", color::paint(color::YELLOW, format_args!("parcel {}", self.parcel)))?;

        if !self.consolidates.is_empty() {
            writeln!(out, "consolidates {}", self.consolidates.join(" + "))?;
        }

        // Every string below the parcel line is read out of a parcel or the office, either of
        // which may have arrived from a remote, so each is sanitized for the terminal here and
        // left raw on the struct for `--json`.
        for action in &self.actions {
            let operator = match &action.name {
                Some(name) => format!("{} <{}>", sanitize(name), sanitize(&action.operator)),
                None => sanitize(&action.operator),
            };

            // Automated authorship is called out inline: "[agent, supervised by …]".
            let class = match &action.class {
                Some(class) => {
                    let supervisor = action
                        .supervisor
                        .as_ref()
                        .map(|s| format!(", supervised by {}", sanitize(s)))
                        .unwrap_or_default();
                    format!(" [{}{}]", class, supervisor)
                }
                None => String::new(),
            };

            writeln!(
                out,
                "{} {}{} at {}",
                action.action,
                operator,
                class,
                action.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            )?;
        }

        if let Some(description) = &self.description {
            writeln!(out)?;

            for line in description.lines() {
                writeln!(out, "    {}", sanitize(line))?;
            }
        }

        Ok(())
    }
}

impl CommandOutput for History {
    // The human walk streams entries directly (see `handle_command`); this buffered path
    // serves any caller that emits a fully-built `History`.
    fn render_human(&self) {
        let mut out = std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout().lock());

        for (index, entry) in self.entries.iter().enumerate() {
            if entry.render(&mut out, index == 0).is_err() {
                return;
            }

            // Flushed every 16 entries, same as the streaming walk in `handle_command`: this
            // path is used by any caller emitting a fully-built `History`, and should look
            // the same to a reader (a pager, a `| head`) as the streaming path does.
            if (index + 1) % 16 == 0 && out.flush().is_err() {
                return;
            }
        }

        // See the streaming walk in `handle_command`: flush explicitly, BufWriter's Drop
        // would swallow the error.
        let _ = out.flush();
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![crate::docgen::OutputSchema::of::<History>()]
}
