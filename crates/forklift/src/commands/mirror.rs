use crate::commands::export_git::{
    self, EXPORT_LAYOUT, Exporter, GitRepo, RedactedFile, SkippedTag, WithheldFile, WritableTag,
};
use crate::events;
use crate::output::{self, CommandOutput};
use forklift_core::error::{CoreError, RefusalCode, rendered_frames, sanitize};
use forklift_core::util::lock_utils::MirrorLock;
use forklift_core::util::mirror_utils::RootsWrite;
use forklift_core::util::office_utils::TrustReadMode;
use forklift_core::util::progress_utils::Progress;
use forklift_core::util::remote_utils::{self, RemoteClient};
use forklift_core::util::take_utils::{FetchAt, TakeTrust};
use forklift_core::util::{
    applied_redactions, config_utils, file_utils, graph_utils, merge_utils, meta_tree,
    mirror_utils, object_utils, pallet_utils, scope_utils, tag_utils, take_utils, unavailable,
    withholding,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

/// How many times one pallet's push is tried while git's branch keeps moving under it.
const PUSH_ATTEMPTS: usize = 3;

/// Where the mirror records each pallet's last export, in its own repository. No fetch writes it.
const EXPORTED_PREFIX: &str = "refs/forklift/exported/";

/// Where the mirror fetches each pallet's git branch to, for comparison only (D3).
const REMOTE_PREFIX: &str = "refs/forklift/remote/";

/// Where the mirror keeps each tag object it pushes, in its own repository.
const TAGS_PREFIX: &str = "refs/forklift/tags/";

/// The step every refusal over the mirror's own repository names.
const DELETE_STEP: &str = "Delete .forklift/mirror.git and run \"forklift git mirror\": it exports again from \
    scratch, and git receives nothing it already holds.";

/// The step every git failure that is not a race names.
const GIT_STEP: &str = "Fix the cause git reports, then run \"forklift git mirror\".";

/// Handle the mirror command (§9.8): keep the git remote at `mirror.url` in step with the pallets
/// the Forklift remote holds. Each mirrored pallet's remote head is fetched, exported
/// incrementally into `.forklift/mirror.git` on the commits this warehouse wrote there before, and
/// pushed to the git branch of the same name, never by force. Then each tag the remote holds on a
/// parcel of a branch now in step is pushed as the annotated tag `git export` writes, never by force
/// either.
///
/// Only what the Forklift remote holds is mirrored, never a local head that was not lifted:
/// mirroring unlifted work and then undoing it would leave git ahead of anything Forklift could
/// lift again.
///
/// # Returns
/// * `Ok(())`      - If every mirrored pallet is in step (or was skipped as not mirrorable) and
///   no tag was refused.
/// * `Err(String)` - If the mirror is not configured, busy or damaged, or a pallet was refused or
///   its push failed, or a tag was refused or the tags could not be mirrored
///   (after the rest went through: `mirror_incomplete`, with the run's report as
///   its details).
pub async fn handle_command() -> Result<(), String> {
    refuse_partial_view()?;

    let url = mirror_url()?.ok_or(format!(
        "No git mirror is configured. Set one with \"forklift config set {} <url>\".",
        config_utils::KEY_MIRROR_URL
    ))?;
    let client = RemoteClient::from_config()?;

    let Some(_lock) = MirrorLock::try_acquire()? else {
        return Err(busy_message());
    };

    let repo = open_repository().map_err(Problem::into_message)?;
    let mut record = load_record(&repo).map_err(Problem::into_message)?;
    // The handshake sets the client to bring the history down without content the remote's host
    // withholds, as a lower takes it, and the export leaves such a file out and names it.
    let info = client.fetch_info().await?;

    // The configured set, else every user pallet the remote holds.
    let pallets: Vec<String> =
        match config_utils::get_effective_value(config_utils::KEY_MIRROR_PALLETS)? {
            Some((value, _)) => config_utils::parse_mirror_pallets(&value)?,
            None => info
                .pallets
                .keys()
                .filter(|name| !name.starts_with(pallet_utils::META_QUALIFIER))
                .cloned()
                .collect(),
        };

    let trust = mirror_trust(&client, &info).await?;

    let mut run =
        Run::start(&repo, &client, trust, url.clone(), false).map_err(Problem::into_message)?;
    let mut report = MirrorReport { url, pallets: Vec::new(), tags: TagsMirror::default() };

    for pallet in &pallets {
        let outcome =
            run.mirror(pallet, info.pallets.get(pallet).map(String::as_str), &mut record).await;
        report.pallets.push(outcome);
    }

    // A tag goes over a commit git's branches already hold, so the tags follow the pallets.
    let in_step: Vec<String> = report
        .pallets
        .iter()
        .filter(|outcome| outcome.status.is_in_step())
        .filter_map(|outcome| info.pallets.get(&outcome.pallet).cloned())
        .collect();
    report.tags = run
        .mirror_tags(info.pallets.get(&tags_pallet_key()).map(String::as_str), &in_step, false)
        .await;

    // The record keeps the configured set: a pallet that went through, or was refused or failed
    // after its export, holds the entry its export wrote; one that failed before it, or was
    // refused by the takedown check just before its push, keeps its prior entry, so a later run
    // resumes from it. A pallet no longer configured drops out. That is the record once this
    // write lands; when it fails, a put-back the takedown refusal could not make is tried again
    // on its own, and the run reports what reading the record back shows.
    record.retain(|pallet, _| pallets.contains(pallet));
    // A failure of this write joins the report: what the run did stays reported either way.
    let record_failure = finish_record(&record, &run.record_owed, &mut report.pallets);

    let failed: Vec<&PalletMirror> =
        report.pallets.iter().filter(|outcome| outcome.status.is_failure()).collect();
    if failed.is_empty() && !report.tags.is_failure() && record_failure.is_none() {
        output::emit(&report);
        return Ok(());
    }

    if !output::is_json() {
        report.render_in_step();
    }

    let mut lines: Vec<String> = Vec::new();
    if !failed.is_empty() {
        lines.push(format!(
            "Did not mirror {} of {} pallet(s):",
            failed.len(),
            report.pallets.len()
        ));
        for outcome in &failed {
            lines.push(format!(
                "  \"{}\": {}",
                outcome.pallet,
                outcome.message.as_deref().unwrap_or_default()
            ));
            lines.extend(
                export_git::redacted_lines(&outcome.redacted)
                    .into_iter()
                    .chain(export_git::withheld_lines(&outcome.withheld))
                    .chain(export_git::withheld_here_lines(&outcome.withheld_here))
                    .map(|line| format!("    {line}")),
            );
        }
    }
    lines.extend(report.tags.failure_lines());
    lines.extend(record_failure);
    let message = lines.join("\n");

    Err(CoreError::refusal_with_details(
        RefusalCode::MirrorIncomplete,
        message,
        "Follow the step each line names, then run \"forklift git mirror\" again.",
        serde_json::json!(report),
    )
    .into())
}

/// Mirror the pallet a lift just landed, at the head it landed (the lift trigger). Runs only when
/// `mirror.url` is set, `mirror.auto` is on and the pallet is in the mirrored set. The outcome is
/// reported in the lift's result and never fails the lift; a pallet left behind is caught up by
/// the next lift or `forklift git mirror`. Once the pallet is in step, the remote's tags on its
/// history follow it. They are verified against this warehouse's own office, which a lift does not
/// first bring up to the remote's: while the remote's tags hold a key admitted since, a lift
/// mirrors no tag and names `forklift git mirror`, which does.
///
/// # Returns
/// * `Some(LiftMirror)` - What the mirror did.
/// * `None`             - If no mirror applies to this pallet.
pub(crate) async fn after_lift(
    client: &RemoteClient,
    pallet: &str,
    head: &str,
) -> Option<LiftMirror> {
    let applies = || -> Result<Option<String>, String> {
        let Some(url) = mirror_url()? else { return Ok(None) };

        if let Some((value, _)) = config_utils::get_effective_value(config_utils::KEY_MIRROR_AUTO)?
        {
            if !config_utils::parse_switch(config_utils::KEY_MIRROR_AUTO, &value)? {
                return Ok(None);
            }
        }
        if let Some((value, _)) =
            config_utils::get_effective_value(config_utils::KEY_MIRROR_PALLETS)?
        {
            if !config_utils::parse_mirror_pallets(&value)?.iter().any(|name| name == pallet) {
                return Ok(None);
            }
        }

        Ok(Some(url))
    };

    let url = match applies() {
        Ok(Some(url)) => url,
        Ok(None) => return None,
        Err(why) => {
            return Some(LiftMirror::pallet(PalletMirror::new(pallet, MirrorStatus::Failed, why)));
        }
    };

    match scope_utils::is_scoped()
        .and_then(|scoped| Ok(scoped || scope_utils::content_may_be_absent()?))
    {
        Ok(false) => {}
        Ok(true) => return Some(LiftMirror::pallet(PalletMirror::new(
            pallet,
            MirrorStatus::Skipped,
            "The mirror needs every file of the pallet, and this bay or warehouse may hold only \
            part of it. Run \"forklift git mirror\" from a full workspace."
                .to_string(),
        ))),
        Err(why) => {
            return Some(LiftMirror::pallet(PalletMirror::new(pallet, MirrorStatus::Failed, why)));
        }
    }

    let lock = match MirrorLock::try_acquire() {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            return Some(LiftMirror::pallet(PalletMirror::new(
                pallet,
                MirrorStatus::Busy,
                busy_message(),
            )));
        }
        Err(why) => {
            return Some(LiftMirror::pallet(PalletMirror::new(pallet, MirrorStatus::Failed, why)));
        }
    };

    let outcome = async {
        let repo = open_repository()?;
        let mut record = load_record(&repo)?;
        let mut run = Run::start(&repo, client, TakeTrust::local()?, url, true)?;

        let mut outcome = run.mirror(pallet, Some(head), &mut record).await;
        // A lift's trigger has no last write of the record; it only retries an owed put-back.
        put_back_owed(&record, &run.record_owed, None, std::slice::from_mut(&mut outcome));
        if !outcome.status.is_in_step() {
            return Ok::<LiftMirror, Problem>(LiftMirror::pallet(outcome));
        }

        let tags = match client.fetch_info().await {
            Ok(info) => {
                run.mirror_tags(
                    info.pallets.get(&tags_pallet_key()).map(String::as_str),
                    &[head.to_string()],
                    true,
                )
                .await
            }
            Err(why) => TagsMirror::failed(&why),
        };

        Ok(LiftMirror { pallet: outcome, tags })
    }
    .await;
    drop(lock);

    Some(outcome.unwrap_or_else(|problem| LiftMirror::pallet(problem.into_outcome(pallet))))
}

/// A run's last write of the record, made only when it changes what the record holds
/// ([`mirror_utils::update_mirror_roots`]), and then the put-backs takedown refusals could not
/// make (`owed`), which the record in memory holds ([`put_back_owed`]). Returns the write's
/// failure, for the caller to add to what it reports.
fn finish_record(
    record: &BTreeMap<String, String>,
    owed: &[String],
    outcomes: &mut [PalletMirror],
) -> Option<String> {
    let written = mirror_utils::update_mirror_roots(record);
    put_back_owed(record, owed, Some(&written), outcomes);

    written.failure()
}

/// Complete the message of each pallet in `owed` with what became of the put-back its takedown
/// refusal could not make. `last` is how the run's last write of the record went, `None` where
/// there is none (a lift's trigger). When that write leaves the record holding the put-backs, it
/// is the one said; otherwise they alone are tried again, with the compensating write
/// ([`mirror_utils::put_back_owed_roots`]), and that is said. Nothing is written when nothing is
/// owed.
fn put_back_owed(
    record: &BTreeMap<String, String>,
    owed: &[String],
    last: Option<&RootsWrite>,
    outcomes: &mut [PalletMirror],
) {
    if owed.is_empty() {
        return;
    }

    let retried;
    let settled = match last {
        Some(written) if written.holds_what_was_wanted() => written,
        _ => {
            retried = mirror_utils::put_back_owed_roots(record, owed);
            &retried
        }
    };
    note_put_backs(&settled.put_back(), owed, outcomes);
}

/// Complete the message of each pallet in `owed` with `said`, what became of the put-back its
/// refusal could not make.
fn note_put_backs(said: &str, owed: &[String], outcomes: &mut [PalletMirror]) {
    for outcome in outcomes.iter_mut().filter(|outcome| owed.contains(&outcome.pallet)) {
        let message = outcome.message.get_or_insert_with(String::new);
        if !message.is_empty() {
            message.push(' ');
        }
        message.push_str(said);
    }
}

/// Put `pallet`'s entry in `record` back to `previous_root` (or drop it) after the takedown check
/// just before its push refused with `refused`, and write the record back with `put_back`
/// ([`mirror_utils::put_back_mirror_roots`]). The record in memory stays the one put back. Returns
/// the refusal to report, and whether the put-back is owed. A record the failed step left as it
/// was goes unmentioned; one the write put back gets that write's sentence
/// ([`RootsWrite::put_back`], the vocabulary the later writes use too). When the write leaves the
/// record not holding the put-back, or unreadable, the refusal is returned as it was, and the
/// run's retry of the put-back ([`put_back_owed`]) completes it with how that went.
fn put_back_on_takedown(
    record: &mut BTreeMap<String, String>,
    pallet: &str,
    previous_root: Option<String>,
    refused: String,
    put_back: impl FnOnce(&BTreeMap<String, String>) -> RootsWrite,
) -> (String, bool) {
    match previous_root {
        Some(root) => record.insert(pallet.to_string(), root),
        None => record.remove(pallet),
    };

    match put_back(record) {
        RootsWrite::AlreadyRead => (refused, false),
        written @ (RootsWrite::Landed | RootsWrite::NotDurable(_)) => {
            (format!("{} {}", refused, written.put_back()), false)
        }
        RootsWrite::Failed(_) | RootsWrite::Unknown { .. } | RootsWrite::Unread(_) => {
            (refused, true)
        }
    }
}

/// The key the remote's handshake lists `@tags` under.
fn tags_pallet_key() -> String {
    format!("{}{}", pallet_utils::META_QUALIFIER, tag_utils::TAGS_PALLET_NAME)
}

/// What every mirrored head is verified against before it is exported: git receives only history
/// the anchor vouches for. With an anchor held, the office first fast-forwards to the remote's
/// (verified against it, as a lower would), so a head signed by a newly admitted key verifies. With
/// none held, the remote's own anchor and office — verified, never installed: a mirror adopts no
/// trust.
async fn mirror_trust(
    client: &RemoteClient,
    info: &forklift_core::model::remote::WarehouseInfo,
) -> Result<TakeTrust, String> {
    let prepared =
        remote_utils::prepare_remote_trust(client, info, None, TrustReadMode::Checked).await?;

    if let Some(first_contact) = prepared.take_trust() {
        return Ok(first_contact);
    }

    prepared.commit()?;

    TakeTrust::local()
}

/// Refuse a view that may hold only part of each tree: a scoped bay, or a partial warehouse (its
/// fetch scope path-pruned, or cloned with `--cache`). An export of a partial tree would be a
/// different commit.
fn refuse_partial_view() -> Result<(), CoreError> {
    crate::commands::scope::refuse_in_scoped_bay(
        "git mirror",
        "Run \"forklift git mirror\" from a full workspace (or the main tree), not a scoped bay.",
    )?;

    if scope_utils::content_may_be_absent()? {
        return Err(CoreError::refusal(
            RefusalCode::SparseWorkspace,
            "\"forklift git mirror\" needs every file of each mirrored pallet, and this warehouse was cloned \
            with --only or --cache, so it may lack some of them.",
            "Run \"forklift git mirror\" from a clone made without --only or --cache.",
        ));
    }

    Ok(())
}

/// The configured `mirror.url`, if any.
fn mirror_url() -> Result<Option<String>, String> {
    // Checked again here: a value written to the file by hand never passed `forklift config`.
    config_utils::get_effective_value(config_utils::KEY_MIRROR_URL)?
        .map(|(url, _)| config_utils::parse_mirror_url(&url))
        .transpose()
}

fn busy_message() -> String {
    "Another mirror run is using this warehouse's mirror. Run \"forklift git mirror\" again \
    once it finishes."
        .to_string()
}

/// Why a mirror step stopped.
enum Problem {
    /// The mirror's own repository holds something this build did not write in this layout.
    Damaged(String),
    /// Anything else: a git or remote failure, quoted.
    Failed(String),
}

impl Problem {
    fn into_message(self) -> String {
        match self {
            Problem::Damaged(message) | Problem::Failed(message) => message,
        }
    }

    fn into_outcome(self, pallet: &str) -> PalletMirror {
        match self {
            Problem::Damaged(message) => PalletMirror::new(pallet, MirrorStatus::Damaged, message),
            Problem::Failed(message) => PalletMirror::new(pallet, MirrorStatus::Failed, message),
        }
    }
}

impl From<String> for Problem {
    fn from(message: String) -> Problem {
        Problem::Failed(message)
    }
}

impl From<CoreError> for Problem {
    fn from(error: CoreError) -> Problem {
        Problem::Failed(error.into())
    }
}

fn damaged(what: String) -> Problem {
    Problem::Damaged(format!(
        "The mirror's repository .forklift/mirror.git {}. {}",
        what, DELETE_STEP
    ))
}

/// Open the mirror's repository, creating it on first use (or when a run stopped before
/// initializing it left only the folder).
fn open_repository() -> Result<GitRepo, Problem> {
    let path = mirror_utils::mirror_repository_path();
    let empty = path.is_dir()
        && path.read_dir().map(|mut entries| entries.next().is_none()).unwrap_or(false);

    if !path.exists() || empty {
        std::fs::create_dir_all(&path)
            .map_err(|e| format!("Error while creating \"{}\": {}", path.display(), e))?;
        return Ok(GitRepo::create_bare(&path)?);
    }

    // A folder git would not recognize is refused rather than handed to git, which would
    // otherwise search the folders around it for a repository.
    if !path.join("HEAD").is_file() || !path.join("objects").is_dir() || !path.join("refs").is_dir()
    {
        return Err(damaged("is not a git repository".to_string()));
    }

    Ok(GitRepo::open_bare(&path)?)
}

/// The mirror's exported refs: each pallet name with the commit its last export ended at.
fn exported_refs(repo: &GitRepo) -> Result<Vec<(String, String)>, Problem> {
    let listing =
        repo.run(&["for-each-ref", "--format=%(objectname) %(refname)", EXPORTED_PREFIX], None)?;

    Ok(listing
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter_map(|(commit, name)| {
            name.strip_prefix(EXPORTED_PREFIX)
                .map(|pallet| (pallet.to_string(), commit.to_string()))
        })
        .collect())
}

/// Read the roots record, or rebuild it from the parcels the exported refs name when it cannot be
/// read, so an update never writes over a corrupt record with one entry.
fn load_record(repo: &GitRepo) -> Result<BTreeMap<String, String>, Problem> {
    if let Ok(record) = mirror_utils::read_mirror_roots() {
        return Ok(record);
    }

    let mut record = BTreeMap::new();
    for (pallet, commit) in exported_refs(repo)? {
        let parcel = read_commit(repo, &commit)?.exported_parcel(&commit)?;
        if file_utils::does_object_exist(&parcel)? {
            record.insert(pallet, parcel);
        }
    }
    mirror_utils::write_mirror_roots(&record)?;

    Ok(record)
}

/// A git commit object, read raw.
struct RawCommit {
    tree: String,
    parents: Vec<String>,
    /// The whole object.
    bytes: Vec<u8>,
}

impl RawCommit {
    /// The message's last line, read from the raw object (never through git's trailer parser).
    fn last_line(&self) -> String {
        let message = self.bytes.strip_suffix(b"\n").unwrap_or(&self.bytes);
        let line = message.rsplit(|byte| *byte == b'\n').next().unwrap_or_default();

        String::from_utf8_lossy(line).into_owned()
    }

    /// The parcel and export layout the last line names, if it is a parcel line at all.
    fn parcel_line(&self) -> Option<(String, String)> {
        let rest = self.last_line().strip_prefix("Forklift-Parcel: ")?.to_string();
        let (parcel, layout) = rest.split_once(" export/")?;
        let numbered = !layout.is_empty() && layout.bytes().all(|byte| byte.is_ascii_digit());

        (object_utils::is_object_hash(parcel) && numbered)
            .then(|| (parcel.to_string(), layout.to_string()))
    }

    /// Whether this commit ends in exactly the parcel line this build writes for `parcel`.
    fn names(&self, parcel: &str) -> bool {
        self.bytes.ends_with(format!("\n{}\n", export_git::parcel_line(parcel)).as_bytes())
    }

    /// The parcel this commit was exported from by this build, or the refusal over the mirror's
    /// repository when its last line is not one this build writes.
    fn exported_parcel(&self, commit: &str) -> Result<String, Problem> {
        match self.parcel_line() {
            Some((parcel, _)) if self.names(&parcel) => Ok(parcel),
            Some((_, layout)) if layout != EXPORT_LAYOUT.to_string() => Err(damaged(format!(
                "holds commit {}, written in export layout {}; this build writes export layout {}",
                commit, layout, EXPORT_LAYOUT
            ))),
            Some(_) => Err(damaged(format!(
                "holds commit {}, whose last line is not the parcel line this build writes",
                commit
            ))),
            None => Err(damaged(format!(
                "holds commit {}, which does not name the parcel it was exported from",
                commit
            ))),
        }
    }
}

fn read_commit(repo: &GitRepo, commit: &str) -> Result<RawCommit, Problem> {
    let output = repo.output(&["cat-file", "commit", commit])?;
    if !output.status.success() {
        return Err(damaged(format!(
            "cannot read commit {}: {}",
            commit,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let bytes = output.stdout;
    let header_end = bytes.windows(2).position(|pair| pair == b"\n\n").unwrap_or(bytes.len());
    let headers = String::from_utf8_lossy(&bytes[..header_end]).into_owned();

    let mut tree = String::new();
    let mut parents = Vec::new();
    for line in headers.lines() {
        if let Some(hash) = line.strip_prefix("tree ") {
            tree = hash.to_string();
        } else if let Some(hash) = line.strip_prefix("parent ") {
            parents.push(hash.to_string());
        }
    }

    Ok(RawCommit { tree, parents, bytes })
}

/// Check an exported ref's commit one level down: it has the parcel's distinct parents, each
/// exported as that parent. A tip rewritten to name another parcel of the history fails here,
/// since nothing above the tip says which parcel it must name.
fn check_parents(
    repo: &GitRepo,
    commit: &str,
    raw: &RawCommit,
    parcel: &str,
    parents: &[String],
) -> Result<(), Problem> {
    let parents = export_git::distinct(parents);
    check_parent_count(commit, raw, parcel, parents.len())?;

    for (parent, parent_commit) in parents.into_iter().zip(&raw.parents) {
        if !read_commit(repo, parent_commit)?.names(parent) {
            return Err(damaged(format!(
                "holds commit {} for parcel {}, but its parent {} does not name parcel {}",
                commit, parcel, parent_commit, parent
            )));
        }
    }

    Ok(())
}

fn check_parent_count(
    commit: &str,
    raw: &RawCommit,
    parcel: &str,
    distinct: usize,
) -> Result<(), Problem> {
    if distinct != raw.parents.len() {
        return Err(damaged(format!(
            "holds commit {} with {} parent(s), where parcel {} has {}",
            commit,
            raw.parents.len(),
            parcel,
            distinct
        )));
    }

    Ok(())
}

/// A commit this build exported, which a run may build on: its parcel is in the local store.
#[derive(Clone)]
struct Boundary {
    parcel: String,
    commit: String,
}

/// An exported ref whose parcel is not in the local store yet, with its commit as read at the
/// start of the run.
struct Pending {
    pallet: String,
    boundary: Boundary,
    raw: RawCommit,
}

/// One mirror run over the mirror's repository.
struct Run<'a> {
    repo: &'a GitRepo,
    client: &'a RemoteClient,
    /// What every head is verified against before it is exported.
    trust: TakeTrust,
    url: String,
    /// Where git's network calls run, so a relative `url` is read from the warehouse's root
    /// (the folder holding the shared `.forklift`), from any bay.
    from: PathBuf,
    /// A lift's trigger: git must fail rather than prompt.
    unattended: bool,
    exporter: Exporter<'a>,
    boundaries: Vec<Boundary>,
    /// Exported refs whose parcel is not in the local store yet: each becomes a boundary once a
    /// fetch brings its parcel in.
    pending: Vec<Pending>,
    /// Why an exported ref could not become a boundary, by pallet: reported for that pallet
    /// alone, whichever pallet's fetch brought its parcel in.
    refused: BTreeMap<String, Problem>,
    /// The pallets whose takedown refusal could not put the record back: the run tries again at
    /// its end, and says how that went ([`put_back_owed`]).
    record_owed: Vec<String>,
    progress: Progress,
}

/// Where git's branch stands against the new export.
enum Verdict {
    Push,
    UpToDate,
    AlreadyAhead,
    Diverged(String),
    LayoutSkew(String, String),
}

impl<'a> Run<'a> {
    /// Start a run: every exported ref must end in this build's parcel line (D2), and those whose
    /// parcel is in the local store are the boundaries the export builds on. One that does not is
    /// set aside for its own pallet's outcome.
    fn start(
        repo: &'a GitRepo,
        client: &'a RemoteClient,
        trust: TakeTrust,
        url: String,
        unattended: bool,
    ) -> Result<Run<'a>, Problem> {
        let mut pending = Vec::new();
        let mut refused = BTreeMap::new();
        for (pallet, commit) in exported_refs(repo)? {
            let read = read_commit(repo, &commit)
                .and_then(|raw| raw.exported_parcel(&commit).map(|parcel| (raw, parcel)));
            match read {
                Ok((raw, parcel)) => {
                    pending.push(Pending { pallet, boundary: Boundary { parcel, commit }, raw })
                }
                Err(problem) => {
                    refused.insert(pallet, problem);
                }
            }
        }

        let mut run = Run {
            repo,
            client,
            trust,
            url,
            from: mirror_utils::warehouse_root(),
            unattended,
            // The unavailable record is read before each export, after the fetch that may add to it.
            exporter: Exporter::new(
                repo,
                applied_redactions::read_applied()?,
                withholding::read_withheld()?,
                unavailable::UnavailableSet::default(),
            ),
            boundaries: Vec::new(),
            pending,
            refused,
            record_owed: Vec::new(),
            progress: events::progress(),
        };
        run.exporter.keep_withheld_log()?;
        run.promote();

        Ok(run)
    }

    /// Make a boundary of every pending exported ref whose parcel is now in the local store,
    /// checking its commit's parents first. One that fails the check is set aside for its own
    /// pallet's outcome; the run goes on without it.
    fn promote(&mut self) {
        let mut still_pending = Vec::new();

        for pending in std::mem::take(&mut self.pending) {
            match self.promote_one(&pending) {
                Ok(true) => self.boundaries.push(pending.boundary),
                Ok(false) => still_pending.push(pending),
                Err(problem) => {
                    self.refused.insert(pending.pallet, problem);
                }
            }
        }

        self.pending = still_pending;
    }

    /// Seed one pending exported ref, if its parcel is in the local store.
    fn promote_one(&mut self, pending: &Pending) -> Result<bool, Problem> {
        let Boundary { parcel, commit } = &pending.boundary;
        if !file_utils::does_object_exist(parcel)? {
            return Ok(false);
        }

        let loaded = object_utils::load_parcel(parcel)?;
        check_parents(self.repo, commit, &pending.raw, parcel, &loaded.parents)?;
        self.exporter.seed(parcel, commit, &pending.raw.tree, &loaded.tree_hash);

        Ok(true)
    }

    /// Mirror one pallet at `remote_head` (its head on the Forklift remote), keeping `record` up to
    /// date: its entry is written once the pallet is exported, before the push.
    async fn mirror(
        &mut self,
        pallet: &str,
        remote_head: Option<&str>,
        record: &mut BTreeMap<String, String>,
    ) -> PalletMirror {
        let mut outcome = match self.try_mirror(pallet, remote_head, record).await {
            Ok(outcome) => outcome,
            Err(problem) => problem.into_outcome(pallet),
        };
        outcome.redacted = self.exporter.take_redacted();
        outcome.withheld = self.exporter.take_withheld();
        outcome.withheld_here = self.exporter.take_withheld_here();

        outcome
    }

    async fn try_mirror(
        &mut self,
        pallet: &str,
        remote_head: Option<&str>,
        record: &mut BTreeMap<String, String>,
    ) -> Result<PalletMirror, Problem> {
        // Checked before any ref is written: a valid pallet name git refuses as a branch name.
        let branch = format!("refs/heads/{}", pallet);
        if !self.repo.output(&["check-ref-format", &branch])?.status.success() {
            return Ok(PalletMirror::new(
                pallet,
                MirrorStatus::Skipped,
                format!("git does not accept \"{}\" as a branch name.", pallet),
            ));
        }

        let Some(head) = remote_head else {
            return Ok(PalletMirror::new(
                pallet,
                MirrorStatus::Skipped,
                format!("The Forklift remote has no pallet \"{}\".", pallet),
            ));
        };

        // A tip found damaged at the start is refused before its history is fetched; one the
        // fetch brings in is checked after it.
        if let Some(problem) = self.refused.remove(pallet) {
            return Err(problem);
        }

        let roots: Vec<String> = record.values().cloned().collect();
        remote_utils::fetch_history_within(self.client, head, &roots, &self.progress).await?;
        self.promote();
        if let Some(problem) = self.refused.remove(pallet) {
            return Err(problem);
        }

        // Before anything reaches git: a head the anchor does not vouch for is not exported. The
        // pallet's message carries the refusal's step, which the run's next step points at.
        take_utils::verify_take(Some(self.client), &self.trust, head, pallet, FetchAt::Warehouse)
            .await
            .map_err(|refusal| Problem::Failed(CoreError::from(refusal).to_string()))?;

        let mut git = self.fetch_branch(pallet)?;

        self.progress.status("Exporting to git");
        let exported = self.export(head)?;
        let commit = self.exporter.commit_of(head).expect("the head was exported").to_string();
        // Before the exported ref names the commit, since a later run builds on that ref: content
        // redacted or withheld during the run is not kept, here or by that run. The exporter's
        // sets stay as first read, so every later pallet of the run is refused too.
        let exported_ref = format!("{}{}", EXPORTED_PREFIX, pallet);
        self.exporter.check_removed().map_err(Problem::Failed)?;
        let previous = self.read_ref(&exported_ref)?;
        self.repo.run(&["update-ref", &exported_ref, &commit], None)?;

        let previous_root = record.insert(pallet.to_string(), head.to_string());
        mirror_utils::write_mirror_roots(record)?;

        // Classified once more after the last attempt's re-fetch, so a race that ends in step is
        // reported as such.
        for attempt in 0..=PUSH_ATTEMPTS {
            match self.classify(pallet, &commit, git.as_deref()).await? {
                Verdict::UpToDate => {
                    return Ok(PalletMirror::in_step(
                        pallet,
                        MirrorStatus::UpToDate,
                        &commit,
                        exported,
                    ));
                }
                Verdict::AlreadyAhead => {
                    let tip = git.expect("git is ahead of the export");
                    return Ok(PalletMirror::in_step(
                        pallet,
                        MirrorStatus::AlreadyAhead,
                        &tip,
                        exported,
                    ));
                }
                Verdict::Diverged(foreign) => {
                    return Ok(PalletMirror::new(
                        pallet,
                        MirrorStatus::Diverged,
                        format!(
                            "git's branch \"{}\" holds commit {}, which is not part of this warehouse's export. \
                    Nothing was pushed. Return the branch to an ancestor of {} (move {} to another \
                    branch, for instance), then run \"forklift git mirror\".",
                            pallet, foreign, commit, foreign
                        ),
                    ));
                }
                Verdict::LayoutSkew(foreign, layout) => {
                    return Ok(PalletMirror::new(
                        pallet,
                        MirrorStatus::LayoutSkew,
                        format!(
                            "git's branch \"{}\" holds commit {}, written in export layout {}; this build \
                    writes export layout {}. Nothing was pushed. Mirror this branch from builds that \
                    write one layout, or mirror to a new repository.",
                            pallet, foreign, layout, EXPORT_LAYOUT
                        ),
                    ));
                }
                Verdict::Push if attempt == PUSH_ATTEMPTS => break,
                Verdict::Push => {}
            }

            // Once more right before git receives it, putting the exported ref and the record's
            // entry back, so a later run does not build on the commit or keep rooting its history
            // once those put-backs land.
            if let Err(refused) = self.exporter.check_removed() {
                let (refused, owed) = put_back_on_takedown(
                    record,
                    pallet,
                    previous_root.clone(),
                    refused,
                    mirror_utils::put_back_mirror_roots,
                );
                if owed {
                    self.record_owed.push(pallet.to_string());
                }
                self.put_back(&exported_ref, previous.as_deref(), &commit).map_err(|problem| {
                    match problem {
                        Problem::Damaged(damage) => {
                            Problem::Damaged(format!("{} {}", refused, damage))
                        }
                        Problem::Failed(failed) => {
                            Problem::Failed(format!("{} {}", refused, failed))
                        }
                    }
                })?;
                return Err(Problem::Failed(refused));
            }

            let pushed = self.repo.network(
                &[
                    "push",
                    "--porcelain",
                    &self.url,
                    &format!("{}{}:{}", EXPORTED_PREFIX, pallet, branch),
                ],
                &self.from,
                self.unattended,
            )?;
            if pushed.status.success() {
                return Ok(PalletMirror::in_step(pallet, MirrorStatus::Pushed, &commit, exported));
            }

            // A rejection reads the same for a lost race and a permanent refusal (a hook's
            // decline), so it is a race only if the branch moved.
            let why = push_failure(&pushed);
            let moved = match self.fetch_branch(pallet) {
                Ok(now) if now != git => now,
                _ => {
                    return Ok(PalletMirror::new(
                        pallet,
                        MirrorStatus::Failed,
                        format!("{}\n{}", why, GIT_STEP),
                    ));
                }
            };
            git = moved;
        }

        Ok(PalletMirror::new(
            pallet,
            MirrorStatus::Raced,
            format!(
                "git's branch \"{}\" kept moving while the mirror pushed ({} attempts). Run \"forklift \
            git mirror\" again.",
                pallet, PUSH_ATTEMPTS
            ),
        ))
    }

    /// The commit `name` names, or none when the ref does not exist.
    fn read_ref(&self, name: &str) -> Result<Option<String>, Problem> {
        let read = self.repo.output(&["rev-parse", "-q", "--verify", name])?;

        Ok(read.status.success().then(|| String::from_utf8_lossy(&read.stdout).trim().to_string()))
    }

    /// Return the exported ref `name` to `previous` (deleting it when none) from `commit`. A ref
    /// write can land and report failure, so the ref read back decides; one still naming `commit`
    /// would have a later run push it, so the mirror is then reported damaged.
    fn put_back(&self, name: &str, previous: Option<&str>, commit: &str) -> Result<(), Problem> {
        let written = match previous {
            Some(previous) => self.repo.run(&["update-ref", name, previous, commit], None),
            None => self.repo.run(&["update-ref", "-d", name, commit], None),
        };
        match self.read_ref(name)? {
            now if now.as_deref() == previous => Ok(()),
            _ => Err(damaged(format!(
                "has {} naming commit {}, which may hold content redacted or withheld during this run, \
                and putting it back failed ({})",
                name,
                commit,
                written.err().unwrap_or_else(|| "it still names that commit".to_string())
            ))),
        }
    }

    /// Fetch git's branch of `pallet` into the comparison ref, returning its tip (none when git
    /// has no such branch).
    fn fetch_branch(&self, pallet: &str) -> Result<Option<String>, Problem> {
        let local = format!("{}{}", REMOTE_PREFIX, pallet);
        let fetched = self.repo.network(
            &["fetch", "-q", "--no-tags", &self.url, &format!("+refs/heads/{}:{}", pallet, local)],
            &self.from,
            self.unattended,
        )?;

        if fetched.status.success() {
            return Ok(Some(
                self.repo.run(&["rev-parse", "--verify", "-q", &local], None)?.trim().to_string(),
            ));
        }

        // Fetching a branch git does not have fails; tell that apart from a failure to reach git.
        let listed = self.repo.network(
            &["ls-remote", &self.url, &format!("refs/heads/{}", pallet)],
            &self.from,
            self.unattended,
        )?;
        if listed.status.success() && listed.stdout.trim_ascii().is_empty() {
            self.repo.run(&["update-ref", "-d", &local], None)?;
            return Ok(None);
        }

        Err(Problem::Failed(format!(
            "git fetch from the mirror failed: {}\n{}",
            String::from_utf8_lossy(&fetched.stderr).trim(),
            GIT_STEP
        )))
    }

    /// Export `head` and every parcel it reaches that no boundary already holds, parents first.
    /// Returns how many parcels were written.
    fn export(&mut self, head: &str) -> Result<usize, Problem> {
        // A fetch since the run started may have recorded content it left out as withheld, which
        // the export must leave out in turn.
        self.exporter.reread_unavailable()?;
        let mut written = 0;
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack: Vec<(String, bool)> = vec![(head.to_string(), false)];

        while let Some((hash, emit)) = stack.pop() {
            if emit {
                self.exporter.export_parcel(&hash)?;
                written += 1;
                continue;
            }
            if self.exporter.commit_of(&hash).is_some() || !visited.insert(hash.clone()) {
                continue;
            }

            if let Some(boundary) = self.boundary_holding(&hash)? {
                self.locate(&hash, &boundary)?;
                continue;
            }

            stack.push((hash.clone(), true));
            for parent in object_utils::load_parcel(&hash)?.parents {
                stack.push((parent, false));
            }
        }

        Ok(written)
    }

    /// A boundary whose history holds `parcel`, if any.
    fn boundary_holding(&self, parcel: &str) -> Result<Option<Boundary>, Problem> {
        for boundary in &self.boundaries {
            if merge_utils::is_ancestor(parcel, &boundary.parcel)? {
                return Ok(Some(boundary.clone()));
            }
        }

        Ok(None)
    }

    /// Find the commit `target` was exported as, descending from `boundary`'s tip: the commit of
    /// a parcel's i-th distinct parent is its commit's i-th parent (D2). Every commit on the way is
    /// checked to name its parcel, and seeds the exporter. Parents older than the target cannot
    /// lead to it and are not descended.
    fn locate(&mut self, target: &str, boundary: &Boundary) -> Result<(), Problem> {
        let target_generation = graph_utils::generation(target)?;
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack = vec![(boundary.parcel.clone(), boundary.commit.clone())];

        while let Some((parcel, commit)) = stack.pop() {
            if !visited.insert(parcel.clone()) {
                continue;
            }

            let raw = read_commit(self.repo, &commit)?;
            if !raw.names(&parcel) {
                return Err(match raw.parcel_line() {
                    Some((named, layout)) => damaged(format!(
                        "holds commit {} where parcel {} was exported, but it names parcel {} in export layout {}",
                        commit, parcel, named, layout
                    )),
                    None => damaged(format!(
                        "holds commit {} where parcel {} was exported, but it names no parcel",
                        commit, parcel
                    )),
                });
            }

            let loaded = object_utils::load_parcel(&parcel)?;
            self.exporter.seed(&parcel, &commit, &raw.tree, &loaded.tree_hash);
            if parcel == target {
                return Ok(());
            }

            let parents = export_git::distinct(&loaded.parents);
            check_parent_count(&commit, &raw, &parcel, parents.len())?;

            for (parent, parent_commit) in parents.into_iter().zip(raw.parents) {
                if parent == target || graph_utils::generation(parent)? > target_generation {
                    stack.push((parent.clone(), parent_commit));
                }
            }
        }

        Err(damaged(format!(
            "does not reach the commit of parcel {} from commit {}",
            target, boundary.commit
        )))
    }

    /// Compare git's tip `git` with the export's `commit` (D3).
    async fn classify(
        &mut self,
        pallet: &str,
        commit: &str,
        git: Option<&str>,
    ) -> Result<Verdict, Problem> {
        let Some(git) = git else { return Ok(Verdict::Push) };

        if git == commit {
            return Ok(Verdict::UpToDate);
        }
        if self.is_ancestor(git, commit)? {
            return Ok(Verdict::Push);
        }

        if !self.is_ancestor(commit, git)? {
            return Ok(match read_commit(self.repo, git)?.parcel_line() {
                Some((_, layout)) if layout != EXPORT_LAYOUT.to_string() => {
                    Verdict::LayoutSkew(git.to_string(), layout)
                }
                _ => Verdict::Diverged(git.to_string()),
            });
        }

        // Git is ahead: acceptable only if every commit past the export is one another warehouse
        // exported in this layout from this pallet's lifted history.
        let range = format!("{}..{}", commit, git);
        for ahead in self.repo.run(&["rev-list", "--reverse", &range], None)?.lines() {
            match read_commit(self.repo, ahead)?.parcel_line() {
                None => return Ok(Verdict::Diverged(ahead.to_string())),
                Some((_, layout)) if layout != EXPORT_LAYOUT.to_string() => {
                    return Ok(Verdict::LayoutSkew(ahead.to_string(), layout));
                }
                Some(_) => {}
            }
        }

        let Some((parcel, _)) = read_commit(self.repo, git)?.parcel_line() else {
            return Ok(Verdict::Diverged(git.to_string()));
        };

        // The pallet's head now, which may be past the head this run exported.
        let info = self.client.fetch_info().await?;
        let Some(remote_head) = info.pallets.get(pallet) else {
            return Ok(Verdict::Diverged(git.to_string()));
        };
        let roots: Vec<String> =
            self.boundaries.iter().map(|boundary| boundary.parcel.clone()).collect();
        remote_utils::fetch_history_within(self.client, remote_head, &roots, &self.progress)
            .await?;
        self.promote();

        if file_utils::does_object_exist(&parcel)?
            && merge_utils::is_ancestor(&parcel, remote_head)?
        {
            return Ok(Verdict::AlreadyAhead);
        }

        Ok(Verdict::Diverged(git.to_string()))
    }

    /// Push every tag at `tags_head` (the remote's `@tags` head; none when it has no tags) whose
    /// parcel is on one of the `in_step` heads, as the annotated tag `git export` writes over that
    /// parcel's commit. A tag git already holds as another object is refused, never forced.
    ///
    /// For a `lift`, which mirrors one pallet, a tag on no `in_step` head and a tag cell that
    /// cannot be read are passed over without being named (they may belong to any pallet), and
    /// tags the local office cannot verify name `forklift git mirror`, which brings it up first.
    async fn mirror_tags(
        &mut self,
        tags_head: Option<&str>,
        in_step: &[String],
        lift: bool,
    ) -> TagsMirror {
        let Some(head) = tags_head else { return TagsMirror::default() };

        match self.try_mirror_tags(head, in_step, lift).await {
            Ok(tags) => tags,
            Err(problem) => TagsMirror::failed(&problem.into_message()),
        }
    }

    async fn try_mirror_tags(
        &mut self,
        head: &str,
        in_step: &[String],
        lift: bool,
    ) -> Result<TagsMirror, Problem> {
        let mut mirrored = TagsMirror::default();

        // Verified as a take of @tags is: git receives only tags the anchor vouches for, each
        // signed one attributed through the office that verifies it.
        remote_utils::fetch_meta_history(self.client, head, &self.progress).await?;
        let (anchor, office_head) = match &self.trust {
            TakeTrust::Untrusted => (None, None),
            TakeTrust::Held { anchor, office } => (Some(anchor), office.head()),
            TakeTrust::FirstContact { anchor, office_head, .. } => {
                (Some(anchor), Some(office_head.as_str()))
            }
        };
        let office = meta_tree::verify_meta_update(
            tag_utils::TAGS_PALLET_NAME, &tag_utils::TagsRules, meta_tree::Admission::Audit, anchor, office_head, None, head,
        ).map_err(|why| Problem::Failed(match lift {
            false => format!("The Forklift remote's tags were refused: {}", why),
            true => format!(
                "The Forklift remote's tags were refused: {} Run \"forklift git mirror\", which first \
                brings this warehouse's office up to the remote's.",
                why
            ),
        }))?;

        let read = tag_utils::read_tags_at(head, office.as_ref())?;
        if !lift {
            mirrored.skipped_tags = read
                .unreadable
                .iter()
                .map(|tag| SkippedTag {
                    name: tag.name.clone(),
                    reason: format!("it cannot be read: {}", tag.reason),
                })
                .collect();
        }
        if read.tags.is_empty() {
            return Ok(mirrored);
        }

        let held = self.held_tags()?;
        let held_names: Vec<String> = held.keys().cloned().collect();
        // A tag off every in-step branch is an ordinary skip; a failure finding a commit (a damaged
        // mirror, a store that cannot be read) fails the tags instead.
        let repo = self.repo;
        let mut off_branch: HashSet<String> = HashSet::new();
        let mut failure: Option<Problem> = None;
        let (writable, skipped) = export_git::plan_tags(
            repo,
            &read.tags,
            office.as_ref().ok_or("this warehouse holds no trust anchor"),
            &held_names,
            |attributed| match failure.is_some() {
                true => Err(String::new()),
                false => match self.tag_commit(&attributed.tag.subject, in_step) {
                    Ok(Some(commit)) => Ok(commit),
                    Ok(None) => {
                        off_branch.insert(attributed.tag.name.clone());
                        Err(format!(
                            "its parcel {} is on no branch the mirror holds in step with git",
                            attributed.tag.subject
                        ))
                    }
                    Err(problem) => {
                        failure = Some(problem);
                        Err(String::new())
                    }
                },
            },
        )?;
        if let Some(problem) = failure {
            return Err(problem);
        }
        mirrored
            .skipped_tags
            .extend(skipped.into_iter().filter(|tag| !(lift && off_branch.contains(&tag.name))));

        let mut pushes: Vec<(String, String)> = Vec::new();
        for WritableTag { attributed, commit, tagger, signer, refname } in writable {
            let name = &attributed.tag.name;
            let skip = |reason: String| SkippedTag { name: name.clone(), reason };

            let object = match self.exporter.write_tag(&commit, tagger, signer, attributed) {
                Ok(object) => object,
                Err(refused) => {
                    mirrored.skipped_tags.push(skip(refused));
                    continue;
                }
            };
            match held.get(name) {
                Some(git) if *git == object => {
                    mirrored.tags_in_step += 1;
                    continue;
                }
                Some(git) => {
                    mirrored.refused_tags.push(skip(tag_conflict(name, Some(git))));
                    continue;
                }
                None => {}
            }

            // A ref write can land and still report failure, so the ref read back decides.
            let local = format!("{}{}", TAGS_PREFIX, name);
            match self.repo.run(&["update-ref", &local, &object], None) {
                Ok(_) => pushes.push((name.clone(), format!("{}:{}", local, refname))),
                Err(_)
                    if self
                        .repo
                        .run(&["rev-parse", "--verify", "-q", &local], None)
                        .is_ok_and(|landed| landed.trim() == object) =>
                {
                    pushes.push((name.clone(), format!("{}:{}", local, refname)))
                }
                Err(refused) => mirrored.skipped_tags.push(skip(refused)),
            }
        }
        if pushes.is_empty() {
            return Ok(mirrored);
        }

        // One push for every tag, none forced: git creates each tag or refuses it alone.
        let mut args = vec!["push", "--porcelain", self.url.as_str()];
        args.extend(pushes.iter().map(|(_, refspec)| refspec.as_str()));
        let pushed = self.repo.network(&args, &self.from, self.unattended)?;
        let stdout = String::from_utf8_lossy(&pushed.stdout).to_string();
        let lines: HashMap<&str, (&str, &str)> = stdout
            .lines()
            .filter_map(|line| {
                let mut fields = line.splitn(3, '\t');
                let flag = fields.next()?;
                let to = fields.next()?.split_once(':')?.1;
                Some((to.strip_prefix("refs/tags/")?, (flag, fields.next().unwrap_or_default())))
            })
            .collect();

        for (name, _) in pushes {
            match lines.get(name.as_str()) {
                Some(&("*", _)) => mirrored.tags.push(name),
                Some(&("=", _)) => mirrored.tags_in_step += 1,
                Some(&(_, summary))
                    if summary.contains("already exists") || summary.contains("fetch first") =>
                {
                    let reason = tag_conflict(&name, None);
                    mirrored.refused_tags.push(SkippedTag { name, reason });
                }
                Some(&(_, summary)) => {
                    let reason = format!("git refused it: {}. {}", summary.trim(), GIT_STEP);
                    mirrored.refused_tags.push(SkippedTag { name, reason });
                }
                None => {
                    let reason = format!("{}\n{}", push_failure(&pushed), GIT_STEP);
                    mirrored.refused_tags.push(SkippedTag { name, reason });
                }
            }
        }

        Ok(mirrored)
    }

    /// The commit a tag's parcel `subject` is exported as, or `None` when the parcel is on none of
    /// the `in_step` heads. A tag never brings history of its own.
    fn tag_commit(&mut self, subject: &str, in_step: &[String]) -> Result<Option<String>, Problem> {
        let mut on_branch = false;
        if file_utils::does_object_exist(subject)? {
            for head in in_step {
                if merge_utils::is_ancestor(subject, head)? {
                    on_branch = true;
                    break;
                }
            }
        }
        if !on_branch {
            return Ok(None);
        }

        // An old parcel was exported by an earlier run, and is found below a boundary.
        self.export(subject)?;
        match self.exporter.commit_of(subject) {
            Some(commit) => Ok(Some(commit.to_string())),
            None => Err(Problem::Failed(format!("Parcel {} of a tag was not exported.", subject))),
        }
    }

    /// Every tag git holds, by name, with its object.
    fn held_tags(&self) -> Result<BTreeMap<String, String>, Problem> {
        let listed = self.repo.network(
            &["ls-remote", "--tags", "--refs", &self.url],
            &self.from,
            self.unattended,
        )?;
        if !listed.status.success() {
            return Err(Problem::Failed(format!(
                "git ls-remote on the mirror failed: {}\n{}",
                String::from_utf8_lossy(&listed.stderr).trim(),
                GIT_STEP
            )));
        }

        Ok(String::from_utf8_lossy(&listed.stdout)
            .lines()
            .filter_map(|line| {
                let (object, refname) = line.split_once('\t')?;
                Some((refname.strip_prefix("refs/tags/")?.to_string(), object.to_string()))
            })
            .collect())
    }

    /// `git merge-base --is-ancestor`.
    fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool, Problem> {
        let output = self.repo.output(&["merge-base", "--is-ancestor", ancestor, descendant])?;

        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(Problem::Failed(format!(
                "git merge-base failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))),
        }
    }
}

/// Why a tag git already holds as another object was not pushed (`git`, that object, when known).
fn tag_conflict(name: &str, git: Option<&str>) -> String {
    format!(
        "git already holds a different tag \"{}\"{}. Nothing was pushed for it, and it is never \
        forced. Delete or rename git's tag, then run \"forklift git mirror\".",
        name,
        git.map(|object| format!(" ({})", object)).unwrap_or_default()
    )
}

/// What a failed push said: git's own message, with the rejected ref's porcelain line.
fn push_failure(output: &std::process::Output) -> String {
    let rejected: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with('!'))
        .map(str::to_string)
        .collect();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    format!(
        "git push to the mirror failed: {}",
        [stderr, rejected.join("\n")]
            .iter()
            .filter(|part| !part.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    )
}

/// What the mirror did with one pallet.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MirrorStatus {
    /// The export was pushed to git.
    Pushed,
    /// Git's branch already held the export.
    UpToDate,
    /// Git's branch was already past the export, at a later lift another warehouse mirrored.
    AlreadyAhead,
    /// The pallet cannot be mirrored (the remote lacks it, or git refuses its name as a branch).
    Skipped,
    /// Another mirror run held the mirror.
    Busy,
    /// Git's branch kept moving while the push was retried.
    Raced,
    /// Git's branch holds a commit that is not part of the export; nothing was pushed.
    Diverged,
    /// Git's branch was written in another export layout; nothing was pushed.
    LayoutSkew,
    /// The mirror's own repository holds something this build did not write.
    Damaged,
    /// A fetch, export or push failed.
    Failed,
}

impl MirrorStatus {
    /// Whether this outcome leaves the pallet out of step for a reason a run must report as a
    /// failure (a skip is not one).
    fn is_failure(self) -> bool {
        !self.is_in_step() && self != MirrorStatus::Skipped
    }

    /// Whether git's branch holds the export once this outcome is reached.
    fn is_in_step(self) -> bool {
        matches!(self, MirrorStatus::Pushed | MirrorStatus::UpToDate | MirrorStatus::AlreadyAhead)
    }
}

/// One pallet's mirror outcome.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Debug)]
pub(crate) struct PalletMirror {
    pallet: String,
    status: MirrorStatus,

    /// The git commit the branch is at, when it is in step with the export.
    #[serde(skip_serializing_if = "Option::is_none")]
    commit: Option<String>,

    /// The parcels this run wrote as new git commits.
    exported: usize,

    /// Why the pallet was skipped or not mirrored, with the step that clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,

    /// The files left out of the commits this run wrote, because this warehouse applied a
    /// redaction of their content: each by path, with the parcels whose commits left it out. A
    /// commit is written once per run, so a file is named only under the first pallet whose export
    /// wrote it. Commits written before the redaction applied keep the file
    /// (`.forklift/mirror.git`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    redacted: Vec<RedactedFile>,

    /// The files left out of the commits this run wrote, because this warehouse lacks their
    /// content, which the host of a remote withholds: each by path, with the host's statement and
    /// the parcels whose commits left it out. Named only under the first pallet whose export wrote
    /// the commit, as `redacted` is.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    withheld: Vec<WithheldFile>,

    /// The files left out of the commits this run wrote, because this warehouse's host withholds
    /// their content, whether or not the store still holds a copy: each by path, with the host's
    /// statement and the parcels whose commits left it out. Named only under the first pallet whose
    /// export wrote the commit, as `redacted` is.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    withheld_here: Vec<WithheldFile>,
}

impl PalletMirror {
    /// An outcome told by `message`, which may be a coded refusal: it is shown in words.
    fn new(pallet: &str, status: MirrorStatus, message: String) -> PalletMirror {
        PalletMirror {
            pallet: pallet.to_string(),
            status,
            commit: None,
            exported: 0,
            message: Some(rendered_frames(&message)),
            redacted: Vec::new(),
            withheld: Vec::new(),
            withheld_here: Vec::new(),
        }
    }

    fn in_step(pallet: &str, status: MirrorStatus, commit: &str, exported: usize) -> PalletMirror {
        PalletMirror {
            pallet: pallet.to_string(),
            status,
            commit: Some(commit.to_string()),
            exported,
            message: None,
            redacted: Vec::new(),
            withheld: Vec::new(),
            withheld_here: Vec::new(),
        }
    }

    /// The outcome as one line of human output.
    fn render_line(&self) {
        let commit = self.commit.as_deref().unwrap_or_default();
        let message = self.message.as_deref().unwrap_or_default();

        match self.status {
            MirrorStatus::Pushed => println!(
                "Mirrored \"{}\" to git at {} ({} commit(s) exported).",
                self.pallet, commit, self.exported
            ),
            MirrorStatus::UpToDate => {
                println!("Git already has \"{}\" at {}.", self.pallet, commit)
            }
            MirrorStatus::AlreadyAhead => println!(
                "Git is already ahead on \"{}\", at {}: another warehouse mirrored a later lift.",
                self.pallet, commit
            ),
            MirrorStatus::Skipped => println!("Skipped \"{}\": {}", self.pallet, message),
            _ => println!("Did not mirror \"{}\": {}", self.pallet, message),
        }
        export_git::render_redacted(&self.redacted);
        export_git::render_withheld(&self.withheld);
        export_git::render_withheld_here(&self.withheld_here);
    }
}

/// The result of a mirror run.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct MirrorReport {
    /// The git remote mirrored to (`mirror.url`).
    url: String,

    /// Each mirrored pallet's outcome.
    pallets: Vec<PalletMirror>,

    #[serde(flatten)]
    tags: TagsMirror,
}

impl MirrorReport {
    /// The pallets in step or skipped, the tags mirrored or left out, and what the mirror never
    /// carries.
    fn render_in_step(&self) {
        for outcome in self.pallets.iter().filter(|outcome| !outcome.status.is_failure()) {
            outcome.render_line();
        }
        self.tags.render();

        println!("{}", NOT_MIRRORED);
    }
}

/// What the mirror did with the Forklift remote's tags.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Default)]
pub(crate) struct TagsMirror {
    /// The tags this run pushed to git, as the annotated tags `git export` writes.
    tags: Vec<String>,

    /// How many tags git already held as the very tag object this run would push.
    tags_in_step: usize,

    /// Tags left out, with why: on no branch in step with git, unreadable here, or not a name git
    /// keeps. A tag left out does not fail the run.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped_tags: Vec<SkippedTag>,

    /// Tags git refused, or already holds as another object, with the step that clears each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    refused_tags: Vec<SkippedTag>,

    /// Why no tag could be mirrored, when none could.
    #[serde(skip_serializing_if = "Option::is_none")]
    tags_error: Option<String>,
}

impl TagsMirror {
    /// No tag mirrored, for the reason `why`, which may be a coded refusal: it is shown in words.
    fn failed(why: &str) -> TagsMirror {
        TagsMirror { tags_error: Some(rendered_frames(why)), ..TagsMirror::default() }
    }

    /// Whether a tag was refused, or none could be mirrored.
    fn is_failure(&self) -> bool {
        !self.refused_tags.is_empty() || self.tags_error.is_some()
    }

    /// The tags pushed, in step and left out, as human output.
    fn render(&self) {
        if !self.tags.is_empty() {
            println!("Mirrored {} tag(s) to git: {}.", self.tags.len(), self.tags.join(", "));
        }
        if self.tags_in_step > 0 {
            println!("Git already has {} tag(s).", self.tags_in_step);
        }
        for skipped in &self.skipped_tags {
            println!(
                "  warning: tag \"{}\" was not mirrored: {}.",
                skipped.name,
                sanitize(&skipped.reason)
            );
        }
    }

    /// The tags refused and why none could be mirrored, one line each.
    fn failure_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        if !self.refused_tags.is_empty() {
            lines.push(format!("Did not mirror {} tag(s):", self.refused_tags.len()));
            lines.extend(
                self.refused_tags
                    .iter()
                    .map(|refused| format!("  tag \"{}\": {}", refused.name, refused.reason)),
            );
        }
        if let Some(why) = &self.tags_error {
            lines.push(format!("Did not mirror the tags: {}", why));
        }

        lines
    }
}

/// What the lift trigger's mirror did: the lifted pallet, then the tags on its history.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct LiftMirror {
    #[serde(flatten)]
    pallet: PalletMirror,

    #[serde(flatten)]
    tags: TagsMirror,
}

impl LiftMirror {
    fn pallet(pallet: PalletMirror) -> LiftMirror {
        LiftMirror { pallet, tags: TagsMirror::default() }
    }

    /// The outcome as human output. Nothing here fails the lift, so a refusal is a warning.
    pub(crate) fn render(&self) {
        self.pallet.render_line();
        self.tags.render();
        for line in self.tags.failure_lines() {
            println!("  warning: {}", sanitize(line.trim_start()));
        }
    }
}

/// What git has no home for, so no run mirrors it.
pub(crate) const NOT_MIRRORED: &str = "The signed office, the @manifest and signatures are not \
    mirrored: git has no equivalent.";

impl CommandOutput for MirrorReport {
    fn render_human(&self) {
        if self.pallets.is_empty() {
            println!("The Forklift remote holds no pallet to mirror.");
        }

        self.render_in_step();
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![crate::docgen::OutputSchema::of::<MirrorReport>()]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Why no tag was mirrored is told in words, when a coded refusal is the cause. Revert: keep
    /// the text as it came → the refusal's separators and code show → red.
    #[test]
    fn a_coded_reason_for_no_tags_is_told_in_words() {
        let refusal = String::from(CoreError::refusal(
            RefusalCode::WithheldDamaged,
            "The record does not parse.",
            "repair it",
        ));

        assert_eq!(
            TagsMirror::failed(&format!("Not read: {}", refusal)).tags_error.as_deref(),
            Some("Not read: The record does not parse. (Next step: repair it)")
        );
    }

    /// A takedown refusal whose record put-back did not land is completed by the run's retry of
    /// that put-back, as the retry went; no other pallet's message changes.
    /// Revert: complete every pallet's message → feat's gains the sentence → red.
    #[test]
    fn a_retried_put_back_is_said_on_the_owed_pallet_alone() {
        let mut outcomes = vec![
            PalletMirror::new("main", MirrorStatus::Failed, "Refused.".to_string()),
            PalletMirror::new("feat", MirrorStatus::Failed, "Other.".to_string()),
        ];

        note_put_backs("The mirror record was put back.", &["main".to_string()], &mut outcomes);
        assert_eq!(
            outcomes[0].message.as_deref(),
            Some("Refused. The mirror record was put back.")
        );
        assert_eq!(outcomes[1].message.as_deref(), Some("Other."));
    }

    /// The takedown refusal's put-back is owed exactly when its write's outcome leaves the record
    /// not holding the put-back: then the refusal is reported as it was, for the retry to
    /// complete. A write that landed adds its sentence. Either way the record in memory is the one
    /// put back. Revert: owe the put-back when its write landed (or not when it failed) → red.
    #[test]
    fn a_takedown_put_back_is_owed_when_the_record_does_not_read_back_as_put_back() {
        let _warehouse = crate::test_support::Warehouse::storage_only("mirror-takedown-owed");
        let stepped = BTreeMap::from([("main".to_string(), "b2".repeat(32))]);
        mirror_utils::write_mirror_roots(&stepped).unwrap();

        // A put-back that does not land: the record still holds the stepped head.
        let mut record = stepped.clone();
        let (refused, owed) = put_back_on_takedown(
            &mut record,
            "main",
            Some("a1".repeat(32)),
            "Refused.".to_string(),
            |_| RootsWrite::Failed("Disk full.".to_string()),
        );
        assert_eq!((refused.as_str(), owed), ("Refused.", true));
        assert_eq!(record, BTreeMap::from([("main".to_string(), "a1".repeat(32))]));

        // One that lands, for a pallet with no prior root.
        let mut record = stepped.clone();
        let (refused, owed) = put_back_on_takedown(
            &mut record,
            "main",
            None,
            "Refused.".to_string(),
            mirror_utils::put_back_mirror_roots,
        );
        assert_eq!((refused.as_str(), owed), ("Refused. The mirror record was put back.", false));
        assert!(record.is_empty());
        assert!(mirror_utils::read_mirror_roots().unwrap().is_empty());
    }

    /// The takedown's put-back says what it did in the words the later writes use: a record the
    /// failed step left as it was goes unmentioned, and one that landed but may not be durable
    /// says so, as "reads as put back", the retry's sentence. Neither is owed.
    /// Revert: mention a record the step left as it was → red. Revert: say the takedown's own
    /// sentence ("holds what it held before") → red.
    #[test]
    fn a_takedown_put_back_is_said_in_the_words_the_later_writes_use() {
        let _warehouse = crate::test_support::Warehouse::storage_only("mirror-takedown-words");
        let mut record = BTreeMap::new();
        let (refused, owed) =
            put_back_on_takedown(&mut record, "main", None, "Refused.".to_string(), |_| {
                RootsWrite::AlreadyRead
            });
        assert_eq!((refused.as_str(), owed), ("Refused.", false));

        let (refused, owed) =
            put_back_on_takedown(&mut record, "main", None, "Refused.".to_string(), |_| {
                RootsWrite::NotDurable("Sync failed.".to_string())
            });
        assert_eq!(
            (refused.as_str(), owed),
            (
                "Refused. The mirror record reads as put back, but it may not be on disk durably yet (Sync failed.).",
                false,
            )
        );

        for unsettled in [
            RootsWrite::Unknown {
                failed: "Sync failed.".to_string(),
                unread: "Unreadable.".to_string(),
            },
            RootsWrite::Unread("Unreadable.".to_string()),
        ] {
            let (refused, owed) =
                put_back_on_takedown(&mut record, "main", None, "Refused.".to_string(), |_| {
                    unsettled.clone()
                });
            assert_eq!((refused.as_str(), owed), ("Refused.", true), "{:?}", unsettled);
        }
    }

    /// The run's last write decides what an owed pallet's message says: when it lands, the record
    /// was put back, even where retrying the owed entries alone would have failed (here the record
    /// on disk cannot be read); when it fails, the owed entries alone are tried again and the
    /// message says how that went.
    /// Revert: retry even when the last write landed → the retry's own reading, not the write that
    /// put the record back, is said → red. A last write that landed but may not be durable is
    /// said, not retried: `a_not_durable_last_write_is_said_with_its_caveat_and_not_retried`.
    #[test]
    fn the_last_write_says_an_owed_put_back_landed_and_its_failure_falls_back_to_the_retry() {
        let _warehouse = crate::test_support::Warehouse::storage_only("mirror-finish-owed");
        let path = mirror_utils::mirror_roots_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"not a record").unwrap();
        let record = BTreeMap::from([("main".to_string(), "a1".repeat(32))]);
        let mut outcomes =
            vec![PalletMirror::new("main", MirrorStatus::Failed, "Refused.".to_string())];

        assert_eq!(finish_record(&record, &["main".to_string()], &mut outcomes), None);
        assert_eq!(
            outcomes[0].message.as_deref(),
            Some("Refused. The mirror record was put back.")
        );
        assert_eq!(mirror_utils::read_mirror_roots().unwrap(), record);

        // A folder where the record belongs fails the last write, and the retry too.
        forklift_core::util::file_utils::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let mut outcomes =
            vec![PalletMirror::new("main", MirrorStatus::Failed, "Refused.".to_string())];
        assert!(finish_record(&record, &["main".to_string()], &mut outcomes).is_some());
        let said = outcomes[0].message.clone().unwrap();
        assert!(
            said.starts_with("Refused. Whether the mirror record was put back is not known: "),
            "{}",
            said
        );
    }

    /// A last write that landed but may not be on disk durably settles the owed put-backs: its
    /// caveat is said, and nothing is retried (the record on disk, which here still differs in the
    /// owed entry, is left as it is).
    /// Revert: retry whatever the last write did → the retry lands and is said plainly → red.
    #[test]
    fn a_not_durable_last_write_is_said_with_its_caveat_and_not_retried() {
        let _warehouse = crate::test_support::Warehouse::storage_only("mirror-owed-not-durable");
        let on_disk = BTreeMap::from([("main".to_string(), "b2".repeat(32))]);
        mirror_utils::write_mirror_roots(&on_disk).unwrap();
        let record = BTreeMap::from([("main".to_string(), "a1".repeat(32))]);
        let mut outcomes =
            vec![PalletMirror::new("main", MirrorStatus::Failed, "Refused.".to_string())];

        put_back_owed(
            &record,
            &["main".to_string()],
            Some(&RootsWrite::NotDurable("Sync failed.".to_string())),
            &mut outcomes,
        );
        assert_eq!(
            outcomes[0].message.as_deref(),
            Some(
                "Refused. The mirror record reads as put back, but it may not be on disk durably yet (Sync failed.)."
            )
        );
        assert_eq!(mirror_utils::read_mirror_roots().unwrap(), on_disk);
    }

    /// The retry writes only when a put-back is owed, and then changes only the owed entries (a
    /// lift's trigger relies on the first, as it has no last write of the record).
    /// Revert: retry with nothing owed by writing the record in memory → the record changes → red.
    #[test]
    fn the_retry_writes_nothing_when_nothing_is_owed_and_only_the_owed_entries_otherwise() {
        let _warehouse = crate::test_support::Warehouse::storage_only("mirror-owed-retry");
        let on_disk = BTreeMap::from([
            ("main".to_string(), "b2".repeat(32)),
            ("feat".to_string(), "c3".repeat(32)),
        ]);
        mirror_utils::write_mirror_roots(&on_disk).unwrap();
        let record = BTreeMap::from([
            ("main".to_string(), "a1".repeat(32)),
            ("feat".to_string(), "d4".repeat(32)),
        ]);
        let mut outcomes =
            vec![PalletMirror::new("main", MirrorStatus::Failed, "Refused.".to_string())];

        put_back_owed(&record, &[], None, &mut outcomes);
        assert_eq!(mirror_utils::read_mirror_roots().unwrap(), on_disk);
        assert_eq!(outcomes[0].message.as_deref(), Some("Refused."));

        put_back_owed(&record, &["main".to_string()], None, &mut outcomes);
        assert_eq!(
            mirror_utils::read_mirror_roots().unwrap(),
            BTreeMap::from([
                ("main".to_string(), "a1".repeat(32)),
                ("feat".to_string(), "c3".repeat(32))
            ])
        );
        assert_eq!(
            outcomes[0].message.as_deref(),
            Some("Refused. The mirror record was put back.")
        );
    }
}
