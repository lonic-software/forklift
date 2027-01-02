//! The `forklift heal` recovery verb's own machinery (DESIGN.html §3.1.1): the deeper analysis
//! [`heal_utils::heal_if_tainted`](crate::util::heal_utils::heal_if_tainted) refuses into when its
//! best-effort restage pass cannot resolve every recorded path on its own.
//!
//! Entry-heal is deliberately conservative: any recorded path that comes back
//! [`Vanished`](heal_utils::RestageOutcome), [`Unreadable`](heal_utils::RestageOutcome),
//! [`HashMismatch`](heal_utils::RestageOutcome), or fails to restage operationally leaves the
//! whole taint standing, because entry-heal has no way to tell "this vanished object was never
//! referenced by anything durable" (safe — the retry that follows just restages it fresh) apart
//! from "this vanished object is a durable ref's only copy" (real loss) without doing the one
//! thing entry-heal must never do: a repository-scale walk on every command's hot path. This
//! module is that walk, run only here, on demand, by the one command whose whole job is to pay
//! for it.
//!
//! ## The closure walk
//!
//! For every recorded path this attempt cannot restage, [`run`] classifies it by the shape
//! registry behind [`taint_utils::taint_shape`](crate::util::taint_utils), and, for the
//! object-shaped ones, checks whether the object it names is genuinely absent
//! (present elsewhere — another pack, or loose — is not a loss) and, if so, whether *any* durable
//! ref source still reaches it: pallet heads (both namespaces), the warehouse's parked parcels,
//! every parcel a bay's in-progress consolidation or cherry-pick records, the trust anchor's adopted
//! head (a re-genesis pin, §8.7), and every bay's staged inventory shards **enumerated from the
//! files on disk**, never the registration ledger (`inventory_utils::ShardLedger`), which is blind
//! to a shard sitting in the store unregistered — a walk that trusted it could silently miss a
//! real dangling reference; see [`collect_walk_roots`]'s own doc comment for where such a shard
//! comes from). The taint
//! is over the *shared* object store, so every bay-local source is read across every bay
//! (`bay_utils::all_bay_state_dirs`), never just the active one — see
//! [`collect_walk_roots`]'s own doc comment for why. An object no live ref reaches is safe to drop
//! from the taint — the same "absent + unreachable" shape a plain crash already leaves unhealed
//! today, which the ordinary retry-and-restage path handles without this module's help. An object
//! a live ref *does* still reach is reported, machine-coded, with the remedies that actually exist
//! for it.
//!
//! The walk is **read-only by construction**: every object read goes through [`object_utils`]'s
//! plain loaders (`load_parcel`/`load_tree`/`recipe_chunk_hashes`), which never call
//! [`file_utils::does_object_exist`] (the taint-gated presence check — calling it here would trip
//! the very gate this recovery is trying to lift, on its first call, under the tainted root this
//! walk necessarily runs under) and never touch [`crate::util::graph_utils`]'s persisting entry
//! points (`node`/`ensure` self-heal a commit-graph shard by writing it — a write on a possibly
//! failing device, which this recovery path must never risk, barrier or not).
//! Presence is checked with [`file_utils::raw_object_present`], the one sanctioned gate-free
//! presence check — see its own doc comment for why bypassing the gate is safe specifically here.
//! [`tests::closure_walk_never_touches_a_barrier_or_a_dir_sync`] is the actual enforcer, not this
//! paragraph.
//!
//! ## Presence-tolerant descent (invariant I3)
//!
//! In a sparse/narrowed or shallow warehouse, an object this walk would otherwise need to descend
//! into can be legitimately absent (sealed by a signed hash, never fetched) rather than lost. Every
//! *descent* point in [`walk_closure_for`]/`walk_tree`/`check_leaf` — a parent parcel, a subtree,
//! and a chunked leaf's recipe (the objects this walk would otherwise load and recurse through) —
//! therefore checks [`file_utils::raw_object_present`] **after** that node's own targets-check (a
//! vanished *target* must still be reported as referenced — see
//! [`tests::a_vanished_pallet_head_that_is_itself_the_target_is_still_reported_referenced`]),
//! **unconditionally in both modes below**, and on absence skips descending — it does **not**
//! error.
//!
//! **One rule sits outside that sentence, and it is the surprising one.** A *root* carrying
//! [`crate::util::office_utils::PinAbsencePolicy::Gap`] — a trust or distrust boundary, which may
//! name a head this store was never going to hold — is, when absent, neither reported through the
//! sink nor marked visited (FORK-81). Not marking it is deliberate: the same hash reached later as
//! a genuine parent edge carries the reporting policy and must still resolve. `adopts`, with the
//! office heads the trust file lists as `replaced`, is the exception among the pins and keeps the
//! ordinary reporting behaviour, because every warehouse whose trust file names one holds that
//! object by construction (see
//! [`crate::util::office_utils::PinAbsencePolicy::Loss`]).
//!
//! **Tags are not roots of this walk at all** (FORK-83). A tag is never a gc root, so gc is
//! already entitled to collect anything only a tag reaches; a heal that held a taint open over
//! such an object would wedge every command for nothing, since `tag` has no retire verb. Heal
//! once rooted tag subjects, and an absent one — collected after `undo` orphaned it, or never
//! fetched by a sparse `clone --only`, which adopts every tag record without the history
//! behind it — wedged the whole warehouse. The tags are still read, but only to name an absent
//! or non-canonical subject in a note ([`WalkClosureOutcome::never_held_tags`]).
//!
//! This is sound to *clear* on, not merely tolerate: `collect_walk_roots`'s own doc comment
//! establishes that this walk's root set is a superset of
//! [`crate::util::gc_utils::collect_live_set`]'s but for the heads the copies of user refs whose
//! file is gone name, and the
//! absence policy above changes only whether an absence is *reported*, never what is reachable —
//! an absent object is outside gc's live set too. So any target this walk calls unreferenced is
//! unreferenced under gc's root set too, unless only such a copy's head reaches it — gc is already
//! entitled to collect it, so a heal that instead kept it tainted forever would brick every
//! command over an object the store's own collector calls garbage. Beneath a copy's head, heal
//! clearing the taint is safe for another reason: heal rebuilds a ref from a copy only at a head
//! whose history verifies (see [`collect_walk_roots`]).
//! The argument stops at a node only an unreadable pack index might hold. gc refuses there rather
//! than collect beneath it (FORK-193), so the walk records such a node as unwalked instead of
//! absent, and heal clears no target on a run that has one (FORK-217, [`descent_presence`]).
//! A **present**-but-unloadable object still fails
//! loud (the ordinary `?` after the presence check returns `true`) — tolerance is for absence only,
//! never for corruption.
//!
//! A **terminal** leaf — a plain (blob) file entry, or one chunk hash out of a *present* recipe's
//! chunk list — has no further descent to skip: the walk never loads a blob's or a chunk's bytes
//! either way. Its presence check exists purely to *feed the sink* (see below), so it is gated on
//! the sink actually being present (`Option::is_some`) and skipped — not merely no-opped, the
//! syscall itself is skipped — when there is nothing to feed.
//!
//! The sink is `Option<&mut dyn FnMut(&str, bool)>`, the `bool` saying whether the hash was met as
//! user file content (a blob or a recipe, staged or in a tree user history reaches; never one only
//! meta history reaches): `None` for the common, targeted walk
//! ([`closure_references_any`]) — descent-guard absences are simply skipped, and the (gated)
//! terminal-leaf presence check never runs at all, so the targeted walk pays no per-leaf/per-chunk
//! stat it has no use for. `Some(collector)` for the targetless enumerator
//! ([`enumerate_absent_reachable`]) — every absence found, at every level including terminal
//! leaves and chunks, is recorded, except a tree, recipe, chunk or leaf the sealed-object record
//! holds by hash alone (never a parcel, a staged object or a corrupt boundary). Both share
//! [`walk_closure_for`]'s exact descent (one code path, two modes, so they can never drift apart);
//! [`enumerate_absent_reachable`] additionally passes an **empty target set**, so every node's
//! targets-check is vacuous and every node's descent-guard is actually reached.
//!
//! ## Partial clears
//!
//! A recovery attempt commonly resolves *some* recorded paths (restaged, or proven
//! vanished-and-unreferenced) while others remain genuinely dangling. The taint afterwards must
//! record exactly the unresolved remainder — [`taint_utils::resolve_taints`] is the crash-safe
//! primitive that makes that true without ever leaving a window where the remainder is unrecorded
//! on disk, and that also brings the in-memory gate into agreement with whatever is left standing
//! once that rewrite lands (never derived from `remainder` alone — see its own doc comment).
//!
//! ## Heal-driven refetch (§3.2) — closing the `forklift lower` wedge
//!
//! Before this existed, a vanished-still-referenced remainder was reported with a refusal that
//! named `forklift lower` as the remedy — but `lower` is not exempt from the entry-heal
//! chokepoint (only `Heal`/`Audit` are), so running the very command the message suggested hit
//! the same taint and refused before `lower` ever reached its own fetch. The remedy was
//! unreachable: a wedge.
//!
//! [`resolve_the_rest`] closes it by driving the fetch itself, from inside this locked verb,
//! reusing `lower`'s own fetch machinery ([`attempt_heal_driven_refetch`]) rather than shelling
//! out to `lower` or reimplementing a transport. That function runs **two** passes, not one — a
//! first draft that only reused [`remote_utils::fetch_history_scoped`]/[`remote_utils::
//! fetch_history`] (the exact functions `lower.rs` calls) was found, by actually reproducing the
//! wedge end to end, to leave the wedge's own motivating case unrecovered: those functions never
//! re-descend into a parcel's tree once that parcel is judged already-complete (reachable from a
//! local ref) — exactly the state of the *current*, already-published pallet head, the common
//! case. See [`attempt_heal_driven_refetch`]'s own doc comment for the full reasoning and the
//! second, targeted pass ([`remote_utils::fetch_missing_objects`]) that closes it.
//!
//! - **D1 (breadth).** Every pallet's remote head is walked (pass 1), not just the current
//!   pallet's — a vanished hash may be *referenced* only from a different pallet's not-yet-
//!   locally-known history, which the walk needs to bring in for the reference check below to be
//!   accurate; and every remainder candidate hash is also fetched directly (pass 2), regardless of
//!   which pallet(s) reference it. Cost is bounded by what is actually missing: every fetch
//!   primitive dedups against what is already present.
//! - **D2 (packed landing).** The post-fetch check reuses the exact same
//!   [`file_utils::read_object_classified`] core the ordinary read path is itself expressed
//!   through — a remote that serves an object *packed* satisfies it (`Verified`) even though the
//!   taint recorded a *loose* path; a packed object is itself content-addressed and index-verified,
//!   so accepting it never weakens what "recovered" means.
//! - **D3 (all-or-nothing, never a false clear).** Nothing here ever decides "recovered" from
//!   whether the fetch call itself returned `Ok` — [`attempt_heal_driven_refetch`]'s own outcome
//!   ([`RemoteConsultation`]) only ever feeds [`remedy_text`]'s wording, so a residual refusal
//!   never overclaims what this run established. Every remainder hash (ordinary or corrupt) is
//!   independently re-verified via `read_object_classified` after the fetch attempt, whether that
//!   attempt errored, hit a diverged pallet, or ran clean — a hash the fetch did not actually
//!   restore is never cleared (only `Verified` clears it — a subsequent ordinary read of it would
//!   actually succeed), and one that a sibling pallet's history happened to also carry clears
//!   exactly the same way an ordinary present object would.
//! - **D4 (force-fetch a corrupt remainder entry).** An ordinary fetch dedups against *present*
//!   objects, so a corrupt-but-present recorded path (`attempt.hash_mismatch`) would never be
//!   re-fetched through the shared fetch path — `does_object_exist` already says "yes". Rather
//!   than deleting the corrupt dentry to force it "missing" (which would lose the object outright
//!   if the fetch that was supposed to replace it then failed — an offline or merely unreachable
//!   remote, not just a hostile one, gets there easily), [`resolve_the_rest`] routes every
//!   corrupt candidate down a dedicated fetch
//!   ([`remote_utils::fetch_corrupt_replacements`]) that never consults that dedup filter at all.
//!   A verified good copy replaces the corrupt bytes with one atomic rename
//!   (`object_utils::force_store_object_bytes` → `write_file_atomically`) — at every instant the
//!   path holds either the old or the new bytes, never neither. A genuinely vanished (not
//!   corrupt) candidate still travels the ordinary dedup-aware fetch, unchanged.
//!
//! **Scope boundary, stated honestly:** this recovers only objects a configured remote actually
//! has. An object that vanished *before* it was ever published (lifted) has no remote copy to
//! find — it stays in the remainder, and clone / reproduce / accept-loss remain its only
//! exits (see [`HEAVYWEIGHT_EXITS`]). A torn taint is never routed through this refetch
//! *directly* — its unknown scope is resolved first by the store-wide rescan below, which
//! produces an ordinary (non-torn) remainder that the *next* `forklift heal` invocation then
//! carries through this exact refetch pipeline like any other dangling reference.
//!
//! ## Torn rescan (§8.3) — giving a torn taint an in-tool exit (invariant I5)
//!
//! Before this, a torn taint (`state.torn`, `taint_utils`'s module doc comment: a crash mid-write
//! left the recorded path list an unknown lower bound, never a full scope) was a permanent brick:
//! entry-heal refused it (`heal_utils::heal_if_tainted`, unchanged by this section — see below),
//! and so did this verb, immediately, with no remedy this tool could actually drive. [`run`]
//! now resolves it automatically, with no new flag, by converting the *unknown* scope into a
//! *known*, honest remainder — see [`rescan_torn_taint`]. Three steps, one atomic contract (the
//! taint record is replaced only at the very end, so a crash mid-rescan simply leaves torn
//! standing for an idempotent rerun — restaging a path twice is harmless, see
//! [`heal_utils::restage_object`]'s own soundness section):
//!
//! 1. **Restage every present store path, enumerated *by directory*, never by
//!    reachability, and never by the torn record's own (untrusted, lower-bound) recorded set:**
//!    every loose object under `objects/`'s fan-out, every `.pack`/`.idx`/`.sigs` file under
//!    `objects/pack/`, and every staged inventory shard `data` file across every bay (see
//!    [`enumerate_store_wide_paths`]). The recorded set is still read for what these walks do
//!    not cover (see [`rescan_walks_cover`]): a ref, the trust anchor, held heads, a signature table
//!    or shard the walks did not list, and every other such path the record still names is
//!    restaged where present and kept where not, so the replaced record never drops it. A torn
//!    file's unreadable part may have named one too, and that entry is not recoverable from the
//!    record. Each path is driven through the exact same
//!    [`heal_utils::restage_object`] discipline (hash-verify a loose object, verbatim rewrite for
//!    anything else this schema can record) the ordinary restage pass uses. Directory-driven is
//!    load-bearing: an *un*reachable present-but-unproven object is still dedup bait for a future
//!    write once the taint clears, so it must be restaged too, exactly like §8.4 keeps
//!    `taint_recheck` root-wide rather than scoped to a smaller "obviously relevant" set. A
//!    hash-mismatched loose object is the verb's **existing** corrupt-present rule
//!    (`resolve_the_rest`'s own `attempt.hash_mismatch` handling above), just at store-wide scope
//!    — unconditionally into the remainder, whether or not anything currently references it (a
//!    corrupt object is dedup bait either way: `does_object_exist` would answer "yes" for it).
//!    **Honest cost:** hash-verifying every present loose object surfaces any pre-existing latent
//!    corruption — even in unreferenced garbage — as a standing remainder; resolvable later via
//!    §3.2 D4's force-fetch once the object is published. The loose-object pass (ordinarily the
//!    largest of the three sets by far) is parallelized above a threshold via
//!    [`heal_utils::attempt_restage_all_parallel`]; packs and shards stay serial for v1 (see that
//!    function's own doc comment on why `fanout_utils`, not `crate::model::task::TaskExecutor`,
//!    is the right tool, and why packs/shards are left serial). Progress is reported in
//!    per-phase, per-count lines via an optional callback (never printed from this crate — see
//!    [`run`]'s own doc comment) — this rescan is allowed to be slow, never silent.
//! 2. **Enumerate the vanished-referenced unknowns** via [`enumerate_absent_reachable`] — the
//!    *targetless* sibling of [`closure_references_any`] built in §8.1, rooted at the same
//!    [`collect_walk_roots`]. Its corrupt-boundary parameter is exactly step 1's
//!    hash-mismatched-hash set: a reachable node step 1 already proved corrupt must be treated as
//!    a recorded boundary (recorded, not descended, no abort) — otherwise one corrupt reachable
//!    tree would abort the whole rescan and re-brick torn, the opposite of I5. Genuine corruption
//!    step 1 could not see (it never hash-verifies pack *contents* — only pack dentries move
//!    verbatim) still fails this walk loud, exactly as it always has: an anomalous,
//!    deeper-than-torn integrity problem, not a silent brick.
//! 3. **[`taint_utils::resolve_taints`]** with the union of step 2's referenced-absent hashes and
//!    step 1's corrupt hashes, each encoded as its loose fan-out path
//!    ([`file_utils::get_path_for_object`]) — the same path shape [`classify_vanished`] round-trips
//!    back to `Loose(hash)` on the *next* (now non-torn) `forklift heal` run, so the existing
//!    dangling machinery and §3.2's refetch pick it up exactly like any other remainder, with no
//!    new schema or re-entry logic. Empty → the gate clears too (owned by the same call). Non-empty
//!    → refuse (see [`torn_rescan_dangling_refusal`]), naming exactly what remains.
//!
//! **Invariant I5:** `forklift heal` on a torn taint terminates in a well-formed remainder
//! (possibly empty) — or fails loud only on an anomalous corruption a hash-verify cannot
//! pre-classify (above all, corruption *inside* a pack), or on a bay whose state could not be read
//! this run (see [`torn_rescan_degraded_refusal`]) — never a silent brick, and never a
//! *quiet* replacement of the honest "unknown scope" torn record with a known-but-possibly-
//! incomplete one. **Entry-heal's own torn refusal is completely unchanged**
//! (`heal_utils::heal_if_tainted`, `state.torn` still refuses immediately, lock-free, directing to
//! `forklift heal`) — only this locked verb rescans; doing so lock-free would be exactly the
//! unsound, non-content-addressed restage I1/I2 exist to forbid, at store-wide scale.

use crate::enums::dir_entry_type::DirEntryType;
use crate::error::{CoreError, RefusalCode};
use crate::globals::{FOLDER_NAME_INVENTORY_ROOT, forklift_root};
use crate::util::progress_utils::Progress;
use crate::util::scope_utils::{PathScope, ScopeClass};
use crate::util::sealed_utils::{At, Held, Tolerated};
use crate::util::{
    audit_utils, bay_utils, checkout_scope_heal, cherry_pick_utils, fanout_utils, file_utils,
    haul_utils, heal_utils, inventory_utils, load_guard_utils, merge_state_heal, merge_utils,
    mirror_utils, object_utils, office_utils, operation_utils, pack_utils, pallet_utils,
    park_utils, record_utils, remote_utils, scope_utils, sealed_utils, sign_utils, signature_table,
    tag_utils, taint_utils, tombstone_utils, whole_objects,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

/// How many dangling references a refusal message names individually before summarizing the
/// rest as "(and N more)" — mirrors `audit_utils::MAX_NAMED_MISSING_CHUNKS`'s reasoning: a pack
/// whose every object turns out dangling could otherwise produce a message with thousands of
/// lines, and a handful is enough for an operator (or an agent) to act on.
const MAX_NAMED_DANGLING: usize = 16;

/// Below this many candidate loose objects, the §8.3 torn rescan's directory-driven restage pass
/// runs serially ([`heal_utils::attempt_restage_all`]) rather than paying `fanout_map`'s
/// thread-spawn cost for a batch small enough that it would not recoup it — mirrors
/// `audit_utils::PARALLEL_THRESHOLD`'s own reasoning (and its value: a loose-object restage's
/// per-item cost — read, decompress, hash-verify, write, fsync — is the same order of magnitude
/// as audit's per-parcel signature verify).
const PARALLEL_RESTAGE_THRESHOLD: usize = 256;

/// The heavyweight exits named in a dangling or every-remedy-exhausted refusal, stated once so
/// the wording never drifts between the refusal sites that need it (`dangling_refusal`,
/// `torn_rescan_dangling_refusal`). Deliberately never names "forklift lower" as a manual remedy:
/// for a non-torn taint, `run`/`resolve_the_rest` already drives that exact fetch itself, inside
/// this locked verb, *before* this text is ever reached (see [`attempt_heal_driven_refetch`]) —
/// naming it here would be false prose, since the very re-run this message would suggest is either
/// redundant (already tried) or, pre-fix, unreachable (the wedge this behavior exists to close).
/// A torn taint's own rescan (§8.3, [`rescan_torn_taint`]) does not drive this refetch either —
/// its remainder is left for the *next* `forklift heal` invocation to carry through it — so
/// "clone afresh" is named here too, for the same reason: it is the one remedy that is
/// never blocked by *this* warehouse's own taint, torn or not, since it never re-enters it.
const HEAVYWEIGHT_EXITS: &str = "clone afresh from a configured remote if one still \
    has what is missing (\"forklift clone\"), reproduce it by re-running whatever operation \
    created it if its content still exists in your working tree (\"forklift load\" then \
    \"forklift stack\"), or accept the loss — Forklift has no in-tool way to drop a single \
    dangling reference yet, so an object neither remedy reaches stays lost until one of those \
    two applies.";

/// What running `forklift heal` accomplished, on a full clear (see [`run`]'s `Ok` case). An
/// unresolved remainder is reported as an [`Err(CoreError)`](CoreError) instead — see [`run`].
#[derive(Debug)]
pub struct HealOutcome {
    /// Whether anything was actually tainted at all — an untainted warehouse still reports
    /// success, with every list empty, so the command has something honest to say either way.
    pub was_tainted: bool,
    /// Recorded paths that were present, verified, and freshly rewritten.
    pub restaged: Vec<String>,
    /// Recorded paths (loose-object or pack-derived hashes, or a vanished shard's own path)
    /// resolved without a rewrite: proven absent *and* unreferenced by the closure walk, present
    /// in a pack despite a vanished loose dentry (I4, `heal_utils::RestageOutcome::RecoveredPacked`),
    /// or (for a shard) a staging concern that carries no object-trust risk at all.
    pub resolved: Vec<String>,
    /// Advisory notes that never block clearing: a note for each vanished inventory shard, naming
    /// its directory where a registered key addresses it, a note for each bay whose local state could not be read this run
    /// (see `collect_walk_roots`'s `Tolerate` policy) naming the bay and how to clean it up,
    /// (FORK-47, DESIGN.html §3.1.1) one line per quarantined or unenumerable pack index this run
    /// found — emitted unconditionally, whether or not this run's own taint touches it (see
    /// [`run`]'s own doc comment) — and (F6, PR #120 round 2) one line per trust-pin root this run
    /// confirmed is genuinely never held locally (see [`never_held_pin_note`]).
    pub notes: Vec<String>,
    /// How this run's pack-index rebuild ([`pack_utils::rebuild_pack_indexes`]) went.
    pub index_rebuild: IndexRebuildRun,
}

/// How a heal run's pack-index rebuild went. Objects only a missing or damaged index reaches read
/// as lost until a rebuild runs, so a heal that ends on lost objects says which way out applies.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum IndexRebuildRun {
    /// It ran, or had nothing to do.
    #[default]
    Ran,
    /// It had work to do, but another process held the object-store lock: a heal after that
    /// process finishes may recover what this one could not read.
    Busy,
    /// It could not run, for this reason (the pack folder could not be listed, or the object-store
    /// lock file could not be opened or locked). No wait mends it: the failure is fixed first.
    Failed(String),
}

/// Why [`run`] left the taint standing, or could not run.
#[derive(Debug)]
pub struct RunRefused {
    pub error: CoreError,
    /// The wire name of every pallet ref whose head this run's walk could not read, when that left
    /// the taint standing: a torn taint's rescan refused because the walk was incomplete, or an
    /// object was kept because the walk could not prove nothing references it. Empty for every
    /// other refusal. While one of these refs stays unread, no run's walk is complete. The list
    /// is not filtered against the refs a torn or unread taint holds ([`crate::util::ref_heal::TaintHold`]).
    pub kept_by_unread_refs: Vec<String>,
    /// The notes the run gathered, when it refused at or after rewriting the taint to its
    /// remainder (the rewrite failing included, since it can fail after removing records): the
    /// records they speak of may be gone from the taint, so no later run says them. An ordinary
    /// run's are the notes [`HealOutcome::notes`] would hold, pack warnings aside (those go in the
    /// refusal's message); a torn rescan's are its walk's notes, without the summary a clearing
    /// rescan gives. Empty for a refusal before the rewrite.
    pub notes: Vec<String>,
}

impl From<CoreError> for Box<RunRefused> {
    fn from(error: CoreError) -> Box<RunRefused> {
        Box::new(RunRefused { error, kept_by_unread_refs: Vec::new(), notes: Vec::new() })
    }
}

impl From<Box<RunRefused>> for CoreError {
    fn from(refused: Box<RunRefused>) -> CoreError {
        refused.error
    }
}

impl std::fmt::Display for RunRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl HealOutcome {
    fn nothing() -> HealOutcome {
        HealOutcome {
            was_tainted: false,
            restaged: Vec::new(),
            resolved: Vec::new(),
            notes: Vec::new(),
            index_rebuild: IndexRebuildRun::Ran,
        }
    }
}

/// Run the recovery verb once: read the standing taint (if any), attempt the same restage entry-
/// heal runs, and — for whatever it could not resolve — run the deeper, closure-walk-backed
/// analysis this module exists for. See the module doc comment for the full per-verdict behavior.
///
/// `progress`, when given, is called with per-phase/per-count human-readable status lines during
/// a §8.3 torn rescan (the one path here slow enough to need them — see [`rescan_torn_taint`]).
/// This crate never prints (`forklift-core`'s own architecture rule, DESIGN.html §3.4): the
/// caller (the `forklift` CLI head) supplies a closure that renders through its own `human!`
/// macro, which is itself silent under `--json`. `None` is a legitimate, silent caller (every
/// existing test, and any future caller that does not want status chatter).
///
/// **Pack health surfacing (FORK-47, DESIGN.html §3.1.1) is unconditional — success or refusal
/// alike.** Before anything else, this reads an uncached snapshot of the pack registry's
/// quarantined/unenumerable indexes ([`pack_utils::pack_health_snapshot`]) and turns it into
/// warning lines ([`pack_health_warning_lines`]) — computed exactly once per call, then folded
/// into whatever this run produces, via [`with_pack_warnings`] (the one place, wrapping
/// [`run_pass`] rather than threaded through every refusal constructor below it — see that
/// function's own doc comment). It does not matter whether anything is tainted this run, which
/// candidates (if any) get walked, or whether any of them happens to name a hash the broken index
/// also names: an operator with a quarantined or unenumerable pack index is told about it on
/// every `forklift heal` run — including one that refuses on an unrelated dangling reference,
/// which is exactly the degraded-warehouse case where that information matters most and a
/// taint-only refusal would otherwise never mention it at all.
///
/// # Returns
/// * `Ok(HealOutcome)` - Nothing was tainted, or the taint is now **fully** cleared (every
///   recorded path reached restaged, or vanished-and-unreferenced/a resolved
///   shard note). The in-memory gate is cleared too.
/// * `Err(RunRefused)` - The run's refusal, with the refs whose unread head left the taint
///   standing ([`RunRefused::kept_by_unread_refs`]). A
///   [`RefusalCode::DurabilityTaint`] refusal for a reference still dangling
///   after the walk rewrites the taint to record exactly the unresolved
///   remainder (never the original full set, never nothing) and leaves the gate
///   standing; a torn record the rescan could not finish is left as it was.
pub async fn run(progress: Option<&dyn Fn(&str)>) -> Result<HealOutcome, Box<RunRefused>> {
    let root = forklift_root();

    // Computed once, here, ahead of everything else — see this function's own doc comment. An
    // advisory step must degrade, never block, the recovery verb it decorates (code review
    // finding 3): a transient failure reading the pack folder (e.g. a `read_dir` error that is
    // not simply "no packs yet" — see `load_packs_from_disk`) must not refuse the whole heal run
    // before it has even looked at the taint. Falls back to a single honest line instead, exactly
    // the same "could not be checked this run" spirit `resolve_the_rest`'s own per-candidate
    // sibling-independence already applies (PR #74) — an unknown is reported, never silently
    // dropped, but never lets one advisory read block the recovery this function exists to run.
    //
    // The index rebuild goes first, so the snapshot and the passes after it see what it rebuilt.
    let mut pack_warnings = Vec::new();
    // A rebuild that failed is not one that ran: objects only its indexes reach would read as
    // lost for good, and the way out is the failure fixed, not a backup and not a bare re-run.
    let (rebuild, rebuild_run) = match pack_utils::rebuild_pack_indexes() {
        Ok(rebuild) if rebuild.skipped.is_some() => (rebuild, IndexRebuildRun::Busy),
        Ok(rebuild) => (rebuild, IndexRebuildRun::Ran),
        Err(e) => {
            pack_warnings.push(format!("pack indexes could not be rebuilt this run: {}", e));
            (pack_utils::IndexRebuild::default(), IndexRebuildRun::Failed(e))
        }
    };
    pack_warnings.extend(index_rebuild_lines(&rebuild));
    match pack_health_warning_lines(&rebuild, &rebuild_run) {
        Ok(lines) => pack_warnings.extend(lines),
        Err(e) => {
            pack_warnings.push(format!("pack health could not be determined this run: {}", e))
        }
    }

    match run_pass(&root, progress).await {
        Ok(mut outcome) => {
            outcome.notes.extend(pack_warnings);
            outcome.index_rebuild = rebuild_run;
            Ok(outcome)
        }
        Err(refused) => {
            let refused = *refused;
            Err(Box::new(RunRefused {
                error: with_pack_warnings(refused.error, &pack_warnings),
                ..refused
            }))
        }
    }
}

/// The taint pass itself, unaware of pack-health warnings entirely — [`run`] is the sole caller
/// and folds them into whatever this returns, `Ok` or `Err` alike, in one place. Split out purely
/// so that fold-in wraps every return path (including every `?` inside this function and its
/// callees) uniformly, without threading an extra parameter through `resolve_the_rest`,
/// `rescan_torn_taint`, and every refusal constructor they call — a change to this function's own
/// control flow can never accidentally create a return path pack-health warnings fail to reach.
async fn run_pass(
    root: &Path,
    progress: Option<&dyn Fn(&str)>,
) -> Result<HealOutcome, Box<RunRefused>> {
    let state = taint_utils::read_taints(root).map_err(|e| read_failure_refusal(root, &e))?;

    // §8.3 (I5): a torn taint's own recorded set is an untrusted lower bound, so it is never
    // driven through the ordinary restage pass below — the directory-driven rescan derives the
    // store's part of the remainder from scratch, and keeps only the recorded paths its walks do
    // not cover. Entry-heal's own torn refusal (`heal_utils::heal_if_tainted`) is completely
    // unaffected by this — it still refuses torn immediately, lock-free; only this locked verb
    // rescans.
    if state.torn {
        return rescan_torn_taint(root, &state.recorded, &state.files, progress);
    }
    if state.recorded.is_empty() {
        // Companion fix (DESIGN.html §3.1.1): "nothing recorded" says nothing about the gate — a
        // durable write that failed *after* `record_taint`'s own `set_gate` succeeded can leave
        // the gate standing over an empty directory. Route through the same gate-owning primitive
        // rather than returning directly, so that stray gate is reconciled against disk (cleared,
        // since nothing is actually standing) instead of persisting for the rest of this process's
        // life. Empty remainder, empty snapshot: there is no file-level work to do here, only the
        // gate sync.
        taint_utils::resolve_taints(root, &BTreeSet::new(), &[])
            .map_err(|e| sync_failure_refusal(root, &e))?;
        return Ok(HealOutcome::nothing());
    }

    let attempt = heal_utils::attempt_restage_all(root, &state.recorded);

    if attempt.all_clean() {
        heal_utils::finish_clean_heal(root, &attempt.restaged, &state.files)
            .map_err(|e| sync_failure_refusal(root, &e))?;
        return Ok(HealOutcome {
            was_tainted: true,
            restaged: display_paths(attempt.restaged.iter()),
            // I4: a pack-recovered path was never rewritten — it belongs in `resolved`, exactly
            // like a vanished-and-unreferenced hash, not in `restaged`.
            resolved: display_paths(attempt.recovered_packed.iter()),
            notes: Vec::new(),
            index_rebuild: IndexRebuildRun::Ran,
        });
    }

    // Lock in whatever DID restage cleanly this attempt, independent of how the rest resolves —
    // a successfully-restaged path's durability must never wait on the deeper analysis below.
    if !attempt.restaged.is_empty() {
        let parents: BTreeSet<PathBuf> = attempt
            .restaged
            .iter()
            .filter_map(|relative| root.join(relative).parent().map(Path::to_path_buf))
            .collect();
        heal_utils::sync_restaged_parents(&parents).map_err(|e| sync_failure_refusal(root, &e))?;
    }

    resolve_the_rest(root, &state.recorded, &attempt, &state.files).await
}

/// The lines saying what [`pack_utils::rebuild_pack_indexes`] did: each index rebuilt, each of
/// those whose folder could not be synced after it, with the sync's error, and why the rebuild did
/// not run. A data file it could not rebuild is named by [`pack_health_warning_lines`], beside the
/// problem that made it a candidate.
fn index_rebuild_lines(rebuild: &pack_utils::IndexRebuild) -> Vec<String> {
    let mut lines: Vec<String> = rebuild.rebuilt.iter().map(|(index_path, set_aside)| match set_aside {
        Some(old) => format!(
            "pack index \"{}\" was rebuilt from its data file; the index it replaced was kept as \"{}\"",
            index_path.to_string_lossy(), old.to_string_lossy()
        ),
        None => format!("pack index \"{}\" was rebuilt from its data file", index_path.to_string_lossy()),
    }).collect();
    lines.extend(rebuild.unsynced.iter().map(|(index_path, error)| {
        format!(
            "pack index \"{}\" is in place, but its folder could not be synced after it: {}{}",
            index_path.to_string_lossy(),
            error,
            // Past tense: the taint pass after the rebuild may already have settled it.
            if file_utils::is_taint_unrecorded(error) {
                ""
            } else {
                "; a durability taint recorded it"
            }
        )
    }));
    if let Some(reason) = &rebuild.skipped {
        lines.push(format!(
            "pack indexes were not rebuilt this run because the object store is busy ({}); \
            re-run \"forklift heal\" once the other process finishes",
            reason.trim_end_matches('.')
        ));
    }
    lines
}

/// Load an uncached snapshot of the pack folder's problem indexes
/// ([`pack_utils::pack_health_snapshot`]) and render it into the warning lines [`run`] folds into
/// every outgoing result, after this run's index rebuild. Wording mirrors `quarantine_reason`'s own
/// for the quarantined case (names the index and its data-load error); each other case is worded as
/// its own remedy: a damaged pack still serves its sound parts, a foreign-version index means
/// re-creating the warehouse (moving it aside would hide its objects), and an unparseable index or
/// a data file without one says why the rebuild could not recover it.
fn pack_health_warning_lines(
    rebuild: &pack_utils::IndexRebuild,
    run: &IndexRebuildRun,
) -> Result<Vec<String>, String> {
    let snapshot = pack_utils::pack_health_snapshot()?;
    let mut lines = Vec::with_capacity(
        snapshot.quarantined.len()
            + snapshot.unenumerable.len()
            + snapshot.damaged.len()
            + snapshot.foreign.len()
            + snapshot.orphans.len(),
    );
    // Why the rebuild left the pack whose data file is `data_path`, worded to follow a semicolon.
    let not_rebuilt = |data_path: &Path| -> String {
        if let Some((_, reason)) = rebuild.failed.iter().find(|(failed, _)| failed == data_path) {
            return format!("it could not be rebuilt from its data file: {}", reason);
        }
        match run {
            IndexRebuildRun::Busy =>
                return "it was not rebuilt from its data file this run because the object store is busy".to_string(),
            IndexRebuildRun::Failed(_) =>
                return "it was not rebuilt from its data file this run because the rebuild could not run".to_string(),
            IndexRebuildRun::Ran => {}
        }
        match data_path.is_file() {
            true => "it could not be rebuilt from its data file".to_string(),
            false => "it has no data file to rebuild it from".to_string(),
        }
    };
    let data_of =
        |index_path: &Path| index_path.with_extension(pack_utils::FILE_EXTENSION_PACK_DATA);

    for (index_path, error) in &snapshot.quarantined {
        lines.push(format!(
            "pack index \"{}\" could not be loaded ({}); the objects it names are quarantined — \
            \"forklift heal\" can refetch any of them still under a durability taint from a \
            configured remote, and such ones will be reported dangling if they are still referenced \
            and none is configured; for the rest, restore the pack's data file or clone afresh",
            index_path.to_string_lossy(), error
        ));
    }
    for (index_path, error) in &snapshot.damaged {
        lines.push(format!(
            "pack index \"{}\" is damaged ({}); {}; its sound parts are still read, but an object in a \
            damaged part reads as unverifiable; once no durability taint is standing, \
            \"forklift store compact --all\" salvages what the pack's data file still holds and removes \
            the pack when every live object it may hold reads from another copy; if it keeps the \
            pack, or refuses because the pack could not be completely salvaged, the objects it \
            reports cannot be recovered from this store",
            index_path.to_string_lossy(), error, not_rebuilt(&data_of(index_path))
        ));
    }
    for (index_path, error) in &snapshot.foreign {
        lines.push(format!(
            "pack index \"{}\" was written with another pack format ({}); every read it might answer \
            fails until the warehouse is re-created with this build — do not move it aside, which \
            would make its objects read as missing",
            index_path.to_string_lossy(), error
        ));
    }
    for (index_path, error) in &snapshot.unenumerable {
        lines.push(format!(
            "pack index \"{}\" could not be parsed ({}); {}; objects it may have named cannot be \
            distinguished from vanished ones",
            index_path.to_string_lossy(),
            error,
            not_rebuilt(&data_of(index_path))
        ));
    }
    for data_path in &snapshot.orphans {
        lines.push(format!(
            "pack data file \"{}\" has no index, so no read reaches the objects it holds; {}",
            data_path.to_string_lossy(),
            not_rebuilt(data_path)
                .replacen("it could not be rebuilt", "an index could not be rebuilt", 1)
                .replacen("it was not rebuilt", "an index was not rebuilt", 1)
        ));
    }

    Ok(lines)
}

/// Fold [`pack_health_warning_lines`] into an outgoing refusal, in a section that names itself
/// clearly enough it is not mistaken for the refusal's own cause. An index can be part of the
/// cause (a dangling hash it names, or a node the walk could not descend, FORK-217), and then the
/// refusal itself names it, so the heading disclaims only what the refusal does not name. A no-op when there is
/// nothing to add (the overwhelmingly common case: a healthy pack registry) or the error carries
/// no structured place to put it (`CoreError::Other`, never produced by this module's own refusal
/// constructors). Reuses [`CoreError::refusal`] to re-sanitize the assembled message rather than
/// hand-rolling that guarantee a second time — idempotent on the already-clean parts.
///
/// The warnings go in `message`, not `next_step`: they describe the store, and `next_step` is the
/// refusal's own recovery, which a head prints under its label and a `--json` consumer follows.
fn with_pack_warnings(error: CoreError, pack_warnings: &[String]) -> CoreError {
    if pack_warnings.is_empty() {
        return error;
    }

    match error {
        CoreError::Refusal { code, message, next_step, details } => {
            let block = pack_warnings.iter().map(String::as_str).collect::<Vec<_>>().join(" ");

            CoreError::Refusal {
                code,
                message: crate::error::sanitize(&format!(
                    "{} Pack index problems in this store (clear each as its line says): {}",
                    message, block
                )),
                next_step,
                details,
            }
        }
        other => other,
    }
}

/// The deeper analysis: classify every path [`heal_utils::attempt_restage_all`] could not
/// restage, run the closure walk over whatever turned out to be genuinely missing, and rewrite
/// the taint to record exactly what remains dangling. Split out of [`run`] only for readability —
/// still called exactly once per invocation.
///
/// `taint_files` is [`run`]'s own `state.files` — the snapshot [`taint_utils::read_taints`]
/// returned before this whole analysis (including the closure walk, which can run for minutes)
/// began. It is threaded straight through to [`taint_utils::resolve_taints`] so the eventual
/// rewrite deletes exactly the files that predate this call, never whatever the taint directory
/// holds by the time the walk finally finishes — see that function's doc comment.
async fn resolve_the_rest(
    root: &Path,
    recorded: &BTreeSet<PathBuf>,
    attempt: &heal_utils::RestageAttempt,
    taint_files: &[PathBuf],
) -> Result<HealOutcome, Box<RunRefused>> {
    let mut remainder: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dangling_lines: Vec<String> = Vec::new();
    // A dangling record's own way out, once per distinct step in the order first met, and how many
    // dangling records those ways out cover (see `dangling_refusal`).
    let mut ways_out: Vec<String> = Vec::new();
    let mut covered: usize = 0;

    // §3.2 D4: a corrupt-present recorded path is force-fetch-eligible when a remote is
    // configured — computed up front (cheap, local, no network) since the hash-mismatch
    // classification below needs it. This is never what decides whether the object's bytes are
    // touched (nothing here deletes anything — see the module doc comment); it only decides
    // whether a corrupt candidate is worth handing to `attempt_heal_driven_refetch` at all versus
    // going straight to the remainder with the plain "no remote" wording. A remote that is
    // configured but unreachable still takes this branch — the dedicated fetch below simply fails
    // and the recheck (also below) finds the bytes exactly as they were.
    let remote = remote_utils::RemoteClient::for_warehouse();
    let remote_configured = remote.is_ok();

    for (relative, error) in &attempt.unreadable {
        remainder.insert(relative.clone());
        dangling_lines.push(format!("unreadable: \"{}\" ({})", relative.to_string_lossy(), error));
    }

    // D4: force-fetch bridge. `corrupt_candidates` collects exactly the entries this run will
    // attempt to recover via the dedicated corrupt-candidate fetch
    // (`remote_utils::fetch_corrupt_replacements`, see the module doc comment); anything not in
    // it (no remote configured, or a hash-mismatch path whose declared shape is not a loose
    // object's — not reached, since `restage_object` reports `HashMismatch` only for a path
    // `loose_object_hash` reads a hash from) commits straight to the remainder below. Nothing
    // here deletes the corrupt dentry: it stays exactly as it is until (and unless) a verified
    // good copy is ready to supersede it in one atomic rename.
    let mut corrupt_candidates: BTreeMap<String, PathBuf> = BTreeMap::new();
    for relative in &attempt.hash_mismatch {
        match (remote_configured, heal_utils::loose_object_hash(relative)) {
            (true, Some(hash)) => {
                corrupt_candidates.insert(hash, relative.clone());
            }
            _ => {
                remainder.insert(relative.clone());
                dangling_lines.push(format!(
                    "corrupt (content does not match its own hash): \"{}\"",
                    relative.to_string_lossy()
                ));
            }
        }
    }

    for (relative, error) in &attempt.restage_failed {
        remainder.insert(relative.clone());
        dangling_lines.push(format!(
            "could not be restaged: \"{}\" ({})",
            relative.to_string_lossy(),
            error
        ));
    }

    let mut shard_vanished: Vec<PathBuf> = Vec::new();
    let mut loose_candidates: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut pack_stems: BTreeSet<PathBuf> = BTreeSet::new();
    let mut refs_resolved: Vec<String> = Vec::new();
    let mut vanished_notes: Vec<String> = Vec::new();

    for relative in &attempt.vanished {
        match classify_vanished(relative) {
            VanishedClass::Loose(hash) => {
                loose_candidates.insert(hash, relative.clone());
            }
            // A removed ref, or a removed user ref's copy: the absence is the visible state, so it
            // is made durable, never undone.
            VanishedClass::Ref => match sync_nearest_ancestor(root, relative) {
                Ok(()) => refs_resolved.push(relative.to_string_lossy().into_owned()),
                Err(error) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a removed pallet ref or ref copy whose removal could not be made durable: \"{}\" ({})",
                        relative.to_string_lossy(), error
                    ));
                }
            },
            // A copy is a second record of its ref's head. Beside a ref that is a file holding a
            // head, the meta pass after the recovery reaches the copy on every run, as on a
            // warehouse with no taint: it sets the copy to the ref's bytes, or says why not. So the
            // record is resolved there, its absence made durable. Whether the store gives that head
            // is the mend's question, asked once this recovery has restaged what it can. Beside no
            // ref at all, the pair settles as it does for a lost ref beside no copy
            // (`meta_lost_pair`), with the same note, given once. Beside any other ref, the record
            // stays: nothing else would say the copy is lost.
            VanishedClass::MetaCopy(name) => {
                let reference = format!("{}/{}", pallet_utils::FOLDER_NAME_META_ROOT, name);
                let state = pallet_utils::read_file_state(&pallet_utils::get_pallet_ref_path(
                    pallet_utils::PalletNamespace::Meta,
                    name,
                ));
                let settled = match state {
                    Ok(pallet_utils::MetaCopyState::Absent) => lost_meta_pair(name)
                        .map(Some)
                        .map_err(|reason| format!("is lost too, {}", reason)),
                    state => match meta_partner_lacks_head(state) {
                        None => Ok(None),
                        Some(why) => Err(why),
                    },
                };
                match settled {
                    Ok(note) => match sync_nearest_ancestor(root, relative) {
                        Ok(()) => {
                            refs_resolved.push(relative.to_string_lossy().into_owned());
                            if let Some(note) = note {
                                if !vanished_notes.contains(&note) {
                                    vanished_notes.push(note);
                                }
                            }
                        }
                        Err(error) => {
                            remainder.insert(relative.clone());
                            dangling_lines.push(format!(
                                "a lost meta pallet ref copy whose loss could not be made durable: \"{}\" ({})",
                                relative.to_string_lossy(), error
                            ));
                        }
                    },
                    Err(why) => {
                        remainder.insert(relative.clone());
                        dangling_lines.push(format!(
                            "a lost meta pallet ref copy whose ref (\"{}\") {}: \"{}\"",
                            reference,
                            why,
                            relative.to_string_lossy()
                        ));
                    }
                }
            }
            // The meta pass before the recovery rebuilds a lost ref from a copy holding a head
            // where it can; one it leaves (a ref lost beside such a copy) reads as lost, on every
            // run, as on a warehouse with no taint: every read of it refuses it as damaged, and
            // the meta pass after the recovery rebuilds it from the copy, or says why not. So the
            // record is resolved here, its absence made durable. Beside no copy at all, each meta
            // pallet settles as `meta_lost_pair` says: most resolve with a note saying how the
            // pallet now reads, and nothing here says why the two are gone. Beside a copy that
            // stands and holds no head, the record stays.
            VanishedClass::MetaRef(name) => {
                let copy = format!("{}/{}", pallet_utils::FOLDER_NAME_META_COPY_ROOT, name);
                let settled =
                    match pallet_utils::read_file_state(&pallet_utils::get_meta_copy_path(name)) {
                        Ok(pallet_utils::MetaCopyState::Absent) => lost_meta_pair(name)
                            .map(Some)
                            .map_err(|reason| format!("is lost too, {}", reason)),
                        state => match meta_partner_lacks_head(state) {
                            None => Ok(None),
                            Some(why) => Err(why),
                        },
                    };
                match settled {
                    Err(why) => {
                        remainder.insert(relative.clone());
                        dangling_lines.push(format!(
                            "a lost meta pallet ref whose copy (\"{}\") {}: \"{}\"",
                            copy,
                            why,
                            relative.to_string_lossy()
                        ));
                    }
                    Ok(note) => match sync_nearest_ancestor(root, relative) {
                        Ok(()) => {
                            refs_resolved.push(relative.to_string_lossy().into_owned());
                            if let Some(note) = note {
                                if !vanished_notes.contains(&note) {
                                    vanished_notes.push(note);
                                }
                            }
                        }
                        Err(error) => {
                            remainder.insert(relative.clone());
                            dangling_lines.push(format!(
                                "a lost meta pallet ref whose loss could not be made durable: \"{}\" ({})",
                                relative.to_string_lossy(), error
                            ));
                        }
                    },
                }
            }
            // The removal that was keeping a ref's bytes in it stopped before it removed the ref.
            // While that ref stands, it holds the bytes, so the absence is the visible state and
            // is made durable, as a removed ref's is. Beside no standing ref, the record stays:
            // the bytes may be in neither file. A ref behind a link is read by no reader, so the
            // bytes are not shown to be in a ref either: the record stays, and the refusal carries
            // that link's own way out.
            VanishedClass::Keepsake => match keepsake_ref_standing(relative) {
                Ok(KeepsakeRef::BehindLink { pallet, link }) => {
                    let link = std::path::absolute(&link).unwrap_or(link);
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost keepsake of pallet \"{}\"'s ref, which lies behind a link at \"{}\", a folder \
                        on the way to it: \"{}\"",
                        pallet, link.to_string_lossy(), relative.to_string_lossy()
                    ));
                    let way_out = format!(
                        "For the link at \"{}\": {}",
                        link.to_string_lossy(),
                        pallet_utils::link_step(&link, "run \"forklift heal\" again")
                    );
                    if !ways_out.contains(&way_out) {
                        ways_out.push(way_out);
                    }
                    covered += 1;
                }
                Ok(KeepsakeRef::Stands(pallet)) => match sync_nearest_ancestor(root, relative) {
                    Ok(()) => {
                        refs_resolved.push(relative.to_string_lossy().into_owned());
                        vanished_notes.push(format!(
                            "the keepsake \"{}\" of pallet \"{}\"'s ref is gone; the removal that was \
                            keeping the ref's bytes in it stopped before it removed the ref, which still stands",
                            relative.to_string_lossy(), pallet
                        ));
                    }
                    Err(error) => {
                        remainder.insert(relative.clone());
                        dangling_lines.push(format!(
                            "a lost keepsake of pallet \"{}\"'s ref whose loss could not be made durable: \"{}\" ({})",
                            pallet, relative.to_string_lossy(), error
                        ));
                    }
                },
                Ok(KeepsakeRef::NoRef) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost keepsake of a pallet's ref, beside no ref file of a pallet whose slot it is: \"{}\"",
                        relative.to_string_lossy()
                    ));
                }
                Err(error) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost keepsake of a pallet's ref, whose ref cannot be read: \"{}\" ({})",
                        relative.to_string_lossy(),
                        error
                    ));
                }
            },
            // A gone marker reads as recording no unfinished load, here as with no taint (see
            // `VanishedClass::LoadMarker`), so its absence is made durable and the record resolved.
            VanishedClass::LoadMarker => match sync_nearest_ancestor(root, relative) {
                Ok(()) => {
                    refs_resolved.push(relative.to_string_lossy().into_owned());
                    vanished_notes.push(format!(
                        "the incomplete-load marker \"{}\" is gone; it reads as recording no unfinished \
                        load, as it would with no taint; if a load failed before this heal, run it again",
                        relative.to_string_lossy()
                    ));
                }
                Err(error) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost incomplete-load marker whose loss could not be made durable: \"{}\" ({})",
                        relative.to_string_lossy(), error
                    ));
                }
            },
            // A lost position or scope is refused by its readers, taint or none (see
            // `VanishedClass::Position` and `VanishedClass::Scope`), and a lost copy costs nothing
            // a reader relies on: each absence is made durable and the record resolved, with a note
            // naming the ways out, which nothing else will say once it is.
            VanishedClass::Position
            | VanishedClass::PositionCopy
            | VanishedClass::Scope
            | VanishedClass::ScopeCopy => {
                let lost = LostCheckoutRecord::of(relative);
                match sync_nearest_ancestor(root, relative) {
                    Ok(()) => {
                        refs_resolved.push(relative.to_string_lossy().into_owned());
                        vanished_notes.push(lost_checkout_record_note(&lost));
                    }
                    Err(error) => {
                        remainder.insert(relative.clone());
                        dangling_lines.push(format!(
                            "a lost checkout {} or copy whose loss could not be made durable: \"{}\" ({})",
                            lost.record.name(), relative.to_string_lossy(), error
                        ));
                    }
                }
            }
            // A lost consolidation record reads as its readers read it with no taint (see
            // `VanishedClass::MergeRecord`), and a lost copy costs nothing a reader relies on: each
            // absence is made durable and the record resolved, with a note saying what it read.
            VanishedClass::MergeRecord | VanishedClass::MergeRecordCopy => {
                let lost = LostMergeRecord::of(relative);
                match sync_nearest_ancestor(root, relative) {
                    Ok(()) => {
                        refs_resolved.push(relative.to_string_lossy().into_owned());
                        vanished_notes.push(lost_merge_record_note(&lost));
                    }
                    Err(error) => {
                        remainder.insert(relative.clone());
                        dangling_lines.push(format!(
                            "a lost {} or copy whose loss could not be made durable: \"{}\" ({})",
                            lost.record.what(),
                            relative.to_string_lossy(),
                            error
                        ));
                    }
                }
            }
            // A gone journal reads as an empty one, here as with no taint (see
            // `VanishedClass::Journal`), so its absence is made durable and the record resolved.
            VanishedClass::Journal => match sync_nearest_ancestor(root, relative) {
                Ok(()) => {
                    refs_resolved.push(relative.to_string_lossy().into_owned());
                    vanished_notes.push(format!(
                        "the undo journal \"{}\" is gone; it reads as an empty journal, as it would with \
                        no taint: undo finds nothing to undo there, and it keeps no deleted pallet's head",
                        relative.to_string_lossy()
                    ));
                }
                Err(error) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost undo journal whose loss could not be made durable: \"{}\" ({})",
                        relative.to_string_lossy(),
                        error
                    ));
                }
            },
            // A gone bay path record reads as a bay that records no directory, here as with no
            // taint (see `VanishedClass::BayPath`), so its absence is made durable and the record
            // resolved, with a note naming the way out where the bay is still listed.
            VanishedClass::BayPath(name) => match sync_nearest_ancestor(root, relative) {
                Ok(()) => {
                    refs_resolved.push(relative.to_string_lossy().replace('\\', "/"));
                    vanished_notes.push(lost_bay_path_note(&name, relative));
                }
                Err(error) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost bay path record whose loss could not be made durable: \"{}\" ({})",
                        relative.to_string_lossy().replace('\\', "/"),
                        error
                    ));
                }
            },
            // A gone fetch scope reads as its readers read it with no taint (see
            // `VanishedClass::FetchScope`), so its absence is made durable and the record resolved,
            // with a note saying what the warehouse's mode makes of it.
            VanishedClass::FetchScope => match sync_nearest_ancestor(root, relative) {
                Ok(()) => {
                    refs_resolved.push(relative.to_string_lossy().replace('\\', "/"));
                    vanished_notes.push(lost_fetch_scope_note(relative));
                }
                Err(error) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost fetch scope whose loss could not be made durable: \"{}\" ({})",
                        relative.to_string_lossy().replace('\\', "/"),
                        error
                    ));
                }
            },
            // A gone fetch ledger reads as an empty one, as it does with no taint (see
            // `VanishedClass::FetchLedger`), so its absence is made durable and the record
            // resolved, with a note saying what the warehouse's mode makes of it.
            VanishedClass::FetchLedger => match sync_nearest_ancestor(root, relative) {
                Ok(()) => {
                    refs_resolved.push(relative.to_string_lossy().replace('\\', "/"));
                    vanished_notes.push(lost_fetch_ledger_note(relative));
                }
                Err(error) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost fetch ledger whose loss could not be made durable: \"{}\" ({})",
                        relative.to_string_lossy().replace('\\', "/"),
                        error
                    ));
                }
            },
            // A gone mirror roots record reads as an empty one, as it does with no taint (see
            // `VanishedClass::MirrorRoots`), so its absence is made durable and the record
            // resolved, with a note saying what the absence gives up.
            VanishedClass::MirrorRoots => match sync_nearest_ancestor(root, relative) {
                Ok(()) => {
                    refs_resolved.push(relative.to_string_lossy().replace('\\', "/"));
                    vanished_notes.push(lost_mirror_roots_note(relative));
                }
                Err(error) => {
                    remainder.insert(relative.clone());
                    dangling_lines.push(format!(
                        "a lost mirror roots record whose loss could not be made durable: \"{}\" ({})",
                        relative.to_string_lossy().replace('\\', "/"), error
                    ));
                }
            },
            VanishedClass::Shard => shard_vanished.push(relative.clone()),
            VanishedClass::PackData(stem) | VanishedClass::PackIndex(stem) => {
                pack_stems.insert(stem);
            }
            // A signature is never an object reference, so losing one can only lose that
            // signature: resolved with a note naming the loss, never left to gate the store.
            VanishedClass::SignatureTable => {
                refs_resolved.push(relative.to_string_lossy().into_owned());
                vanished_notes.push(format!(
                    "the signature table \"{}\" is gone; any signature it held that no other table \
                    or signature file holds is lost locally, and those parcels read as unsigned until \
                    the warehouse is cloned again",
                    relative.to_string_lossy()
                ));
            }
            VanishedClass::Signature(hash) => {
                refs_resolved.push(relative.to_string_lossy().into_owned());
                if !matches!(sign_utils::load_raw_parcel_signature(&hash), Ok(Some(_))) {
                    vanished_notes.push(format!(
                        "the signature file \"{}\" is gone, and no signature table holds parcel {}'s \
                        signature; it is lost locally, and the parcel reads as unsigned until the \
                        warehouse is cloned again",
                        relative.to_string_lossy(), hash
                    ));
                }
            }
            VanishedClass::Undisposed(description) => {
                remainder.insert(relative.clone());
                dangling_lines.push(format!(
                    "\"{}\" ({}) is gone, and heal has no recovery for it",
                    relative.to_string_lossy(),
                    description
                ));
            }
            VanishedClass::Unrecognized => {
                remainder.insert(relative.clone());
                dangling_lines.push(format!(
                    "of a shape the recovery walk does not recognize and cannot auto-classify: \"{}\"",
                    relative.to_string_lossy()
                ));
            }
        }
    }

    // Resolve every vanished pack's stem: enumerate its surviving index, or escalate.
    let mut pack_candidates: BTreeMap<String, PathBuf> = BTreeMap::new();
    for stem in &pack_stems {
        let index_relative = stem.with_extension(pack_utils::FILE_EXTENSION_PACK_INDEX);
        let data_relative = stem.with_extension(pack_utils::FILE_EXTENSION_PACK_DATA);
        let index_absolute = root.join(&index_relative);

        let enumerated = if index_absolute.exists() {
            pack_utils::hashes_in_index_file(&index_absolute).ok()
        } else {
            None
        };

        match enumerated {
            Some(hashes) => {
                for hash in hashes {
                    pack_candidates.entry(hash).or_insert_with(|| data_relative.clone());
                }
            }
            None => {
                remainder.insert(data_relative.clone());
                if recorded.contains(&index_relative) {
                    remainder.insert(index_relative.clone());
                }
                dangling_lines.push(format!(
                    "pack \"{}\" is non-enumerable (its index is missing or unreadable), so its \
                    contents cannot be walked and it cannot be auto-healed",
                    data_relative.to_string_lossy()
                ));
            }
        }
    }

    // §3.2: heal drives the fetch itself, inside this locked verb, reusing `lower`'s own fetch
    // machinery — the wedge fix (see the module doc comment). Runs once, ahead of the raw-
    // presence filter below, so a hash recovered this way is indistinguishable from one that was
    // merely present elsewhere all along — one classification pass, not two. `candidate_hashes`
    // names every ordinary vanished-and-possibly-referenced hash this run might still be able to
    // close — `attempt_heal_driven_refetch` needs the exact set for its targeted fetch (D1-gap
    // bridge, see its own doc comment). D4's corrupt candidates are named separately
    // (`corrupt_candidates`' own keys): they must never enter `candidate_hashes` and travel
    // `fetch_missing_objects` — see the module doc comment for why that path is the wrong one for
    // an object that is present but wrong.
    let candidate_hashes: Vec<String> =
        loose_candidates.keys().chain(pack_candidates.keys()).cloned().collect();
    let corrupt_hashes: Vec<String> = corrupt_candidates.keys().cloned().collect();

    let HealRefetch { consultation, corrupt_failures, withheld } = match remote {
        // No client, for one of three different reasons: a partial warehouse's remote that is
        // not its origin (reported as that refusal), genuinely nothing set, or
        // something set but unusable (a config read/parse error, or a URL `RemoteClient::new`
        // rejects). Telling the last two apart
        // (`remote_utils::is_configured`) matters here specifically: reporting the second as the
        // first steers a user with a real, merely broken remote toward the heavyweight remedies
        // (clone / reproduce / accept the loss) for an object that remote may still actually
        // have, once whatever is wrong with its config is fixed.
        Err(why) => HealRefetch {
            consultation: unconsulted(why),
            corrupt_failures: BTreeMap::new(),
            withheld: BTreeMap::new(),
        },
        // Nothing a fetch could help with this round (e.g. every remaining recorded path is
        // `unreadable`/`restage_failed`, never object-shaped) — skip the network entirely.
        Ok(_) if candidate_hashes.is_empty() && corrupt_hashes.is_empty() => HealRefetch {
            consultation: RemoteConsultation::ConsultedCleanly,
            corrupt_failures: BTreeMap::new(),
            withheld: BTreeMap::new(),
        },
        Ok(client) => attempt_heal_driven_refetch(client, &candidate_hashes, &corrupt_hashes).await,
    };

    // Classifying-read filter (DESIGN.html §3.1.1): a candidate present elsewhere (another pack,
    // or loose) was never actually lost — only what an ordinary read could not actually serve
    // needs the closure walk at all. This is also §3.2 D3's actual safety net: whether a hash just
    // got fetched, was already present, or the fetch attempt above errored/skipped it entirely,
    // this is the one check that decides "recovered" — never the fetch call's own `Ok`/`Err`. Built
    // on [`file_utils::read_object_classified`] — the same core the ordinary read path itself is
    // expressed through, rather than a bespoke presence check that could disagree with it — so a
    // hash only ever counts as recovered here when a subsequent ordinary read of it would actually
    // succeed.
    let mut truly_missing: BTreeSet<String> = BTreeSet::new();
    // Every `truly_missing` hash the classifying read found present-but-unreadable (rather than
    // genuinely absent), keyed by the exact reason a subsequent ordinary read of it would fail —
    // threaded into the dangling line below if the hash ends up in the remainder, so the refusal
    // never falls back to the generic "vanished" wording for a hash that is not actually vanished
    // at all, just unreadable where it sits.
    let mut unverifiable_reasons: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    // I4: a pack-recovered path was never rewritten and never entered `attempt.vanished` in the
    // first place (`restage_object` resolved it directly) — it belongs in `resolved` alongside
    // the vanished-and-unreferenced hashes this loop finds below, not in `remainder`.
    let mut resolved: Vec<String> = display_paths(attempt.recovered_packed.iter());
    resolved.append(&mut refs_resolved);

    for hash in loose_candidates.keys().chain(pack_candidates.keys()) {
        match file_utils::read_object_classified(hash) {
            Ok(file_utils::StoreReadOutcome::Verified(_)) => resolved.push(hash.clone()),
            Ok(file_utils::StoreReadOutcome::Absent) => {
                truly_missing.insert(hash.clone());
            }
            Ok(file_utils::StoreReadOutcome::Unverifiable(reason, _)) => {
                // Present, but an ordinary read of it would fail — never a false "recovered"
                // (never `resolved`), but also not distinguishable from a genuine vanish for the
                // closure walk's own "still referenced" question below, so it travels the same
                // `truly_missing` path — see this loop's own comment on why that is sound.
                truly_missing.insert(hash.clone());
                unverifiable_reasons.insert(hash.clone(), reason);
            }
            // A per-hash environment failure (a permissions error, a transient I/O error, or
            // anything else `read_object_classified` cannot classify as verified/absent/corrupt)
            // must not abort every OTHER candidate's check — the previous `raw_object_present`
            // presence check this content-recheck replaced almost never errored, so this is new
            // error surface: one unreadable candidate must not block recovery of every sibling in
            // this same run. Same sibling-independence principle `join_all_independent` established
            // on the fetch side (see that function's own doc comment). "Could not tell" must never
            // read as "recovered": this hash goes straight to the remainder — never `resolved`, and
            // never fed into the referenced/unreferenced closure walk below (its status genuinely
            // could not be determined this run, so neither branch of that walk is entitled to clear
            // it) — and the loop moves on to the next candidate instead of returning.
            Err(e) => {
                mark_still_dangling(
                    hash,
                    &loose_candidates,
                    &pack_candidates,
                    recorded,
                    &mut remainder,
                );
                dangling_lines.push(format!("could not be checked this run: \"{}\" ({})", hash, e));
            }
        }
    }

    let walk =
        closure_references_any(&truly_missing).map_err(|e| walk_failure_refusal(root, &e))?;
    let referenced = &walk.hashes;
    // A degraded source — a bay, or the office record backing the revoked-key distrust-boundary
    // pins (see `collect_walk_roots`'s own doc comment) — makes this walk's root set narrower
    // than the warehouse's real one, which makes its "not referenced" answer *less* trustworthy,
    // never more. A run in which any source was skipped this way must not let that narrowed
    // negative answer authorize dropping a taint entry — every hash below that this walk did not
    // positively find referenced still cannot be told apart from one whose only reference lived
    // in exactly the source that got skipped, so it stays in the remainder too, unproven rather
    // than resolved.
    // An unwalked node (FORK-217) narrows the walk the same way: whatever it references is
    // unknown, so a target the walk did not find may be referenced beneath it.
    let incomplete_reasons: Vec<String> =
        walk.degraded_sources.iter().chain(&walk.unwalked).cloned().collect();
    let roots_incomplete = !incomplete_reasons.is_empty();
    let mut kept_for_an_incomplete_walk = false;

    for hash in &truly_missing {
        if referenced.contains(hash) {
            mark_still_dangling(
                hash,
                &loose_candidates,
                &pack_candidates,
                recorded,
                &mut remainder,
            );
            dangling_lines.push(match unverifiable_reasons.get(hash) {
                // Present, but an ordinary read fails on it — quote the mechanical failure, never
                // the "vanished" wording (see the module doc comment's message-honesty rule).
                Some(reason) => format!(
                    "cannot be read back verified: \"{}\" ({}; {})",
                    hash,
                    reason,
                    remedy_for(&consultation, &withheld, hash)
                ),
                None => format!(
                    "vanished and still referenced: \"{}\" ({})",
                    hash,
                    remedy_for(&consultation, &withheld, hash)
                ),
            });
        } else if roots_incomplete {
            mark_still_dangling(
                hash,
                &loose_candidates,
                &pack_candidates,
                recorded,
                &mut remainder,
            );
            kept_for_an_incomplete_walk = true;
            dangling_lines.push(match unverifiable_reasons.get(hash) {
                Some(reason) => format!(
                    "cannot be read back verified, and this run could not confirm it is safe to \
                    drop: \"{}\" ({}; not every reference to it could be checked this run — see \
                    the note below for what could not be read and how to fix it, then re-run \
                    \"forklift heal\")",
                    hash, reason
                ),
                None => format!(
                    "vanished, and this run could not confirm it is safe to drop: \"{}\" (not \
                    every reference to it could be checked this run — see the note below for what \
                    could not be read and how to fix it, then re-run \"forklift heal\")",
                    hash
                ),
            });
        } else {
            resolved.push(hash.clone());
        }
    }

    // D4: re-verify each corrupt candidate by **content**, not presence — built directly on
    // [`file_utils::read_object_classified`], the same core the ordinary read path is expressed
    // through (DESIGN.html §3.1.1). The corrupt dentry is never deleted above, so unlike the
    // ordinary vanished set's classifying-read check, a bare "something is at this path" is not
    // evidence of anything here: on an unreachable or failed fetch, the original corrupt bytes are
    // still sitting exactly where they were, and a presence-only recheck would read them back as
    // "recovered" — a false clear that reports the object fixed while its corrupt bytes are
    // untouched, strictly worse than the honest refusal this recheck exists to give.
    // `read_object_classified` decides `Verified` only on an actual content-hash match (packed or
    // loose) — one predicate, not a second one that could disagree about the same file. Unlike the
    // ordinary vanished set, a corrupt candidate is never exonerated by "unreferenced" — this
    // mirrors the verb's existing corrupt-is-always-remainder-until-recovered rule; only a genuine
    // recovery (a good copy landed, `Verified`) clears it, regardless of what the closure walk
    // would say about reachability.
    for (hash, relative) in &corrupt_candidates {
        // `corrupt_failures` names, per hash, why *this run's own* dedicated refetch
        // (`remote_utils::fetch_corrupt_replacements`, threaded up through
        // `attempt_heal_driven_refetch`) did not land a copy for it — additive detail folded into
        // the dangling line below, never a substitute for `remedy_for`'s own
        // general guidance. Absent whenever pass 3 never ran for this hash, recovered it, or lost
        // its own attribution to a task panic (see `fetch_corrupt_replacements`'s own doc).
        let refetch_failure = corrupt_failures.get(hash);
        match file_utils::read_object_classified(hash) {
            Ok(file_utils::StoreReadOutcome::Verified(_)) => {
                resolved.push(relative.to_string_lossy().into_owned());
            }
            Ok(file_utils::StoreReadOutcome::Unverifiable(reason, _)) => {
                // Present, but an ordinary read fails on it — the mechanical failure, never the
                // fixed "corrupt (content does not match its own hash)" wording: that phrase is
                // reserved for a verdict actually downstream of a hash-compare on these bytes,
                // which a failed decompression or an unreconstructable delta chain never reached.
                remainder.insert(relative.clone());
                dangling_lines.push(match refetch_failure {
                    Some(fetch_error) => format!(
                        "cannot be read back verified: \"{}\" ({}; {}; the automatic refetch of \
                        this object failed: {})",
                        relative.to_string_lossy(),
                        reason,
                        remedy_for(&consultation, &withheld, hash),
                        fetch_error
                    ),
                    None => format!(
                        "cannot be read back verified: \"{}\" ({}; {})",
                        relative.to_string_lossy(),
                        reason,
                        remedy_for(&consultation, &withheld, hash)
                    ),
                });
            }
            Ok(file_utils::StoreReadOutcome::Absent) => {
                // No fetch landed a copy, and the corrupt dentry itself is now simply gone (a
                // concurrent `compact`/gc could have swept it) — honestly neither "still corrupt"
                // nor "recovered": nothing durable backs this hash at all right now.
                remainder.insert(relative.clone());
                dangling_lines.push(match refetch_failure {
                    Some(fetch_error) => format!(
                        "no longer present at its recorded address, and this run's refetch did not \
                        land a verified copy: \"{}\" ({}; the automatic refetch of this object \
                        failed: {})",
                        relative.to_string_lossy(),
                        remedy_for(&consultation, &withheld, hash),
                        fetch_error
                    ),
                    None => format!(
                        "no longer present at its recorded address, and this run's refetch did not \
                        land a verified copy: \"{}\" ({})",
                        relative.to_string_lossy(),
                        remedy_for(&consultation, &withheld, hash)
                    ),
                });
            }
            // Same abort-surface class as the truly-missing loop above (see its own comment): a
            // per-hash environment failure here must not cancel every OTHER corrupt candidate's
            // recheck. "Could not tell" must never read as "recovered" — this candidate goes
            // straight to the remainder (never `resolved`, and never treated as the distinct
            // "corrupt (content does not match its own hash)"/"cannot be read back verified"
            // verdicts above, which both imply a hash-compare actually ran), and the loop moves on
            // to the next candidate instead of returning.
            Err(e) => {
                remainder.insert(relative.clone());
                dangling_lines.push(format!(
                    "could not be checked this run: \"{}\" ({})",
                    relative.to_string_lossy(),
                    e
                ));
            }
        }
    }

    let mut notes: Vec<String> = vanished_notes;
    let mut owners = ShardOwners::default();
    for relative in &shard_vanished {
        resolved.push(relative.to_string_lossy().into_owned());

        // A shard's path no longer spells its directory, so the note names the key instead.
        let gone = match owners.owner(&forklift_root().join(relative)) {
            ShardOwner::Registered(key) => format!(
                "the staged inventory of folder \"{}\" (shard \"{}\") is gone; if that staging state \
                mattered, re-run the load that produced it",
                load_guard_utils::display_path(&key),
                relative.to_string_lossy()
            ),
            ShardOwner::Unregistered => format!(
                "the staged inventory shard \"{}\" is gone; it matches no registered directory",
                relative.to_string_lossy()
            ),
            ShardOwner::Unknown => format!(
                "the staged inventory shard \"{}\" is gone, and the directory it belonged to could not \
                be determined",
                relative.to_string_lossy()
            ),
        };
        notes.push(format!(
            "{} — a vanished shard is staging state, not an object reference, so it never blocks \
            clearing this taint",
            gone
        ));
    }
    // F6, PR #120 round 2: a trust-pin root this run confirmed is genuinely never held locally
    // never blocks clearing (it is exactly the gap `WalkRoots::pin_parcels` already tolerates —
    // see `walk_closure_for`'s own doc comment), but it is still worth a note rather than staying
    // completely silent — see `never_held_pin_note`'s own doc comment.
    for hash in &walk.never_held_pins {
        notes.push(never_held_pin_note(hash));
    }
    for (name, subject, gap) in &walk.never_held_tags {
        notes.push(never_held_tag_note(name, subject, gap));
    }
    if let Some(error) = &walk.tags_unread {
        notes.push(tags_unread_note(error));
    }
    // Any source `collect_walk_roots` had to skip, or node the walk could not descend, can
    // *never* reach here with `remainder` empty — `roots_incomplete` above forces every hash the
    // walk could not positively clear into `remainder`, and a walk with no targets returns before
    // reading any source, so a non-empty `incomplete_reasons` always implies a non-empty `remainder`,
    // i.e. the `Err` branch below. `notes` therefore never needs the degraded-source notes folded
    // in here; the `Err` branch passes them to `dangling_refusal` instead, since that is the only
    // branch a degraded run can actually take. Both branches carry `notes`: by then
    // `resolve_taints` has rewritten the taint to the remainder, so a record a note speaks of is
    // gone from it, and no later run says that note.

    // `resolve_taints` owns the gate too now (DESIGN.html §3.1.1): it derives the clear/set
    // decision from what is actually left standing in the taint directory once this rewrite
    // lands, not from `remainder` alone — a mid-run store failure elsewhere in this same call
    // (the heal-driven refetch just above, fully awaited) can leave a fresh taint file standing
    // even when `remainder` itself comes back empty, and that fresh file must keep the gate set.
    // A failure here can come after the rewrite removed the records the notes speak of, so that
    // refusal carries them too.
    if let Err(error) = taint_utils::resolve_taints(root, &remainder, taint_files) {
        return Err(Box::new(RunRefused {
            error: sync_failure_refusal(root, &error),
            kept_by_unread_refs: Vec::new(),
            notes,
        }));
    }

    if remainder.is_empty() {
        Ok(HealOutcome {
            was_tainted: true,
            restaged: display_paths(attempt.restaged.iter()),
            resolved,
            notes,
            index_rebuild: IndexRebuildRun::Ran,
        })
    } else {
        let kept_by_unread_refs =
            if kept_for_an_incomplete_walk { walk.unread_refs } else { Vec::new() };
        Err(Box::new(RunRefused {
            error: dangling_refusal(root, &dangling_lines, &incomplete_reasons, &ways_out, covered),
            kept_by_unread_refs,
            notes,
        }))
    }
}

/// Plain-language note for a trust-pin root [`walk_closure_for`] confirmed is genuinely never
/// held locally (F6, PR #120 round 2) — see [`WalkClosureOutcome::never_held_pins`]'s own doc
/// comment for exactly what "confirmed" means. Non-blocking by design: this is precisely the gap
/// [`WalkRoots::pin_parcels`] already tolerates, never a dangling reference, so it is folded into
/// [`HealOutcome::notes`] rather than [`WalkRoots::degraded_sources`] (which forces a refusal).
/// Named because a standing gap here is exactly the state `forklift audit` names as an
/// unresolvable trust boundary the next time it runs, and heal is the first point in the pipeline
/// that actually knows about it.
fn never_held_pin_note(hash: &str) -> String {
    format!(
        "trust pin \"{}\" is not held locally; this is expected for a boundary or distrust-\
        boundary snapshot that was only ever declared, never fetched — if it should be held, \
        fetch its history explicitly (a clone, or an ordinary fetch of that head).",
        hash
    )
}

/// Plain-language note for the objects a torn rescan held because a redaction applied here names
/// them — see [`ClosureWalkResult::redacted_absent`].
fn redacted_absent_note(count: usize) -> String {
    format!(
        "{} object(s) that redactions applied in this warehouse name are absent from the store: their \
        content was removed on purpose, and none of them is counted as lost.",
        count
    )
}

/// Plain-language note for the objects a torn rescan held because this warehouse recorded them
/// unavailable — see [`ClosureWalkResult::unavailable_absent`].
fn unavailable_absent_note(count: usize) -> String {
    format!(
        "{} object(s) this warehouse recorded unavailable are absent from the store: its remote's \
        host withholds their content, and none of them is counted as lost.",
        count
    )
}

/// Plain-language note for a tag read that failed (FORK-83) — see [`WalkRoots::tags_unread`].
/// The error can quote a synced `@tags` record, so it is sanitized.
fn tags_unread_note(error: &str) -> String {
    format!(
        "the tags could not be read this run ({}), so none of them was checked. It does not \
        block this heal: tags never keep an object alive.",
        crate::error::sanitize(&error.chars().take(200).collect::<String>())
    )
}

/// Plain-language note for a tag whose subject [`walk_closure_for`] found absent or could not
/// probe (FORK-83) — see [`WalkRoots::tag_subjects`] for why that never blocks clearing.
fn never_held_tag_note(name: &str, subject: &str, gap: &TagGap) -> String {
    let why = match gap {
        TagGap::Absent => "which this store does not hold: it was never fetched here, or was \
            collected after its history was undone"
            .to_string(),
        TagGap::Unchecked(error) => format!(
            "whose presence could not be checked this run ({})",
            crate::error::sanitize(error)
        ),
    };
    format!("tag \"{}\" names \"{}\", {}. It does not block this heal.", name, subject, why)
}

/// Record `hash`'s recorded taint path(s) — its loose path, or its pack data file plus
/// (if separately recorded) that pack's index — into `remainder`. Shared by both branches in
/// [`resolve_the_rest`]'s truly-missing loop that must keep a hash dangling: one where the
/// closure walk positively found it still referenced, and one where the walk's root set was
/// incomplete this run and so could not positively clear it either way — see that loop's own
/// comment for why the two are treated identically once either applies.
fn mark_still_dangling(
    hash: &str,
    loose_candidates: &BTreeMap<String, PathBuf>,
    pack_candidates: &BTreeMap<String, PathBuf>,
    recorded: &BTreeSet<PathBuf>,
    remainder: &mut BTreeSet<PathBuf>,
) {
    if let Some(path) = loose_candidates.get(hash) {
        remainder.insert(path.clone());
    }
    if let Some(pack_path) = pack_candidates.get(hash) {
        remainder.insert(pack_path.clone());
        let index_relative = pack_path.with_extension(pack_utils::FILE_EXTENSION_PACK_INDEX);
        if recorded.contains(&index_relative) {
            remainder.insert(index_relative);
        }
    }
}

/// §8.3 (I5): resolve a torn taint via a directory-driven, store-wide rescan — see the module doc
/// comment's "Torn rescan" section for the full design. One atomic contract: `old_files` (the
/// torn snapshot [`run`]'s own [`taint_utils::read_taints`] call captured) is replaced only at the
/// very end, via [`taint_utils::resolve_taints`] — so a crash anywhere in this
/// function leaves the original torn record standing exactly as it was, and a rerun simply redoes
/// whatever restaging already happened (idempotent, never lossy).
///
/// Deliberately does **not** drive [`attempt_heal_driven_refetch`] itself: by the time this
/// returns, the taint (if non-empty) is an ordinary, well-scoped remainder — no longer torn — so
/// the *next* `forklift heal` invocation resolves it through the completely ordinary
/// [`resolve_the_rest`] pipeline, refetch included, exactly like any other dangling remainder.
/// This function's entire job is turning "unknown scope" into "a known, honest one."
///
/// `recorded` is what the torn snapshot could still read: every whole line of a torn file, and
/// every line of a complete one beside it. The walks below account for a path only of a shape
/// [`rescan_walks_cover`] names; every other recorded path (a ref, the trust anchor, held heads,
/// …) is restaged where present and kept in the remainder where not, never dropped. A torn
/// file's unreadable part can name such a path too, and nothing here can recover it.
fn rescan_torn_taint(
    root: &Path,
    recorded: &BTreeSet<PathBuf>,
    old_files: &[PathBuf],
    progress: Option<&dyn Fn(&str)>,
) -> Result<HealOutcome, Box<RunRefused>> {
    let report = |line: String| {
        if let Some(f) = progress {
            f(&line);
        }
    };

    let candidates =
        enumerate_store_wide_paths(root).map_err(|e| rescan_failure_refusal(root, &e))?;
    let (loose_count, packs_count, shards_count) =
        (candidates.loose.len(), candidates.packs.len(), candidates.shards.len());
    let listed: BTreeSet<PathBuf> =
        candidates.packs.iter().chain(&candidates.shards).cloned().collect();
    let carried: BTreeSet<PathBuf> = recorded
        .iter()
        .filter(|relative| !rescan_walks_cover(relative, &listed))
        .cloned()
        .collect();

    report(format!(
        "torn durability taint: restaging {} loose object(s), {} pack file(s), and {} staged \
        inventory shard file(s) across the whole object store, and {} other path(s) the torn \
        record still names — every present loose object is hash-verified, so this can take a \
        while on a large or uncompacted store",
        loose_count,
        packs_count,
        shards_count,
        carried.len(),
    ));

    // The loose-object pass is the one that actually pays the hash-verify cost (see the module
    // doc comment's honest-cost note) and is ordinarily by far the largest of the three sets —
    // parallelized above a threshold since every path here is fully independent (own final name,
    // own temp file; see `heal_utils::attempt_restage_all_parallel`'s own doc comment for why
    // `fanout_utils`, not `TaskExecutor`, is the right tool). Packs and shards are ordinarily far
    // fewer and kept serial for v1 — a store with enough of either for that to matter on its own
    // is a real follow-up, not today's shape.
    let loose_set: BTreeSet<PathBuf> = candidates.loose.into_iter().collect();
    let loose_attempt = if loose_set.len() >= PARALLEL_RESTAGE_THRESHOLD {
        heal_utils::attempt_restage_all_parallel(root, &loose_set)
    } else {
        heal_utils::attempt_restage_all(root, &loose_set)
    };
    let pack_and_shard: BTreeSet<PathBuf> =
        candidates.packs.into_iter().chain(candidates.shards).collect();
    let ps_attempt = heal_utils::attempt_restage_all(root, &pack_and_shard);
    let carried_attempt = heal_utils::attempt_restage_all(root, &carried);

    let restaged: BTreeSet<PathBuf> = loose_attempt
        .restaged
        .iter()
        .chain(ps_attempt.restaged.iter())
        .chain(carried_attempt.restaged.iter())
        .cloned()
        .collect();
    if !restaged.is_empty() {
        let parents: BTreeSet<PathBuf> = restaged
            .iter()
            .filter_map(|relative| root.join(relative).parent().map(Path::to_path_buf))
            .collect();
        heal_utils::sync_restaged_parents(&parents).map_err(|e| sync_failure_refusal(root, &e))?;
    }

    let mut remainder: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dangling_lines: Vec<String> = Vec::new();

    // Operationally-unresolvable paths (an OS-level read failure, or the restage write itself
    // failing) go straight to the remainder, unconditionally — the same rule the ordinary
    // (non-torn) `resolve_the_rest` already applies to these same two categories above, just at
    // store-wide scope here rather than the recorded set's.
    for (relative, error) in loose_attempt
        .unreadable
        .iter()
        .chain(&ps_attempt.unreadable)
        .chain(&carried_attempt.unreadable)
    {
        remainder.insert(relative.clone());
        dangling_lines.push(format!("unreadable: \"{}\" ({})", relative.to_string_lossy(), error));
    }
    for (relative, error) in loose_attempt
        .restage_failed
        .iter()
        .chain(&ps_attempt.restage_failed)
        .chain(&carried_attempt.restage_failed)
    {
        remainder.insert(relative.clone());
        dangling_lines.push(format!(
            "could not be restaged: \"{}\" ({})",
            relative.to_string_lossy(),
            error
        ));
    }

    // A carried path that was not restaged is kept as recorded, and the next, ordinary heal
    // decides it like any other recorded path. A carried path never has a loose object's declared
    // shape, so `restage_object` never hash-verifies it and the two loose-object verdicts do not
    // arise for it; were one to, the path is kept rather than trusted.
    for relative in carried_attempt.vanished.iter().chain(&carried_attempt.recovered_packed) {
        remainder.insert(relative.clone());
        dangling_lines.push(format!(
            "named by the taint record and no longer present: \"{}\"",
            relative.to_string_lossy()
        ));
    }
    for relative in &carried_attempt.hash_mismatch {
        remainder.insert(relative.clone());
        dangling_lines.push(format!(
            "named by the taint record and could not be verified: \"{}\"",
            relative.to_string_lossy()
        ));
    }

    // Corrupt-present (loose only — a pack/shard restage is verbatim, never hash-verified, so it
    // can never classify `HashMismatch`): the verb's EXISTING rule (see `resolve_the_rest`'s own
    // `attempt.hash_mismatch` handling above), just at store-wide scope — unconditionally into the
    // remainder, regardless of whether anything currently references it (a corrupt object is
    // dedup bait either way). Also collected as hashes: step 2's corrupt-boundary carve-out.
    let mut corrupt_hashes: BTreeSet<String> = BTreeSet::new();
    for relative in &loose_attempt.hash_mismatch {
        remainder.insert(relative.clone());
        dangling_lines.push(format!(
            "corrupt (content does not match its own hash): \"{}\"",
            relative.to_string_lossy()
        ));
        if let Some(hash) = file_utils::hash_from_object_path(relative) {
            corrupt_hashes.insert(hash);
        }
    }

    report(format!(
        "torn durability taint: step 1 done ({} restaged, {} corrupt-present, {} unreadable or \
        failed to restage, {} named by the taint record and kept); walking every durable ref \
        source for anything still referenced but genuinely absent...",
        restaged.len(),
        loose_attempt.hash_mismatch.len(),
        loose_attempt.unreadable.len()
            + loose_attempt.restage_failed.len()
            + ps_attempt.unreadable.len()
            + ps_attempt.restage_failed.len()
            + carried_attempt.unreadable.len()
            + carried_attempt.restage_failed.len(),
        carried_attempt.vanished.len()
            + carried_attempt.recovered_packed.len()
            + carried_attempt.hash_mismatch.len(),
    ));

    // Step 2: the targetless enumerator (§8.1's shared walk core, collecting mode) — every hash
    // still reachable from a durable ref source that is genuinely absent. `corrupt_hashes` is the
    // carve-out (see `enumerate_absent_reachable`'s own doc comment): a reachable node step 1
    // already proved corrupt is a recorded boundary, never re-loaded — without it, one corrupt
    // reachable tree would abort the whole rescan and re-brick torn (I5).
    let walk = enumerate_absent_reachable(&corrupt_hashes)
        .map_err(|e| rescan_failure_refusal(root, &e))?;
    let referenced_absent = &walk.hashes;

    // A degraded source (see `collect_walk_roots`'s own doc comment) — a bay whose parked
    // parcels or in-progress consolidation could not be read, or the office record backing the
    // revoked-key distrust-boundary pins; or the fetch scope or sealed-object record, which
    // decide what the walk may leave out — narrows this enumeration's root set, so an object
    // referenced only through that one source is invisible to it — it would simply never appear
    // in `referenced_absent`, never enter `remainder`, and (unlike the ordinary, non-torn
    // pipeline's per-candidate `roots_incomplete` fallback in `resolve_the_rest`) there is no
    // narrower "unproven" set to fall back to here: a torn taint's entire point is that its true
    // scope is unknown, and this rescan's whole job is turning that into a *known* one. It must
    // not do so on a root set it already knows is incomplete — that would silently replace an
    // honest "unknown, treat everything as suspect" record with a dishonest "known, but actually
    // missing an entry" one, which is exactly as permanent a loss as clearing outright. So the
    // original torn record is left completely untouched (this function's own crash-safety
    // contract already covers "nothing replaced yet") and this run refuses, naming the source
    // that must be fixed before a rescan can honestly complete. Whatever step 1 already restaged
    // above is still durable on disk regardless — restaging never depends on these roots — only
    // the taint record's own scope decision waits for a clean rescan.
    // An unwalked node (FORK-217) hides what lies beneath it just as a skipped source does, so
    // it refuses the same way.
    let incomplete_reasons: Vec<String> =
        walk.degraded_sources.iter().chain(&walk.unwalked).cloned().collect();
    if !incomplete_reasons.is_empty() {
        report(
            "torn durability taint: the rescan could not finish verifying every reference \
            because a source of durable references, or an object they reach, could not be read; \
            the torn record is left standing."
                .to_string(),
        );
        // A ref whose head cannot be read refuses every rescan on its own, whatever else is named.
        return Err(Box::new(RunRefused {
            error: torn_rescan_degraded_refusal(root, restaged.len(), &incomplete_reasons),
            kept_by_unread_refs: walk.unread_refs,
            // The torn record stands as it was: nothing this run settled has left it.
            notes: Vec::new(),
        }));
    }

    // A corrupt object the walk reached is recorded as a boundary; step 1 already listed it.
    for hash in referenced_absent.iter().filter(|hash| !corrupt_hashes.contains(*hash)) {
        let relative =
            loose_remainder_path(root, hash).map_err(|e| rescan_failure_refusal(root, &e))?;
        remainder.insert(relative);
        dangling_lines.push(format!("vanished and still referenced: \"{}\"", hash));
    }

    // Step 3: replace the torn record with exactly this remainder, and let the same call
    // reconcile the gate against whatever is left standing on disk (see `resolve_taints`'s own
    // doc comment) — no in-process refetch precedes this call (§1.2), so the gate would clear
    // exactly the same way an unconditional clear-on-empty-remainder did before this fix, but
    // going through the shared primitive means a future change here never has to re-derive that
    // reasoning on its own. Replaced only now, at the very end — see this function's own doc
    // comment on crash-safety.
    //
    // What the walk found that never holds the taint open is said whether the rescan clears or
    // refuses, and also when the replacement fails, which can come after the torn record is
    // gone: once it is, no later rescan says it. See `resolve_the_rest`'s identical fold-in for
    // why each is a note, never a reason to hold the taint open.
    let mut walk_notes: Vec<String> = Vec::new();
    for hash in &walk.never_held_pins {
        walk_notes.push(never_held_pin_note(hash));
    }
    for (name, subject, gap) in &walk.never_held_tags {
        walk_notes.push(never_held_tag_note(name, subject, gap));
    }
    if let Some(error) = &walk.tags_unread {
        walk_notes.push(tags_unread_note(error));
    }
    if walk.redacted_absent > 0 {
        walk_notes.push(redacted_absent_note(walk.redacted_absent));
    }
    if walk.unavailable_absent > 0 {
        walk_notes.push(unavailable_absent_note(walk.unavailable_absent));
    }
    if let Err(error) = taint_utils::resolve_taints(root, &remainder, old_files) {
        return Err(Box::new(RunRefused {
            error: sync_failure_refusal(root, &error),
            kept_by_unread_refs: Vec::new(),
            notes: walk_notes,
        }));
    }

    if remainder.is_empty() {
        report(
            "torn durability taint: rescan complete, nothing left dangling — cleared.".to_string(),
        );
        // A store-wide rescan can touch every object in the warehouse — listing each one
        // individually (as the ordinary, small-scale restage/resolved lists do) would make this
        // report itself unusably large. The counts are reported via `progress` above; this
        // outcome's own lists stay a summary note instead.
        // `walk.degraded_sources` is guaranteed empty by this point — the guard above already
        // returned early otherwise — so there is no degraded-source note left to fold in here; a
        // rescan can only reach this `Ok` branch once every source was actually readable.
        let mut notes = vec![format!(
            "a torn taint was resolved by a full store-wide rescan: {} loose object(s), {} \
            pack file(s), {} inventory shard file(s) and {} other path(s) the torn record still \
            named were candidates, of which {} were (re)restaged; individual paths are not \
            listed here to keep this report readable",
            loose_count,
            packs_count,
            shards_count,
            carried.len(),
            restaged.len(),
        )];
        notes.extend(walk_notes);

        Ok(HealOutcome {
            was_tainted: true,
            restaged: Vec::new(),
            resolved: Vec::new(),
            notes,
            index_rebuild: IndexRebuildRun::Ran,
        })
    } else {
        report(format!(
            "torn durability taint: rescan complete — {} reference(s) remain dangling.",
            dangling_lines.len()
        ));
        Err(Box::new(RunRefused {
            error: torn_rescan_dangling_refusal(root, &dangling_lines),
            kept_by_unread_refs: Vec::new(),
            notes: walk_notes,
        }))
    }
}

/// Whether the torn rescan's own walks account for a recorded path, so the rescan need not carry
/// it from the record (see [`rescan_torn_taint`]). `listed` is every pack-folder file and staged
/// shard step 1 enumerated.
///
/// - A loose object, a pack or a pack index: always. Step 1 restages every present one, and
///   what such a file's loss can cost is objects, which step 2 finds store-wide wherever one is
///   still referenced and absent.
/// - A signature table or a staged shard: only when step 1 listed it. Its loss costs no object,
///   so step 2 never sees it; one the walk did not list (gone, or in a bay the bay list skips) is
///   carried, and the next ordinary heal resolves it with the note its loss is owed.
/// - Every other shape, and a path no shape declares: never.
///
/// The match names every disposition, so a new one has to be placed.
fn rescan_walks_cover(relative: &Path, listed: &BTreeSet<PathBuf>) -> bool {
    use taint_utils::VanishedDisposition as Disposition;

    match taint_utils::taint_shape(relative).and_then(|shape| shape.disposition) {
        Some(Disposition::Loose | Disposition::PackData | Disposition::PackIndex) => true,
        Some(Disposition::SignatureTable | Disposition::Shard) => listed.contains(relative),
        // A loose signature sidecar is skipped by the loose walk (`walk_loose_object_paths`).
        Some(
            Disposition::Signature
            | Disposition::Ref
            | Disposition::MetaRef
            | Disposition::MetaCopy
            | Disposition::Keepsake
            | Disposition::LoadMarker
            | Disposition::Position
            | Disposition::PositionCopy
            | Disposition::Scope
            | Disposition::ScopeCopy
            | Disposition::MergeRecord
            | Disposition::MergeRecordCopy
            | Disposition::Journal
            | Disposition::BayPath
            | Disposition::FetchScope
            | Disposition::FetchLedger
            | Disposition::MirrorRoots,
        )
        | None => false,
    }
}

/// Encode an object hash as its loose fan-out path, root-relative — the shape
/// [`taint_utils::resolve_taints`] records and [`classify_vanished`] round-trips
/// back to `VanishedClass::Loose` on the next (now non-torn) heal run. `Err` only if `hash` is not
/// a well-formed object hash (never actually the case for a hash [`enumerate_absent_reachable`]
/// enumerated — every one came from a real parsed reference — but propagated rather than
/// panicking, matching this module's fail-loud-not-fail-hard discipline elsewhere).
fn loose_remainder_path(root: &Path, hash: &str) -> Result<PathBuf, String> {
    let (folder, file_name) = file_utils::get_path_for_object(hash)?;
    let absolute = folder.join(file_name);
    absolute
        .strip_prefix(root)
        .map(Path::to_path_buf)
        .map_err(|_| format!("The object path for \"{}\" is not under the storage root.", hash))
}

/// The result of directory-driving every present loose object, pack file and staged shard under a
/// storage root — the §8.3 torn rescan's step 1 enumeration. A recordable path of any other shape
/// is not walked: the rescan reads it from the torn record instead (see [`rescan_walks_cover`]).
/// Every path is root-relative, exactly the shape `taint_utils`/`heal_utils::restage_object`
/// already use. Never the working tree.
struct StoreWidePaths {
    /// Every loose object's on-disk path (the `objects/<2-hex>/<rest>` fan-out) — every one
    /// currently *present*, not just whatever a torn taint's own (untrusted, lower-bound) record
    /// happened to name — see the module doc comment's torn-rescan section.
    loose: Vec<PathBuf>,
    /// Every `.pack`/`.idx`/`.sigs` file under `objects/pack/` (skips in-progress `.tmp` staging debris a
    /// killed `compact` may have left behind — see `pack_utils`'s own temp-file naming).
    packs: Vec<PathBuf>,
    /// Every staged inventory shard `data` file, across every bay.
    shards: Vec<PathBuf>,
}

/// Build [`StoreWidePaths`] by walking the object store's own on-disk layout directly — reusing
/// the exact same fan-out/pack-folder/shard shapes `gc_utils`'s sweep, `pack_utils::compact`'s
/// loose-object enumeration, and this module's own [`walk_shard_files`] already walk, rather than
/// hand-rolling a fourth variant of any of them.
fn enumerate_store_wide_paths(root: &Path) -> Result<StoreWidePaths, String> {
    let mut loose = Vec::new();
    walk_loose_object_paths(root, &mut loose)?;

    let mut packs = Vec::new();
    walk_pack_paths(root, &mut packs)?;

    let mut shards = Vec::new();
    for dir in bay_utils::all_bay_state_dirs()? {
        let mut data_files = Vec::new();
        walk_shard_data_files(&dir.join(FOLDER_NAME_INVENTORY_ROOT), &mut data_files)?;
        for path in data_files {
            if let Ok(relative) = path.strip_prefix(root) {
                shards.push(relative.to_path_buf());
            }
        }
    }

    Ok(StoreWidePaths { loose, packs, shards })
}

/// Walk every loose object currently present under `objects/`'s hash fan-out, root-relative —
/// mirrors `gc_utils::collect_garbage`'s own sweep (same fan-out-folder filter) and
/// `pack_utils`'s loose-object enumeration for `compact` (same `.sig`/`.tmp` skip rule), applied
/// here for restaging instead of collection or packing.
fn walk_loose_object_paths(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let objects_root = file_utils::get_path_objects_root();
    if !objects_root.exists() {
        return Ok(());
    }

    for folder in file_utils::read_directory(&objects_root)? {
        let folder = folder.map_err(|e| {
            format!("Error while listing the objects folder {}: {}", objects_root.display(), e)
        })?;
        if !folder.path().is_dir() {
            continue;
        }

        let prefix = folder.file_name().to_string_lossy().to_string();
        // The pack folder (and anything else that is not a 2-hex fan-out folder) is skipped —
        // it holds packed objects, not loose ones.
        if !file_utils::is_fan_out_folder_name(&prefix) {
            continue;
        }

        for file in file_utils::read_directory(&folder.path())? {
            let file = file.map_err(|e| {
                format!("Error while listing the objects folder {}: {}", folder.path().display(), e)
            })?;
            let name = file.file_name().to_string_lossy().to_string();

            // Signature sidecars are not restaged on their own (they ride along with their
            // object); a `.tmp` name is in-progress staging debris a killed writer left behind,
            // never a recordable-shape object.
            if name.ends_with(sign_utils::FILE_SUFFIX_SIGNATURE) || name.contains(".tmp") {
                continue;
            }

            // Listed under the path builder's spelling, which `restage_object` reads the hash to
            // verify from, and only where that spelling reaches the entry.
            let Some((prefix, name)) = file_utils::canonical_loose_entry(&folder.path(), &name)
            else {
                continue;
            };
            let path = folder.path().with_file_name(prefix).join(name);

            if let Ok(relative) = path.strip_prefix(root) {
                out.push(relative.to_path_buf());
            }
        }
    }

    Ok(())
}

/// Walk every `.pack`/`.idx`/`.sigs` file currently present under `objects/pack/`, root-relative. Skips
/// `.tmp`-named staging debris a killed `compact` may have left behind (`pack_utils`'s own temp
/// files are named `.compact-<pid>-<seq>.<ext>.tmp`).
fn walk_pack_paths(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let pack_dir = pack_utils::pack_folder();
    if !pack_dir.exists() {
        return Ok(());
    }

    for file in file_utils::read_directory(&pack_dir)? {
        let file = file.map_err(|e| format!("Error while listing the pack folder: {}", e))?;
        if !file.path().is_file() {
            continue;
        }

        let name = file.file_name().to_string_lossy().to_string();
        if name.contains(".tmp") {
            continue;
        }

        let is_pack_shaped = matches!(
            file.path().extension().and_then(|e| e.to_str()),
            Some(ext) if ext == pack_utils::FILE_EXTENSION_PACK_DATA || ext == pack_utils::FILE_EXTENSION_PACK_INDEX
                || ext == signature_table::FILE_EXTENSION_SIGNATURE_TABLE
        );
        if !is_pack_shaped {
            continue;
        }

        if let Ok(relative) = file.path().strip_prefix(root) {
            out.push(relative.to_path_buf());
        }
    }

    Ok(())
}

/// What a vanished recorded path is, by its declared shape in
/// [`taint_utils::taint_shape`]'s registry: one class per disposition heal has, one for a declared
/// shape it has none for, and [`VanishedClass::Unrecognized`] for a path no shape declares.
enum VanishedClass {
    /// A loose object; the hash its path encodes.
    Loose(String),
    /// A staged inventory shard file — not an object reference at all.
    Shard,
    /// A pack **data** file; its stem (the shared path prefix its `.idx` sibling shares).
    PackData(PathBuf),
    /// A pack **index** file; its stem.
    PackIndex(PathBuf),
    /// A signature table (`objects/pack/<id>.sigs`).
    SignatureTable,
    /// A loose signature sidecar; the hash of the parcel it signs.
    Signature(String),
    /// A user pallet's ref, removed since the taint was recorded (a delete whose directory sync
    /// failed, or a later delete of the same pallet).
    Ref,
    /// A meta pallet's ref (`meta/<name>`), gone since the taint was recorded: a ref write that
    /// created the file, whose folder sync failed, then a power loss that undid its birth. Its
    /// copy may be gone too, or stand: what is left is all heal judges by, never which write it
    /// was. The meta pallet's name, one of [`META_PALLET_NAMES`]: a path of any other name under
    /// `meta/` is undisposed.
    ///
    /// [`META_PALLET_NAMES`]: crate::util::meta_tree::META_PALLET_NAMES
    MetaRef(&'static str),
    /// The copy of a meta pallet's ref (`meta-copy/<name>`), gone since the taint was recorded:
    /// the first write of a meta pallet whose copy's directory sync failed, then a power loss that
    /// undid the copy's birth. The meta pallet's name, one of [`META_PALLET_NAMES`]: a path of any
    /// other shape under `meta-copy/` is unrecognized.
    ///
    /// [`META_PALLET_NAMES`]: crate::util::meta_tree::META_PALLET_NAMES
    MetaCopy(&'static str),
    /// A file `heal --remove-ref` was keeping a ref's bytes in (`removed-refs/<…>`), gone since
    /// the taint was recorded. Every recorder of that taint starts from a removal whose keepsake
    /// failed its folder sync: the keep itself, then heal's restage of it or a torn rescan
    /// carrying it. That failure stops the removal before it removes the ref
    /// (`pallet_utils::remove_damaged_ref`), and the standing taint refuses a later removal.
    Keepsake,
    /// An incomplete-load marker (`inventory/incomplete-load`, or a bay's), gone since the taint
    /// was recorded. A load records its start in a batch whose failed sync taints the whole
    /// visible prefix. A single-file load's shard rides that same batch, so it is recorded beside
    /// the marker; a directory load's batch holds no shard, and the load publishes none after it
    /// fails. A load's withdrawal of its start
    /// (`load_guard_utils::withdraw_start`) writes on its own, but only over a marker that already
    /// stands, or removes it. A rewrite over a marker that stood leaves the old one standing when
    /// undone, and every other way it goes is its set emptying. No command but heal runs while
    /// the taint stands (`heal_utils::heal_if_tainted`). So a gone marker is read as every reader
    /// reads one: no unfinished load is recorded.
    LoadMarker,
    /// A checkout's position (`position`, or a bay's), gone since the taint was recorded. A
    /// missing position is refused as damaged by its readers (`pallet_utils::read_position_in`),
    /// taint or none, so keeping the record would guard nothing the absence does not already stop.
    /// Heal mends the position of the checkout it runs in before the taint recovery
    /// (`position_heal::repair`), so the one found gone here is another checkout's, such as a bay
    /// whose creation stopped before its position was durable; the note names heal run there and
    /// `forklift bay remove` as the ways out.
    Position,
    /// The copy of a checkout's position, gone since the taint was recorded. No copy is a state
    /// its writer leaves on purpose: `pallet_utils::write_position_for` removes a copy it cannot
    /// write, and `pallet_utils::read_position_copy_for` reads a missing one as witnessing nothing.
    PositionCopy,
    /// A checkout's scope (`scope`, or a bay's), gone since the taint was recorded. Its readers
    /// refuse a missing one as damaged (`scope_utils::read_bay_scope`, and
    /// `scope_utils::read_main_tree_scope` in a sparse warehouse), taint or none, and the main
    /// tree of a warehouse that is not sparse records none, so keeping the record would guard
    /// nothing the absence does not already stop. Heal mends the scope of the checkout it runs in
    /// before the taint recovery (`checkout_scope_heal::repair`), restoring it or refusing, except
    /// for the main tree of a warehouse that is not sparse, which it leaves alone.
    Scope,
    /// The copy of a checkout's scope, gone since the taint was recorded. Only heal reads it: it
    /// writes a missing one again from a usable scope file (`checkout_scope_heal::repair`), and
    /// every scope write writes the copy first (`scope_utils::write_checkout_scope`). The copy of
    /// the checkout heal runs in can still be found gone here, where that pass left it so.
    ScopeCopy,
    /// A checkout's consolidation state or out-of-scope skeleton (`consolidation`,
    /// `consolidation-skeleton`, or a bay's), gone since the taint was recorded. A command's write
    /// of either runs under the merge's operation marker (`consolidate::merge_head_into_current`
    /// raises it first), or is an undo putting a consolidation back (`journal_utils::restore_refs`),
    /// which a retry of that undo resumes; every other change of either by a command is a clear.
    /// Heal also writes a damaged record back from its copy, with no marker
    /// (`merge_state_heal::repair`); an absence after that write is lost reads the same as an
    /// interrupted clear, which removes the record before its copy, and heal never writes an
    /// absent record back (`merge_state_heal`'s module rule), so it is treated as one. A missing
    /// state reads as no consolidation in progress (`merge_utils::read_consolidation_state_in`), and a
    /// skeleton missing beside a state is refused as damaged
    /// (`merge_utils::OutOfScopeSkeleton::read_required`), taint or none, so keeping the record
    /// would guard nothing the absence does not already settle, and it stands before the marker's
    /// recovery, which waits for the taint. A checkout's pick state (`cherry-pick`, or a bay's) is
    /// the same: a command's write of one runs under the pick's operation marker (`pick` raises it
    /// first) or is an undo putting a pick back, which a retry of that undo resumes; heal writes
    /// one back as above; and a missing one reads as no pick in progress
    /// (`cherry_pick_utils::read_state_in`).
    MergeRecord,
    /// The copy of a consolidation state, skeleton or pick state, gone since the taint was
    /// recorded. Only heal reads a copy, to write a damaged record back (`merge_state_heal::repair`).
    MergeRecordCopy,
    /// A checkout's undo journal (`journal.json`, or a bay's), gone since the taint was recorded.
    /// Every write of it replaces the file whole (`journal_utils::write_as`), and a replacement
    /// undone by a power loss leaves the journal it replaced, so of its writes only one that
    /// created the file can leave it gone. Besides those, `bay_utils::remove_bay_state` removes a
    /// bay's journal with its folder, and a user may remove one, as the refusal of an unreadable
    /// journal says to; either loses the same with no taint. Heal never writes it. A delete's
    /// entry is appended before the ref is unlinked, and an append that fails stops the removal
    /// (`pallet_utils::remove_pallet_head_in`), so a delete whose ref is gone is recorded in a
    /// journal whose name is durable; an undo's start mark rewrites a journal that stands. A
    /// missing journal reads as an empty one (`journal_utils::read_in`), taint or none, so keeping
    /// the record would guard nothing the absence does not already settle.
    Journal,
    /// A bay's path record (`bays/<name>/path`), gone since the taint was recorded; the bay's
    /// name. Its one writer is `bay_utils::write_bay_path`, which only `bay add` calls, once per
    /// bay, before it writes the bay's redirect; a write that records a taint returns an error,
    /// which stops `bay add` there, so no redirect names a bay whose path record is tainted.
    /// Besides it, `bay_utils::remove_bay_state` removes the record with the bay's folder, and a
    /// user may remove one; heal never writes it. A missing record reads as a bay that records no
    /// directory (`bay_utils::read_bay_path`), taint or none, and `bay remove` then drops the
    /// bay's state with no redirect to remove, so keeping the record would guard nothing the
    /// absence does not already settle.
    BayPath(String),
    /// A sparse warehouse's fetch scope (`config/fetch-scope`), gone since the taint was recorded.
    /// It is written only in a sparse warehouse: first while the warehouse is prepared, before its
    /// marker (`scope_utils::record_sparse_scopes`), then by `scope fetch`, `scope prune` and
    /// heal's rebuild (`scope_utils::set_fetch_scope`, which refuses any other mode); no command
    /// removes it. Read against the mode the marker records (`scope_utils::read_fetch_scope`), a
    /// missing one is refused in a sparse warehouse, naming the heal that rebuilds it from the
    /// checkouts' scopes, and is what a full or cache warehouse holds, taint or none, so keeping
    /// the record would guard nothing the absence does not already settle. Heal rebuilds a missing
    /// one before the taint recovery (`scope_heal::repair`), or refuses, so in a sparse warehouse
    /// this is reached only where the file went missing after that pass, or the recovery ran
    /// without it.
    FetchScope,
    /// A sparse warehouse's fetched-heads ledger (`fetched-heads`), gone since the taint was
    /// recorded. It is written only where the fetch scope is not full, by a scoped fetch and by a
    /// ref write or removal leaving a head no ref reaches (`fetch_ledger::record_fetch`), and
    /// pruned by `scope fetch` (`fetch_ledger::write_ledger`); no command removes it, and no heal
    /// pass rebuilds it. Its reader takes a missing one as empty (`fetch_ledger::read_ledger`),
    /// taint or none, and a full or cache warehouse never holds one. What an empty ledger gives up
    /// is `scope fetch` walking the heads it recorded; a head written to a ref has its closure
    /// verified at the fetch scope then (`pallet_utils::verify_new_head`). So keeping the record
    /// would guard nothing the absence does not already settle.
    FetchLedger,
    /// The git mirror's roots record (`mirror-roots`), gone since the taint was recorded. It is
    /// written only by `git mirror` and a lift's mirror trigger: rebuilt from the exported refs
    /// when it cannot be read, written with each pallet's root before its push, put back after a
    /// takedown refusal, and pruned to the configured pallets by a run's last write
    /// (`mirror_utils::write_mirror_roots`, `update_mirror_roots`, `put_back_mirror_roots`,
    /// `put_back_owed_roots`); no command removes it, and no heal pass writes it. Its reader takes
    /// a missing one as empty (`mirror_utils::read_mirror_roots`), taint or none, which is also
    /// the state deleting an unreadable one leaves, the step its refusal names. What an empty
    /// record gives up is keeping the parcels it named from gc; a later mirror run records a root
    /// only for a pallet it exports, so a pallet it skips or refuses before exporting stays
    /// unrooted. Keeping the taint would hold them only by keeping gc refused: the record reads
    /// the same either way, and nothing puts it back while the taint stands. The ordinary write is
    /// refused, a missing record is not rebuilt, and a takedown's compensating put-backs write
    /// only what the run loaded or recorded itself, so a lost entry comes back only for a pallet
    /// the run exported.
    MirrorRoots,
    /// A declared shape heal has no recovery for; the shape's description. Kept in the
    /// remainder, with a line saying only what is gone.
    Undisposed(&'static str),
    /// A path whose shape the registry does not declare: one recorded by a writer no debug-build
    /// test drives, or read from a record this build did not write. Kept in the remainder.
    Unrecognized,
}

fn classify_vanished(relative: &Path) -> VanishedClass {
    use taint_utils::VanishedDisposition as Disposition;

    let Some(shape) = taint_utils::taint_shape(relative) else {
        return VanishedClass::Unrecognized;
    };
    let Some(disposition) = shape.disposition else {
        return VanishedClass::Undisposed(shape.description);
    };

    // Each shape's pattern guarantees the part read here; a miss would be a registry defect, and
    // keeping the path is the direction that fails loudly.
    let class = match disposition {
        Disposition::Loose => file_utils::hash_from_object_path(relative).map(VanishedClass::Loose),
        Disposition::Signature => file_utils::hash_from_object_path(&relative.with_extension(""))
            .map(VanishedClass::Signature),
        Disposition::PackData => Some(VanishedClass::PackData(relative.with_extension(""))),
        Disposition::PackIndex => Some(VanishedClass::PackIndex(relative.with_extension(""))),
        Disposition::SignatureTable => Some(VanishedClass::SignatureTable),
        Disposition::Shard => Some(VanishedClass::Shard),
        Disposition::Ref => Some(VanishedClass::Ref),
        Disposition::MetaRef => meta_pallet_name(relative).map(VanishedClass::MetaRef),
        Disposition::MetaCopy => meta_pallet_name(relative).map(VanishedClass::MetaCopy),
        Disposition::Keepsake => Some(VanishedClass::Keepsake),
        Disposition::LoadMarker => Some(VanishedClass::LoadMarker),
        Disposition::Position => Some(VanishedClass::Position),
        Disposition::PositionCopy => Some(VanishedClass::PositionCopy),
        Disposition::Scope => Some(VanishedClass::Scope),
        Disposition::ScopeCopy => Some(VanishedClass::ScopeCopy),
        Disposition::MergeRecord => Some(VanishedClass::MergeRecord),
        Disposition::MergeRecordCopy => Some(VanishedClass::MergeRecordCopy),
        Disposition::Journal => Some(VanishedClass::Journal),
        Disposition::BayPath => relative
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .map(|name| VanishedClass::BayPath(name.to_string())),
        Disposition::FetchScope => Some(VanishedClass::FetchScope),
        Disposition::FetchLedger => Some(VanishedClass::FetchLedger),
        Disposition::MirrorRoots => Some(VanishedClass::MirrorRoots),
    };

    class.unwrap_or(VanishedClass::Unrecognized)
}

/// A checkout's record whose loss heal resolves with a note: its position or its scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckoutRecord {
    Position,
    Scope,
}

impl CheckoutRecord {
    /// The record's name in a sentence.
    fn name(self) -> &'static str {
        match self {
            CheckoutRecord::Position => "position",
            CheckoutRecord::Scope => scope_utils::FILE_NAME_BAY_SCOPE,
        }
    }
}

/// A resolved [`VanishedClass::Position`], [`VanishedClass::PositionCopy`],
/// [`VanishedClass::Scope`] or [`VanishedClass::ScopeCopy`]: the record, whether it is the copy,
/// and whose it is, read from its path (`position`, `scope`, their copies, or a bay's under
/// `bays/<name>/`).
struct LostCheckoutRecord {
    record: CheckoutRecord,
    copy: bool,
    /// The bay's name, or `None` for the warehouse's own working tree.
    bay: Option<String>,
    /// The path, root-relative, with "/" between its names.
    path: String,
}

impl LostCheckoutRecord {
    fn of(relative: &Path) -> LostCheckoutRecord {
        let names: Vec<String> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        let bay = match names.as_slice() {
            [bays, name, _] if bays == crate::globals::FOLDER_NAME_BAYS_ROOT => Some(name.clone()),
            _ => None,
        };
        let last = names.last().map(String::as_str);
        let record = match last == Some(scope_utils::FILE_NAME_BAY_SCOPE)
            || last == Some(scope_utils::FILE_NAME_SCOPE_COPY)
        {
            true => CheckoutRecord::Scope,
            false => CheckoutRecord::Position,
        };
        let copy = last == Some(pallet_utils::FILE_NAME_POSITION_COPY)
            || last == Some(scope_utils::FILE_NAME_SCOPE_COPY);

        LostCheckoutRecord { record, copy, bay, path: names.join("/") }
    }
}

/// The note for a [`LostCheckoutRecord`], naming the checkout the record belongs to and, for a
/// position or scope, the commands that are its ways out. The main tree's scope of a warehouse
/// that is not sparse is the exception: that working tree records none, so its absence, or its
/// copy's, is said as the state the warehouse keeps, unless a scope file stands there anyway.
fn lost_checkout_record_note(lost: &LostCheckoutRecord) -> String {
    let record = lost.record.name();
    let path = &lost.path;
    let which = match &lost.bay {
        Some(name) => format!("bay \"{}\"", name),
        None => "the warehouse's own working tree".to_string(),
    };
    let subject = match lost.copy {
        true => format!("the copy of the {} of {} (\"{}\")", record, which, path),
        false => format!("the {} of {} (\"{}\")", record, which, path),
    };

    let scope_path =
        forklift_root().join(Path::new(path).with_file_name(scope_utils::FILE_NAME_BAY_SCOPE));

    // The main tree's scope follows the warehouse's mode (`scope_utils::read_main_tree_scope`).
    let mut mode_unread = None;
    if lost.record == CheckoutRecord::Scope && lost.bay.is_none() {
        match crate::util::warehouse_utils::warehouse_mode() {
            Ok(crate::util::warehouse_utils::WarehouseMode::Sparse) => {}
            Ok(_) => {
                let records_none = format!(
                    "{} is gone; in a warehouse that is not sparse, that working tree records no scope",
                    subject
                );
                // A lost copy can stand beside a scope file, which that working tree's reader
                // refuses whatever it holds.
                return match scope_utils::scope_file_is_present(&scope_path) {
                    Ok(false) => records_none,
                    Ok(true) => format!(
                        "{}, but a scope file stands beside it (\"{}\"), which its reader refuses; the way out is \
                        deleting that file",
                        records_none,
                        Path::new(path)
                            .with_file_name(scope_utils::FILE_NAME_BAY_SCOPE)
                            .to_string_lossy()
                            .replace('\\', "/")
                    ),
                    Err(error) => format!(
                        "{}, and whether a scope file stands beside it does not read ({})",
                        records_none,
                        error.trim_end_matches('.')
                    ),
                };
            }
            Err(error) => {
                mode_unread = Some(format!(
                    ", and the warehouse's mode does not read ({})",
                    error.trim_end_matches('.')
                ))
            }
        }
    }
    let mode_unread = mode_unread.unwrap_or_default();

    // The checkout heal runs in had its scope mended before the taint recovery
    // (`checkout_scope_heal::repair`), so a record of its scope found gone here is one that pass
    // left gone: heal run there again is not named as a way out.
    let active = lost.record == CheckoutRecord::Scope
        && checkout_scope_heal::active_scope_path() == scope_path;

    // A scope's copy is what heal restores a lost scope from, so its note says what the scope file
    // beside it reads, judged as heal judges it. Beside one that can be used, heal run in that
    // checkout writes the copy again or says why not; beside one a newer Forklift wrote, that
    // Forklift is the way out; beside any other, the checkout's scope is as good as lost, so the
    // note names the ways out a lost scope's does.
    let lost_what = match (lost.copy, lost.record) {
        (true, CheckoutRecord::Position) => {
            return format!(
                "{} is gone{}; the next write of that {} writes it again",
                subject, mode_unread, record
            );
        }
        (true, CheckoutRecord::Scope) => {
            let beside = match scope_utils::read_scope_raw(&scope_path) {
                Ok(scope_utils::RawScope::Read(scope)) => {
                    match checkout_scope_heal::unusable_scope(&scope) {
                        Ok(None) if active => {
                            return format!(
                                "{} is gone{}, and the scope file beside it can be used, but this heal, which runs in that \
                        checkout, left no copy of it; the next write of that scope writes the copy again",
                                subject, mode_unread
                            );
                        }
                        Ok(None) => {
                            let heal_there = match lost.bay {
                                Some(_) => "the bay's working directory",
                                None => "that working tree",
                            };
                            return format!(
                                "{} is gone{}, and the scope file beside it can be used; the way out is \"forklift heal\" \
                            run in {}",
                                subject, mode_unread, heal_there
                            );
                        }
                        Ok(Some(reason)) => format!("parses but {}", reason.trim_end_matches('.')),
                        Err(error) => format!(
                            "parses, but whether it can be used does not read ({})",
                            error.trim_end_matches('.')
                        ),
                    }
                }
                Ok(scope_utils::RawScope::Newer(reason)) => {
                    return format!(
                        "{} is gone{}, and the scope file beside it {}; the way out is the Forklift that wrote it",
                        subject,
                        mode_unread,
                        reason.trim_end_matches('.')
                    );
                }
                Ok(scope_utils::RawScope::Missing) => "is gone too".to_string(),
                Ok(scope_utils::RawScope::Damaged(reason)) => {
                    reason.trim_end_matches('.').to_string()
                }
                Err(error) => format!("does not read ({})", error.trim_end_matches('.')),
            };
            format!("{} is gone{}, and the scope file beside it {}", subject, mode_unread, beside)
        }
        (false, _) => format!("{} is lost{}", subject, mode_unread),
    };

    // Heal run in a checkout whose scope is lost restores it from a usable copy or refuses naming
    // `heal --scope`; in the checkout heal already runs in, that command is the way out.
    let heal = match active {
        true => "\"forklift heal --scope <path>...\", naming the paths it held,",
        false => "\"forklift heal\"",
    };

    let Some(name) = lost.bay.as_deref() else {
        return format!("{}; the way out is {} run in that working tree", lost_what, heal);
    };

    // The note states what it read itself, the bay's record of its directory, and names the
    // commands that are the ways out without predicting their answer: each answers for the state
    // it finds, which a note written here cannot see (whether that directory still redirects
    // here, whether `bay remove` lists the bay or keeps it).
    let directory = bay_utils::read_bay_path(name);
    let recorded = match &directory {
        Ok(Some(directory)) => {
            format!("the bay records its directory as \"{}\"", directory.to_string_lossy())
        }
        Ok(None) => "the bay records no directory".to_string(),
        Err(error) => format!(
            "the bay's record of its directory does not read ({})",
            error.trim_end_matches('.')
        ),
    };
    let remove = match bay_utils::remove_command(name) {
        Some(command) => format!("\"{}\"", command),
        // No command line spells the name: the deletions `bay remove` would make, by hand.
        None => format!("by hand: {}", bay_utils::manual_removal_steps(name, &directory)),
    };
    format!(
        "{}, and {}; the ways out are {} run in the bay's working directory, or {}",
        lost_what, recorded, heal, remove
    )
}

/// The note for a resolved [`VanishedClass::BayPath`]: what heal reads of the bay's state folder.
/// Where it stands, the bay reads as one that records no directory, and `bay remove` is the way
/// out (by hand where no command line spells the name); where it went with the record, no such
/// bay stands, and none is needed; where the entry is a link or a file, it is no bay's folder.
///
/// The entry is found by listing the bays folder and matching the name byte for byte, as
/// `bay_utils::is_listed_bay` does, so a path that resolves to another entry (a name ending in "."
/// on Windows names its stem's folder) is never read for it. `is_listed_bay` itself is not used:
/// it refuses names ending in "." or a space whose folders stand, and those are removed by hand.
fn lost_bay_path_note(name: &str, relative: &Path) -> String {
    let lost = format!(
        "the path record of bay \"{}\" (\"{}\") is gone",
        name,
        relative.to_string_lossy().replace('\\', "/")
    );
    let state = bay_utils::bay_state_dir(name);
    let shown = std::path::absolute(&state).unwrap_or_else(|_| state.clone());

    match bay_state_entry(name) {
        Ok(None) => {
            format!(
                "{}, and so is the bay's state folder: no bay of that name stands, as it would with no taint",
                lost
            )
        }
        Ok(Some(false)) => format!(
            "{}, and \"{}\" is a link or a file, not a bay's state folder, so no bay of that name stands; delete it by \
            hand to drop it",
            lost,
            shown.to_string_lossy()
        ),
        Err(error) => format!(
            "{}, and whether the bay's state folder stands does not read ({})",
            lost,
            error.trim_end_matches('.')
        ),
        Ok(Some(true)) => {
            let reads = format!(
                "{}; the bay reads as one that records no directory, as it would with no taint",
                lost
            );
            match bay_utils::remove_command(name) {
                Some(command) => format!("{}; the way out is \"{}\"", reads, command),
                None => format!(
                    "{}; the way out is by hand: {}",
                    reads,
                    bay_utils::manual_removal_steps(name, &Ok(None))
                ),
            }
        }
    }
}

/// The note for a resolved [`VanishedClass::FetchScope`]: what the mode the warehouse marker
/// records makes of the absence.
fn lost_fetch_scope_note(relative: &Path) -> String {
    use crate::util::warehouse_utils::{self, WarehouseMode};

    let lost =
        format!("the fetch scope \"{}\" is gone", relative.to_string_lossy().replace('\\', "/"));

    match warehouse_utils::warehouse_mode() {
        Ok(WarehouseMode::Sparse) => format!(
            "{}; the warehouse is recorded as sparse, so Forklift refuses to use it until the fetch scope is \
            rebuilt, as it would with no taint: run \"forklift heal\" again, which rebuilds it from the checkouts' \
            scopes or says what stops it",
            lost
        ),
        Ok(WarehouseMode::Full) => {
            format!("{}; the warehouse is recorded as full, which keeps no fetch scope", lost)
        }
        Ok(WarehouseMode::Cache) => {
            format!("{}; the warehouse is recorded as a cache, which keeps no fetch scope", lost)
        }
        Err(error) => format!(
            "{}, and the warehouse's mode, which says whether it needs one, does not read ({})",
            lost,
            error.trim_end_matches('.')
        ),
    }
}

/// The note for a resolved [`VanishedClass::FetchLedger`]: what the mode the warehouse marker
/// records makes of the absence.
fn lost_fetch_ledger_note(relative: &Path) -> String {
    use crate::util::warehouse_utils::{self, WarehouseMode};

    let lost =
        format!("the fetch ledger \"{}\" is gone", relative.to_string_lossy().replace('\\', "/"));

    match warehouse_utils::warehouse_mode() {
        Ok(WarehouseMode::Sparse) => format!(
            "{}; the warehouse is recorded as sparse, and Forklift reads a missing fetch ledger as an empty one, \
            as it would with no taint, so \"forklift scope fetch\" widens only what the base of the bay it runs in \
            and the pallets' heads reach; after that, a head no pallet holds, whether fetched earlier or left by a \
            pallet's move or removal, may be refused as incomplete",
            lost
        ),
        Ok(WarehouseMode::Full) => {
            format!("{}; the warehouse is recorded as full, which keeps no fetch ledger", lost)
        }
        Ok(WarehouseMode::Cache) => {
            format!("{}; the warehouse is recorded as a cache, which keeps no fetch ledger", lost)
        }
        Err(error) => format!(
            "{}, and the warehouse's mode, which says whether it keeps one, does not read ({})",
            lost,
            error.trim_end_matches('.')
        ),
    }
}

/// The note for a resolved [`VanishedClass::MirrorRoots`]: what reading the record as empty gives
/// up, and what records it again.
fn lost_mirror_roots_note(relative: &Path) -> String {
    format!(
        "the git mirror's roots record \"{}\" is gone; Forklift reads a missing one as an empty one, as it \
        would with no taint, so the record no longer keeps the history it named from gc, and a later mirror run \
        records a root again only for a pallet it exports",
        relative.to_string_lossy().replace('\\', "/")
    )
}

/// The bays folder's entry named exactly `name`: `None` when there is none, else whether it is a
/// real folder rather than a link or a file.
fn bay_state_entry(name: &str) -> Result<Option<bool>, String> {
    let folder = forklift_root().join(crate::globals::FOLDER_NAME_BAYS_ROOT);

    match std::fs::symlink_metadata(&folder) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => {}
    }
    for entry in file_utils::read_directory(&folder)? {
        let entry = entry.map_err(|e| format!("Error while reading a bay entry: {}", e))?;

        if entry.file_name() == std::ffi::OsStr::new(name) {
            return Ok(Some(file_utils::get_symlink_metadata_for_path(&entry.path())?.is_dir()));
        }
    }

    Ok(None)
}

/// A record of a consolidation or pick in progress whose loss heal resolves with a note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InProgressRecord {
    State,
    Skeleton,
    Pick,
}

impl InProgressRecord {
    /// The record in a sentence.
    fn what(self) -> &'static str {
        match self {
            InProgressRecord::State => "consolidation state",
            InProgressRecord::Skeleton => "consolidation skeleton",
            InProgressRecord::Pick => "pick state",
        }
    }
}

/// The way out a lost skeleton's note names for what stands beside it.
enum Step {
    /// None is named.
    Nothing,
    /// The Forklift that wrote the state beside it.
    Newer,
    /// This command, run in that checkout.
    Run(&'static str),
}

/// A resolved [`VanishedClass::MergeRecord`] or [`VanishedClass::MergeRecordCopy`]: the record,
/// whether it is the copy, and whose it is, read from its path.
struct LostMergeRecord {
    record: InProgressRecord,
    copy: bool,
    /// The bay's name, or `None` for the warehouse's own working tree.
    bay: Option<String>,
    /// The path, root-relative, with "/" between its names.
    path: String,
}

impl LostMergeRecord {
    fn of(relative: &Path) -> LostMergeRecord {
        let names: Vec<String> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        let bay = match names.as_slice() {
            [bays, name, _] if bays == crate::globals::FOLDER_NAME_BAYS_ROOT => Some(name.clone()),
            _ => None,
        };
        let last = names.last().map(String::as_str);
        let (record, copy) = match last.unwrap_or_default() {
            merge_utils::FILE_NAME_SKELETON => (InProgressRecord::Skeleton, false),
            merge_utils::FILE_NAME_SKELETON_COPY => (InProgressRecord::Skeleton, true),
            merge_utils::FILE_NAME_CONSOLIDATION_COPY => (InProgressRecord::State, true),
            cherry_pick_utils::FILE_NAME_CHERRY_PICK => (InProgressRecord::Pick, false),
            cherry_pick_utils::FILE_NAME_CHERRY_PICK_COPY => (InProgressRecord::Pick, true),
            _ => (InProgressRecord::State, false),
        };

        LostMergeRecord { record, copy, bay, path: names.join("/") }
    }
}

/// The note for a [`LostMergeRecord`]. It says what the record's absence reads as and what it read
/// beside it: the skeleton beside a lost state, the state beside a lost skeleton, an operation
/// marker. For a checkout other than the one heal runs in, it names the way out there: heal where a
/// marker stands; beside a lost skeleton, the step the refusal over that state names
/// (`merge_state_heal::damaged_step_in`), or the Forklift that wrote a newer state. The checkout heal
/// runs in recovers its own marker after the taint recovery, and has judged its own merge records
/// before it (`merge_state_heal::repair`), so its notes name neither.
fn lost_merge_record_note(lost: &LostMergeRecord) -> String {
    let record = lost.record.what();
    let path = &lost.path;
    let (which, dir, there) = match &lost.bay {
        Some(name) => (
            format!("bay \"{}\"", name),
            bay_utils::bay_state_dir(name),
            "the bay's working directory",
        ),
        None => {
            ("the warehouse's own working tree".to_string(), forklift_root(), "that working tree")
        }
    };

    if lost.copy {
        return format!(
            "the copy of the {} of {} (\"{}\") is gone; only heal reads a copy, to write a damaged record back",
            record, which, path
        );
    }

    let active = dir == crate::globals::bay_root();
    let marker_stands = operation_utils::marker_stands_in(&dir);
    let marker = match !active && marker_stands {
        true => Some(format!(
            "an interrupted operation's marker stands in that checkout, and the way out is \"forklift heal\" run in {}",
            there
        )),
        false => None,
    };

    // A lost state's tail: heal run there where a marker stands in another checkout, nothing where
    // one stands in this checkout (its recovery follows), else the command that records one, run
    // again if it failed (`who`, or any such command where it is `None`).
    let state_tail = |marker: Option<String>, who: Option<&str>| match (marker, marker_stands) {
        (Some(marker), _) => format!("; {}", marker),
        (None, true) => String::new(),
        (None, false) => format!(
            "; if {} failed there before this heal, run it again",
            who.unwrap_or("a command that records one")
        ),
    };

    match lost.record {
        InProgressRecord::State => {
            // `merge_utils::state_present` counts a skeleton alone as a consolidation in progress. The
            // note says what stands as heal reads it here; a marker's recovery may change it after.
            let reads = match std::fs::symlink_metadata(dir.join(merge_utils::FILE_NAME_SKELETON))
                .is_ok()
            {
                true => "a consolidation skeleton still stands beside it",
                false => {
                    "that checkout reads as having no consolidation in progress, as it would with no taint"
                }
            };
            format!(
                "the {} of {} (\"{}\") is gone; {}{}",
                record,
                which,
                path,
                reads,
                state_tail(marker, None)
            )
        }
        // A missing pick state reads as no pick in progress (`cherry_pick_utils::read_state_in`). Where
        // no marker stands, the one command whose failed write of one can be left is an undo putting a
        // pick back (`journal_utils::restore_refs`): the pick writes it under its marker, which a
        // failure leaves standing. Heal also writes one back from its copy
        // (`merge_state_heal::repair`), but an absence is never written back, so it is not named.
        InProgressRecord::Pick => format!(
            "the {} of {} (\"{}\") is gone; that checkout reads as having no pick in progress, as it would with no \
            taint{}",
            record,
            which,
            path,
            state_tail(marker, Some("a \"forklift undo\" putting a pick back"))
        ),
        InProgressRecord::Skeleton => {
            // The way out where no marker stands: the step for the record the refusal over this
            // state names. A state that does not read is judged first, a usable one's skeleton next.
            let state = dir.join(merge_utils::FILE_NAME_CONSOLIDATION);
            let (beside, step) = match merge_utils::read_record_bytes(&state) {
                Ok(None) => ("no consolidation state stands beside it".to_string(), Step::Nothing),
                Ok(Some(bytes)) => match merge_utils::parse_consolidation_state(&bytes) {
                    Ok(state) => (
                        "a consolidation state that reads stands beside it".to_string(),
                        Step::Run(merge_state_heal::damaged_step_in(
                            &dir,
                            merge_state_heal::MergeRecord::Skeleton,
                            Some(&state.skeleton_digest),
                        )),
                    ),
                    Err(merge_utils::Unusable::Newer(reason)) => (
                        format!(
                            "the consolidation state beside it {}",
                            reason.trim_end_matches('.')
                        ),
                        Step::Newer,
                    ),
                    Err(merge_utils::Unusable::Damaged(reason)) => (
                        format!(
                            "the consolidation state beside it {}",
                            reason.trim_end_matches('.')
                        ),
                        Step::Run(merge_state_heal::damaged_step_in(
                            &dir,
                            merge_state_heal::MergeRecord::State,
                            None,
                        )),
                    ),
                },
                Err(Ok(reason)) => (
                    format!("the consolidation state beside it {}", reason.trim_end_matches('.')),
                    Step::Run(merge_state_heal::damaged_step_in(
                        &dir,
                        merge_state_heal::MergeRecord::State,
                        None,
                    )),
                ),
                Err(Err(error)) => (
                    format!(
                        "the consolidation state beside it does not read ({})",
                        error.trim_end_matches('.')
                    ),
                    Step::Nothing,
                ),
            };
            let tail = match (marker, step) {
                (Some(marker), _) => format!("; {}", marker),
                // A newer state's way out is the same from every checkout.
                (None, Step::Newer) => "; the way out is the Forklift that wrote it".to_string(),
                (None, Step::Run(step)) if !active => {
                    format!("; the way out is \"{}\" run in {}", step, there)
                }
                (None, _) => String::new(),
            };
            format!("the {} of {} (\"{}\") is gone, and {}{}", record, which, path, beside, tail)
        }
    }
}

/// The meta pallet `relative`'s final name is, one of [`META_PALLET_NAMES`], or `None`.
///
/// [`META_PALLET_NAMES`]: crate::util::meta_tree::META_PALLET_NAMES
fn meta_pallet_name(relative: &Path) -> Option<&'static str> {
    let name = relative.file_name()?;
    crate::util::meta_tree::META_PALLET_NAMES
        .iter()
        .copied()
        .find(|known| std::ffi::OsStr::new(known) == name)
}

/// How a meta pallet's ref settles when it and its copy are both gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LostPair {
    /// Resolved: the pallet reads as never written, as it would with no taint.
    Resolve,
    /// Resolved, the note naming the office's way back where the trust file holds an anchor:
    /// beside one, every reader that checks the office refuses it unborn. An anchor does not say
    /// the office was written, since an enrollment stopped between its writes leaves the same
    /// state, so it chooses the note only.
    OfficeStep,
    /// Kept. For `@redactions`, reading as never written drops what its cells refuse, and no
    /// record heal can read settles whether it was written: the record of applied redactions
    /// reads empty when it is lost too, and heal rebuilds a damaged one before this runs.
    Keep,
}

/// The [`LostPair`] settling of meta pallet `name`, or `None` for a name that is no meta
/// pallet's. Every name in [`META_PALLET_NAMES`] has one (a test iterates them).
///
/// [`META_PALLET_NAMES`]: crate::util::meta_tree::META_PALLET_NAMES
fn meta_lost_pair(name: &str) -> Option<LostPair> {
    match name {
        crate::util::office_utils::OFFICE_PALLET_NAME => Some(LostPair::OfficeStep),
        crate::util::redaction_utils::REDACTIONS_PALLET_NAME => Some(LostPair::Keep),
        crate::util::manifest_utils::MANIFEST_PALLET_NAME
        | crate::util::haul_utils::HAUL_PALLET_NAME
        | crate::util::tag_utils::TAGS_PALLET_NAME
        | crate::util::kv_utils::KV_PALLET_NAME => Some(LostPair::Resolve),
        _ => None,
    }
}

/// How a record of meta pallet `name`'s ref or copy settles when both are gone: `Ok` with the
/// note for a record that resolves, the same whichever file was recorded; `Err` with the reason
/// it stays, which the caller words around the path it holds. It says nothing of why the two are
/// gone, which nothing here can tell: a failed first write and an established pallet that lost
/// both read alike.
fn lost_meta_pair(name: &str) -> Result<String, String> {
    let reference = format!("{}/{}", pallet_utils::FOLDER_NAME_META_ROOT, name);
    let gone = format!(
        "the ref of meta pallet \"{}\" (\"{}\") and its copy are both gone",
        name, reference
    );
    let never_written = || {
        format!(
            "{}, so the pallet reads as never written, as it would with no taint. If a write to it just failed, run that \
        write again. Any history it had is not reachable from here",
            gone
        )
    };
    match meta_lost_pair(name) {
        Some(LostPair::Resolve) => Ok(never_written()),
        Some(LostPair::OfficeStep) => match crate::util::office_utils::read_trust_anchor_in(
            crate::util::office_utils::TrustReadMode::Checked,
        ) {
            Ok(Some(_)) => Ok(format!(
                "{}, beside the trust file's anchor, so the office pallet reads as unborn. {}",
                gone,
                crate::util::office_utils::office_unborn_step()
            )),
            Ok(None) => Ok(never_written()),
            Err(error) => Err(format!(
                "beside trust state heal does not accept ({})",
                error.trim_end_matches('.')
            )),
        },
        Some(LostPair::Keep) => Err("a loss heal does not settle for this pallet".to_string()),
        None => Err("a name that is no meta pallet's".to_string()),
    }
}

/// Why `state`, read at the other record of a meta pallet's head beside one that vanished (never
/// through a link), does not stand in for the lost one: `None` when it is a file holding a head.
fn meta_partner_lacks_head(state: Result<pallet_utils::MetaCopyState, String>) -> Option<String> {
    match state {
        Ok(pallet_utils::MetaCopyState::Bytes(bytes)) => {
            match pallet_utils::parse_ref_bytes(&bytes) {
                Some(_) => None,
                None => Some("does not hold a head either".to_string()),
            }
        }
        Ok(pallet_utils::MetaCopyState::Absent) => Some("is lost too".to_string()),
        Ok(pallet_utils::MetaCopyState::Other) => Some("is not a file".to_string()),
        Err(error) => Some(format!("cannot be read ({})", error)),
    }
}

/// What stands at the user ref a keepsake was taken from (see [`keepsake_ref_standing`]).
#[derive(Debug, PartialEq, Eq)]
enum KeepsakeRef {
    /// The ref of this pallet stands as a file, read with no link on the way.
    Stands(String),
    /// No ref file of a pallet whose slot the keepsake is.
    NoRef,
    /// A link stands at `link`, a folder on the way to `pallet`'s ref, whatever it points to (a
    /// folder, a file, nothing, or itself): every reader refuses a ref read through it, so it is no
    /// ref this warehouse reads.
    BehindLink { pallet: String, link: PathBuf },
}

/// What stands at the user ref a keepsake at `relative` (`removed-refs/<…>`) was taken from: the
/// one pallet whose slot the keepsake's single name is (`ref_heal::kept_pallet`). The way to the
/// ref is judged first ([`pallet_utils::link_on_the_way`]): a first link on the way, whatever it
/// points to, is [`KeepsakeRef::BehindLink`]. A way with no link reaches the ref's own reading: a
/// file is [`KeepsakeRef::Stands`]; the path being no pallet's slot, or a link, a folder or nothing
/// at the ref, is [`KeepsakeRef::NoRef`]. A state that cannot be read, the way to the ref included,
/// is an error, never taken for an answer.
fn keepsake_ref_standing(relative: &Path) -> Result<KeepsakeRef, String> {
    let names: Vec<String> = relative
        .components()
        .skip(1)
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    let [name] = names.as_slice() else {
        return Ok(KeepsakeRef::NoRef);
    };
    let Some(pallet) = crate::util::ref_heal::kept_pallet(name) else {
        return Ok(KeepsakeRef::NoRef);
    };

    let path = pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, &pallet);
    if let Some(link) = pallet_utils::link_on_the_way(&path)? {
        return Ok(KeepsakeRef::BehindLink { pallet, link });
    }
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => Ok(KeepsakeRef::Stands(pallet)),
        Ok(_) => Ok(KeepsakeRef::NoRef),
        // As `pallet_utils::does_pallet_exist` reads them: a ref under a parent that is a file,
        // or at a name the host cannot hold, is not there.
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::NotADirectory
                    | std::io::ErrorKind::InvalidFilename
            ) =>
        {
            Ok(KeepsakeRef::NoRef)
        }
        Err(error) => Err(format!("\"{}\": {}", path.to_string_lossy(), error)),
    }
}

/// Sync the nearest directory above `relative` (under `root`) that still exists: a removed nested
/// pallet's emptied parent folders may be gone too, and the first surviving one holds the last
/// entry the removal changed.
fn sync_nearest_ancestor(root: &Path, relative: &Path) -> Result<(), String> {
    sync_nearest_ancestor_when(cfg!(unix) && file_utils::fsync_enabled(), root, relative)
}

/// [`sync_nearest_ancestor`], told whether a folder sync does anything here (`syncs`). A recorded
/// path that is not plain names is refused on every arm. Where a sync does nothing (off unix, or
/// with syncs turned off), nothing is probed either: a folder that cannot be examined must not
/// fail a sync that would not have run.
///
/// The folder synced is the deepest one the recorded names open, and [`file_utils::sync_dir_within`]
/// syncs every folder above it up to `root`, by spelling. Any folder that could hold the entry is
/// one of those: a name a volume opens under another spelling (case, Unicode normalization), or a
/// link, is synced as the folder it opens, and the folder listing it exactly as one above it.
fn sync_nearest_ancestor_when(syncs: bool, root: &Path, relative: &Path) -> Result<(), String> {
    if let Some(odd) = relative
        .components()
        .find(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(format!(
            "the recorded path \"{}\" holds \"{}\", which is not a plain name",
            relative.to_string_lossy(),
            odd.as_os_str().to_string_lossy()
        ));
    }

    if !syncs {
        return Ok(());
    }

    file_utils::sync_dir_within(&nearest_opened_ancestor(root, relative)?, root)
}

/// The deepest folder above `relative` (under `root`, every component a plain name) that opens as
/// a folder, links followed.
///
/// The search goes up only on an answer that proves the spelling opens no folder: the lookup
/// finished and found nothing (`NotFound`, a dangling link included, even where its target is only
/// away), found a non-folder on the way (`NotADirectory`), or opened something that is not a
/// folder. Every other answer leaves the lookup unfinished, so the folder may stand and hold the
/// entry, and it is an error that keeps the record: no permission, an I/O error, and the host's
/// limits, a spelling too long to pass or a link chain the host stopped following (a true loop and
/// a chain over the hop limit answer alike). A record names a spelling the host could pass when it
/// was written, so a limit met now means the root or the host has changed since.
///
/// With no folder standing, `root` itself, spelled exactly, so a sync fault or record keyed by the
/// root's path matches it (not `root` with a trailing separator).
fn nearest_opened_ancestor(root: &Path, relative: &Path) -> Result<PathBuf, String> {
    let mut dir = relative.parent().filter(|parent| !parent.as_os_str().is_empty());

    while let Some(candidate) = dir {
        let absolute = root.join(candidate);

        match std::fs::metadata(&absolute) {
            Ok(metadata) if metadata.is_dir() => return Ok(absolute),
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(format!("\"{}\": {}", absolute.to_string_lossy(), error)),
        }

        dir = candidate.parent().filter(|parent| !parent.as_os_str().is_empty());
    }

    Ok(root.to_path_buf())
}

/// Every durable ref source's roots for the closure walk (§3.2: "every durable ref source", never
/// the registration ledger) — see the module doc comment.
struct WalkRoots {
    /// Parcel hashes to walk ancestry-and-tree-closure from, as user history: every user pallet
    /// head, the warehouse's parked parcels, and every parcel a bay's in-progress consolidation or
    /// cherry-pick records. A hash
    /// here that is itself absent is treated as an ordinary dangling reference — see
    /// [`walk_closure_for`]. Every one of these is a ref THIS warehouse's own commands set, so its
    /// absence is genuine local loss, never "maybe never fetched" — unlike [`Self::pin_parcels`]
    /// below.
    parcels: Vec<String>,
    /// Every meta pallet head, walked as meta history ([`WalkClass::Meta`]) and otherwise like
    /// [`Self::parcels`].
    meta_heads: Vec<String>,
    /// Every tag as `(name, subject)` — **never walked** (FORK-83). A tag is not a gc root, so
    /// nothing only a tag reaches may hold a taint open, and an absent subject (collected, or
    /// never fetched by a sparse clone) can never be resolved anyway. These are read only so
    /// [`walk_closure_for`] can name an absent subject in a note
    /// ([`WalkClosureOutcome::never_held_tags`]).
    tag_subjects: Vec<(String, String)>,
    /// Why the tags could not be read, if they could not (FORK-83). Tags feed notes only, so an
    /// unreadable `@tags` pallet must never abort heal: it leaves `tag_subjects` empty and
    /// becomes a note. A lost object in the `@tags` history is still reported, because the
    /// `@tags` pallet head is an ordinary root the walk itself descends.
    tags_unread: Option<String>,
    /// Every trust-pin root — the trust anchor's adopted head, its enrollment boundary, and every
    /// key's revocation distrust boundary — paired with its own
    /// [`office_utils::PinAbsencePolicy`] (see [`office_utils::collect_trust_pin_roots`]), walked
    /// by the same queue and drain as [`Self::parcels`] above (unified since PR #120 round 2 — see
    /// [`walk_closure_for`]'s own doc comment for why one shared drain, rather than the previous
    /// two, is what makes the per-entry policy correct). Unlike an ordinary ref root, a `Gap`-
    /// policy trust boundary can legitimately *name* a head this warehouse never actually fetched:
    /// `office enroll`/`office revoke` snapshot a remote's or a revoker's *declared* pallet heads
    /// by hash, not by pulling their history first (DESIGN.html §8.7/§8.11). So an absent
    /// `Gap`-policy hash is never fed to `sink` and never enters `referenced` (unless it is itself
    /// a hunted `targets` member — see below) **unless some other, genuine ancestry edge also
    /// reaches it** — see [`walk_closure_for`]'s own doc comment for exactly when that applies,
    /// and its residual honesty note (indistinguishable here from a pin lost to real corruption).
    /// A **present** pin root's own ancestry and tree are still walked with the walk's ordinary
    /// tolerance, exactly like any other reachable parcel — the gc⊆heal superset invariant (see
    /// this struct's own home, [`collect_walk_roots`]'s doc comment) requires it.
    pin_parcels: Vec<(String, office_utils::PinAbsencePolicy)>,
    /// The head every haul not yet merged proposes ([`GcRootSources::haul_heads`]), walked like a
    /// `Gap`-policy pin: a haul opened elsewhere declares a head this warehouse may never have
    /// fetched, so its absence is never reported as a dangling reference. No note names one
    /// either: `haul consolidate` says so when it needs the head. Like a `Gap` pin, this cannot tell a
    /// head never fetched from one held here and then lost to damage: both read as absent.
    haul_heads: Vec<String>,
    /// The head every tombstone of a served root holds ([`GcRootSources::tombstone_heads`]), walked
    /// like [`Self::parcels`]: it was a ref of this warehouse, which held its whole history (a
    /// served root is never sparse), so a parcel missing under it is reported, never read as a gap.
    tombstone_heads: Vec<String>,
    /// The parcels the git mirror's roots record names ([`GcRootSources::mirror_roots`]), walked
    /// like [`Self::haul_heads`]: the record keeps history the remote can serve again, so a parcel
    /// it names that is absent here is a gap, never a dangling reference.
    mirror_roots: Vec<String>,
    /// Object hashes a staged inventory shard (of any bay) references directly (never through a
    /// parcel), with the entry's type (so a chunked file's recipe is still descended into for its
    /// chunks).
    shard_referenced: Vec<(String, DirEntryType)>,
    /// Plain-language notes about any source [`collect_walk_roots`] had to skip this run rather
    /// than abort on: a bay whose `parked`/`consolidation` state could not be read
    /// (`bay_utils::BayReadPolicy::Tolerate`), or the office record backing every revoked key's
    /// own `distrust_boundary` pin (`office_utils::TrustPinReadPolicy::Tolerate`) — see
    /// [`collect_walk_roots`]'s own doc comment. Empty unless at least one source had to be
    /// skipped; a skipped bay contributes no roots to [`Self::parcels`], and a skipped office
    /// record contributes no roots to [`Self::pin_parcels`] beyond the trust anchor's own
    /// `adopts`/`boundary` pins (which come from the local trust file, not the office record, and
    /// so are unaffected).
    degraded_sources: Vec<String>,
    /// [`GcRootSources::unread_refs`].
    unread_refs: Vec<String>,
}

/// The command a note about a ref that does not read is shown in: inside heal, a read's way out
/// that is to run heal is left out of the note, since heal is the command already running.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NotedIn {
    Heal,
    Other,
}

/// Every user and every meta pallet head, for [`gc_root_sources`] and [`durable_root_sources`]. A
/// ref that cannot be read is an error under `FailClosed`, and a note in `degraded` under
/// `Tolerate`, which quotes the read's refusal with its way out unless `noted_in` is heal and the
/// way out is to run heal.
///
/// A meta ref that reads also yields its copy's head, in every mode, when the copy parses and
/// names another head: a crash or a failed restore can leave the copy ahead of its ref, and its
/// head must outlive the grace period until the copy is mended. A copy that does not parse adds
/// nothing and fails nothing; one that cannot be read is an error under `FailClosed` and a note
/// under `Tolerate`, as a ref is. The copy of a ref that does not read is not consulted here.
///
/// `users` says which user refs are read: none at [`UserRefs::Skip`], where only the meta
/// namespace is; at [`UserRefs::AndCopies`] also every held head a copy of a user ref whose file
/// is gone names, returned apart ([`user_copy_heads`]).
///
/// # Returns
/// * `Ok((user_heads, copy_heads, meta_heads))` - The user pallet heads (empty under
///   [`UserRefs::Skip`]), the copies' heads (empty but under [`UserRefs::AndCopies`]), and the
///   meta pallet heads with their copies' heads.
/// * `Err(String)` - A ref or copy that cannot be read, where that fails the read.
fn pallet_ref_heads(
    bay_policy: &bay_utils::BayReadPolicy,
    users: UserRefs,
    noted_in: NotedIn,
    degraded: &mut Vec<String>,
    unread: &mut Vec<String>,
) -> Result<RefHeads, String> {
    let mut parcels: Vec<String> = Vec::new();
    let mut meta_heads: Vec<String> = Vec::new();

    let namespaces: &[pallet_utils::PalletNamespace] = match users {
        UserRefs::AndCopies | UserRefs::Only => {
            &[pallet_utils::PalletNamespace::User, pallet_utils::PalletNamespace::Meta]
        }
        UserRefs::Skip => &[pallet_utils::PalletNamespace::Meta],
    };

    // A ref that cannot be read is a degraded source under `Tolerate`, as an unreadable bay is:
    // heal walks past it (and rebuilds it, when it is a user ref), and its negative answers clear nothing that run.
    for &namespace in namespaces {
        for name in pallet_utils::list_pallets_in(namespace)? {
            let head = match pallet_utils::get_pallet_head_in(namespace, &name) {
                Ok(head) => head,
                Err(e) => match bay_policy {
                    bay_utils::BayReadPolicy::FailClosed => return Err(e),
                    bay_utils::BayReadPolicy::Tolerate => {
                        let wire =
                            pallet_utils::PalletRef { namespace, name: name.clone() }.to_wire();
                        let said = match crate::error::deframe(&e) {
                            Some((_, message, next_step))
                                if noted_in == NotedIn::Heal
                                    && next_step == pallet_utils::HEAL_STEP =>
                            {
                                message.into_owned()
                            }
                            _ => crate::error::CoreError::from(e).to_string(),
                        };
                        degraded.push(format!(
                            "the ref of pallet \"{}\" could not be read this run ({}); what only it \
                            reaches was treated as held by nothing rather than blocking this command.",
                            wire, said
                        ));
                        unread.push(wire);
                        None
                    }
                },
            };

            match (namespace, head) {
                (pallet_utils::PalletNamespace::User, Some(head)) => parcels.push(head),
                (pallet_utils::PalletNamespace::Meta, Some(head)) => {
                    let copy = match pallet_utils::read_meta_copy_state(&name) {
                        Ok(pallet_utils::MetaCopyState::Bytes(bytes)) => {
                            pallet_utils::parse_ref_bytes(&bytes)
                        }
                        Ok(_) => None,
                        Err(e) => match bay_policy {
                            bay_utils::BayReadPolicy::FailClosed => return Err(e),
                            bay_utils::BayReadPolicy::Tolerate => {
                                degraded.push(format!(
                                    "the copy of pallet \"{}\"'s ref could not be read this run ({}); a head \
                                    only it names was treated as held by nothing rather than blocking this command.",
                                    pallet_utils::PalletRef { namespace, name: name.clone() }.to_wire(), e
                                ));
                                None
                            }
                        },
                    };
                    if let Some(copied) = copy.filter(|copied| *copied != head) {
                        meta_heads.push(copied);
                    }
                    meta_heads.push(head);
                }
                (_, None) => {}
            }
        }
    }

    let copy_heads = match users {
        UserRefs::AndCopies => user_copy_heads(&parcels)?,
        UserRefs::Only | UserRefs::Skip => Vec::new(),
    };

    Ok((parcels, copy_heads, meta_heads))
}

/// [`pallet_ref_heads`]'s heads: the user pallets', the user copies', and the meta pallets'.
type RefHeads = (Vec<String>, Vec<String>, Vec<String>);

/// Which user refs [`pallet_ref_heads`] reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UserRefs {
    /// The refs, and the copies of those whose file is gone: the `FailClosed` roots.
    AndCopies,
    /// The refs alone. Heal's walk and a tombstone repair both read through a copy, and neither
    /// may count one as a holder ([`collect_walk_roots`], [`durable_root_sources`]).
    Only,
    /// None: a reader of meta history alone has no use for a user ref ([`meta_root_heads`]).
    Skip,
}

/// The roots of meta history alone: every meta pallet head, its copy's head among them, and the
/// trust anchor's `Loss` pins ([`GcRootSources::adopted_heads`]), read fail-closed. Only the meta
/// namespace's refs and copies are read: no user ref or copy, nor any bay, haul, tombstone, mirror
/// or shard record [`gc_root_sources`] reads, since none roots meta history.
pub(crate) fn meta_root_heads() -> Result<Vec<String>, String> {
    let (mut degraded, mut unread_refs) = (Vec::new(), Vec::new());
    let (_, _, mut heads) = pallet_ref_heads(
        &bay_utils::BayReadPolicy::FailClosed,
        UserRefs::Skip,
        NotedIn::Other,
        &mut degraded,
        &mut unread_refs,
    )?;
    let trust_pins =
        office_utils::collect_trust_pin_roots(office_utils::TrustPinReadPolicy::FailClosed)?;
    heads.extend(
        trust_pins
            .roots
            .into_iter()
            .filter(|(_, policy)| *policy == office_utils::PinAbsencePolicy::Loss)
            .map(|(hash, _)| hash),
    );
    Ok(heads)
}

/// Every head the store holds that a copy of a user ref whose file is gone names and `ref_heads`
/// lacks, for [`pallet_ref_heads`] under `FailClosed`. Such a copy is exactly what heal's orphan
/// check rebuilds a pallet from (an orphan copy, or the copy of a ref a checkout still stands on),
/// so a reader that deletes or judges loss keeps what each names. The ref path is read as that
/// check reads it ([`pallet_utils::read_file_state`]). A copy whose ref path holds a file is not
/// read: heal sets a copy ahead of its ref back to the ref, so what it names is history heal
/// discards. Nor is one whose ref path holds a folder, which heal never rebuilds from.
///
/// What may hide a copy fails the read: a copy folder, a folder in it or an entry that cannot be
/// read, a link at any of them, a ref path or a copy whose read fails, and a head whose presence
/// cannot be told. A name no pallet can have and an entry gone since the listing name no copy. A
/// copy that names no head, or a head the store does not hold, adds nothing: a removed ref leaves
/// such a copy behind, and rooting its head would make it read as lost.
///
/// A head among `ref_heads` is passed over before its presence is asked, so a copy that names
/// another ref's head costs no presence read: that read is the gated one, which refuses an object
/// stored loose while a taint stands.
fn user_copy_heads(ref_heads: &[String]) -> Result<Vec<String>, String> {
    let (names, findings) = pallet_utils::list_user_copies();
    if let Some(refusal) = findings.iter().find_map(pallet_utils::CopyFinding::refusal) {
        return Err(refusal);
    }

    let mut seen: HashSet<String> = ref_heads.iter().cloned().collect();
    let mut heads: Vec<String> = Vec::new();
    for name in names {
        let path = pallet_utils::copy_durable_path(pallet_utils::PalletNamespace::User, &name);
        let ref_path =
            pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, &name);
        match pallet_utils::read_file_state(&ref_path) {
            Ok(pallet_utils::MetaCopyState::Absent) => {}
            Ok(pallet_utils::MetaCopyState::Bytes(_) | pallet_utils::MetaCopyState::Other) => {
                continue;
            }
            Err(error) => {
                return Err(pallet_utils::unread_copy_ref_path(
                    &name,
                    path.as_path(),
                    &ref_path,
                    &error,
                ));
            }
        }

        let state = pallet_utils::read_file_state(path.as_path())
            .map_err(|error| pallet_utils::unreadable_user_copy(path.as_path(), &error))?;
        let head = match state {
            pallet_utils::MetaCopyState::Bytes(bytes) => pallet_utils::parse_ref_bytes(&bytes),
            pallet_utils::MetaCopyState::Absent | pallet_utils::MetaCopyState::Other => None,
        };
        let Some(head) = head.filter(|head| seen.insert(head.clone())) else { continue };
        if file_utils::is_present_for_sweep(&head)? {
            heads.push(head);
        }
    }

    Ok(heads)
}

/// The roots only durable holders give: every user and meta pallet head, every trust-pin root, and
/// `tombstone_heads`, the heads the caller's own tombstones keep. Read fail-closed, but for a ref
/// that does not read: its head cannot be named, so what only it reaches is left unheld, with a
/// note in `degraded`. Every record that names a head only for a while (journal entries, parked parcels, positions,
/// hauls, the git mirror's roots, staged shards) is left out on purpose: what only such a record
/// reaches is what a tombstone repair must still find unheld, because the record expires.
pub(crate) fn durable_root_sources(tombstone_heads: Vec<String>) -> Result<GcRootSources, String> {
    let mut degraded: Vec<String> = Vec::new();
    let mut unread_refs: Vec<String> = Vec::new();
    let (parcels, copy_heads, meta_heads) = pallet_ref_heads(
        &bay_utils::BayReadPolicy::Tolerate,
        UserRefs::Only,
        NotedIn::Other,
        &mut degraded,
        &mut unread_refs,
    )?;
    let trust_pins =
        office_utils::collect_trust_pin_roots(office_utils::TrustPinReadPolicy::FailClosed)?;

    Ok(GcRootSources {
        parcels,
        copy_heads,
        meta_heads,
        haul_heads: Vec::new(),
        tombstone_heads,
        mirror_roots: Vec::new(),
        pin_parcels: trust_pins.roots,
        shard_leaves: Vec::new(),
        degraded,
        unread_refs,
    })
}

/// [`gc_root_sources`]'s result — see that function's own doc comment.
pub(crate) struct GcRootSources {
    /// Every user pallet head plus every readable bay's base, parked parcels and in-progress
    /// consolidation and cherry-pick parcels.
    pub parcels: Vec<String>,
    /// Read `FailClosed` only: every held head that a copy of a user ref whose file is gone names
    /// and no user pallet head does ([`user_copy_heads`]). Kept apart from [`Self::parcels`]
    /// because no ref holds it: a prune keeps its history in a class of its own, which lifting
    /// cannot free.
    pub copy_heads: Vec<String>,
    /// Every meta pallet head. With [`Self::adopted_heads`], the only roots of meta history
    /// ([`WalkClass`]).
    pub meta_heads: Vec<String>,
    /// The head every haul not yet merged proposes ([`haul_utils::unmerged_haul_heads`]). Kept
    /// apart from [`Self::parcels`] because a haul opened elsewhere *declares* its head, which
    /// this warehouse may never have fetched: its absence is a gap, never lost data.
    pub haul_heads: Vec<String>,
    /// The head every tombstone of a served root holds ([`tombstone_utils::tombstone_heads`]): a
    /// pallet deleted there keeps its last head for the clones that pruned against it. Kept apart
    /// from [`Self::parcels`] like [`Self::haul_heads`], since it is read under `bay_policy`.
    pub tombstone_heads: Vec<String>,
    /// Every parcel the git mirror's roots record names ([`mirror_utils::read_mirror_roots`]):
    /// where each mirrored pallet's next export starts. Kept apart from [`Self::parcels`] for the
    /// reason [`Self::haul_heads`] is: the remote holds that history, so its absence here is a
    /// gap, never lost data.
    pub mirror_roots: Vec<String>,
    /// Every trust-pin root this call could establish, each paired with its own
    /// [`office_utils::PinAbsencePolicy`] — see [`gc_root_sources`]'s own doc comment for why the
    /// policy tag rides along instead of being stripped here.
    pub pin_parcels: Vec<(String, office_utils::PinAbsencePolicy)>,
    /// Every object hash a staged inventory shard of any bay references directly (never through
    /// a parcel), with the entry's type so a chunked file's recipe can be descended for its
    /// chunks. Staged content is reachable from nothing else until it is stacked, so a live set
    /// without these leaves would let gc or a repack delete a user's loaded-but-unstacked work
    /// (FORK-156).
    pub shard_leaves: Vec<(String, DirEntryType)>,
    /// One plain-language note per haul, bay, mirror roots record or office-record read this call
    /// had to skip rather than abort on: a haul, bay or mirror note only under `bay_policy`'s
    /// `Tolerate`, an office-record note only under `pin_policy`'s.
    pub degraded: Vec<String>,
    /// The wire name of every pallet ref whose head could not be read, each also noted in
    /// `degraded`: what only that ref reaches stays unheld until the ref reads again.
    pub unread_refs: Vec<String>,
}

impl GcRootSources {
    /// Every parcel a walk starts from: [`Self::parcels`], the copies' heads, the meta pallet
    /// heads, the haul, tombstone and mirror heads, and the trust-pin parcels.
    pub fn heads(&self) -> Vec<String> {
        // Taken apart in full, so a root field added later is placed here before this compiles.
        let Self {
            parcels,
            copy_heads,
            meta_heads,
            haul_heads,
            tombstone_heads,
            mirror_roots,
            pin_parcels,
            // Not parcels: leaves a walk takes by type, and notes.
            shard_leaves: _,
            degraded: _,
            unread_refs: _,
        } = self;
        let mut heads = parcels.clone();
        heads.extend(copy_heads.iter().cloned());
        heads.extend(meta_heads.iter().cloned());
        heads.extend(haul_heads.iter().cloned());
        heads.extend(tombstone_heads.iter().cloned());
        heads.extend(mirror_roots.iter().cloned());
        heads.extend(pin_parcels.iter().map(|(hash, _)| hash.clone()));
        heads
    }

    /// The office heads the trust anchor's re-geneses adopted, the only pins of meta history: they
    /// alone are held under [`office_utils::PinAbsencePolicy::Loss`].
    pub fn adopted_heads(&self) -> Vec<String> {
        self.pin_parcels
            .iter()
            .filter(|(_, policy)| *policy == office_utils::PinAbsencePolicy::Loss)
            .map(|(hash, _)| hash.clone())
            .collect()
    }
}

/// The pallet-head, bay-scoped-parcel, trust-pin and staged-shard root sources shared, hash for
/// hash, between [`gc_utils::collect_live_set`](crate::util::gc_utils::collect_live_set), this
/// module's own [`collect_walk_roots`], and `prune_utils`' retained set. Assembling all four in
/// one place means a source added for one caller reaches every caller, so none can silently break
/// the superset invariant [`collect_walk_roots`]'s own doc comment states in full (that is still
/// the single place the invariant is stated; this comment only covers the portion this helper
/// itself is responsible for).
///
/// `pin_parcels` is returned separately from `parcels` (never merged) because the two callers need
/// different things from it: gc's own
/// [`gc_utils::collect_reachable_for_sweep`](crate::util::gc_utils::collect_reachable_for_sweep)
/// folds every root into one undifferentiated walk — no policy distinction needed there, an absent
/// root is just a gap either way (one an unreadable pack index might hold fails the walk, whatever
/// its source), see `collect_live_set`'s own doc comment — so its caller simply drops the
/// [`office_utils::PinAbsencePolicy`] tag and concatenates the two lists; [`collect_walk_roots`]'s
/// own caller ([`walk_closure_for`]) needs to keep that tag, to apply the per-entry gap-vs-report
/// rule (see that function's own doc comment).
///
/// `bay_policy`/`pin_policy` let each caller keep its own fail-closed/tolerant contract — see
/// [`bay_utils::BayReadPolicy`] and [`office_utils::TrustPinReadPolicy`] for the full reasoning
/// (gc's and prune's `FailClosed`/`FailClosed`, heal's `Tolerate`/`Tolerate`). They govern the
/// bay-scoped parcels and the office record only, and `bay_policy` the hauls' proposed heads too
/// ([`haul_utils::unmerged_haul_heads`]): a haul names its head in a meta cell, not a ref, so a
/// source pallet moved or deleted off that head leaves the haul its only holder. `bay_policy` also
/// governs the git mirror's roots record ([`mirror_utils::read_mirror_roots`]): gc and prune refuse
/// on an unreadable one, and heal, where every refused command is sent, reads past it with a note.
/// Both name the same way out, deleting the record, which drops only history the remote can serve
/// again. The staged
/// shards are always read fail-closed: a shard that exists but cannot be read or parsed may name
/// the only copy of staged work. A shard or folder that vanishes mid-walk is no reference at all
/// and is skipped.
///
/// # Arguments
/// * `bay_dirs`   - The bay-local state dirs to read, in order — the caller's own
///   [`bay_utils::all_bay_state_dirs`] result (a parameter, not an internal
///   enumeration, for the same reason [`bay_utils::collect_bay_scoped_parcel_roots`]
///   takes one: a caller that needs the same dirs for another per-bay source too
///   only lists bays once).
/// * `bay_policy` - What to do with a bay whose state cannot be read.
/// * `pin_policy` - What to do with an unreadable office record backing the revoked-key
///   `distrust_boundary` pins.
/// * `noted_in`   - The command a note about a ref that does not read is shown in.
///
/// # Returns
/// * `Ok(GcRootSources)` - Every pallet head, every haul's proposed head not yet merged, the git
///   mirror's roots, the parked parcels, every readable bay's consolidation roots, every trust-pin root this call could establish, and every staged
///   shard leaf of every bay.
/// * `Err(String)`        - Under either policy's fail-closed branch, if the trust file itself
///   could not be read (always fail-closed regardless of `pin_policy` — see
///   [`office_utils::TrustPinReadPolicy`]), if the git mirror's roots record
///   could not be read under `bay_policy`'s `FailClosed`, or if a staged shard could not be
///   read or parsed (regardless of either policy).
pub(crate) fn gc_root_sources(
    bay_dirs: &[PathBuf],
    bay_policy: bay_utils::BayReadPolicy,
    pin_policy: office_utils::TrustPinReadPolicy,
    noted_in: NotedIn,
) -> Result<GcRootSources, String> {
    let mut degraded: Vec<String> = Vec::new();
    let mut unread_refs: Vec<String> = Vec::new();
    // A user ref's copy is read under `FailClosed` only: see `UserRefs::Only`.
    let users = match bay_policy {
        bay_utils::BayReadPolicy::FailClosed => UserRefs::AndCopies,
        bay_utils::BayReadPolicy::Tolerate => UserRefs::Only,
    };
    let (mut parcels, copy_heads, meta_heads) =
        pallet_ref_heads(&bay_policy, users, noted_in, &mut degraded, &mut unread_refs)?;

    // A haul's proposed head is merged from the recorded hash, whatever its source pallet holds
    // now. Read under `bay_policy`: like a bay's state, it is a record outside the pallet refs
    // that names a head a later command reads.
    let haul_heads = match haul_utils::unmerged_haul_heads() {
        Ok(heads) => heads,
        Err(e) => match bay_policy {
            bay_utils::BayReadPolicy::FailClosed => return Err(e),
            bay_utils::BayReadPolicy::Tolerate => {
                degraded.push(format!(
                    "the hauls could not be read this run ({}); their proposed heads were treated as \
                    held by nothing rather than blocking this command. If a newer forklift wrote them, \
                    upgrade, then run this command again.",
                    e
                ));
                Vec::new()
            }
        },
    };

    // A tombstone is the only holder of a deleted pallet's head in a served root. Read under
    // `bay_policy` like the hauls: gc and prune refuse on a damaged list or mark, heal reads past
    // it. The damage refusal names the operator's repair, which the note keeps.
    let tombstone_heads = match tombstone_utils::tombstone_heads() {
        Ok(heads) => heads,
        Err(e) => match bay_policy {
            bay_utils::BayReadPolicy::FailClosed => return Err(e),
            bay_utils::BayReadPolicy::Tolerate => {
                degraded.push(format!(
                    "the tombstones could not be read this run ({}); the heads of deleted pallets were \
                    treated as held by nothing rather than blocking this command, and nothing was freed.",
                    crate::error::CoreError::from(e)
                ));
                Vec::new()
            }
        },
    };

    let mirror_roots = match mirror_utils::read_mirror_roots() {
        Ok(roots) => roots.into_values().collect(),
        Err(e) => match bay_policy {
            bay_utils::BayReadPolicy::FailClosed => return Err(e),
            bay_utils::BayReadPolicy::Tolerate => {
                degraded.push(format!(
                    "{} Until then, its parcels were treated as held by nothing rather than \
                    blocking this command.",
                    e
                ));
                Vec::new()
            }
        },
    };

    // The parked-work record is the only holder of a parked parcel, and every bay's work is in
    // it. Read under `bay_policy`: gc and prune refuse on a damaged one, heal reads past it.
    match park_utils::parked_parcels() {
        Ok(parked) => parcels.extend(parked),
        Err(e) => match bay_policy {
            bay_utils::BayReadPolicy::FailClosed => return Err(e),
            bay_utils::BayReadPolicy::Tolerate => degraded.push(format!(
                "the parked work could not be read this run ({}); it was treated as holding nothing \
                rather than blocking this command.",
                e
            )),
        },
    }

    let bay_scope = bay_utils::collect_bay_scoped_parcel_roots(bay_dirs, bay_policy)?;
    parcels.extend(bay_scope.roots);
    degraded.extend(bay_scope.degraded);

    let trust_pins = office_utils::collect_trust_pin_roots(pin_policy)?;
    if let Some(note) = trust_pins.degraded {
        degraded.push(note);
    }

    // Staged shards are read fail-closed under either `bay_policy`: an unreadable or unparseable
    // shard aborts the call. For gc that is the only safe answer (a shard it cannot read may
    // reference the only copy of staged work); for heal it is unchanged behaviour.
    let mut shard_leaves: Vec<(String, DirEntryType)> = Vec::new();
    for dir in bay_dirs {
        walk_shard_files(&dir.join(FOLDER_NAME_INVENTORY_ROOT), &mut shard_leaves)?;
    }

    Ok(GcRootSources {
        parcels,
        copy_heads,
        meta_heads,
        haul_heads,
        tombstone_heads,
        mirror_roots,
        pin_parcels: trust_pins.roots,
        shard_leaves,
        degraded,
        unread_refs,
    })
}

/// Collect every durable ref source's roots — see [`WalkRoots`].
///
/// **Warehouse-scale, not bay-scale.** The taint this walk exists to resolve is over the
/// *shared* object store (`forklift_root()`, invariant across every bay) — objects and pallet
/// refs are shared, and so is the parked work, but a bay's staged inventory shards and in-progress
/// consolidation are bay-*local* (`.forklift/bays/<name>/…`; the main tree keeps them directly
/// under `.forklift/`). Answering "is this shared object still referenced by *anything*
/// durable" from only the active bay's local state would under-count references and could clear
/// the taint on (and later let `gc` delete) an object a *different* bay still needs — silent
/// data loss. So every bay-local source below is read across every bay
/// (`bay_utils::all_bay_state_dirs`), never just the active one.
///
/// **Invariant with [`gc_utils::collect_live_set`](crate::util::gc_utils::collect_live_set):**
/// this walk's roots must stay a *superset* of gc's live-set roots (every pallet head, every
/// head a haul not yet merged proposes, the parked parcels, every parcel a bay's in-progress consolidation or cherry-pick records,
/// and every trust-pin root — the shared trust-anchor `adopts` and the heads of its `replaced`, its `boundary` snapshot, and every key's revocation
/// `distrust_boundary`, FORK-81 — every bay's staged inventory shard leaves, FORK-156, and every
/// parcel the git mirror's roots record names, FORK-143), with one exception: the heads the
/// copies of user refs whose file is gone name, which gc keeps and this walk does not root (see
/// [`pallet_ref_heads`]). If
/// gc ever treats an object as live through any other root, this walk must never call the same
/// object safe to drop — otherwise `forklift heal` could clear a taint over an object `forklift
/// gc` would refuse to delete. The exception is safe because heal rebuilds a ref from a copy only
/// at a head whose history verifies, so a taint cleared beneath a copy's head shows up as a
/// refused rebuild, never as a ref set onto a hole. Rooting copies here would instead keep, for as
/// long as a copy stands, the taint on whatever vanished beneath its head, and an unreadable copy
/// would leave the walk incomplete and keep every taint. Both this function and
/// `collect_live_set` call the shared [`gc_root_sources`] for every root (see that function's own
/// doc comment), so the two can drift apart only by the read policy each passes. Tags are read
/// too, but are not roots (FORK-83 — see [`WalkRoots::tag_subjects`]).
/// **A future edit adding a new bay-local or trust-pin ref source should still re-check both
/// callers of [`gc_root_sources`].**
///
/// **Tolerant, unlike `collect_live_set`.** This call passes [`bay_utils::BayReadPolicy::
/// Tolerate`] for the bay-scoped sources, and [`office_utils::TrustPinReadPolicy::Tolerate`] for
/// the office record backing the revoked-key `distrust_boundary` pins — never `FailClosed`:
/// `forklift heal` is the very command a standing taint tells users to run to recover, so a
/// single unreadable bay, or an office record still mid-crash (the ref-advanced-before-parcel-
/// durable window this whole module exists to recover from), must not brick the whole invocation
/// the way either must still brick a *deleting* sweep. An unreadable source is skipped — it
/// contributes no roots — and named in [`WalkRoots::degraded_sources`] instead of aborting the
/// walk.
///
/// **This narrows the root set, which makes the walk's "not referenced" answer *less*
/// trustworthy, never more** — a hash only the skipped source referenced now looks unreferenced,
/// when in fact it is not. Every caller of this walk (through [`closure_references_any`] or
/// [`enumerate_absent_reachable`]) must treat a non-empty [`WalkRoots::degraded_sources`] /
/// [`ClosureWalkResult::degraded_sources`] as "this run's negative answers are not proof" and must
/// not clear or drop anything — object or durable taint record — on their strength; see
/// [`resolve_the_rest`]'s `roots_incomplete` handling and [`rescan_torn_taint`]'s own
/// degraded-source guard for where that rule is actually enforced. `gc_utils::collect_live_set`
/// keeps `FailClosed` unconditionally for both sources; do not change that call site to match
/// this one.
///
/// The undo journal is read by **both** walks only for the heads its delete entries removed (see
/// `bay_utils::collect_bay_scoped_parcel_roots`): an undo puts such a ref back, so its history is
/// live until the entry goes. Every other entry records history for `undo`, never a live
/// reference a future write would resurrect from it.
///
/// Staged inventory shards are enumerated by walking the shard **files on disk**, never the
/// registration ledger (`inventory_utils::ShardLedger`). No writer publishes a shard at an
/// unregistered key, but one can still sit in the store unregistered (damage, a store written
/// before keys were registered first, a power loss that undid an unsynced unlink), and a walk that
/// trusted the ledger would miss whatever such a shard references. Counting it is the safe
/// direction: it can only keep an object, never drop one.
fn collect_walk_roots() -> Result<WalkRoots, String> {
    // `Tolerate`/`Tolerate` — see this function's own doc comment for why heal, unlike gc, must
    // not brick on a single unreadable bay or office record.
    let bay_dirs = bay_utils::all_bay_state_dirs()?;
    let sources = gc_root_sources(
        &bay_dirs,
        bay_utils::BayReadPolicy::Tolerate,
        office_utils::TrustPinReadPolicy::Tolerate,
        NotedIn::Heal,
    )?;

    // Tags are read for notes only, never walked — see `WalkRoots::tag_subjects`.
    let (tag_subjects, tags_unread) = match tag_utils::read_tags() {
        Ok(read) => {
            (read.tags.into_iter().map(|tag| (tag.tag.name, tag.tag.subject)).collect(), None)
        }
        Err(error) => (Vec::new(), Some(error)),
    };

    Ok(WalkRoots {
        parcels: sources.parcels,
        meta_heads: sources.meta_heads,
        tag_subjects,
        tags_unread,
        pin_parcels: sources.pin_parcels,
        haul_heads: sources.haul_heads,
        tombstone_heads: sources.tombstone_heads,
        mirror_roots: sources.mirror_roots,
        shard_referenced: sources.shard_leaves,
        degraded_sources: sources.degraded,
        unread_refs: sources.unread_refs,
    })
}

pub(crate) fn walk_shard_files(
    folder: &Path,
    hashes: &mut Vec<(String, DirEntryType)>,
) -> Result<(), String> {
    let mut data_files = Vec::new();
    walk_shard_data_files(folder, &mut data_files)?;

    for path in data_files {
        // A shard removed between listing and reading (a concurrent `stack` or `unload`)
        // references nothing any more. Any other read error, and every parse error, stays fatal.
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("Error while reading {}: {}", describe_shard(&path), e)),
        };
        let inventory = crate::parser::inventory::inventory_parser::parse_inventory(&bytes)
            .map_err(|e| format!("Error while parsing {}: {}", describe_shard(&path), e))?;

        for (_, item) in inventory.get_items() {
            hashes.push((item.hash.clone(), item.item_type));
        }
    }

    Ok(())
}

/// Whose shard a data file is: the registered key the shard store addresses there, by the
/// metadata of the inventory root holding it.
enum ShardOwner {
    /// The key whose address the shard is at.
    Registered(String),
    /// The metadata was read, and no registered key's address is the shard's.
    Unregistered,
    /// The path is not a shard store address, or that inventory root's metadata could not be read.
    Unknown,
}

/// An inventory root's registered keys, by their shard's address.
type RegisteredShards = HashMap<(String, String), String>;

/// Finds the key whose shard a data file is. Shard paths are hashes, so the key is recovered by
/// hashing each registered key of the inventory root that holds the shard and matching the
/// address; each root's registered addresses are hashed once, however many shards are asked about.
#[derive(Default)]
struct ShardOwners {
    /// Inventory root → shard address → registered key; `None` when its metadata could not be read.
    roots: HashMap<PathBuf, Option<RegisteredShards>>,
}

impl ShardOwners {
    /// Whose shard `shard_path` is.
    ///
    /// # Arguments
    /// * `shard_path` - The shard's data file, at `<inventory root>/inv_/<2 hex>/<62 hex>/data`.
    fn owner(&mut self, shard_path: &Path) -> ShardOwner {
        let name = |path: Option<&Path>| {
            path.and_then(|path| path.file_name()).and_then(|name| name.to_str()).map(String::from)
        };

        let shard_folder = shard_path.parent();
        let fan_out = shard_folder.and_then(Path::parent);
        let store = fan_out.and_then(Path::parent);

        let (Some(shard), Some(fan_out_name), Some(store_name), Some(inventory_root)) =
            (name(shard_folder), name(fan_out), name(store), store.and_then(Path::parent))
        else {
            return ShardOwner::Unknown;
        };

        if store_name != file_utils::FOLDER_NAME_INVENTORY_STORE {
            return ShardOwner::Unknown;
        }

        let registered = self.roots.entry(inventory_root.to_path_buf()).or_insert_with(|| {
            let bytes =
                std::fs::read(inventory_root.join(file_utils::FILE_NAME_INVENTORY_METADATA))
                    .ok()?;
            let entries = record_utils::from_bytes(
                &bytes,
                file_utils::INVENTORY_METADATA_RECORD,
                file_utils::INVENTORY_METADATA_VERSION,
            )
            .ok()?;

            Some(
                entries
                    .iter()
                    .map(|entry| inventory_utils::metadata_entry_to_key(entry))
                    .map(|key| (file_utils::shard_address(key), key.to_string()))
                    .collect(),
            )
        });

        match registered {
            None => ShardOwner::Unknown,
            Some(registered) => registered
                .get(&(fan_out_name, shard))
                .map_or(ShardOwner::Unregistered, |key| ShardOwner::Registered(key.clone())),
        }
    }
}

/// Name a shard for a message by its directory, which its path no longer spells.
fn describe_shard(shard_path: &Path) -> String {
    match ShardOwners::default().owner(shard_path) {
        ShardOwner::Registered(key) => format!(
            "the inventory of folder \"{}\" (shard \"{}\")",
            load_guard_utils::display_path(&key),
            shard_path.to_string_lossy()
        ),
        ShardOwner::Unregistered => format!(
            "the inventory shard \"{}\", which matches no registered directory",
            shard_path.to_string_lossy()
        ),
        ShardOwner::Unknown => format!("the inventory shard \"{}\"", shard_path.to_string_lossy()),
    }
}

/// Recursively enumerate every staged-inventory shard `data` file's absolute path under `folder`
/// (a bay's inventory root) — the on-disk traversal both [`walk_shard_files`] (parses each one for
/// its referenced hashes, step 2's roots) and the §8.3 torn rescan's step 1 (restages each one's
/// own bytes, regardless of content) need identically, so this is the one place that walk is
/// written; the two callers differ only in what they do with the paths this returns.
fn walk_shard_data_files(inventory_root: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
    walk_shard_data_files_below(inventory_root, inventory_root, found)
}

/// Which checkout's staging area `inventory_root` is, for a remedy that must be run there: a walk
/// covers every bay's, and a reset run in another checkout would unstage that checkout's work.
///
/// Made absolute first: the main tree's state folder is the relative `.forklift` when no storage
/// root is set, and its parent would name no checkout at all.
fn staging_area_owner(inventory_root: &Path) -> String {
    let absolute = |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let inventory_root = absolute(inventory_root);
    let state = inventory_root.parent().unwrap_or(&inventory_root);
    let checkout = if state == absolute(&forklift_root()) {
        state.parent().map(Path::to_path_buf)
    } else {
        state
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| bay_utils::read_bay_path(name).ok().flatten())
    };

    match checkout {
        Some(dir) => format!(
            "This staging area belongs to the checkout \"{}\": run the command there.",
            dir.to_string_lossy()
        ),
        None => format!(
            "This staging area belongs to the bay whose state is \"{}\": run the command in that bay's checkout.",
            state.to_string_lossy()
        ),
    }
}

fn walk_shard_data_files_below(
    inventory_root: &Path,
    folder: &Path,
    found: &mut Vec<PathBuf>,
) -> Result<(), String> {
    // A folder absent from the start, or removed while the walk descends (its last shard
    // unstaged concurrently), holds no shards. An inventory root that is a link to a folder out of
    // reach is not absent: what it stages is unknown, so it cannot count as nothing.
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(folder).is_ok() {
                return Err(format!(
                    "{} {}",
                    file_utils::unresolved_inventory_root(folder),
                    staging_area_owner(inventory_root)
                ));
            }
            return Ok(());
        }
        Err(e) => {
            return Err(format!(
                "Error while reading directory \"{}\": {}",
                folder.to_string_lossy(),
                e
            ));
        }
    };

    for entry_result in entries {
        let entry =
            entry_result.map_err(|e| format!("Error while reading directory entry: {}", e))?;
        let path = entry.path();

        // `DirEntry::file_type` does not follow a link. Forklift makes none below an inventory
        // root, so one is damage: entering it would count another folder's files as staged
        // shards, and passing over it would drop whatever the link stands in for from a walk that
        // must see every shard, so the walk stops.
        let kind = entry
            .file_type()
            .map_err(|e| format!("Error while reading \"{}\": {}", path.to_string_lossy(), e))?;

        if kind.is_symlink() {
            return Err(format!(
                "\"{}\" in the staging area is a link, which Forklift never makes there, so it is not followed. {} {}",
                path.to_string_lossy(),
                file_utils::STAGING_DAMAGE_REMEDY,
                staging_area_owner(inventory_root)
            ));
        }

        if kind.is_dir() {
            walk_shard_data_files_below(inventory_root, &path, found)?;
            continue;
        }

        if path.file_name().and_then(|name| name.to_str())
            == Some(file_utils::FILE_NAME_INVENTORY_DATA)
        {
            found.push(path);
        }
    }

    Ok(())
}

/// A closure walk's result, paired with any source [`collect_walk_roots`] had to skip this run
/// rather than abort on — see that function's own doc comment on its `Tolerate` policies.
/// `degraded_sources` is empty unless at least one bay's state, the office record, the fetch scope
/// or the sealed-object record was unreadable; when it is not empty, `hashes` is only as complete as what every *readable* source
/// could contribute — never a reason to treat `hashes` itself as wrong, only as conservative.
pub(crate) struct ClosureWalkResult {
    /// [`closure_references_any`]: the subset of its `targets` actually found referenced.
    /// [`enumerate_absent_reachable`]: every raw-absent (or corrupt-boundary) hash the walk
    /// reached.
    pub hashes: BTreeSet<String>,
    /// [`enumerate_absent_reachable`]: those of `hashes` the walk met as user file content, a blob
    /// or a recipe that is staged or in a tree user history reaches. Empty for
    /// [`closure_references_any`].
    pub file_hashes: BTreeSet<String>,
    /// Plain-language notes, one per degraded source — see [`collect_walk_roots`]'s doc comment.
    pub degraded_sources: Vec<String>,
    /// [`GcRootSources::unread_refs`]: of `degraded_sources`, the pallet refs whose head could not
    /// be read.
    pub unread_refs: Vec<String>,
    /// Plain-language notes, one per node the walk could not descend because only an unreadable
    /// pack index might hold it (FORK-217) — see [`WalkClosureOutcome::unwalked`]. Like
    /// `degraded_sources`, a non-empty list makes `hashes` conservative: a target missing from it
    /// may still be referenced beneath one of these nodes.
    pub unwalked: Vec<String>,
    /// The same nodes as `unwalked`, by hash, each mapped to why it could not be read: the hashes
    /// a caller counts as unreadable, as `forklift heal`'s verdict does.
    pub unwalked_hashes: BTreeMap<String, String>,
    /// Every `Gap`-policy trust-pin root (F6, PR #120 round 2) this run could confirm is
    /// genuinely never held locally: absent, and never resolved by any genuine ancestry edge
    /// either — see [`walk_closure_for`]'s own doc comment for exactly what "confirm" means here.
    /// Never blocking (this is exactly the gap [`WalkRoots::pin_parcels`] already tolerates), but
    /// worth surfacing: a standing gap here is precisely the state `forklift audit` names as an
    /// unresolvable trust boundary the next time it runs, and this is the first point in the
    /// pipeline that actually knows about it. Callers fold this into [`HealOutcome::notes`] on
    /// their `Ok` path only — see [`never_held_pin_note`].
    pub never_held_pins: BTreeSet<String>,
    /// Every tag `(name, subject, why)` that no genuine root reached and whose subject this run
    /// found absent or could not probe — see
    /// [`TagGap`]; a present subject is never listed (FORK-83). Never blocking, folded into notes
    /// on the `Ok` path only — see [`never_held_tag_note`].
    pub never_held_tags: Vec<(String, String, TagGap)>,
    /// [`WalkRoots::tags_unread`], carried through to a note — see [`tags_unread_note`].
    pub tags_unread: Option<String>,
    /// How many objects a redaction this warehouse applied names are absent from the store, which
    /// [`enumerate_absent_reachable`] holds rather than records: counted over the applied record,
    /// reached or not. Zero for every other walk. Folded into a note on the `Ok` path only — see
    /// [`redacted_absent_note`].
    pub redacted_absent: usize,
    /// How many objects the unavailable record lists are absent from the store, which
    /// [`enumerate_absent_reachable`] holds rather than records, counted as `redacted_absent` is.
    /// Zero for every other walk. Folded into a note on the `Ok` path only — see
    /// [`unavailable_absent_note`].
    pub unavailable_absent: usize,
    /// The corrupt-boundary hashes in `hashes` that the walk's own read of the sealed record holds
    /// by hash, a blob's, a tree's or a chunk's (held by hash alone, redacted or withheld), so a caller that
    /// judges loss does not count them lost. Empty for every other walk.
    pub held_corrupt: BTreeSet<String>,
}

/// Walk every durable ref source's closure looking for `targets`, returning the subset actually
/// found referenced. Read-only: see the module doc comment and
/// [`tests::closure_walk_never_touches_a_barrier_or_a_dir_sync`].
///
/// Presence-tolerant (I3) — see the module doc comment. Passes `None` for the sink: this call only
/// ever cares whether a target is referenced, never which hashes the walk found absent along the
/// way, and the `None` also gates off the terminal-leaf/chunk presence stats this call has no use
/// for (the descent guards — parcel, subtree, chunked-leaf's recipe — still run regardless).
pub(crate) fn closure_references_any(
    targets: &BTreeSet<String>,
) -> Result<ClosureWalkResult, String> {
    if targets.is_empty() {
        return Ok(ClosureWalkResult {
            hashes: BTreeSet::new(),
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
            unwalked: Vec::new(),
            unwalked_hashes: BTreeMap::new(),
            never_held_pins: BTreeSet::new(),
            never_held_tags: Vec::new(),
            tags_unread: None,
            redacted_absent: 0,
            unavailable_absent: 0,
            held_corrupt: BTreeSet::new(),
            file_hashes: BTreeSet::new(),
        });
    }

    let roots = collect_walk_roots()?;
    // No corrupt-boundary carve-out for the targeted walk: nothing calls it with one (the §8.3
    // rescan is the one caller that has a corrupt set to carve out, and it drives
    // `enumerate_absent_reachable` instead — see that function's doc comment), so a present-but-
    // corrupt reachable object must keep failing this walk loud, exactly as before the carve-out
    // existed — see `tests::a_present_but_corrupt_pallet_head_fails_the_walk_loudly`.
    let no_corrupt: BTreeSet<String> = BTreeSet::new();
    // Unscoped: gc's live set descends every present tree whatever the fetch scope, so the
    // targeted walk must too, or it could miss a target gc would keep (the superset invariant).
    let outcome = walk_closure_for(targets, &roots, &no_corrupt, &PathScope::full(), None, None)?;
    Ok(ClosureWalkResult {
        hashes: outcome.referenced,
        degraded_sources: roots.degraded_sources,
        unread_refs: roots.unread_refs,
        unwalked: unwalked_notes(&outcome.unwalked),
        unwalked_hashes: outcome.unwalked,
        never_held_pins: outcome.never_held_pins,
        never_held_tags: outcome.never_held_tags,
        tags_unread: roots.tags_unread,
        redacted_absent: 0,
        unavailable_absent: 0,
        held_corrupt: BTreeSet::new(),
        file_hashes: BTreeSet::new(),
    })
}

/// The targetless sibling of [`closure_references_any`]: enumerate every hash the walk finds
/// raw-absent (a root ref itself, a parent parcel, a subtree boundary, an absent recipe, a raw-
/// absent chunk under a present recipe, or a plain leaf), without ever descending past one. Built
/// for the §8.3 torn-taint rescan (a torn taint has no `targets` set to drive
/// [`closure_references_any`] with), which calls this as its step 2 — see [`rescan_torn_taint`].
///
/// Shares [`walk_closure_for`]'s exact descent, with an **empty** target set — every node then
/// falls through past its (vacuous) targets-check to its presence guard — and `Some` sink, which
/// both collects every absence found and (per the module doc comment) turns on the terminal-
/// leaf/chunk presence checks that [`closure_references_any`] skips entirely. Same descent, so this
/// can never tolerate (or fail to tolerate) anything [`closure_references_any`] doesn't — except
/// that this walk keeps every tree a meta root does not reach within the warehouse's fetch scope
/// (FORK-262): a sparse clone never fetched what lies outside it, so recording those sealed
/// objects as vanished would refuse every torn heal there. A fetch scope that cannot be read is a
/// degraded source, and the walk then runs in full.
///
/// Likewise an absent tree, recipe, chunk or leaf that the sealed-object record holds is held by
/// hash alone (the remote holds it and its closure) and is neither recorded nor descended into, and
/// so is one a redaction this warehouse applied names (its bytes were taken away on purpose, so it
/// is not lost), and one this warehouse recorded unavailable (its remote's host withholds it). A parcel, a staged object and a corrupt boundary are never held. A sealed-object
/// record or a record of applied redactions that cannot be read is a degraded source, and the walk
/// then holds nothing.
///
/// `corrupt` is the corrupt-boundary carve-out: a hash in this set that the walk reaches is
/// treated exactly like a raw-absent one — recorded via the sink, not descended into — even
/// though [`file_utils::raw_object_present`] would say it *is* present. Without this, a reachable
/// node the caller already proved corrupt would hit the ordinary present-but-unloadable `?` and
/// abort the whole walk. Two callers fill it: the §8.3 torn rescan, from its step 1 hash-verify
/// (without it, a torn taint would re-brick on exactly the crash-induced corruption the rescan
/// exists to get past), and [`find_lost_objects`], from its scan of the loose store (FORK-447).
///
/// # Returns
/// * `Ok(ClosureWalkResult)` - Every raw-absent (or corrupt-boundary) hash the walk reached and
///   does not hold by hash alone, recorded once each, plus any
///   degraded-source notes.
/// * `Err(String)`          - A ref source could not be read, or a *present*, non-corrupt-boundary
///   object could not be loaded (corrupt/unreadable) — the walk still
///   fails loud on that, exactly as before the carve-out existed (I5: an
///   anomalous corruption the caller could not pre-classify, above all
///   one discovered only inside a pack).
pub(crate) fn enumerate_absent_reachable(
    corrupt: &BTreeSet<String>,
) -> Result<ClosureWalkResult, String> {
    let mut roots = collect_walk_roots()?;
    // An unreadable scope leaves the walk unable to tell a sealed object from a lost one. Walking
    // in full then over-reports, and the degraded note keeps the caller from acting on it.
    let scope = scope_utils::read_fetch_scope().unwrap_or_else(|error| {
        roots.degraded_sources.push(format!(
            "the fetch scope could not be read this run ({}), so objects outside it could not be \
            told apart from lost ones.",
            crate::error::rendered_frames(&error)
        ));
        PathScope::full()
    });
    // The same holds for the sealed-object record and the applied redactions: without them, an
    // object held by hash alone, or redacted, reads as lost.
    let sealed = sealed_utils::read_tolerated().unwrap_or_else(|error| {
        roots.degraded_sources.push(format!(
            "objects held by hash alone, redacted or unavailable could not be told apart from lost ones this run. {}.",
            crate::error::rendered_frames(&error).trim_end_matches('.')
        ));
        Tolerated::default()
    });
    let empty_targets: BTreeSet<String> = BTreeSet::new();
    let mut absent: BTreeSet<String> = BTreeSet::new();
    let mut files: BTreeSet<String> = BTreeSet::new();
    let outcome = {
        let mut collecting_sink = |hash: &str, file: bool| {
            absent.insert(hash.to_string());
            if file {
                files.insert(hash.to_string());
            }
        };
        walk_closure_for(
            &empty_targets,
            &roots,
            corrupt,
            &scope,
            Some(&sealed),
            Some(&mut collecting_sink),
        )?
    };
    // Only a note reads these counts, so a presence check that fails counts nothing rather than
    // failing the rescan the walk itself completed.
    let absent_count = |hashes: &mut dyn Iterator<Item = &String>| {
        hashes.filter(|hash| matches!(whole_objects::is_held_whole_raw(hash), Ok(false))).count()
    };
    let redacted_absent = absent_count(&mut sealed.applied.hashes());
    // A hash both lists is counted as redacted only, as the walk holds it.
    let unavailable_absent = absent_count(
        &mut sealed
            .unavailable
            .entries()
            .map(|(hash, _)| hash)
            .filter(|hash| !sealed.applied.contains(hash) && !sealed.withheld.contains(hash)),
    );
    // Read against the same record the walk held by, so the two never disagree. `At::File` asks
    // every set: the sealed one holds a hash met anywhere, and a hash the others name is file
    // content, since a hash names its content, so no tree or chunk can share it.
    let held_corrupt = absent
        .iter()
        .filter(|hash| corrupt.contains(*hash))
        .filter(|hash| sealed.held(hash, At::File).is_some())
        .cloned()
        .collect();

    Ok(ClosureWalkResult {
        held_corrupt,
        hashes: absent,
        file_hashes: files,
        degraded_sources: roots.degraded_sources,
        unread_refs: roots.unread_refs,
        unwalked: unwalked_notes(&outcome.unwalked),
        unwalked_hashes: outcome.unwalked,
        never_held_pins: outcome.never_held_pins,
        never_held_tags: outcome.never_held_tags,
        tags_unread: roots.tags_unread,
        redacted_absent,
        unavailable_absent,
    })
}

/// What `forklift heal`'s closing check ([`find_lost_objects`]) found: the objects some durable
/// ref still reaches that this store cannot give back.
#[derive(Debug, Default)]
pub struct LostObjects {
    /// Reachable hashes the store does not hold at all.
    pub absent: BTreeSet<String>,
    /// Those of `absent` met as user file content, a blob or a recipe that is staged or in a tree
    /// user history reaches: what a fetch records unavailable when the remote's host withholds it.
    /// Meta history's content is not, since a fetch never leaves any of it out.
    pub absent_files: BTreeSet<String>,
    /// Reachable hashes the walk could not read, each with why: a pack index that does not parse,
    /// a data file with no index, a damaged index.
    pub unreadable: BTreeMap<String, String>,
    /// Reachable hashes whose every copy, a loose file or a pack record, does not decode to them,
    /// each with why. The damaged copies are left in place.
    pub corrupt: BTreeMap<String, String>,
    /// How many corrupt loose files the walk met in no history. They are not counted lost, and are
    /// left in place. History may still name one: the walk does not report all it passes by.
    pub damaged_unreached: usize,
    /// How many corrupt loose files history reaches at an address the sealed record holds (by
    /// hash alone, redacted or withheld), which the walk never counts lost either. They are left
    /// in place.
    pub damaged_held: usize,
    /// How many objects whose pack records are all damaged the walk met in no history, counted as
    /// `damaged_unreached` is.
    pub damaged_records_unreached: usize,
    /// How many objects whose pack records are all damaged history reaches at an address the
    /// sealed record holds, counted as `damaged_held` is.
    pub damaged_records_held: usize,
    /// Why some loose files or pack records could not be checked, one sentence per store, if any
    /// could not: whether they are damaged is not known, so the lists above may be short. Also in
    /// `degraded_sources`.
    pub unchecked: Vec<String>,
    /// Sources the walk could not read this run, so the lists above may be short.
    pub degraded_sources: Vec<String>,
    /// Whether the pack folder holds an index of another pack format, so what it holds reads
    /// as lost to this build only.
    pub foreign_index: bool,
}

impl LostObjects {
    /// Whether nothing reachable is lost.
    pub fn is_empty(&self) -> bool {
        self.absent.is_empty() && self.unreadable.is_empty() && self.corrupt.is_empty()
    }
}

/// Walk every durable ref's history and report what it reaches that the store cannot give back
/// (FORK-449): `forklift heal`'s closing check, run once the taint and every repair before it
/// have finished, so an object they recovered is never reported. Sealed, redacted, unavailable and
/// out-of-scope objects are not lost and are not listed.
///
/// Every loose file (FORK-447) and every pack record (FORK-495) is decoded and hash-checked
/// first, since the walk reads a leaf's presence and never its bytes: a damaged copy no other copy
/// stands in for is a boundary of the walk, and reported lost when history reaches it, unless the
/// sealed record holds its hash. The others are counted as left in place, never listed as lost: a
/// later write of the same content would keep the damaged copy. A copy that cannot be checked at
/// all is not judged: it is named as a reason the check may be short, as any source the check
/// could not consult is. This reads the whole store, every packed object decoded, in parallel
/// above a threshold.
///
/// # Returns
/// * `Ok(LostObjects)` - What is lost, possibly nothing.
/// * `Err(String)`     - The walk could not finish: nothing may be concluded about loss.
pub fn find_lost_objects() -> Result<LostObjects, String> {
    // An index this build cannot read may hold what reads lost, so a folder that cannot be told
    // fails the walk: concluding "no foreign index" from it would overclaim the loss.
    let foreign_index = !pack_utils::pack_health_snapshot()?.foreign.is_empty();
    let loose = corrupt_loose_objects()?;
    let packed = corrupt_packed_objects()?;
    let boundaries: BTreeSet<String> =
        loose.corrupt.keys().chain(packed.corrupt.keys()).cloned().collect();
    let walk = enumerate_absent_reachable(&boundaries)?;

    let (reached, absent): (BTreeSet<String>, BTreeSet<String>) =
        walk.hashes.into_iter().partition(|hash| boundaries.contains(hash));
    // A corrupt copy at an address the sealed record holds is not lost, as an absent one there is
    // not. An unreadable record holds nothing, as the walk's own degraded note says.
    let mut corrupt = BTreeMap::new();
    let mut left = |scan: &StoreScan| {
        let (mut unreached, mut held) = (0, 0);
        for (hash, why) in &scan.corrupt {
            match (reached.contains(hash), walk.held_corrupt.contains(hash)) {
                (true, false) => {
                    corrupt.entry(hash.clone()).or_insert_with(|| why.clone());
                }
                (true, true) => held += 1,
                (false, _) => unreached += 1,
            }
        }
        (unreached, held)
    };
    let (damaged_unreached, damaged_held) = left(&loose);
    let (damaged_records_unreached, damaged_records_held) = left(&packed);

    let mut degraded_sources = walk.degraded_sources;
    let unchecked: Vec<String> = [
        loose.unchecked.first().map(|(hash, why)| format!(
            "{} loose object file(s) could not be read to check them, so whether they are damaged is not known (the first, {}: {}).",
            loose.unchecked.len(), hash, why
        )),
        packed.unchecked.first().map(|(hash, why)| format!(
            "{} pack record(s) could not be checked, so whether they are damaged is not known (the first, {}: {}).",
            packed.unchecked.len(), hash, why
        )),
    ].into_iter().flatten().collect();
    degraded_sources.extend(unchecked.iter().cloned());

    let absent_files = walk.file_hashes.intersection(&absent).cloned().collect();

    Ok(LostObjects {
        absent,
        absent_files,
        unreadable: walk.unwalked_hashes,
        corrupt,
        damaged_unreached,
        damaged_held,
        damaged_records_unreached,
        damaged_records_held,
        unchecked,
        degraded_sources,
        foreign_index,
    })
}

/// What [`corrupt_loose_objects`] finds in the loose store, or [`corrupt_packed_objects`] in the
/// packs.
#[derive(Debug, Default)]
pub(crate) struct StoreScan {
    /// Every object whose copy there does not decode to it, and that the store cannot read
    /// another way, each with why.
    pub(crate) corrupt: BTreeMap<String, String>,
    /// Copies that could not be read to judge them, or whose other copies could not be
    /// consulted, each with why, in hash order: an environment unknown, never a verdict.
    pub(crate) unchecked: Vec<(String, String)>,
}

/// Every loose object whose file does not decode to its hash and that the store cannot read
/// another way. A pack copy that verifies wins, so its loose file is not listed; a file removed
/// while this runs is not either. An I/O failure never fails the scan, and never reads as damage:
/// that file is listed unchecked, as is a corrupt one whose pack copies could not be consulted.
///
/// # Returns
/// * `Ok(StoreScan)` - What was found, possibly nothing.
/// * `Err(String)`   - The loose store could not be listed.
pub(crate) fn corrupt_loose_objects() -> Result<StoreScan, String> {
    enum Judged {
        Corrupt(String),
        Unchecked(String),
    }

    let root = forklift_root();
    let mut paths = Vec::new();
    walk_loose_object_paths(&root, &mut paths)?;
    let hashes: Vec<String> =
        paths.iter().filter_map(|path| file_utils::hash_from_object_path(path)).collect();

    let judge = |hash: &String| -> Option<(String, Judged)> {
        let judged = |judged: Judged| Some((hash.clone(), judged));
        let path = match file_utils::get_path_for_object(hash) {
            Ok((folder, name)) => Path::new(&folder).join(name),
            Err(error) => return judged(Judged::Unchecked(error)),
        };
        let unreadable =
            |error: std::io::Error| format!("its loose file could not be read: {}", error);
        let verdict =
            std::fs::File::open(&path).and_then(|file| file_utils::verify_loose(hash, file));
        let why = match verdict {
            Ok(Ok(())) => return None,
            Ok(Err(why)) => why,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(error) => return judged(Judged::Unchecked(unreadable(error))),
        };
        match file_utils::read_object_classified(hash) {
            Ok(
                file_utils::StoreReadOutcome::Verified(_) | file_utils::StoreReadOutcome::Absent,
            ) => None,
            Ok(file_utils::StoreReadOutcome::Unverifiable(..)) => judged(Judged::Corrupt(why)),
            Err(error) => judged(Judged::Unchecked(format!(
                "its loose file is corrupt, but its other copies could not be consulted: {}",
                error
            ))),
        }
    };

    let judged: Vec<Option<(String, Judged)>> = match hashes.len() >= PARALLEL_RESTAGE_THRESHOLD {
        true => fanout_utils::fanout_map(&hashes, judge),
        false => hashes.iter().map(judge).collect(),
    };
    let mut scan = StoreScan::default();
    for (hash, judged) in judged.into_iter().flatten() {
        match judged {
            Judged::Corrupt(why) => {
                scan.corrupt.insert(hash, why);
            }
            Judged::Unchecked(why) => scan.unchecked.push((hash, why)),
        }
    }
    scan.unchecked.sort();
    Ok(scan)
}

/// Every packed object whose records do not rebuild to it and that the store cannot read another
/// way (FORK-495): [`corrupt_loose_objects`]'s twin for the packs. A record failing for a reason
/// that says nothing about it (its delta base read failed some other way than unreadable), or one
/// whose other copies could not be consulted, is listed unchecked, never corrupt.
///
/// # Returns
/// * `Ok(StoreScan)` - What was found, possibly nothing.
/// * `Err(String)`   - The pack registry could not be loaded.
pub(crate) fn corrupt_packed_objects() -> Result<StoreScan, String> {
    let mut failing: BTreeMap<String, pack_utils::UndecodableRecord> = BTreeMap::new();
    for record in pack_utils::undecodable_records()? {
        failing.entry(record.hash.clone()).or_insert(record);
    }

    let mut scan = StoreScan::default();
    // The scan just loaded the registry, so a failing read reloading it would only reread every
    // pack once per hash.
    let _no_reloads = pack_utils::NoForcedReloads::enter();
    for (hash, record) in failing {
        // The whole store's read judges it: another good copy stands in. Only damaged copies make
        // it corrupt; a damaged index heal could not rebuild is the walk's to report unreadable,
        // and any other failure is the read's to explain.
        match file_utils::read_object_classified(&hash) {
            Ok(file_utils::StoreReadOutcome::Verified(_) | file_utils::StoreReadOutcome::Absent) => {}
            Ok(file_utils::StoreReadOutcome::Unverifiable(_, file_utils::Unreadable::RecordDamage | file_utils::Unreadable::LooseCorrupt)) => {
                scan.corrupt.insert(hash, record.why);
            }
            Ok(file_utils::StoreReadOutcome::Unverifiable(error, _)) => scan.unchecked.push((hash, error)),
            Err(error) => scan.unchecked.push((hash, format!(
                "its pack record does not rebuild, but its other copies could not be consulted: {}", error
            ))),
        }
    }
    Ok(scan)
}

/// What [`pallets_reaching`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PalletsReaching {
    /// The pallets (user then meta, as wire names) whose history reaches any of the hashes, in
    /// name order within each namespace.
    pub reaching: Vec<String>,

    /// The listed pallets whose head could not be read, each with why, in the same order: whether
    /// their history reaches the hashes could not be told.
    pub unread: Vec<(String, String)>,
}

/// The pallets whose history reaches any of `hashes`, for a report of lost objects, and the ones
/// whose head could not be read, so the report never reads a lost or damaged ref as a pallet that
/// does not reach them. An unborn pallet is neither. One targeted walk per pallet, so it is run
/// only when something is lost.
///
/// # Returns
/// * `Ok(PalletsReaching)` - The reaching and the unread pallets.
/// * `Err(String)`         - The pallets could not be listed, or a walk could not finish.
pub fn pallets_reaching(hashes: &BTreeSet<String>) -> Result<PalletsReaching, String> {
    let scope = scope_utils::read_fetch_scope().unwrap_or_else(|_| PathScope::full());
    let sealed = sealed_utils::read_tolerated().unwrap_or_default();
    let mut found = PalletsReaching::default();

    for namespace in [pallet_utils::PalletNamespace::User, pallet_utils::PalletNamespace::Meta] {
        for name in pallet_utils::list_pallets_in(namespace)? {
            let head = match pallet_utils::get_pallet_head_in(namespace, &name) {
                Ok(Some(head)) => head,
                Ok(None) => continue,
                Err(error) => {
                    found
                        .unread
                        .push((pallet_utils::PalletRef { namespace, name }.to_wire(), error));
                    continue;
                }
            };
            let (parcels, meta_heads) = match namespace {
                pallet_utils::PalletNamespace::User => (vec![head], Vec::new()),
                _ => (Vec::new(), vec![head]),
            };
            let roots = WalkRoots {
                parcels,
                meta_heads,
                tag_subjects: Vec::new(),
                tags_unread: None,
                pin_parcels: Vec::new(),
                haul_heads: Vec::new(),
                tombstone_heads: Vec::new(),
                mirror_roots: Vec::new(),
                shard_referenced: Vec::new(),
                degraded_sources: Vec::new(),
                unread_refs: Vec::new(),
            };
            let outcome =
                walk_closure_for(hashes, &roots, &BTreeSet::new(), &scope, Some(&sealed), None)?;
            if !outcome.referenced.is_empty() {
                found.reaching.push(pallet_utils::PalletRef { namespace, name }.to_wire());
            }
        }
    }

    Ok(found)
}

/// What [`restore_from_working_tree`] stored again.
#[derive(Debug, Default)]
pub struct WorkingTreeRestore {
    /// The paths of this checkout's inventory whose content was stored again from the working tree.
    pub restored: Vec<String>,
    /// The paths whose working file matched, or could not be read to tell, and was not stored, each
    /// with why.
    pub failed: Vec<(String, String)>,
}

/// Store again, from this checkout's working tree, each object of `absent` that an entry of its
/// inventory (staged, or as stacked) holds: the entry's blob or recipe, or a chunk of a recipe the
/// store holds. Only where the working file at the entry's path still hashes to the entry's hash,
/// so what is stored is the lost object itself. A chunked file is read a second time to store its
/// chunks and recipe as it streams; one that changes between the two reads is reported failed, and
/// the objects of its new content that pass wrote are left for gc, since nothing reaches them. A
/// file that changed, went away or is not of the entry's kind (a symlink, or a regular file) is
/// left alone: a staged one is its owner's to unload, and a stacked one is history's, which a
/// backup restores.
///
/// No entry whose content a redaction names, as its own hash or one of `absent` it reaches, is
/// stored: with the record of applied redactions lost, redacted content reads as absent, and
/// storing it from a working file that still holds it would undo the redaction.
///
/// # Arguments
/// * `absent`   - The hashes the store lacks.
/// * `redacted` - Every hash a redaction names.
///
/// # Returns
/// * `Ok(WorkingTreeRestore)` - What was stored again, and what matched but could not be.
/// * `Err(String)`            - The checkout's staged entries could not be read.
pub fn restore_from_working_tree(
    absent: &BTreeSet<String>,
    redacted: &BTreeSet<String>,
) -> Result<WorkingTreeRestore, String> {
    let mut outcome = WorkingTreeRestore::default();
    if absent.is_empty() {
        return Ok(outcome);
    }

    for (path, hash, item_type) in staged_entries_reaching(absent)? {
        if redacted.contains(&hash)
            || reached_by(&hash, item_type, absent).iter().any(|lost| redacted.contains(lost))
        {
            continue;
        }
        match restore_entry(&path, &hash, item_type) {
            Ok(true) => outcome.restored.push(path),
            Ok(false) => {}
            Err(why) => outcome.failed.push((path, why)),
        }
    }

    Ok(outcome)
}

/// Store the content of the staged entry at `path` (its `hash` and `item_type`) from the working
/// file there, if that file still hashes to `hash`.
///
/// # Returns
/// * `Ok(true)`    - The content was stored again.
/// * `Ok(false)`   - The working file is gone, of another kind, or holds other content.
/// * `Err(String)` - The file matched, or could not be read to tell, and was not stored.
fn restore_entry(path: &str, hash: &str, item_type: DirEntryType) -> Result<bool, String> {
    let file = Path::new(path);
    let metadata = match std::fs::symlink_metadata(file) {
        Ok(metadata) => metadata,
        // A parent replaced by a file reads as the path gone, as it is.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(format!("Error while reading the metadata of \"{}\": {}", path, e)),
    };
    let symlink = item_type == DirEntryType::SymbolicLink;
    if metadata.file_type().is_symlink() != symlink || metadata.is_dir() {
        return Ok(false);
    }

    let kind = item_type.on_disk_kind();
    let computed =
        object_utils::ingest_file(path, file, kind, object_utils::IngestMode::ComputeOnly)?;
    if computed.hash != hash {
        return Ok(false);
    }
    match computed.deferred {
        Some(mut object) => {
            object.store()?;
        }
        // A chunked file is read again, storing its chunks and recipe this time; content that
        // changed between the reads is not the entry's, so it is not counted stored.
        None => {
            let stored =
                object_utils::ingest_file(path, file, kind, object_utils::IngestMode::Store)?;
            if stored.hash != hash {
                return Err("the file changed while it was read".to_string());
            }
        }
    }

    Ok(true)
}

/// Every staged entry of this checkout whose content reaches any of `hashes`, as its path, hash
/// and type: the entry's own hash, or a chunk of its recipe when the store holds the recipe.
fn staged_entries_reaching(
    hashes: &BTreeSet<String>,
) -> Result<Vec<(String, String, DirEntryType)>, String> {
    let ledger = inventory_utils::ShardLedger::read()?;
    let mut found = Vec::new();

    for key in ledger.keys() {
        let Some(inventory) = ledger.inventory(key)? else {
            continue;
        };
        for (_, item) in inventory.get_items() {
            if item.item_type.is_file() && entry_reaches(&item.hash, item.item_type, hashes) {
                let path = match key.is_empty() {
                    true => item.name.clone(),
                    false => format!("{}{}{}", key, file_utils::PATH_SEPARATOR_CHAR, item.name),
                };
                found.push((path, item.hash.clone(), item.item_type));
            }
        }
    }

    Ok(found)
}

/// Whether a file entry of `hash` and `item_type` reaches any of `hashes`: its own hash, or a chunk
/// of its recipe when the store holds the recipe.
fn entry_reaches(hash: &str, item_type: DirEntryType, hashes: &BTreeSet<String>) -> bool {
    hashes.contains(hash)
        || (item_type.is_chunked()
            && object_utils::recipe_chunk_hashes(hash)
                .is_ok_and(|chunks| chunks.iter().any(|chunk| hashes.contains(chunk))))
}

/// Where the lost objects that only staged content reaches are staged ([`staged_only_losses`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StagedLosses {
    /// This checkout's staged paths whose content is lost and that nothing else reaches.
    pub here: Vec<String>,
    /// The other checkouts whose staged content is lost and that nothing else reaches: `bay
    /// "<name>"`, or `the main working tree`, each with its working directory when it reads.
    pub elsewhere: Vec<String>,
    /// Whether every one of the lost objects is staged content only, each found in a checkout.
    pub all: bool,
}

/// Whether only staged content reaches every one of `lost`, and where it is staged: a walk of every
/// durable ref but the checkouts' inventories finds what else reaches them, and each checkout's
/// inventory is read for the rest. Such an object is the content of a load that was never stacked,
/// so the checkout holding it unstages the path, or loads it again, and needs no backup. Anything
/// short of all of them reports nothing.
///
/// The walk descends every tree the store holds. One it lacks and does not count lost, out of the
/// fetch scope or held by hash alone, is history this store never owed, so content only beneath
/// such a tree is still the staged load's to mend here; a tree it lacks that is lost is itself
/// among `lost`, history reaches it, and nothing is reported.
///
/// # Returns
/// * `Ok(StagedLosses)` - Where they are staged; empty unless all of them are staged content only.
/// * `Err(String)`      - A source the walk needs could not be read, or the walk or an inventory
///   could not be: which losses are staged only is not known.
pub fn staged_only_losses(
    lost: &BTreeSet<String>,
    corrupt: &BTreeSet<String>,
) -> Result<StagedLosses, String> {
    let mut roots = collect_walk_roots()?;
    if let Some(source) = roots.degraded_sources.first() {
        return Err(source.clone());
    }
    roots.shard_referenced.clear();
    let sealed = sealed_utils::read_tolerated()?;
    let outcome = walk_closure_for(lost, &roots, corrupt, &PathScope::full(), Some(&sealed), None)?;
    if let Some((node, why)) = outcome.unwalked.iter().next() {
        return Err(format!(
            "what lies beneath {} could not be walked: {}",
            node,
            why.trim_end_matches('.')
        ));
    }
    let staged_only: BTreeSet<String> = lost.difference(&outcome.referenced).cloned().collect();
    if staged_only.is_empty() {
        return Ok(StagedLosses::default());
    }

    let mut attributed: BTreeSet<String> = BTreeSet::new();
    let here: Vec<String> = staged_entries_reaching(&staged_only)?
        .into_iter()
        .map(|(path, hash, item_type)| {
            attributed.extend(reached_by(&hash, item_type, &staged_only));
            path
        })
        .collect();

    let active = crate::globals::active_bay();
    let mut checkouts: Vec<(Option<String>, PathBuf)> = Vec::new();
    if active.is_some() {
        checkouts.push((None, forklift_root()));
    }
    for name in bay_utils::list_bays()? {
        if active.as_deref() != Some(name.as_str()) {
            checkouts.push((Some(name.clone()), bay_utils::bay_state_dir(&name)));
        }
    }
    let mut elsewhere = Vec::new();
    for (name, dir) in checkouts {
        let mut leaves = Vec::new();
        walk_shard_files(&dir.join(FOLDER_NAME_INVENTORY_ROOT), &mut leaves)?;
        let mut reached = false;
        for (hash, item_type) in leaves {
            let found = reached_by(&hash, item_type, &staged_only);
            reached |= !found.is_empty();
            attributed.extend(found);
        }
        if reached {
            elsewhere.push(describe_checkout(name.as_deref()));
        }
    }

    // Only when every lost object is staged content only: the walk stops at a tree it lacks, so with
    // one of history's lost too, content beneath it may be history's as well as staged.
    match staged_only.len() == lost.len() && attributed == staged_only {
        true => Ok(StagedLosses { all: true, here, elsewhere }),
        false => Ok(StagedLosses::default()),
    }
}

/// Which of `hashes` a file entry of `hash` and `item_type` reaches, as [`entry_reaches`] tells.
fn reached_by(hash: &str, item_type: DirEntryType, hashes: &BTreeSet<String>) -> Vec<String> {
    let mut found: Vec<String> = hashes.get(hash).cloned().into_iter().collect();
    if item_type.is_chunked() {
        if let Ok(chunks) = object_utils::recipe_chunk_hashes(hash) {
            found.extend(chunks.into_iter().filter(|chunk| hashes.contains(chunk)));
        }
    }
    found
}

/// A checkout other than this one, for a report: the main working tree (`None`) or a bay, with
/// its working directory when that reads.
fn describe_checkout(bay: Option<&str>) -> String {
    match bay {
        None => match forklift_root().parent() {
            Some(root) => format!("the main working tree at \"{}\"", root.to_string_lossy()),
            None => "the main working tree".to_string(),
        },
        Some(name) => match bay_utils::read_bay_path(name) {
            Ok(Some(path)) => format!("bay \"{}\" at \"{}\"", name, path.to_string_lossy()),
            _ => format!("bay \"{}\"", name),
        },
    }
}

/// What the enumerating walk feeds each absence it finds: the hash, and whether it was met as a
/// file's content (see the module doc).
type AbsenceSink<'a> = dyn FnMut(&str, bool) + 'a;

/// Re-borrow an `Option<&mut dyn FnMut(&str, bool)>` for one call, without moving the original out of
/// its owning local variable — needed because `Option<&mut dyn FnMut(&str, bool)>` is used repeatedly
/// across loop iterations and nested calls in [`walk_closure_for`]/`walk_tree`/`check_leaf`, and
/// the generic `Option::as_deref_mut` does not shrink a `&mut &mut dyn Trait`'s lifetime down to
/// just the one call the way this concrete, non-generic match does (a known reborrowing gap for
/// generic `DerefMut` blanket impls over nested mutable references).
fn reborrow_sink<'a>(
    sink: &'a mut Option<&mut AbsenceSink<'_>>,
) -> Option<&'a mut AbsenceSink<'a>> {
    match sink {
        Some(s) => Some(&mut **s),
        None => None,
    }
}

/// The shared descent core both [`closure_references_any`] and [`enumerate_absent_reachable`] call
/// (I3, module doc comment). `sink`:
/// * `None` — the targeted walk: a descent-guard absence (parcel/subtree/recipe) is simply skipped,
///   and the terminal-leaf/chunk presence checks are skipped entirely (not merely no-opped) since
///   nothing would consume their result.
/// * `Some(collector)` — the enumerating walk: every absence found, at every level, is recorded via
///   `collector`.
///
/// `corrupt` (§8.3's carve-out — see [`enumerate_absent_reachable`]'s doc comment): a hash in this
/// set is treated as absent at every descent guard, however [`file_utils::raw_object_present`]
/// would answer for it — recorded (if a sink is listening) and never loaded. Empty for the ordinary
/// targeted walk ([`closure_references_any`]).
///
/// `targets` empty (as [`enumerate_absent_reachable`] passes) means every node's targets-check is
/// vacuous, so the walk falls through to (and records at) every presence guard it meets.
///
/// **Trust-pin roots (`roots.pin_parcels`) get one extra rule the ordinary `roots.parcels` roots
/// don't.** An ordinary root — a pallet head, a parked parcel, an in-progress
/// consolidation's `their_head` — is a ref *this warehouse's own commands* set, so its being
/// raw-absent is genuine local loss and is reported via `sink` exactly like any other descent-
/// guard absence: it always carries [`AbsencePolicy::Report`]. A `Gap`-policy trust-pin root
/// (`boundary`, every key's `distrust_boundary` — see [`office_utils::PinAbsencePolicy`]) is
/// different: it can legitimately *name* a head this warehouse never actually fetched (`office
/// enroll`/`office revoke` snapshot a remote's or a revoker's *declared* heads by hash, not by
/// pulling their history first), so it is queued with [`AbsencePolicy::Gap`] instead — meaning an
/// absence found *for that specific queue entry* is never fed to `sink` and never enters
/// `referenced` (unless it is itself a hunted `targets` member — see below). A `Loss`-policy pin
/// (`adopts`, or a head of `replaced`) is queued as `Report`, exactly like an ordinary root, and its own doc comment
/// explains why. Tag subjects are never queued (FORK-83 — see [`WalkRoots::tag_subjects`]); once
/// the drain has run, each is only classified for [`WalkClosureOutcome::never_held_tags`].
///
/// **A present pin root's own ancestry and tree are walked with the walk's ordinary tolerance,
/// exactly like any other reachable parcel — every parent [`drain_parcel_queue`] discovers this
/// way is *always* re-queued as `Report`, regardless of what policy found the parcel that named
/// it.** This is also what fixes the bug [`AbsencePolicy::Gap`]'s own doc comment names (F1, PR
/// #120 round 2): a hash that is itself a declared `Gap`-policy pin root can *also* be a genuine
/// ancestor of some other (possibly also pin-rooted) present parcel — e.g. two boundary entries
/// `P1`/`P2` where `P1` is present with parent `P2`, and `P2` is itself absent. Before this fix,
/// the pin pass ran as a *second*, separate drain after the ordinary one, and its own `for hash in
/// &roots.pin_parcels` loop marked an absent pin **visited** the moment it decided "gap" — so when
/// the *same* hash was *also* reached moments later as `P1`'s genuine parent, the trailing drain's
/// `visited_parcels.insert` failed and the real reference was silently dropped, regardless of
/// which of the two entries the loop happened to reach first. See
/// [`AbsencePolicy::Gap`]'s own doc comment for exactly how deferring the "visited" decision fixes
/// this, and `tests::a_lost_parcel_reachable_both_as_its_own_boundary_pin_and_as_a_present_sibling_pins_parent_is_still_reported`
/// for the falsifying fixture.
///
/// One shared queue and one shared [`drain_parcel_queue`] call now handle every root — ordinary
/// and pin alike — seeded together up front, rather than the two-pass, two-drain shape this
/// module used before F1's fix (which is also what the ~25-line duplicate drain body this rewrite
/// removed was for). Final results are identical to the old two-pass ordering for every case that
/// ordering used to get right: a hash that is both an ordinary root (or one of its own ancestors)
/// and a pin root still lands on the ordinary walk's verdict either way, because whichever queue
/// entry for it is dequeued first marks it visited and the other becomes a same-result no-op — see
/// [`AbsencePolicy`]'s own doc comment for the mechanics that make this order-independent.
///
/// **User history is walked within `scope`, meta history in full (FORK-262, FORK-332).** A sparse
/// warehouse never fetched what lies outside its fetch scope, so the enumerating walk records none
/// of it as absent. The scope selects user-pallet content only, so a parcel a meta pallet head or
/// a `Loss` pin reaches is walked in full, and everything else within the scope. That decides
/// by the root that reached the parcel, never by the tree: a crafted user head can hold any shape,
/// and a meta head reached only through a bare `boundary` snapshot reads as user history. See
/// [`WalkClass`] and [`ParcelVisits`].
///
/// `scope` is the fetch scope for the enumerating walk ([`enumerate_absent_reachable`]) and full
/// for the targeted one ([`closure_references_any`]), which must descend everything gc keeps.
///
/// The §8.3 corrupt-boundary carve-out is unaffected by any of this: a pin root already known
/// corrupt (step 1's hash-verify found real, present, wrong bytes at that path — never "maybe
/// never fetched"; an absence and a corruption cannot both be true of the same path) is reported
/// exactly like an ordinary corrupt node, regardless of its queue entry's policy — never tolerated
/// as a gap.
///
/// **Residual honesty, stated plainly (this is the follow-up this fix does not attempt):** once a
/// `Gap`-policy pin's own hash is genuinely absent *and never reached by any genuine ancestry edge
/// either*, this walk cannot tell "never held" apart from "held once, then lost to corruption in
/// an otherwise-full store" — both read as raw-absent here, and the gap rule tolerates both the
/// same way. `audit`'s own trust-boundary resolution already lives with exactly this ambiguity for
/// its vouched set (`audit_utils::collect_reachable_present_noting_gaps`'s own doc comment: "a
/// trust boundary may name heads this warehouse never had"); giving heal's own remainder a
/// narrower verdict specific to that case is a distinct piece of work, not this one. What this fix *does* surface
/// (F6, same round): every hash this walk can positively confirm falls into that residual case —
/// see [`WalkClosureOutcome::never_held_pins`].
fn walk_closure_for(
    targets: &BTreeSet<String>,
    roots: &WalkRoots,
    corrupt: &BTreeSet<String>,
    scope: &PathScope,
    sealed: Option<&Tolerated>,
    mut sink: Option<&mut AbsenceSink<'_>>,
) -> Result<WalkClosureOutcome, String> {
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    let mut unwalked: BTreeMap<String, String> = BTreeMap::new();
    let mut visited_trees = TreeVisits::default();
    let mut visited_parcels = ParcelVisits::default();

    // A staged object is the bay's own work, which the remote need not hold, so the record never
    // holds its absence. Content the unavailable record holds is absent by its account: an entry
    // not checked out stages content the remote's host withholds.
    for (hash, item_type) in &roots.shard_referenced {
        if !targets.contains(hash) && is_recorded_boundary(sealed, corrupt, hash) {
            continue;
        }

        check_leaf(
            Leaf { hash, item_type: *item_type, user: true },
            LeafBounds { targets, corrupt, sealed: None },
            &mut referenced,
            &mut unwalked,
            reborrow_sink(&mut sink),
        )?;
    }

    // One combined queue, ordinary and pin roots alike — see this function's own doc comment for
    // why seeding them together (rather than the previous two-pass, two-drain shape) is both
    // simpler and what actually fixes F1.
    let mut queue: VecDeque<(String, AbsencePolicy, WalkClass)> = roots
        .meta_heads
        .iter()
        .map(|hash| (hash.clone(), AbsencePolicy::Report, WalkClass::Meta))
        .chain(
            roots.parcels.iter().map(|hash| (hash.clone(), AbsencePolicy::Report, WalkClass::User)),
        )
        // A tombstone head was a ref of this warehouse, whose history it held whole (a served root
        // is never sparse), so a parcel missing under it is lost, as under a pallet head.
        .chain(
            roots
                .tombstone_heads
                .iter()
                .map(|hash| (hash.clone(), AbsencePolicy::Report, WalkClass::User)),
        )
        .chain(roots.pin_parcels.iter().map(|(hash, policy)| {
            (hash.clone(), AbsencePolicy::from(*policy), WalkClass::of_pin(*policy))
        }))
        .chain(
            roots
                .haul_heads
                .iter()
                .chain(&roots.mirror_roots)
                .map(|hash| (hash.clone(), AbsencePolicy::Gap, WalkClass::User)),
        )
        .collect();

    drain_parcel_queue(
        &mut queue,
        targets,
        corrupt,
        &mut referenced,
        &mut unwalked,
        &mut visited_parcels,
        &mut visited_trees,
        scope,
        sealed,
        sink,
    )?;

    // F6: every declared pin root this run can positively confirm is genuinely never held — see
    // `AbsencePolicy::Gap`'s own doc comment for why "not in `visited_parcels`" is exactly that
    // condition once the drain above has fully run (a hash the drain ever resolved — present,
    // corrupt, or `Report`-absent — is always marked visited; only a `Gap`-absent hash no `Report`
    // path ever reached stays unmarked). `referenced` is excluded too: a pin root that is itself a
    // hunted `targets` member never touches `visited_parcels` at all (the targets-check in
    // `drain_parcel_queue` returns before reaching it), so it would otherwise show up here despite
    // already being surfaced, more specifically, via `referenced`.
    let never_held_pins: BTreeSet<String> = roots
        .pin_parcels
        .iter()
        .map(|(hash, _)| hash.clone())
        .filter(|hash| !visited_parcels.reached(hash) && !referenced.contains(hash))
        .collect();
    // The tag notes (FORK-83). A subject some genuine root reached was already resolved (or
    // reported) by the drain above and is never noted; the content check guarantees every
    // subject is a full parcel hash. A failed probe is a note too: it is diagnostic only, so it
    // must never abort a heal.
    let never_held_tags: Vec<(String, String, TagGap)> = roots
        .tag_subjects
        .iter()
        .filter_map(|(name, subject)| {
            if visited_parcels.reached(subject) || referenced.contains(subject) {
                return None;
            }

            let gap = match file_utils::raw_object_present(subject) {
                Ok(true) => return None,
                Ok(false) => TagGap::Absent,
                Err(error) => TagGap::Unchecked(error),
            };
            Some((name.clone(), subject.clone(), gap))
        })
        .collect();

    Ok(WalkClosureOutcome { referenced, unwalked, never_held_pins, never_held_tags })
}

/// What a descent guard of [`walk_closure_for`] finds at one node it would otherwise load.
enum Descent {
    Present,
    /// Neither a pack nor the loose store holds it, and no unreadable index might.
    Absent,
    /// Absent to a read, but an unreadable pack index might hold it, with this reason
    /// ([`pack_utils::sweep_unreadable_reason`]).
    Unwalkable(String),
}

/// One plain-language note per distinct reason among the unwalked nodes — see
/// [`ClosureWalkResult::unwalked`]. Grouped by reason and capped at [`MAX_NAMED_DANGLING`] names
/// each, since one stray index can hold back every absent boundary of a sparse warehouse.
fn unwalked_notes(unwalked: &BTreeMap<String, String>) -> Vec<String> {
    let mut by_reason: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (hash, reason) in unwalked {
        by_reason.entry(reason.as_str()).or_default().push(hash.as_str());
    }

    by_reason
        .into_iter()
        .map(|(reason, hashes)| {
            let named: Vec<String> = hashes
                .iter()
                .take(MAX_NAMED_DANGLING)
                .map(|hash| format!("\"{}\"", hash))
                .collect();
            let more = match hashes.len().saturating_sub(MAX_NAMED_DANGLING) {
                0 => String::new(),
                rest => format!(" and {} more", rest),
            };
            format!(
                "{} object(s) may be in the store but cannot be read ({}), so the objects they \
                reference could not be checked: {}{}.",
                hashes.len(),
                reason,
                named.join(", "),
                more
            )
        })
        .collect()
}

/// The presence check behind every descent guard. A node only an unreadable index might hold is
/// not absent (FORK-217): its bytes may still be on disk, and what it references may be present
/// elsewhere. The sweeps refuse at such a node (FORK-193), so gc is not entitled to collect what
/// lies beneath it, and the module doc comment's argument for clearing on "unreferenced" does not
/// reach that far. The walk records it in [`WalkClosureOutcome::unwalked`] instead of descending.
fn descent_presence(hash: &str) -> Result<Descent, String> {
    if file_utils::raw_object_present(hash)? {
        return Ok(Descent::Present);
    }

    Ok(match pack_utils::sweep_unreadable_reason(hash)? {
        None => Descent::Absent,
        Some(reason) => Descent::Unwalkable(reason),
    })
}

/// [`walk_closure_for`]'s full result — see that function's own doc comment.
struct WalkClosureOutcome {
    referenced: BTreeSet<String>,
    /// Every node the walk reached but could not descend, because only an unreadable pack index
    /// might hold it, mapped to why ([`descent_presence`]). Whatever lies beneath one is unknown,
    /// so a target the walk did not find may still be referenced.
    unwalked: BTreeMap<String, String>,
    never_held_pins: BTreeSet<String>,
    /// Every tag `(name, subject, why)` whose subject this store does not hold and no genuine
    /// root reached — the tag counterpart of `never_held_pins` (FORK-83).
    never_held_tags: Vec<(String, String, TagGap)>,
}

/// Why a tag's subject gets a note — see [`WalkRoots::tag_subjects`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TagGap {
    /// A canonical hash this store does not hold: never fetched, or collected.
    Absent,
    /// The presence probe failed with this error.
    Unchecked(String),
}

/// Whether a queued parcel hash's own absence, if found, is reported to `sink` (`Report`) or
/// tolerated silently (`Gap`) — see [`walk_closure_for`]'s own doc comment for the fix this
/// enables (F1, PR #120 round 2). Converted per entry from [`office_utils::PinAbsencePolicy`] when
/// seeding the queue (`Loss` → `Report`, `Gap` → `Gap`); every ordinary root, and every parent
/// [`drain_parcel_queue`] discovers by loading a present parcel, is always `Report` — see
/// [`Report`](Self::Report)'s own doc comment for why that must never depend on which policy
/// found the parcel that named the parent.
#[derive(Clone, Copy)]
enum AbsencePolicy {
    /// This queue entry is a ref *this warehouse's own commands* set (an ordinary root), a
    /// `Loss`-policy pin, or a parent parcel discovered by loading some other present
    /// parcel — an ancestry edge is always a genuine local reference, regardless of whether the
    /// parcel that names it arrived at `Report` or `Gap` policy itself (a present pin root's own
    /// ancestry is walked with the ordinary tolerance — see [`walk_closure_for`]'s own doc
    /// comment). An absent hash under this policy is fed to `sink` and marked visited immediately.
    Report,
    /// This queue entry is a declared `Gap`-policy trust-pin root itself (`boundary`, a key's
    /// `distrust_boundary`), which can legitimately name a head never actually fetched. An absent
    /// hash under this policy is deliberately **not** marked visited: leaving it out of
    /// `visited_parcels` lets a *different* queue entry for the very same hash — a genuine
    /// ancestry edge, always queued `Report` — still resolve and report it normally, whenever such
    /// an edge exists anywhere else in this same walk (queued earlier, later, or discovered only
    /// after this entry has already been dequeued). Only a hash no `Report` entry ever reaches
    /// stays unvisited through to the end of the walk — see
    /// [`WalkClosureOutcome::never_held_pins`], which relies on exactly that.
    Gap,
}

impl From<office_utils::PinAbsencePolicy> for AbsencePolicy {
    fn from(policy: office_utils::PinAbsencePolicy) -> Self {
        match policy {
            office_utils::PinAbsencePolicy::Loss => AbsencePolicy::Report,
            office_utils::PinAbsencePolicy::Gap => AbsencePolicy::Gap,
        }
    }
}

/// The shared parcel-ancestry descent [`walk_closure_for`] drives with its one combined queue
/// (ordinary and pin roots together, since F1's fix — see that function's own doc comment). Drains
/// `queue` to empty, including any parent entries `queue` itself grows while draining, walking
/// every present parcel's tree within `scope`.
///
/// Unlike a plain "insert-and-skip-if-already-present" visited check, marking a hash visited is
/// deferred for a `Gap`-policy absence specifically (see [`AbsencePolicy::Gap`]'s own doc comment)
/// — every *other* outcome (a corrupt-boundary hit, a `Report`-policy absence, or a present parcel)
/// marks `visited_parcels` immediately, exactly as before F1's fix. A parcel's parents inherit its
/// [`WalkClass`].
// Each argument is distinct state of the one walk, threaded down to `walk_tree`; a parameter object
// would only obscure them.
#[allow(clippy::too_many_arguments)]
fn drain_parcel_queue(
    queue: &mut VecDeque<(String, AbsencePolicy, WalkClass)>,
    targets: &BTreeSet<String>,
    corrupt: &BTreeSet<String>,
    referenced: &mut BTreeSet<String>,
    unwalked: &mut BTreeMap<String, String>,
    visited_parcels: &mut ParcelVisits,
    visited_trees: &mut TreeVisits,
    scope: &PathScope,
    sealed: Option<&Tolerated>,
    mut sink: Option<&mut AbsenceSink<'_>>,
) -> Result<(), String> {
    while let Some((hash, policy, class)) = queue.pop_front() {
        // Targets-check FIRST: a vanished hash that is itself a root ref (a pallet head, a parked
        // parcel, a trust-pin root, …) is still a genuine reference to it — the
        // presence guard below must never pre-empt this, or a root reference to a raw-absent
        // target would be silently dropped instead of reported. See
        // [`tests::a_vanished_pallet_head_that_is_itself_the_target_is_still_reported_referenced`].
        // Deliberately does not touch `visited_parcels` — a target match is decided independent of
        // (and does not need) the visited-dedup this loop otherwise relies on.
        if targets.contains(&hash) {
            referenced.insert(hash);
            continue;
        }
        if visited_parcels.covers(&hash, class) {
            continue;
        }
        // Presence-tolerant (I3), plus the §8.3 corrupt-boundary carve-out: a parcel reached by
        // ancestry (or a declared pin root) can be legitimately absent (sparse/shallow/narrowed,
        // or — under `AbsencePolicy::Gap` — never actually fetched), or already known corrupt by
        // the caller (`corrupt`). Corrupt is unambiguous local corruption regardless of policy —
        // always reported, always marked visited, exactly like any other corrupt-boundary node,
        // never tolerated as a gap.
        if corrupt.contains(&hash) {
            visited_parcels.settle(&hash);
            if let Some(s) = reborrow_sink(&mut sink) {
                s(&hash, false);
            }
            continue;
        }
        match descent_presence(&hash)? {
            Descent::Present => {}
            Descent::Absent => {
                match policy {
                    AbsencePolicy::Report => {
                        visited_parcels.settle(&hash);
                        if let Some(s) = reborrow_sink(&mut sink) {
                            s(&hash, false);
                        }
                    }
                    // Deliberately does NOT mark `hash` visited — see `AbsencePolicy::Gap`'s own
                    // doc comment for why leaving it open is exactly what lets a genuine ancestry
                    // edge discovered elsewhere in this same walk still resolve and report it.
                    AbsencePolicy::Gap => {}
                }
                continue;
            }
            // Under either policy: a pin root an unreadable index might hold is not known to be
            // never held, and its ancestry is unknown either way.
            Descent::Unwalkable(reason) => {
                visited_parcels.settle(&hash);
                unwalked.insert(hash, reason);
                continue;
            }
        }

        // Present: never ambiguous, regardless of which policy found it — mark visited and
        // descend, exactly like before F1's fix.
        visited_parcels.mark(&hash, class);
        let parcel = object_utils::load_parcel(&hash)?;
        walk_tree(
            &parcel.tree_hash,
            class,
            targets,
            corrupt,
            referenced,
            unwalked,
            visited_trees,
            scope,
            sealed,
            reborrow_sink(&mut sink),
        )?;

        for parent in parcel.parents {
            // An ancestry edge is always a genuine local reference — see `AbsencePolicy::Report`'s
            // own doc comment for why this must never inherit the parent's own queue policy.
            queue.push_back((parent, AbsencePolicy::Report, class));
        }
    }

    Ok(())
}

/// Walk one parcel's tree. Under a sparse `scope`, the spine is walked entry by entry, deduplicated
/// on (hash, path), and each in-scope subtree is walked in full, deduplicated on the hash; an
/// out-of-scope entry is never checked or enqueued — see [`TreeVisits`].
///
/// Iterative, work-queue-driven — a parcel's spine tree can nest arbitrarily deep, and the
/// obvious recursive shape (one stack frame per level) risks a stack overflow on a
/// pathologically deep tree; see [`tests::walk_tree_survives_a_pathologically_deep_tree`]. Mirrors
/// `gc_utils::collect_live_set`'s own `tree_queue: VecDeque` loop — same shape, same semantics,
/// just applied here instead of there. `check_leaf`'s own descent (recipe → chunks) is one level
/// deep, never further, so it stays recursion-free without needing this treatment. That test
/// runs the walk on a small-stack thread, so it relies on the walk staying on the calling
/// thread; a walk fanned out to worker threads needs its falsifier rebuilt.
// Same arguments as `drain_parcel_queue`, minus the parcel state.
#[allow(clippy::too_many_arguments)]
fn walk_tree(
    tree_hash: &str,
    class: WalkClass,
    targets: &BTreeSet<String>,
    corrupt: &BTreeSet<String>,
    referenced: &mut BTreeSet<String>,
    unwalked: &mut BTreeMap<String, String>,
    visited_trees: &mut TreeVisits,
    scope: &PathScope,
    sealed: Option<&Tolerated>,
    mut sink: Option<&mut AbsenceSink<'_>>,
) -> Result<(), String> {
    // Each entry carries its warehouse path while it is on the spine of `scope`, and `None` once
    // the walk is in full: inside an in-scope subtree, under a full scope from the start, or in
    // meta history, which the scope never selects from.
    let mut tree_queue: VecDeque<(String, Option<String>)> = VecDeque::new();
    let root_path =
        (class == WalkClass::User && scope.classify("") == ScopeClass::Spine).then(String::new);
    tree_queue.push_back((tree_hash.to_string(), root_path));

    while let Some((tree_hash, spine_path)) = tree_queue.pop_front() {
        // Targets-check FIRST — same reasoning as `walk_closure_for`'s parcel queue: a vanished
        // hash that is itself a hunted target is a reference, and must be reported as one even
        // though it is raw-absent.
        if targets.contains(&tree_hash) {
            referenced.insert(tree_hash);
            continue;
        }
        if !visited_trees.first_visit(&tree_hash, spine_path.as_deref(), class) {
            continue;
        }
        // Presence-tolerant (I3), plus the §8.3 corrupt-boundary carve-out: a subtree boundary
        // never fetched in a sparse/shallow warehouse is legitimately absent, or already known corrupt
        // by the caller (`corrupt` — step 1's hash-verify found this exact hash present but
        // wrong) — either way, record it (if a sink is listening, and unless the sealed record
        // holds the absent hash by hash alone; a corrupt one it never holds) and stop; nothing
        // beneath it is reached through it either way (what is present beneath an absent tree is
        // reached by another, present path from a root, as `gc_utils::collect_live_set`'s own tree
        // descent states, and a corrupt parent's bytes cannot be trusted to name anything).
        // Unconditional in both modes — a descent guard, not a sink-feeding-only stat. Without
        // the corrupt half of this check, a corrupt reachable tree would instead hit
        // `load_tree`'s bare `?` below and abort the whole rescan (I5) — see
        // [`tests::a_corrupt_reachable_tree_is_a_recorded_boundary_not_a_walk_abort`].
        let descent = if corrupt.contains(&tree_hash) {
            Descent::Absent
        } else {
            descent_presence(&tree_hash)?
        };
        match descent {
            Descent::Present => {}
            Descent::Absent => {
                if !held_by_hash(sealed, corrupt, &tree_hash, At::Tree) {
                    if let Some(s) = reborrow_sink(&mut sink) {
                        s(&tree_hash, false);
                    }
                }
                continue;
            }
            Descent::Unwalkable(reason) => {
                unwalked.insert(tree_hash, reason);
                continue;
            }
        }

        let tree = object_utils::load_tree(&tree_hash)?;

        // On the spine, an entry out of scope is sealed by its hash in this tree and was never
        // fetched: its absence is no loss, so it is neither checked nor descended. `Some(child)`
        // is the entry's spine path, or `None` once it is in scope whole.
        let in_scope = |name: &str| -> Option<Option<String>> {
            match &spine_path {
                None => Some(None),
                Some(path) => {
                    let child = audit_utils::child_path(path, name);
                    match scope.classify(&child) {
                        ScopeClass::OutOfScope => None,
                        ScopeClass::InScope => Some(None),
                        ScopeClass::Spine => Some(Some(child)),
                    }
                }
            }
        };

        for (_, file) in tree.get_files() {
            if in_scope(&file.name).is_some() {
                check_leaf(
                    Leaf {
                        hash: &file.hash,
                        item_type: file.item_type,
                        user: class == WalkClass::User,
                    },
                    LeafBounds { targets, corrupt, sealed },
                    referenced,
                    unwalked,
                    reborrow_sink(&mut sink),
                )?;
            }
        }

        for (_, subtree) in tree.get_subtrees() {
            if let Some(child) = in_scope(&subtree.name) {
                tree_queue.push_back((subtree.hash.clone(), child));
            }
        }
    }

    Ok(())
}

/// Which history a parcel belongs to, from the root that reached it; its ancestors inherit it. The
/// fetch scope selects user-pallet content only, so meta history is walked in full and user history
/// within the scope. Meta history is what a meta pallet head or a `Loss` pin reaches, and every
/// other root is user history: tombstones, journal removals, hauls and mirror roots whatever they
/// were named from, and the `boundary` and `distrust_boundary` pins, whose bare hash lists may
/// come from a remote, so a label on one would be the remote's to choose. The one rule heal's
/// enumerating walk and scope prune's retained walks share, so heal never reports lost what a prune
/// kept, nor a prune frees what heal counts as held.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum WalkClass {
    User,
    Meta,
}

impl WalkClass {
    /// The class of a trust pin: only the `Loss` ones, adopted office heads, name meta history.
    fn of_pin(policy: office_utils::PinAbsencePolicy) -> Self {
        match policy {
            office_utils::PinAbsencePolicy::Loss => WalkClass::Meta,
            office_utils::PinAbsencePolicy::Gap => WalkClass::User,
        }
    }
}

/// The parcels a closure walk has been through, per [`WalkClass`]: a crafted user history naming a
/// real meta parcel as a parent must not spend that parcel's full walk on a scoped one, and a walk
/// in one class never covers the other, because the sink is told whether a leaf is user file
/// content: a parcel user and meta history share is walked once in each.
#[derive(Default)]
struct ParcelVisits {
    user: HashSet<String>,
    meta: HashSet<String>,
    /// Parcels with nothing to walk in any class.
    settled: HashSet<String>,
}

impl ParcelVisits {
    /// Whether a visit in `class` has nothing left to do at `hash`.
    fn covers(&self, hash: &str, class: WalkClass) -> bool {
        self.settled.contains(hash)
            || match class {
                WalkClass::User => self.user.contains(hash),
                WalkClass::Meta => self.meta.contains(hash),
            }
    }

    /// Record a walk of a present parcel in `class`.
    fn mark(&mut self, hash: &str, class: WalkClass) {
        match class {
            WalkClass::User => self.user.insert(hash.to_string()),
            WalkClass::Meta => self.meta.insert(hash.to_string()),
        };
    }

    /// Record a parcel with nothing to walk (absent, corrupt or unreadable), which no class would
    /// walk differently and which is reported once.
    fn settle(&mut self, hash: &str) {
        self.settled.insert(hash.to_string());
    }

    /// Whether any visit resolved `hash`.
    fn reached(&self, hash: &str) -> bool {
        self.user.contains(hash) || self.meta.contains(hash) || self.settled.contains(hash)
    }
}

/// The trees a closure walk has been through, so it walks each at most once per way it is reached.
/// Per [`WalkClass`] too: the sink is told whether a leaf is user file content, so a tree user and
/// meta history share is walked once in each.
#[derive(Default)]
struct TreeVisits {
    /// Trees walked in full, by class: everything beneath one was checked, whatever path reached it.
    full: HashSet<(String, WalkClass)>,
    /// Spine trees of a sparse warehouse, by the path each was walked at. The same tree at another
    /// path is walked again, because the scope selects different entries there: deduplicating on
    /// the hash alone would leave an in-scope loss under the second path unchecked.
    spine: HashSet<(String, String)>,
}

impl TreeVisits {
    /// Whether `tree_hash` still needs walking in `class`, marking it walked: in full when
    /// `spine_path` is `None`, otherwise on the spine at that path. A tree already walked in full in
    /// `class` needs no spine walk anywhere.
    fn first_visit(&mut self, tree_hash: &str, spine_path: Option<&str>, class: WalkClass) -> bool {
        let full = (tree_hash.to_string(), class);
        match spine_path {
            None => self.full.insert(full),
            Some(path) => {
                !self.full.contains(&full)
                    && self.spine.insert((tree_hash.to_string(), path.to_string()))
            }
        }
    }
}

/// A tree's file entry or a staged shard's item, for [`check_leaf`].
struct Leaf<'a> {
    hash: &'a str,
    item_type: DirEntryType,

    /// Whether it is user file content (staged, or in a tree user history reaches), which the sink
    /// is told beside each absence.
    user: bool,
}

/// What [`check_leaf`] judges a leaf against.
struct LeafBounds<'a> {
    /// The hashes the walk looks for.
    targets: &'a BTreeSet<String>,

    /// The objects known corrupt, which are never loaded.
    corrupt: &'a BTreeSet<String>,

    /// What accounts for an absence, if anything does.
    sealed: Option<&'a Tolerated>,
}

/// Check one leaf entry (a tree's file entry, or a staged shard's item): if its own hash is a
/// target, record it; otherwise, for a chunked file, descend into its recipe's chunk list looking
/// for a target chunk hash (a chunk is reachable only *through* its recipe, never directly).
///
/// Presence-tolerant (I3): a **chunked** leaf's recipe can itself be raw-absent (sparse/shallow) —
/// its chunks are then locally absent too (mirrors `gc_utils::mark_recipe_chunks_live`), so an
/// absent recipe is recorded (if a sink is listening, and unless `sealed` holds it by hash alone)
/// and its chunk list is never fetched. This
/// recipe-presence guard is a real descent guard (skips the `recipe_chunk_hashes` load) and runs
/// **unconditionally in both modes**, exactly like the parcel/subtree guards.
///
/// The two *terminal* checks below it are different in kind: a **present** recipe's individual
/// chunk hashes, and a **plain** (blob) leaf's own hash, are never loaded by this walk either way
/// (only ever compared against `targets`) — there is no descent for a presence check to gate. So
/// each is gated on `sink.is_some()` and skipped entirely (not merely no-opped — the
/// `raw_object_present` syscall itself is skipped) for the targeted walk
/// ([`closure_references_any`], `sink: None`), and only actually runs for the enumerator
/// ([`enumerate_absent_reachable`], `sink: Some(_)`) — see the module doc comment.
fn check_leaf(
    leaf: Leaf<'_>,
    bounds: LeafBounds<'_>,
    referenced: &mut BTreeSet<String>,
    unwalked: &mut BTreeMap<String, String>,
    mut sink: Option<&mut AbsenceSink<'_>>,
) -> Result<(), String> {
    let Leaf { hash, item_type, user } = leaf;
    let LeafBounds { targets, corrupt, sealed } = bounds;

    if targets.contains(hash) {
        referenced.insert(hash.to_string());
        return Ok(());
    }

    if item_type.is_chunked() {
        // Presence-tolerant (I3) plus the §8.3 corrupt-boundary carve-out (same reasoning as the
        // parcel/subtree guards above): a recipe already known corrupt is never loaded either,
        // since `recipe_chunk_hashes` below would otherwise fail loud on it exactly like
        // `load_tree`/`load_parcel` would.
        let descent =
            if corrupt.contains(hash) { Descent::Absent } else { descent_presence(hash)? };
        match descent {
            Descent::Present => {}
            Descent::Absent => {
                if !held_by_hash(sealed, corrupt, hash, At::File) {
                    if let Some(s) = reborrow_sink(&mut sink) {
                        s(hash, user);
                    }
                }
                return Ok(());
            }
            Descent::Unwalkable(reason) => {
                unwalked.insert(hash.to_string(), reason);
                return Ok(());
            }
        }
        for chunk in object_utils::recipe_chunk_hashes(hash)? {
            // Targets-check first (same reasoning as every other node): a target chunk is
            // recorded as referenced regardless of mode.
            if targets.contains(&chunk) {
                referenced.insert(chunk.clone());
            }
            // Enumerating-mode only (gated on the sink, not merely no-opped): the targeted walk
            // never needs a chunk's raw presence, only whether it is a target (handled above).
            if let Some(s) = reborrow_sink(&mut sink) {
                if !held_by_hash(sealed, corrupt, &chunk, At::Chunk)
                    && (corrupt.contains(&chunk) || !file_utils::raw_object_present(&chunk)?)
                {
                    s(&chunk, false);
                }
            }
        }
    } else if let Some(s) = reborrow_sink(&mut sink) {
        // Enumerating-mode only, same reasoning: a plain leaf's bytes are never loaded by this
        // walk either way. A corrupt leaf or chunk is recorded like an absent one, as every other
        // corrupt boundary is.
        if !held_by_hash(sealed, corrupt, hash, At::File)
            && (corrupt.contains(hash) || !file_utils::raw_object_present(hash)?)
        {
            s(hash, user);
        }
    }

    Ok(())
}

/// Whether an object, met `at`, is held: recorded in `sealed`'s record or (for a file's content)
/// named by a redaction it applied, and not a corrupt boundary. This checks no presence: call it
/// only for an object the walk found absent, or for a terminal leaf or chunk, which has nothing
/// beneath it, so a present one is never reported either way. A corrupt object is present but
/// wrong, so it stays a loss.
fn held_by_hash(
    sealed: Option<&Tolerated>,
    corrupt: &BTreeSet<String>,
    hash: &str,
    at: At,
) -> bool {
    !corrupt.contains(hash) && sealed.is_some_and(|sealed| sealed.held(hash, at).is_some())
}

/// Whether a staged file's content is held by the unavailable record, and is not a corrupt
/// boundary: an entry not checked out stages content the remote's host withholds. Nothing else
/// holds a staged object's absence, the sealed record least of all (see [`walk_closure_for`]).
fn is_recorded_boundary(
    sealed: Option<&Tolerated>,
    corrupt: &BTreeSet<String>,
    hash: &str,
) -> bool {
    !corrupt.contains(hash)
        && sealed
            .is_some_and(|sealed| matches!(sealed.held(hash, At::File), Some(Held::Unavailable)))
}

/// Whether, and how cleanly, [`attempt_heal_driven_refetch`] actually consulted a configured
/// remote this run — feeds [`remedy_text`] so a residual refusal never overclaims what this
/// specific attempt established (the no-false-prose rule). Never gates *whether* a hash is
/// treated as recovered — see the module doc comment's D3 note — only the wording of what to do
/// about one that stayed missing.
#[derive(Clone)]
enum RemoteConsultation {
    /// No remote is configured for this warehouse at all.
    NotConfigured,
    /// A remote is configured, the handshake succeeded, and every pallet's fetch (best-effort)
    /// completed without error — whatever is still missing afterward, the remote genuinely lacks
    /// too, at least as of this run.
    ConsultedCleanly,
    /// A remote is configured, but heal did not ask it: a partial warehouse may not (it is not the
    /// origin, or no origin is recorded), or the client could not be built at all (the warehouse's
    /// mode, its origin record or the configuration cannot be read, so whether it may is unknown).
    /// `reason` says which, with its way out; no connectivity is involved.
    NotAsked { reason: String },
    /// A remote is configured, but the handshake or at least one pallet's fetch failed this run —
    /// a hash still missing below was not necessarily *confirmed* absent upstream, only not yet
    /// recovered; retrying once connectivity is restored may still help.
    ConsultedWithErrors,
    /// The fetch scope could not be read, so the user pallets' history fetches were skipped;
    /// the hash-addressed passes still asked the remote. Building the client reads the same
    /// state (an unreadable one is [`RemoteConsultation::NotAsked`]), so this is reached only
    /// when the scope changes during the heal. `reason` names the scope file and its
    /// way out; `other_errors` is whether some other part of the consultation also failed, so a
    /// re-run might still help.
    ScopeUnreadable { reason: String, other_errors: bool },
}

/// The remedies that actually exist for a vanished-and-referenced (or still-corrupt) object —
/// see [`HEAVYWEIGHT_EXITS`]'s doc comment for why "abandon" is never named here: no ref class
/// this walk reports (a pallet head, a parked parcel, a consolidation) has an in-tool command to
/// drop it. Unlike before §3.2, this never tells the operator to run a fetch by hand — `heal`
/// already tried one itself (see [`attempt_heal_driven_refetch`]) before this text is ever
/// reached; `consultation` says only how much weight that attempt's silence carries.
fn remedy_text(consultation: &RemoteConsultation) -> String {
    match consultation {
        RemoteConsultation::NotConfigured => {
            format!("no remote is configured for this warehouse; {}", REPRODUCE_REMEDY)
        }
        RemoteConsultation::ConsultedCleanly => format!(
            "this heal already checked the configured remote automatically and it does not have \
            this object either; {}",
            REPRODUCE_REMEDY
        ),
        RemoteConsultation::ConsultedWithErrors => format!(
            "this heal tried to check the configured remote automatically but could not complete \
            that check this run; re-run \"forklift heal\" once connectivity is restored, or {}",
            REPRODUCE_REMEDY
        ),
        RemoteConsultation::NotAsked { reason } => format!(
            "this heal did not ask the configured remote for it: {} Then re-run \"forklift heal\", \
            or {}",
            reason.trim_end(),
            REPRODUCE_REMEDY
        ),
        RemoteConsultation::ScopeUnreadable { reason, other_errors } => format!(
            "this heal checked the configured remote for it but skipped the history fetch of the \
            working pallets: {} {}{}",
            reason,
            if *other_errors {
                "Part of that check also failed; re-run \"forklift heal\" once connectivity is \
                restored, or "
            } else {
                "Otherwise, "
            },
            REPRODUCE_REMEDY
        ),
    }
}

/// The way out every remedy ends on: the only one that exists whatever the remote holds.
const REPRODUCE_REMEDY: &str = "reproduce it by re-running the operation that created it if its \
    content still exists in your working tree (\"forklift load\" then \"forklift stack\") — there \
    is no in-tool way to abandon a single dangling reference yet";

/// [`remedy_text`] for `hash`, unless the handshake listed it withheld by the remote's host
/// (`withheld`, mapped to the host's statement): then heal did not ask for it, and no re-run will.
fn remedy_for(
    consultation: &RemoteConsultation,
    withheld: &BTreeMap<String, String>,
    hash: &str,
) -> String {
    match withheld.get(hash) {
        Some(statement) => format!(
            "the configured remote's host withholds this content (\"{}\"), so this heal did not ask \
            the remote for it and a re-run will not either; {}",
            statement, REPRODUCE_REMEDY
        ),
        None => remedy_text(consultation),
    }
}

/// What heal reports when it could not build the remote client: nothing configured, or a remote
/// configured but not asked, with the reason — a partial warehouse's refusal to ask a remote other
/// than its origin, or what could not be read. Building a client dials nothing, so none of these
/// is a connectivity failure a re-run once online would cure.
fn unconsulted(why: CoreError) -> RemoteConsultation {
    match why {
        CoreError::Refusal { message, .. } => RemoteConsultation::NotAsked { reason: message },
        error if remote_utils::RemoteClient::is_configured() => {
            RemoteConsultation::NotAsked { reason: String::from(error) }
        }
        _ => RemoteConsultation::NotConfigured,
    }
}

/// §3.2 D1/D3/D4: the heal-driven refetch, through `client`, the one the caller built and
/// checked ([`RemoteClient::for_warehouse`](remote_utils::RemoteClient::for_warehouse)). Three
/// passes, all best-effort — see the "empirically
/// found" note below (pass 2) and the module doc comment (pass 3), which is why this is *not* a
/// bare call to `fetch_history_scoped` as first drafted.
///
/// **Pass 1 — every pallet's remote head** ([`remote_utils::fetch_history_scoped`]/
/// [`remote_utils::fetch_meta_history`], the exact functions `lower.rs:78`/`adopt_meta_pallets` call;
/// meta pallets unscoped, mirroring `adopt_meta_pallets` — their own audit reads full content, so
/// a sparse fetch scope must never prune them). It lands the objects of each pallet's remote
/// history that the store lacks, `candidate_hashes` among them where that history names them. It
/// moves no ref, and the caller's `closure_references_any` walks the local roots only, so history
/// it lands that no local ref names does not widen that check: a hash only such history
/// references is judged by what the local refs name, as before the fetch. A pallet whose remote head has
/// diverged from its local counterpart (`lower.rs:89-97`'s own check) needs no special-case skip
/// here: unlike `lower`, this function never calls `update_pallet_head` or merges anything — it only
/// ever stores content-addressed objects, so there is no ref-move decision for divergence to gate.
///
/// **Pass 2 — a direct, targeted fetch of `candidate_hashes`** ([`remote_utils::
/// fetch_missing_objects`], `pub(crate)` specifically for this). **Empirically found to be
/// required, not belt-and-suspenders:** `fetch_history`/`fetch_history_scoped` bound their walk at
/// any parcel already reachable from a local ref (`is_known_complete`) and, once a parcel is
/// judged "complete," never re-descend into *its own* tree to re-verify or re-fetch an
/// individually-vanished blob/tree/recipe/chunk — confirmed by reproducing the wedge exactly as
/// §1.1 describes it (delete a blob referenced by the *current*, already-lifted pallet head,
/// taint it, run `heal`): pass 1 alone left it in the remainder, because the current pallet's own
/// remote head was already "known complete" and its tree was never re-walked. A direct
/// hash-addressed `GET /v1/objects/{hash}` is deliberately path-blind server-side
/// (`forklift-server`'s own doc comment on `get_object`), so it finds and verifies an object
/// regardless of which pallet(s) reference it or whether their closure is already considered
/// complete — closing exactly this gap. `candidate_hashes` never includes a D4 corrupt candidate —
/// see pass 3.
///
/// **Pass 3 — the dedicated D4 corrupt-candidate fetch of `corrupt_hashes`**
/// ([`remote_utils::fetch_corrupt_replacements`]). Deliberately a separate call from pass 2, not
/// folded into the same `candidate_hashes` list: a corrupt-but-present hash would be silently
/// skipped by `fetch_missing_objects`'s own dedup filter (it already answers "present"), so routing
/// it there would recover nothing — see the module doc comment for the full reasoning.
///
/// Pass 1 leaves out, and passes 2 and 3 do not ask for, the content the handshake lists withheld
/// by the remote's host ([`remote_utils::RemoteClient::withheld_statement`]: not a redaction the
/// remote applied, and with a statement that can be quoted), and nothing records it unavailable
/// (see the body). An entry listed with a statement that cannot be quoted is asked for like any
/// other candidate, and its refusal reads as a failed consultation.
///
/// Best-effort and read/store-only throughout: a failure in any one pass, for one pallet, or for
/// one hash of pass 3, never aborts the rest (one hash of pass 2 refused cancels the loose fetches
/// still running beside it, so whatever stays missing is reported by the recheck), and nothing
/// here ever calls
/// `update_pallet_head` or merges a pallet. In a cache the user pallets' fetches also append to
/// the sealed-object record what content they skip, as every cache fetch does; no ref moves. Whether anything is actually recovered is decided
/// afterward, uniformly, by the caller's own recheck — never by this function's return value (§3.2
/// D3, see the module doc comment); `RemoteConsultation` only ever feeds [`remedy_text`]'s wording.
///
/// # Returns
/// The [`HealRefetch`]: the wording selector, pass 3's per-hash failures, and the candidates not
/// asked for as withheld.
async fn attempt_heal_driven_refetch(
    client: remote_utils::RemoteClient,
    candidate_hashes: &[String],
    corrupt_hashes: &[String],
) -> HealRefetch {
    // Armed for the rest of this function — both passes below, and every `.await` inside them —
    // so every store this refetch makes is exempt from `taint_recheck`'s standing-taint
    // re-check against the very taint this run is in the middle of healing, whichever caller
    // reached it; under `forklift heal` it nests inside the run's own arming (see
    // `SelfTripExemptionGuard`'s own doc comment for why this must be process-global and the
    // precondition it depends on). A zero-sized RAII guard held across `.await` points is fine
    // here — it is not a lock, so it does not threaten the future's `Send`-ness.
    let _self_trip_exemption = file_utils::SelfTripExemptionGuard::arm();

    let mut clean = true;
    let mut scope_failure: Option<String> = None;

    // The handshake sets the walks below to leave out the content the remote's host withholds,
    // which the remote refuses on every route, so pass 1 is not refused over newer history that
    // names it. None of it is recorded unavailable: heal writes no head over what a walk left out,
    // and must not turn damage to an object this warehouse held into a tolerated withholding.
    client.leave_withheld_unrecorded();

    match client.fetch_info().await {
        Ok(info) => {
            // A user pallet's history fetch needs the fetch scope; one this build cannot read
            // skips those fetches, never widens them to the whole remote. The meta pallets and
            // the hash-addressed passes below need no scope and still run, and whatever stays
            // missing is reported by the caller's recheck, whose remedy names the scope file.
            let fetch_scope = scope_utils::read_fetch_scope();

            for (wire, remote_head) in &info.pallets {
                let fetched = match (wire.strip_prefix(pallet_utils::META_QUALIFIER), &fetch_scope)
                {
                    (Some(_), _) => {
                        remote_utils::fetch_meta_history(&client, remote_head, &Progress::NONE)
                            .await
                    }
                    (None, Ok(_)) => {
                        remote_utils::fetch_history_scoped(
                            &client,
                            remote_head,
                            wire,
                            &Progress::NONE,
                        )
                        .await
                    }
                    (None, Err(reason)) => {
                        scope_failure = Some(reason.clone());
                        continue;
                    }
                };

                if fetched.is_err() {
                    clean = false;
                }
            }
        }
        // Unreachable remote, protocol mismatch, etc. — pass 2 below still gets a chance (it may
        // fail too, or may not, depending on what actually broke); either way the caller's own
        // presence recheck is what decides "recovered" (D3), never this function's outcome.
        Err(_) => clean = false,
    }

    // A candidate the handshake lists withheld is not asked for: the remote refuses it on every
    // route, and in pass 2 that refusal would cancel the loose fetches of the candidates beside it.
    // Its host's statement goes back to the caller, whose remedy for it names the withholding.
    let mut withheld: BTreeMap<String, String> = BTreeMap::new();
    let mut askable = |hashes: &[String]| -> Vec<String> {
        hashes
            .iter()
            .filter(|hash| match client.withheld_statement(hash) {
                Some(statement) => {
                    withheld.insert((*hash).clone(), statement);
                    false
                }
                None => true,
            })
            .cloned()
            .collect()
    };
    let (candidate_hashes, corrupt_hashes) = (askable(candidate_hashes), askable(corrupt_hashes));

    if !candidate_hashes.is_empty()
        && remote_utils::fetch_missing_objects(&client, &candidate_hashes).await.is_err()
    {
        clean = false;
    }

    let mut corrupt_failures: BTreeMap<String, String> = BTreeMap::new();
    if !corrupt_hashes.is_empty() {
        let (recovered, failures) =
            remote_utils::fetch_corrupt_replacements(&client, &corrupt_hashes).await;
        if recovered != corrupt_hashes.len() {
            clean = false;
        }
        corrupt_failures = failures;
    }

    // A skipped history fetch is not a transient failure, so it is reported apart from one:
    // re-running cannot fix it, but a transient failure alongside it may still clear on a re-run.
    let consultation = match (scope_failure, clean) {
        (Some(reason), clean) => {
            RemoteConsultation::ScopeUnreadable { reason, other_errors: !clean }
        }
        (None, true) => RemoteConsultation::ConsultedCleanly,
        (None, false) => RemoteConsultation::ConsultedWithErrors,
    };
    HealRefetch { consultation, corrupt_failures, withheld }
}

/// What [`attempt_heal_driven_refetch`] found.
struct HealRefetch {
    /// The wording selector, for a hash not in `withheld`.
    consultation: RemoteConsultation,
    /// Every corrupt candidate pass 3 asked for and could not recover, mapped to its own failure
    /// reason ([`remote_utils::fetch_corrupt_replacements`]'s own per-hash detail, threaded
    /// straight through). Empty whenever pass 3 never ran (no corrupt candidates this round) or
    /// recovered every one of them.
    corrupt_failures: BTreeMap<String, String>,
    /// Every candidate not asked for because the handshake lists it withheld by the remote's host,
    /// mapped to the host's statement.
    withheld: BTreeMap<String, String>,
}

fn display_paths<'a>(paths: impl Iterator<Item = &'a PathBuf>) -> Vec<String> {
    paths.map(|p| p.to_string_lossy().into_owned()).collect()
}

/// §8.3: the store-wide rescan itself (enumeration, or the closure walk over it) could not
/// complete — an operational failure of the rescan's own machinery, distinct from the rescan
/// completing and finding a genuine dangling remainder (see [`torn_rescan_dangling_refusal`]).
/// The torn record is left standing untouched (the rescan never reached
/// [`taint_utils::resolve_taints`]), so a rerun starts the rescan over from
/// scratch — safe, since step 1's restaging is idempotent.
fn rescan_failure_refusal(root: &Path, error: &str) -> CoreError {
    CoreError::refusal(
        RefusalCode::DurabilityTaint,
        format!(
            "{} under \"{}\": its record is torn, and the store-wide rescan that would resolve \
            it into a known remainder could not complete ({}). The torn record is left standing \
            so nothing is trusted prematurely.",
            taint_utils::GATE_TAINT_MARKER,
            root.to_string_lossy(),
            error
        ),
        "Check that the object store and every bay's inventory folder are readable, then run \
        \"forklift heal\" again — the rescan is idempotent and simply starts over.",
    )
}

/// The store-wide rescan ran and restaged whatever it legitimately could, but at least one
/// source the walk needs (a bay's saved state, the office record, the fetch scope or the
/// sealed-object record), or a node the walk could not descend (FORK-217), could not be read, so
/// step 2's enumeration cannot be trusted to have found every reference — see
/// [`rescan_torn_taint`]'s own comment at its degraded-source guard for the full reasoning. The
/// torn record is left completely untouched, distinct from [`rescan_failure_refusal`] (an
/// operational failure of the rescan's own machinery) even though both leave the record standing
/// the same way: this one is not a failure to *run* the rescan, it is a deliberate refusal to
/// *trust* what it found.
fn torn_rescan_degraded_refusal(
    root: &Path,
    restaged_count: usize,
    degraded: &[String],
) -> CoreError {
    CoreError::refusal(
        RefusalCode::DurabilityTaint,
        format!(
            "{} under \"{}\": its record is torn, and this run's store-wide rescan restaged {} \
            file(s) but could not finish checking every reference, because: {} The torn record \
            is left standing rather than replaced with a scan this run already knows is \
            incomplete.",
            taint_utils::GATE_TAINT_MARKER,
            root.to_string_lossy(),
            restaged_count,
            degraded.join(" "),
        ),
        "Fix what is named above (for a pack index, for example: restore its pack files from a \
        good copy, move an index that does not parse out of the pack folder only if it holds \
        nothing this warehouse needs, or re-create the warehouse for one of another format \
        version; for the sealed-object record: make it readable again, restoring it from a good \
        copy or, if another version of Forklift wrote it, using that version; for a pallet ref: \
        restore it and its copy, with the parcels they name, from a backup of the warehouse), then run \
        \"forklift heal\" again — the rescan restages idempotently and simply starts over; it \
        can only replace the torn record once everything it walks is readable.",
    )
}

/// §8.3 (I5): the store-wide rescan completed and turned the torn record's unknown scope into a
/// known one, but at least one path in that known scope is still unresolved. The
/// taint by this point already records exactly this remainder (no longer torn) — see
/// [`rescan_torn_taint`] — so the *next* `forklift heal` run resolves it through the entirely
/// ordinary [`resolve_the_rest`] pipeline (refetch included), not a special torn-only path.
fn torn_rescan_dangling_refusal(root: &Path, lines: &[String]) -> CoreError {
    let named: Vec<&String> = lines.iter().take(MAX_NAMED_DANGLING).collect();
    let overflow = lines.len().saturating_sub(named.len());

    let mut message = format!(
        "{} under \"{}\": its record was torn (a crash interrupted the write that would have \
        named every affected path); a full store-wide rescan, with a check of every other path the \
        record still names, has replaced that unknown scope with a known one, \
        and {} path(s) are still unresolved: {}",
        taint_utils::GATE_TAINT_MARKER,
        root.to_string_lossy(),
        lines.len(),
        named.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; "),
    );
    if overflow > 0 {
        message.push_str(&format!(" (and {} more)", overflow));
    }

    let next_step = format!(
        "The taint now records exactly this remainder — it is no longer torn. Re-run \"forklift \
        heal\" — it will attempt the ordinary recovery (including a configured remote fetch) \
        against this known scope; whatever it still cannot resolve needs a heavyweight \
        resolution: {}",
        HEAVYWEIGHT_EXITS
    );

    CoreError::refusal(RefusalCode::DurabilityTaint, message, next_step)
}

/// `degraded`: the plain-language notes for every source `collect_walk_roots` had to skip this
/// run — a bay (see [`bay_utils::BayReadPolicy::Tolerate`]) or the office record (see
/// [`office_utils::TrustPinReadPolicy::Tolerate`]) — and for every node the walk could not descend
/// ([`ClosureWalkResult::unwalked`]); empty on the common path. When non-empty, at
/// least one line in `lines` may be there only because this run could not prove it unreferenced
/// (not because it definitely still is), so the message says so plainly and points at the actual
/// fix (repair the named source) rather than only the heavyweight exits, which do not apply to a
/// hash that may turn out fine once every source is readable again.
///
/// `ways_out`: the steps of the dangling records that have one of their own, each already ending in
/// rerunning heal; `covered`: how many of `lines` those steps cover. With none, the next step is
/// the heavyweight one alone. With some, it opens with them, and what follows depends on the rest:
/// with a degraded source, the degraded text, unchanged; with none, the heavyweight text speaking
/// of "every other" reference, unless the ways out cover every line, when nothing follows.
fn dangling_refusal(
    root: &Path,
    lines: &[String],
    degraded: &[String],
    ways_out: &[String],
    covered: usize,
) -> CoreError {
    let named: Vec<&String> = lines.iter().take(MAX_NAMED_DANGLING).collect();
    let overflow = lines.len().saturating_sub(named.len());

    let mut message = format!(
        "{} under \"{}\": {} reference(s) remain dangling after recovery: {}",
        taint_utils::GATE_TAINT_MARKER,
        root.to_string_lossy(),
        lines.len(),
        named.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; "),
    );
    if overflow > 0 {
        message.push_str(&format!(" (and {} more)", overflow));
    }
    if !degraded.is_empty() {
        message.push_str(&format!(
            " This run could not fully check every reference, because: {}",
            degraded.join(" ")
        ));
    }

    let heavyweight = if degraded.is_empty() {
        if !ways_out.is_empty() && covered >= lines.len() {
            None
        } else {
            Some(format!(
                "{} dangling reference needs a heavyweight resolution: {} Re-run \"forklift heal\" \
                once you have resolved what you can; it reports exactly what is left.",
                if ways_out.is_empty() { "Every" } else { "Every other" },
                HEAVYWEIGHT_EXITS
            ))
        }
    } else {
        Some(format!(
            "At least one of these could not be conclusively checked because a source of durable \
            references (a bay's saved state, the office record, or a pallet ref), or a pack index holding \
            objects they reach, could not be read this run — fix it (for a pack index: restore its pack files from a good \
            copy, move an index that does not parse out of the pack folder only if it holds \
            nothing this warehouse needs, or re-create the \
            warehouse for one of another format version; for a pallet ref: restore it and its \
            copy, with the parcels they name, from a backup of the warehouse), then re-run \
            \"forklift heal\"; it may resolve on its own once everything is readable. Whatever \
            is still dangling after that needs a heavyweight resolution: {}",
            HEAVYWEIGHT_EXITS
        ))
    };
    let next_step = ways_out.iter().cloned().chain(heavyweight).collect::<Vec<_>>().join(" ");

    CoreError::refusal(RefusalCode::DurabilityTaint, message, next_step)
}

fn read_failure_refusal(root: &Path, error: &str) -> CoreError {
    CoreError::refusal(
        RefusalCode::DurabilityTaint,
        format!(
            "{} under \"{}\", but its record could not be read ({}); treating this warehouse as \
            unhealed rather than risk trusting unproven state.",
            taint_utils::GATE_TAINT_MARKER,
            root.to_string_lossy(),
            error
        ),
        "Check the taint directory's permissions and disk health, then run \"forklift heal\" again.",
    )
}

fn sync_failure_refusal(root: &Path, error: &str) -> CoreError {
    CoreError::refusal(
        RefusalCode::DurabilityTaint,
        format!(
            "{} under \"{}\": recovery made progress, but making it durable (or recording the \
            remainder) failed ({}). The taint is left standing so nothing is trusted \
            prematurely.",
            taint_utils::GATE_TAINT_MARKER,
            root.to_string_lossy(),
            error
        ),
        "Check disk health and run \"forklift heal\" again.",
    )
}

fn walk_failure_refusal(root: &Path, error: &str) -> CoreError {
    CoreError::refusal(
        RefusalCode::DurabilityTaint,
        format!(
            "{} under \"{}\": the recovery walk over this warehouse's durable references could \
            not complete ({}), so whether the remaining recorded paths are safe to drop could \
            not be determined.",
            taint_utils::GATE_TAINT_MARKER,
            root.to_string_lossy(),
            error
        ),
        "Check that every pallet head, parked parcel and staged inventory shard is itself \
        readable, then run \"forklift heal\" again.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::file_utils;
    use crate::util::taint_utils::Checkout;
    use std::collections::HashMap;

    /// The store-wide restage listing names a respelled loose entry by the path builder's
    /// spelling, which `restage_object` reads its hash to verify from, wherever that spelling
    /// reaches the entry, and leaves it out wherever it does not. Listed under its own spelling, it
    /// would carry no hash and be restaged unverified; filtered out by name, an object that reads
    /// do open would never be restaged.
    ///
    /// Revert: the walk drops respelled entries → red on macOS and Windows. Revert: the walk lists
    /// the entry as named on disk → red on both.
    #[test]
    fn the_store_wide_walk_lists_a_respelled_object_under_its_canonical_path() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-respelled-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let hash = "ab".to_string() + &"cd".repeat(31);
        let (folder, file_name) = file_utils::get_path_for_object(&hash).unwrap();
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(&hash).unwrap(),
            b"bytes".to_vec(),
        )
        .unwrap();
        let upper = Path::new(&folder).with_file_name("AB");
        file_utils::rename(&folder, &upper).unwrap();
        let canonical = Path::new(&folder).join(&file_name);
        let folds = canonical.exists();

        let root = forklift_root();
        let mut listed = Vec::new();
        walk_loose_object_paths(&root, &mut listed).unwrap();

        let expected: Vec<PathBuf> = if folds {
            vec![canonical.strip_prefix(&root).unwrap().to_path_buf()]
        } else {
            Vec::new()
        };
        assert_eq!(listed, expected, "folds: {}", folds);
        if let Some(path) = listed.first() {
            assert_eq!(
                file_utils::hash_from_object_path(path),
                Some(hash.clone()),
                "the listing carries the hash"
            );
        }

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    #[test]
    fn closure_walk_never_touches_a_barrier_or_a_dir_sync() {
        // Pins the read-only-by-construction claim in this module's doc comment: the walk must
        // never persist anything, however many (or few) targets it is asked about, and however
        // many ref roots exist. Mutation: route the walk through a persisting `graph_utils` entry
        // point (or any write path) → red. Commit-graph shards are written with no directory sync
        // at all, so the sync recorders below cannot see one; the graph root's absence after the
        // walk is what catches that route.
        //
        // Enters a real scope with a real ref source (a pallet head over a real, stored tree) so
        // the walk actually runs against something — with no scope entered at all (the previous
        // shape of this test), the walk read nothing and the assertion below was vacuous: it
        // would still pass with the walk routed through a barrier, as long as that code path was
        // never reached because there was nothing to walk.
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-walk-readonly-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // Thread-local sync recorders, NOT the process-wide `barrier_count()`/`dir_sync_count()`:
        // those are global atomics a test on another thread bumps mid-walk, which made this test
        // flaky under parallel `cargo test`. A durability barrier always ends by fsyncing its
        // touched directories, and an immediate write fsyncs via `sync_dir`, so "no directory sync
        // attempted on THIS thread during the walk" is equivalent to "no barrier ran" — with zero
        // cross-test pollution. (A commit-graph self-heal syncs nothing; the graph-root assertions
        // cover it.) Armed here, after the setup writes above, so only
        // the walk's own (non-)syncs are recorded; both guards RAII-reset on drop.
        let _sync_dir_guard = file_utils::SyncDirFaultGuard::recording();
        let _barrier_dir_guard = file_utils::DirSyncFaultGuard::recording();

        let graph_root = file_utils::get_path_graph_root();
        assert!(!graph_root.exists(), "sanity: the fixture writes no commit-graph shard");

        let targets: BTreeSet<String> = ["a".repeat(64), "b".repeat(64)].into_iter().collect();
        let referenced = closure_references_any(&targets)
            .expect("the walk must succeed against a real, readable ref source")
            .hashes;
        assert!(referenced.is_empty(), "neither target hash is actually referenced");

        assert!(
            file_utils::sync_dir_attempts().is_empty(),
            "the closure walk must never fsync a directory (immediate write path): {:?}",
            file_utils::sync_dir_attempts()
        );
        assert!(
            file_utils::dir_sync_attempts().is_empty(),
            "the closure walk must never run a durability barrier (caught via its trailing dir sync): {:?}",
            file_utils::dir_sync_attempts()
        );

        // The enumerating mode (`enumerate_absent_reachable`, the §8.3 hook) shares the exact same
        // descent — pin that it is equally read-only, not just the no-op-sink mode above. Same
        // recording guards, still armed; any sync attempt from either call would show up here.
        let absent = enumerate_absent_reachable(&BTreeSet::new())
            .expect("the enumerating walk must succeed against a real, readable ref source")
            .hashes;
        assert!(absent.is_empty(), "nothing in this fixture is raw-absent");

        assert!(
            file_utils::sync_dir_attempts().is_empty(),
            "the enumerating walk must never fsync a directory either: {:?}",
            file_utils::sync_dir_attempts()
        );
        assert!(
            file_utils::dir_sync_attempts().is_empty(),
            "the enumerating walk must never run a durability barrier either: {:?}",
            file_utils::dir_sync_attempts()
        );
        assert!(
            !graph_root.exists(),
            "neither walk may self-heal a commit-graph shard (an unsynced write, invisible to the recorders)"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// Shared fixture for the I3 (presence-tolerant descent) tests: a pallet head "main" whose
    /// parcel's spine tree has exactly one subtree child pointing at a hash that is never actually
    /// stored anywhere (`absent_subtree_hash`) — the present-parent / absent-child boundary shape
    /// §8.1 exists to tolerate (a sealed hash committed to a signed tree, never fetched into this
    /// warehouse). Must be called after a `StorageRootScope` is entered. Returns the absent
    /// subtree's hash.
    fn plant_present_parent_with_absent_subtree_boundary() -> String {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let absent_subtree_hash = "a".repeat(64);

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "sub".to_string(),
            absent_subtree_hash.clone(),
            DirEntryType::Tree,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("boundary".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        absent_subtree_hash
    }

    /// (I3, test 1) A target only theoretically reachable *through* an absent subtree boundary
    /// must be reported unreferenced, and the walk must complete without erroring on that boundary
    /// — the tolerant-descent behavior this slice adds. `target_hash` can never actually be linked
    /// from the absent subtree (there are no bytes to link from), which is exactly the point: the
    /// walk cannot know, and must not assume, anything about what an absent object might have
    /// pointed to — it just stops at the boundary. Mutation: revert `walk_tree`'s presence guard
    /// (recovery_utils.rs, before `object_utils::load_tree`) back to a bare `?` on
    /// `load_tree(&tree_hash)` → `load_tree` errors on the absent subtree (object does not exist)
    /// → `closure_references_any` returns `Err` → `.expect(...)` panics → red.
    #[test]
    fn tolerant_walk_clears_a_target_only_reachable_through_an_absent_subtree_boundary() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-i3-boundary-clears-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        plant_present_parent_with_absent_subtree_boundary();

        let target_hash = "b".repeat(64);
        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();

        let referenced = closure_references_any(&targets)
            .expect("a sealed/absent subtree boundary must be skipped, not fail the whole walk")
            .hashes;
        assert!(
            !referenced.contains(&target_hash),
            "T is not actually reachable — its only theoretical path runs through the absent subtree"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (I3, test 2 — gc-consistency) Pins the superset invariant `collect_walk_roots`'s doc
    /// comment establishes: on the exact same boundary fixture as the test above, `gc_utils`'s
    /// independently-implemented live-set walk must also treat the unreachable target as excluded.
    /// If heal's tolerance (this module) ever diverges from gc's own presence tolerance
    /// (`gc_utils::collect_live_set`), this reddens — heal must never clear (or keep tainted) an
    /// object gc disagrees about.
    #[test]
    fn gc_consistency_pins_the_same_absent_subtree_boundary() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-i3-gc-consistency-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        plant_present_parent_with_absent_subtree_boundary();

        let target_hash = "b".repeat(64);
        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;
        assert!(!referenced.contains(&target_hash));

        let live = crate::util::gc_utils::collect_live_set().unwrap();
        assert!(
            !live.contains(&target_hash),
            "gc's own live set must also exclude a target only reachable through an absent \
            subtree boundary — heal's root set is gc's own, so anything heal's tolerant walk \
            calls unreferenced must be unreferenced under gc's live set too"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (I3, test 3 — targets-before-presence) A vanished object that is itself a hunted target
    /// (here, a pallet head whose parcel was never actually stored) must still be reported
    /// referenced: a root reference to a raw-absent object is a genuine reference, and the
    /// presence guard must never pre-empt the targets-check that catches it. Mutation: swap the
    /// order in `walk_closure_for`'s parcel-queue loop so the `raw_object_present` guard runs
    /// *before* `targets.contains(&hash)` → the vanished target is skipped via `sink` and `continue`
    /// before ever being checked against `targets` → `referenced` does not contain it → red.
    #[test]
    fn a_vanished_pallet_head_that_is_itself_the_target_is_still_reported_referenced() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-i3-targets-before-presence-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let vanished_head_hash = "e".repeat(64);
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &vanished_head_hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let targets: BTreeSet<String> = [vanished_head_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&vanished_head_hash),
            "a vanished pallet head that is itself a hunted target must still be reported referenced"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (I3, test 4 — present-but-corrupt still fails loud) A pallet head naming a hash that IS
    /// present on disk (`raw_object_present` → true) but whose stored bytes do not actually hash to
    /// it — present-but-unloadable, the opposite case from raw-absent. The presence guard must
    /// never turn this into a silent skip: once presence says "yes," the walk still runs the
    /// ordinary `?` load, and a corrupt object still fails the whole walk loudly, exactly as it did
    /// before this slice (and exactly as `gc_utils` still fails loud on a present-but-corrupt
    /// object after its own presence check).
    #[test]
    fn a_present_but_corrupt_pallet_head_fails_the_walk_loudly() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-i3-corrupt-fails-loud-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let corrupt_hash = "f".repeat(64);
        let mismatched_bytes =
            zstd::encode_all(b"these bytes do not correspond to corrupt_hash".as_slice(), 0)
                .unwrap();
        let (folder, file_name) = file_utils::get_path_for_object(&corrupt_hash).unwrap();
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(PathBuf::from(&folder).join(&file_name), &mismatched_bytes).unwrap();

        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &corrupt_hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // Unrelated, non-empty (an empty `targets` set short-circuits before the walk ever runs).
        let targets: BTreeSet<String> = ["1".repeat(64)].into_iter().collect();
        let result = closure_references_any(&targets);

        assert!(
            result.is_err(),
            "a present-but-corrupt object must fail the walk loudly, never be silently skipped"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (I3, test 9 — enumerating mode) On the same present-parent/absent-subtree boundary fixture
    /// as tests 1–2, `enumerate_absent_reachable` (the targetless, collecting-sink sibling) must
    /// record exactly the boundary subtree's own hash, and nothing beneath it — it must never
    /// descend past an absent node no matter which mode drives the shared walk core. Mutation:
    /// remove the `continue` after the presence-guard `sink` call in `walk_tree` (i.e. keep
    /// recording but still fall through to `load_tree`) → either an `Err` (load fails on the
    /// absent hash) or, if the mutation instead skipped the guard, spurious hashes from
    /// "descending" into content that was never there → this test reddens either way.
    #[test]
    fn enumerate_absent_reachable_records_the_boundary_and_nothing_beneath_it() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-i3-enumerate-boundary-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let absent_subtree_hash = plant_present_parent_with_absent_subtree_boundary();

        let absent = enumerate_absent_reachable(&BTreeSet::new())
            .expect("the enumerator must not error on a sealed/absent subtree boundary")
            .hashes;

        assert!(
            absent.contains(&absent_subtree_hash),
            "the absent subtree boundary itself must be recorded by the collecting sink"
        );
        assert_eq!(
            absent.len(),
            1,
            "nothing beneath the absent boundary may be recorded — it must never be descended \
            into: {:?}",
            absent
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// Store `tree` and a root parcel over it, and point the `namespace` pallet `name` at the parcel.
    /// Must be called after a `StorageRootScope` is entered. Returns the tree's hash.
    fn plant_head_over_tree(
        namespace: pallet_utils::PalletNamespace,
        name: &str,
        tree: &crate::model::tree_item::TreeItem,
    ) -> String {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;

        let mut tree_object = LooseObjectBuilder::build_tree(tree);
        tree_object.store().unwrap();
        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some(name.to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::tests::update_pallet_head_in_unverified(
            namespace,
            name,
            None,
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        tree_object.hash.clone()
    }

    /// FORK-519: a pack folder that cannot be told — here one that changed under every listing the
    /// health snapshot took — fails the walk, rather than reading as "no foreign index" and
    /// reporting a loss with no qualification. Only full-check loads are churned, which in this
    /// walk is the snapshot alone, wherever the walk takes it.
    ///
    /// Revert: swallow the snapshot's error (`is_ok_and`), in either position → the churn is spent
    /// on the snapshot, the rest of the walk sees a quiet folder and returns a report → red.
    #[test]
    fn find_lost_objects_fails_on_a_pack_folder_it_cannot_tell() {
        let (dir, _scope) = enter_temp_root("fork519-lost-churn");
        std::fs::create_dir_all(pack_utils::pack_folder()).unwrap();
        let steps = pack_utils::churn_next_listings(8, Some(pack_utils::IndexCheck::Full));

        let lost = find_lost_objects();
        assert_eq!(steps.get(), 8, "sanity: the snapshot's eight listings each met a compaction");
        let error = lost.expect_err("a pack folder that cannot be told must fail the walk");
        assert!(error.contains("kept changing while it was read"), "{}", error);

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-447: heal's closing check names a reachable leaf whose loose file does not decompress
    /// and a reachable tree whose loose file decompresses to other bytes as corrupt, without
    /// descending the tree or failing the walk on it, and leaves a corrupt file history does not
    /// reach unlisted. Every corrupt file is kept. Mutation: skip the scan (the walk fails on the
    /// tree), drop the leaf's corrupt check (the leaf goes unnamed), or list every corrupt file →
    /// red.
    #[test]
    fn find_lost_objects_names_reachable_corrupt_loose_objects_only() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("fork447-corrupt-loose");
        let loose_path = |hash: &str| {
            let (folder, file) = file_utils::get_path_for_object(hash).unwrap();
            std::fs::create_dir_all(&folder).unwrap();
            Path::new(&folder).join(file)
        };
        let store_blob = |content: &str| {
            let bytes = object_utils::blob_bytes(content.as_bytes());
            let hash = object_utils::hash_object_bytes(&bytes);
            std::fs::write(loose_path(&hash), zstd::encode_all(bytes.as_slice(), 0).unwrap())
                .unwrap();
            hash
        };

        let (leaf, beneath, unreached) = (
            store_blob("a reachable leaf"),
            store_blob("beneath the tree"),
            store_blob("unreached"),
        );
        let mut sub = TreeItem::new("sub".to_string(), String::new(), DirEntryType::Tree);
        sub.add_child(TreeItem::new("b.txt".to_string(), beneath.clone(), DirEntryType::Normal));
        let mut sub_object = LooseObjectBuilder::build_tree(&sub);
        sub_object.store().unwrap();
        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new("a.txt".to_string(), leaf.clone(), DirEntryType::Normal));
        root.add_child(TreeItem::new(
            "sub".to_string(),
            sub_object.hash.clone(),
            DirEntryType::Tree,
        ));
        plant_head_over_tree(pallet_utils::PalletNamespace::User, "main", &root);

        std::fs::write(loose_path(&leaf), b"not zstd").unwrap();
        std::fs::write(
            loose_path(&sub_object.hash),
            zstd::encode_all(&b"other bytes"[..], 0).unwrap(),
        )
        .unwrap();
        std::fs::write(loose_path(&unreached), b"not zstd").unwrap();
        file_utils::forget_cached_objects();

        let lost = find_lost_objects().expect("a corrupt tree is a boundary, not a walk failure");
        let corrupt: Vec<&String> = lost.corrupt.keys().collect();
        let mut expected = vec![&leaf, &sub_object.hash];
        expected.sort();
        assert_eq!(corrupt, expected);
        assert!(lost.absent.is_empty() && lost.unreadable.is_empty(), "{:?}", lost);
        assert!(!lost.is_empty());
        assert_eq!(lost.damaged_unreached, 1, "the unreached corrupt file is counted, not listed");
        for hash in [&leaf, &sub_object.hash, &unreached] {
            assert!(loose_path(hash).is_file(), "the corrupt file is kept: {}", hash);
        }

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// heal records unavailable again only what the closing check met as user file content: an
    /// absent leaf is in `absent_files`; an absent tree beside it, and an absent leaf only meta
    /// history reaches, are absent but not user file content; an absent leaf in a tree both reach
    /// is, and so is one under a parcel both reach. Mutation: report every sink hash as file
    /// content → the tree is listed; ignore the walk's class → the meta leaf is listed; visit a
    /// tree or a parcel once whatever the class → the shared leaf, walked as meta first, is not
    /// listed.
    #[test]
    fn find_lost_objects_tells_absent_file_content_from_an_absent_tree() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("absent-files");
        let leaf = object_utils::hash_object_bytes(&object_utils::blob_bytes(b"an absent leaf"));
        let mut sub = TreeItem::new("sub".to_string(), String::new(), DirEntryType::Tree);
        sub.add_child(TreeItem::new("b.txt".to_string(), leaf.clone(), DirEntryType::Normal));
        let sub_object = LooseObjectBuilder::build_tree(&sub);
        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new("a.txt".to_string(), leaf.clone(), DirEntryType::Normal));
        root.add_child(TreeItem::new(
            "sub".to_string(),
            sub_object.hash.clone(),
            DirEntryType::Tree,
        ));
        let cell =
            object_utils::hash_object_bytes(&object_utils::blob_bytes(b"an absent meta cell"));
        let both =
            object_utils::hash_object_bytes(&object_utils::blob_bytes(b"an absent shared leaf"));
        let mut shared = TreeItem::new("shared".to_string(), String::new(), DirEntryType::Tree);
        shared.add_child(TreeItem::new("c.txt".to_string(), both.clone(), DirEntryType::Normal));
        let mut shared_object = LooseObjectBuilder::build_tree(&shared);
        shared_object.store().unwrap();
        let mut meta = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        meta.add_child(TreeItem::new("cell".to_string(), cell.clone(), DirEntryType::Normal));
        meta.add_child(TreeItem::new(
            "shared".to_string(),
            shared_object.hash.clone(),
            DirEntryType::Tree,
        ));
        plant_head_over_tree(
            pallet_utils::PalletNamespace::Meta,
            crate::util::kv_utils::KV_PALLET_NAME,
            &meta,
        );
        root.add_child(TreeItem::new(
            "shared".to_string(),
            shared_object.hash.clone(),
            DirEntryType::Tree,
        ));
        plant_head_over_tree(pallet_utils::PalletNamespace::User, "main", &root);
        // One parcel both a meta head and a user head name: same tree, same description.
        let parcel_leaf = object_utils::hash_object_bytes(&object_utils::blob_bytes(
            b"an absent leaf of a shared parcel",
        ));
        let mut one = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        one.add_child(TreeItem::new(
            "d.txt".to_string(),
            parcel_leaf.clone(),
            DirEntryType::Normal,
        ));
        // The user pallet shares the meta pallet's name, so their parcels share a description.
        let shared_name = crate::util::tag_utils::TAGS_PALLET_NAME;
        plant_head_over_tree(pallet_utils::PalletNamespace::Meta, shared_name, &one);
        plant_head_over_tree(pallet_utils::PalletNamespace::User, shared_name, &one);
        file_utils::forget_cached_objects();

        let lost = find_lost_objects().unwrap();
        let mut absent =
            vec![leaf.clone(), sub_object.hash.clone(), cell, both.clone(), parcel_leaf.clone()];
        absent.sort();
        assert_eq!(lost.absent.iter().cloned().collect::<Vec<_>>(), absent, "{:?}", lost);
        let mut files = vec![leaf, both, parcel_leaf];
        files.sort();
        assert_eq!(lost.absent_files.iter().cloned().collect::<Vec<_>>(), files, "{:?}", lost);

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-495: heal's closing check names a reachable packed leaf whose record does not
    /// decompress, a reachable packed tree whose record holds other bytes (a boundary, not a walk
    /// failure), and a reachable delta over the damaged leaf as corrupt. A damaged record that a
    /// good loose copy or another pack's record stands in for is not listed, and one no history
    /// reaches is counted, not listed. Every pack is kept. Mutation: skip the pack scan (the walk
    /// fails on the tree), or drop its other-copy check → red.
    #[test]
    fn find_lost_objects_names_reachable_damaged_pack_records() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::tree_item::TreeItem;
        use crate::util::pack_utils::tests::{
            delta_record, full_record, garbled_full_record, write_named_pack,
        };

        let (dir, _scope) = enter_temp_root("fork495-damaged-records");
        let blob = |content: &str| {
            let bytes = object_utils::blob_bytes(content.as_bytes());
            (object_utils::hash_object_bytes(&bytes), bytes)
        };
        let drop_loose = |hash: &str| {
            let (folder, file) = file_utils::get_path_for_object(hash).unwrap();
            file_utils::remove_file(Path::new(&folder).join(file)).unwrap();
        };
        let garbage = garbled_full_record();

        let (leaf, leaf_bytes) = blob("a reachable packed leaf, padded to be a fit delta base");
        let (delta, delta_bytes) =
            blob("a reachable packed delta, padded to be a fit delta target");
        let (covered, covered_bytes) = blob("a damaged record a loose copy stands in for");
        let (twin, twin_bytes) = blob("a damaged record another pack stands in for");
        let (unreached, _) = blob("a damaged record nothing reaches");
        let (beneath, _) = blob("beneath the damaged tree, never stored");
        let mut sub = TreeItem::new("sub".to_string(), String::new(), DirEntryType::Tree);
        sub.add_child(TreeItem::new("b.txt".to_string(), beneath.clone(), DirEntryType::Normal));
        let mut sub_object = LooseObjectBuilder::build_tree(&sub);
        sub_object.store().unwrap();
        drop_loose(&sub_object.hash);
        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new("a.txt".to_string(), leaf.clone(), DirEntryType::Normal));
        root.add_child(TreeItem::new("c.txt".to_string(), covered.clone(), DirEntryType::Normal));
        root.add_child(TreeItem::new("d.txt".to_string(), delta.clone(), DirEntryType::Normal));
        root.add_child(TreeItem::new("e.txt".to_string(), twin.clone(), DirEntryType::Normal));
        root.add_child(TreeItem::new(
            "sub".to_string(),
            sub_object.hash.clone(),
            DirEntryType::Tree,
        ));
        plant_head_over_tree(pallet_utils::PalletNamespace::User, "main", &root);

        let (folder, file) = file_utils::get_path_for_object(&covered).unwrap();
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            Path::new(&folder).join(file),
            zstd::encode_all(covered_bytes.as_slice(), 0).unwrap(),
        )
        .unwrap();
        let (damaged, _) = write_named_pack(&[
            (leaf.clone(), garbage.clone()),
            (delta.clone(), delta_record(&leaf, &leaf_bytes, &delta_bytes)),
            (sub_object.hash.clone(), full_record(b"other bytes")),
            (covered.clone(), garbage.clone()),
            (twin.clone(), garbage.clone()),
            (unreached.clone(), garbage),
        ]);
        let (sound, _) = write_named_pack(&[(twin.clone(), full_record(&twin_bytes))]);
        file_utils::forget_cached_objects();

        let lost =
            find_lost_objects().expect("a damaged packed tree is a boundary, not a walk failure");
        let mut expected = vec![&leaf, &delta, &sub_object.hash];
        expected.sort();
        assert_eq!(lost.corrupt.keys().collect::<Vec<_>>(), expected, "{:?}", lost);
        assert!(lost.absent.is_empty() && lost.unreadable.is_empty(), "{:?}", lost);
        assert!(lost.unchecked.is_empty(), "{:?}", lost);
        assert_eq!(
            (lost.damaged_records_unreached, lost.damaged_records_held),
            (1, 0),
            "{:?}",
            lost
        );
        assert_eq!((lost.damaged_unreached, lost.damaged_held), (0, 0), "{:?}", lost);
        assert!(damaged.is_file() && sound.is_file(), "every pack is kept");

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-447: a loose file that cannot be read never fails heal's closing check and is never
    /// judged lost: it is named as a reason the check may be short. A corrupt file at an address
    /// the sealed record holds, a blob's or a tree's, is not lost either, and is counted apart.
    /// Mutation: fail the scan on an I/O error, judge an unreadable file lost, or ignore the
    /// sealed record or its trees → red.
    #[test]
    fn find_lost_objects_survives_an_unreadable_loose_file_and_holds_a_sealed_one() {
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("fork447-unreadable-loose");
        let loose_path = |hash: &str| {
            let (folder, file) = file_utils::get_path_for_object(hash).unwrap();
            std::fs::create_dir_all(&folder).unwrap();
            Path::new(&folder).join(file)
        };
        let store_blob = |content: &str| {
            let bytes = object_utils::blob_bytes(content.as_bytes());
            let hash = object_utils::hash_object_bytes(&bytes);
            std::fs::write(loose_path(&hash), zstd::encode_all(bytes.as_slice(), 0).unwrap())
                .unwrap();
            hash
        };

        let (reached, sealed, unreached) =
            (store_blob("reached"), store_blob("sealed"), store_blob("unreached"));
        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new("a.txt".to_string(), reached.clone(), DirEntryType::Normal));
        root.add_child(TreeItem::new("s.txt".to_string(), sealed.clone(), DirEntryType::Normal));
        let tree = plant_head_over_tree(pallet_utils::PalletNamespace::User, "main", &root);
        seal(&[&sealed]);

        // A folder where a file should be: reading it fails with an error other than NotFound.
        for hash in [&reached, &unreached] {
            file_utils::remove_file(loose_path(hash)).unwrap();
            std::fs::create_dir_all(loose_path(hash)).unwrap();
        }
        std::fs::write(loose_path(&sealed), b"not zstd").unwrap();
        file_utils::forget_cached_objects();

        let lost = find_lost_objects().expect("an unreadable loose file never fails the walk");
        assert!(lost.is_empty(), "an unreadable file is not judged lost: {:?}", lost);
        assert_eq!(
            (lost.damaged_unreached, lost.damaged_held),
            (0, 1),
            "the sealed file is held: {:?}",
            lost
        );
        let unchecked =
            lost.unchecked.first().map(String::as_str).expect("the unreadable files are named");
        assert_eq!(lost.unchecked.len(), 1, "only the loose store is unchecked: {:?}", lost);
        assert!(unchecked.starts_with("2 loose object file(s) could not be read"), "{}", unchecked);
        assert!(lost.degraded_sources.iter().any(|source| source == unchecked), "{:?}", lost);

        // A sealed tree holds as a sealed blob does: its corrupt file is not a loss either. The
        // walk stops at it, so the sealed blob below it is no longer reached.
        seal(&[&sealed, &tree]);
        std::fs::write(loose_path(&tree), b"not zstd").unwrap();
        file_utils::forget_cached_objects();
        let lost = find_lost_objects().unwrap();
        assert!(lost.is_empty(), "a sealed tree's corrupt file is not a loss: {:?}", lost);
        assert_eq!((lost.damaged_unreached, lost.damaged_held), (1, 1), "{:?}", lost);

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// A temp storage root for one test, entered for the returned guard's lifetime.
    fn enter_temp_root(label: &str) -> (PathBuf, crate::globals::StorageRootScope) {
        let dir = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-{}-{}",
            label,
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        (dir, scope)
    }

    /// FORK-262: a sparse clone never fetched the objects outside its scope, so the
    /// enumerating walk records none of them, while an in-scope loss is still recorded. The root
    /// holds an out-of-scope file and subtree (both never stored) and an in-scope subtree whose one
    /// file is never stored. Mutation: walk every entry of a spine tree → the sealed README and
    /// docs are recorded too → red.
    #[test]
    fn a_sparse_enumerating_walk_records_an_in_scope_loss_and_no_sealed_object() {
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("sparse-sealed");
        let (readme, docs, lost) = ("1".repeat(64), "2".repeat(64), "3".repeat(64));

        let mut src = TreeItem::new("src".to_string(), String::new(), DirEntryType::Tree);
        src.add_child(TreeItem::new("a.txt".to_string(), lost.clone(), DirEntryType::Normal));
        let mut src_object =
            crate::builder::object::loose_object_builder::LooseObjectBuilder::build_tree(&src);
        src_object.store().unwrap();

        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new("README".to_string(), readme, DirEntryType::Normal));
        root.add_child(TreeItem::new("docs".to_string(), docs, DirEntryType::Tree));
        root.add_child(TreeItem::new(
            "src".to_string(),
            src_object.hash.clone(),
            DirEntryType::Tree,
        ));
        plant_head_over_tree(pallet_utils::PalletNamespace::User, "main", &root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Sparse,
        );
        scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();

        let walk = enumerate_absent_reachable(&BTreeSet::new()).unwrap();
        assert_eq!(
            walk.hashes,
            [lost].into_iter().collect::<BTreeSet<String>>(),
            "only the in-scope loss may be recorded, never a sealed object outside the scope"
        );
        assert!(
            !walk.degraded_sources.iter().any(|note| note.contains("fetch scope")),
            "{:?}",
            walk.degraded_sources
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-262: one tree reached at two paths is walked at each, because the scope selects
    /// different entries there. Tree `T` holds a file `lost` that was never stored, and sits at
    /// `a` and at `b`. Under each scope below, `a/lost` is out of scope and `b/lost` in scope, and
    /// `a` is walked first, on the spine. Mutation: deduplicate spine trees on the hash alone →
    /// `b` is skipped under the second scope, and under the first as well if a spine visit also
    /// marks the full set → the loss goes unrecorded → red.
    #[test]
    fn a_tree_shared_by_two_paths_is_walked_at_each_so_an_in_scope_loss_is_not_masked() {
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("sparse-shared-tree");
        let lost = "4".repeat(64);

        let mut shared = TreeItem::new("t".to_string(), String::new(), DirEntryType::Tree);
        shared.add_child(TreeItem::new("lost".to_string(), lost.clone(), DirEntryType::Normal));
        let mut shared_object =
            crate::builder::object::loose_object_builder::LooseObjectBuilder::build_tree(&shared);
        shared_object.store().unwrap();

        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new(
            "a".to_string(),
            shared_object.hash.clone(),
            DirEntryType::Tree,
        ));
        root.add_child(TreeItem::new(
            "b".to_string(),
            shared_object.hash.clone(),
            DirEntryType::Tree,
        ));
        plant_head_over_tree(pallet_utils::PalletNamespace::User, "main", &root);

        // `b` in scope whole (spine, then full), and `b` itself on the spine (spine, then spine).
        for prefixes in [vec!["a/x", "b"], vec!["a/x", "b/lost"]] {
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            scope_utils::set_fetch_scope(&PathScope::from_prefixes(prefixes.clone())).unwrap();
            let walk = enumerate_absent_reachable(&BTreeSet::new()).unwrap();
            assert_eq!(
                walk.hashes,
                [lost.clone()].into_iter().collect::<BTreeSet<String>>(),
                "under scope {:?}, the loss at b/lost must be recorded",
                prefixes
            );
        }

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// A root tree of meta form, `.forklift/tracked/cells/<lost>`, whose one cell was never stored.
    /// Must be called after a `StorageRootScope` is entered.
    fn metadata_tree_with_a_lost_cell(lost: &str) -> crate::model::tree_item::TreeItem {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::tree_item::TreeItem;

        let mut cells = TreeItem::new("cells".to_string(), String::new(), DirEntryType::Tree);
        cells.add_child(TreeItem::new("cell".to_string(), lost.to_string(), DirEntryType::Normal));
        let mut cells_object = LooseObjectBuilder::build_tree(&cells);
        cells_object.store().unwrap();
        let mut tracked = TreeItem::new("tracked".to_string(), String::new(), DirEntryType::Tree);
        tracked.add_child(TreeItem::new(
            "cells".to_string(),
            cells_object.hash.clone(),
            DirEntryType::Tree,
        ));
        let mut tracked_object = LooseObjectBuilder::build_tree(&tracked);
        tracked_object.store().unwrap();
        let mut forklift =
            TreeItem::new(".forklift".to_string(), String::new(), DirEntryType::Tree);
        forklift.add_child(TreeItem::new(
            "tracked".to_string(),
            tracked_object.hash.clone(),
            DirEntryType::Tree,
        ));
        let mut forklift_object = LooseObjectBuilder::build_tree(&forklift);
        forklift_object.store().unwrap();

        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new(
            ".forklift".to_string(),
            forklift_object.hash.clone(),
            DirEntryType::Tree,
        ));
        root
    }

    /// FORK-262: the fetch scope selects user-pallet content only, so a meta pallet is walked in
    /// full under any scope. Mutation: seed the meta heads as user history → `.forklift` is out of
    /// scope at the root, and the lost cell is never checked → red.
    #[test]
    fn a_sparse_enumerating_walk_still_walks_a_meta_pallet_in_full() {
        let (dir, _scope) = enter_temp_root("sparse-meta-full");
        let lost = "5".repeat(64);

        let root = metadata_tree_with_a_lost_cell(&lost);
        plant_head_over_tree(
            pallet_utils::PalletNamespace::Meta,
            crate::util::kv_utils::KV_PALLET_NAME,
            &root,
        );
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Sparse,
        );
        scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();

        let walk = enumerate_absent_reachable(&BTreeSet::new()).unwrap();
        assert_eq!(
            walk.hashes,
            [lost].into_iter().collect::<BTreeSet<String>>(),
            "a meta pallet's lost object must be recorded whatever the fetch scope"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-262: a trust pin over a user tree is walked within the fetch scope, even when no
    /// pallet head reaches its parcel: a scope prune frees what the pin alone reaches outside the
    /// scope, so a full walk would report it lost for good. Mutation: walk every pinned parcel's
    /// tree in full → the sealed README is recorded → red.
    #[test]
    fn a_trust_pin_no_pallet_reaches_is_walked_within_the_fetch_scope() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("sparse-pin-scoped");
        let (sealed, lost) = ("7".repeat(64), "8".repeat(64));

        let mut src = TreeItem::new("src".to_string(), String::new(), DirEntryType::Tree);
        src.add_child(TreeItem::new("a.txt".to_string(), lost.clone(), DirEntryType::Normal));
        let mut src_object = LooseObjectBuilder::build_tree(&src);
        src_object.store().unwrap();
        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new("README".to_string(), sealed, DirEntryType::Normal));
        root.add_child(TreeItem::new(
            "src".to_string(),
            src_object.hash.clone(),
            DirEntryType::Tree,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root);
        tree_object.store().unwrap();
        let mut pinned = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        pinned.store().unwrap();

        let roots = WalkRoots {
            parcels: Vec::new(),
            meta_heads: Vec::new(),
            tag_subjects: Vec::new(),
            tags_unread: None,
            pin_parcels: vec![(pinned.hash.clone(), office_utils::PinAbsencePolicy::Gap)],
            haul_heads: Vec::new(),
            tombstone_heads: Vec::new(),
            mirror_roots: Vec::new(),
            shard_referenced: Vec::new(),
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
        };
        let mut reported: BTreeSet<String> = BTreeSet::new();
        {
            let mut sink = |hash: &str, _: bool| {
                reported.insert(hash.to_string());
            };
            walk_closure_for(
                &BTreeSet::new(),
                &roots,
                &BTreeSet::new(),
                &PathScope::from_prefixes(["src"]),
                None,
                Some(&mut sink),
            )
            .unwrap();
        }
        assert_eq!(
            reported,
            [lost].into_iter().collect::<BTreeSet<String>>(),
            "a pinned parcel's in-scope loss is recorded, and nothing outside the scope"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-262: the re-genesis `adopts` pin names office history that no meta head reaches any
    /// more; walked within the scope, a lost cell of it would go unreported and the taint would
    /// clear over real loss. Mutation: make `WalkClass::of_pin` answer user for `Loss` → red.
    #[test]
    fn an_adopts_pin_over_office_history_no_meta_head_reaches_is_walked_in_full() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;

        let (dir, _scope) = enter_temp_root("sparse-adopts-full");
        let lost = "9".repeat(64);

        let root = metadata_tree_with_a_lost_cell(&lost);
        let mut tree_object = LooseObjectBuilder::build_tree(&root);
        tree_object.store().unwrap();
        let mut adopted = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        adopted.store().unwrap();

        let roots = WalkRoots {
            parcels: Vec::new(),
            meta_heads: Vec::new(),
            tag_subjects: Vec::new(),
            tags_unread: None,
            pin_parcels: vec![(adopted.hash.clone(), office_utils::PinAbsencePolicy::Loss)],
            haul_heads: Vec::new(),
            tombstone_heads: Vec::new(),
            mirror_roots: Vec::new(),
            shard_referenced: Vec::new(),
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
        };
        let mut reported: BTreeSet<String> = BTreeSet::new();
        {
            let mut sink = |hash: &str, _: bool| {
                reported.insert(hash.to_string());
            };
            walk_closure_for(
                &BTreeSet::new(),
                &roots,
                &BTreeSet::new(),
                &PathScope::from_prefixes(["src"]),
                None,
                Some(&mut sink),
            )
            .unwrap();
        }
        assert_eq!(
            reported,
            [lost].into_iter().collect::<BTreeSet<String>>(),
            "the adopted office history's lost cell must be recorded whatever the fetch scope"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// A stored parcel over `root` with `parents`.
    fn store_parcel_over(root: &crate::model::tree_item::TreeItem, parents: Vec<String>) -> String {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;

        let mut tree_object = LooseObjectBuilder::build_tree(root);
        tree_object.store().unwrap();
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_object.hash.clone(),
            parents,
            actions: Vec::new(),
            description: None,
        });
        parcel.store().unwrap();
        parcel.hash.clone()
    }

    /// No roots at all, for a fixture to fill in.
    fn no_walk_roots() -> WalkRoots {
        WalkRoots {
            parcels: Vec::new(),
            meta_heads: Vec::new(),
            tag_subjects: Vec::new(),
            tags_unread: None,
            pin_parcels: Vec::new(),
            haul_heads: Vec::new(),
            tombstone_heads: Vec::new(),
            mirror_roots: Vec::new(),
            shard_referenced: Vec::new(),
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
        }
    }

    /// What a walk of `roots` under a fetch scope of `src` records.
    fn walk_reports(roots: &WalkRoots) -> BTreeSet<String> {
        let mut reported: BTreeSet<String> = BTreeSet::new();
        {
            let mut sink = |hash: &str, _: bool| {
                reported.insert(hash.to_string());
            };
            walk_closure_for(
                &BTreeSet::new(),
                roots,
                &BTreeSet::new(),
                &PathScope::from_prefixes(["src"]),
                None,
                Some(&mut sink),
            )
            .unwrap();
        }
        reported
    }

    /// FORK-332: a crafted head with the metadata folder at its root is user history on every route
    /// that is not a meta ref or `adopts`: what it holds outside the scope was never fetched, so its
    /// absence is no loss. Mutation: walk a root tree holding `.forklift` in full → red on each route.
    #[test]
    fn a_crafted_head_on_a_user_route_is_walked_within_the_scope() {
        let (dir, _scope) = enter_temp_root("sparse-crafted-routes");
        let crafted =
            store_parcel_over(&metadata_tree_with_a_lost_cell(&"5".repeat(64)), Vec::new());
        let child = store_parcel_over(
            &crate::model::tree_item::TreeItem::new(
                String::new(),
                String::new(),
                DirEntryType::Tree,
            ),
            vec![crafted.clone()],
        );

        let routes: Vec<(&str, WalkRoots)> = vec![
            ("a user ref", WalkRoots { parcels: vec![crafted.clone()], ..no_walk_roots() }),
            ("behind a user ref", WalkRoots { parcels: vec![child], ..no_walk_roots() }),
            (
                "a haul's proposed head",
                WalkRoots { haul_heads: vec![crafted.clone()], ..no_walk_roots() },
            ),
            ("a mirror root", WalkRoots { mirror_roots: vec![crafted.clone()], ..no_walk_roots() }),
            (
                "a tombstone",
                WalkRoots { tombstone_heads: vec![crafted.clone()], ..no_walk_roots() },
            ),
            (
                "a boundary pin",
                WalkRoots {
                    pin_parcels: vec![(crafted.clone(), office_utils::PinAbsencePolicy::Gap)],
                    ..no_walk_roots()
                },
            ),
        ];

        for (route, roots) in &routes {
            assert!(
                walk_reports(roots).is_empty(),
                "{}: nothing outside the scope may be recorded",
                route
            );
        }

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-332: the sources themselves give a meta ref its class and a user ref its own, whatever
    /// each holds. Mutation: put every ref among `GcRootSources::parcels` → the meta history not of
    /// meta form is walked within the scope and its loss goes unrecorded → red; or walk by the
    /// tree's form → the crafted `side` records its loss → red.
    #[test]
    fn a_ref_takes_its_class_from_its_namespace_never_its_tree() {
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("sparse-ref-classes");
        let (out_of_scope, under_meta) = ("5".repeat(64), "6".repeat(64));

        plant_head_over_tree(
            pallet_utils::PalletNamespace::User,
            "side",
            &metadata_tree_with_a_lost_cell(&out_of_scope),
        );
        let mut plain = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        plain.add_child(TreeItem::new(
            "README".to_string(),
            under_meta.clone(),
            DirEntryType::Normal,
        ));
        plant_head_over_tree(
            pallet_utils::PalletNamespace::Meta,
            crate::util::kv_utils::KV_PALLET_NAME,
            &plain,
        );
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Sparse,
        );
        scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();

        let walk = enumerate_absent_reachable(&BTreeSet::new()).unwrap();
        assert_eq!(walk.hashes, [under_meta].into_iter().collect::<BTreeSet<String>>());

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-332: a crafted user parent that reaches a meta parcel before its meta root does must not
    /// spend that parcel's full walk on a scoped one. Mutation: dedup parcels on the hash alone → the
    /// scoped visit suppresses the meta one and the lost cell goes unrecorded → red.
    #[test]
    fn a_user_parent_reaching_a_meta_parcel_first_does_not_hide_its_loss() {
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("sparse-per-class-dedup");
        let lost = "5".repeat(64);
        let empty = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);

        let shared = store_parcel_over(&metadata_tree_with_a_lost_cell(&lost), Vec::new());
        // Two meta steps down to the shared parcel and one user step: the user visit comes first.
        let middle = store_parcel_over(&empty, vec![shared.clone()]);
        let meta_head = store_parcel_over(&empty, vec![middle]);
        let user_head = store_parcel_over(&empty, vec![shared]);

        let expected: BTreeSet<String> = [lost].into_iter().collect();
        let under_ref = WalkRoots {
            meta_heads: vec![meta_head.clone()],
            parcels: vec![user_head.clone()],
            ..no_walk_roots()
        };
        assert_eq!(walk_reports(&under_ref), expected, "under a meta ref");
        let under_adopts = WalkRoots {
            pin_parcels: vec![(meta_head, office_utils::PinAbsencePolicy::Loss)],
            parcels: vec![user_head],
            ..no_walk_roots()
        };
        assert_eq!(walk_reports(&under_adopts), expected, "under adopts");

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-262: a fetch scope that cannot be read is a degraded source, so the rescan refuses
    /// rather than clearing on a walk that cannot tell sealed from lost; the walk itself runs in
    /// full. Mutation: propagate the read error → `Err` → red; or ignore it and walk in full with
    /// no note → the degraded assertion reddens.
    #[test]
    fn an_unreadable_fetch_scope_is_a_degraded_source_and_the_walk_runs_in_full() {
        use crate::model::tree_item::TreeItem;

        let (dir, _scope) = enter_temp_root("sparse-unreadable-scope");
        let sealed = "6".repeat(64);

        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new("README".to_string(), sealed.clone(), DirEntryType::Normal));
        plant_head_over_tree(pallet_utils::PalletNamespace::User, "main", &root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Sparse,
        );
        scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
        std::fs::write(scope_utils::fetch_scope_path(), b"not a scope file").unwrap();

        let walk = enumerate_absent_reachable(&BTreeSet::new()).unwrap();
        assert!(
            walk.degraded_sources.iter().any(|note| note.contains("fetch scope could not be read")),
            "{:?}",
            walk.degraded_sources
        );
        assert_eq!(walk.hashes, [sealed].into_iter().collect::<BTreeSet<String>>());

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// Write the sealed-by-hash record holding exactly `hashes`. Call inside a storage scope.
    fn seal(hashes: &[&str]) {
        let mut bytes = sealed_utils::header_bytes();
        for hash in hashes {
            bytes.extend(sealed_utils::encode_frame(sealed_utils::SealOp::Record, hash).unwrap());
        }
        let path = sealed_utils::sealed_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    /// FORK-133: the enumerating walk holds a recorded absent tree, recipe, chunk or blob by hash
    /// alone, so a torn rescan's remainder leaves it out, while an unrecorded absence beside each
    /// is still recorded. A recorded object that is present seals nothing: the tree `kept` is
    /// recorded and present, and its lost child is still recorded. A recorded parent parcel stays
    /// a loss, and so does a recorded hash the caller proved corrupt: its bytes are present but
    /// wrong, which the fixture stands for by the `corrupt` set alone.
    ///
    /// Mutations, each red on its own assertion: drop the tolerance at `walk_tree`'s absent tree,
    /// at `check_leaf`'s absent recipe, at its absent chunk, or at its absent plain leaf; test the
    /// record before presence in `walk_tree` (the present `kept` is not descended); drop the
    /// corrupt half of `held_by_hash`; or have the collecting sink drop every recorded hash (the
    /// corrupt tree and the parent parcel are held).
    #[test]
    fn the_enumerating_walk_holds_a_recorded_absence_by_hash_alone() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;
        use crate::util::gc_utils::tests::{store_chunk, store_recipe, store_tree};

        let (dir, _scope) = enter_temp_root("sealed-enumerate");
        let (held_tree, lost_tree) = ("1".repeat(64), "2".repeat(64));
        let (held_blob, lost_blob) = ("3".repeat(64), "4".repeat(64));
        let (held_recipe, lost_recipe) = ("5".repeat(64), "6".repeat(64));
        let (held_chunk, lost_chunk) = ("7".repeat(64), "8".repeat(64));
        let (kept_child, held_parent, corrupt_tree) =
            ("9".repeat(64), "a".repeat(64), "b".repeat(64));

        let present_chunk = store_chunk(b"a chunk that is present");
        let recipe = store_recipe(&[
            (present_chunk, 23),
            (held_chunk.clone(), 23),
            (lost_chunk.clone(), 23),
        ]);
        let kept = store_tree(&[("gone.txt", &kept_child, DirEntryType::Normal)]);
        let root = store_tree(&[
            ("held", &held_tree, DirEntryType::Tree),
            ("lost", &lost_tree, DirEntryType::Tree),
            ("held.txt", &held_blob, DirEntryType::Normal),
            ("lost.txt", &lost_blob, DirEntryType::Normal),
            ("held.bin", &held_recipe, DirEntryType::NormalChunked),
            ("lost.bin", &lost_recipe, DirEntryType::NormalChunked),
            ("big.bin", &recipe, DirEntryType::NormalChunked),
            ("kept", &kept, DirEntryType::Tree),
            ("corrupt", &corrupt_tree, DirEntryType::Tree),
        ]);
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: root,
            parents: vec![held_parent.clone()],
            actions: Vec::new(),
            description: None,
        });
        parcel.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            None,
            &parcel.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        pallet_utils::write_position(&pallet_utils::BayPosition::new("main", None)).unwrap();
        seal(&[
            &held_tree,
            &held_blob,
            &held_recipe,
            &held_chunk,
            &kept,
            &held_parent,
            &corrupt_tree,
        ]);

        let walk =
            enumerate_absent_reachable(&[corrupt_tree.clone()].into_iter().collect()).unwrap();
        assert!(walk.degraded_sources.is_empty(), "{:?}", walk.degraded_sources);
        let absent = &walk.hashes;

        assert!(!absent.contains(&held_tree), "a recorded absent tree is held: {:?}", absent);
        assert!(!absent.contains(&held_recipe), "a recorded absent recipe is held: {:?}", absent);
        assert!(!absent.contains(&held_chunk), "a recorded absent chunk is held: {:?}", absent);
        assert!(!absent.contains(&held_blob), "a recorded absent blob is held: {:?}", absent);
        assert!(absent.contains(&kept_child), "a present recorded tree is walked: {:?}", absent);
        assert!(
            absent.contains(&corrupt_tree),
            "a corrupt recorded tree stays a loss: {:?}",
            absent
        );
        assert!(absent.contains(&held_parent), "a recorded parcel stays a loss: {:?}", absent);
        assert_eq!(
            absent,
            &[lost_tree, lost_blob, lost_recipe, lost_chunk, kept_child, corrupt_tree, held_parent]
                .into_iter()
                .collect(),
            "every unrecorded absence is still recorded"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// The enumerating walk holds an absent blob or recipe an applied redaction names, with no
    /// sealed record at all, so a torn rescan's remainder leaves it out, while an absence no
    /// redaction names is still reported.
    ///
    /// Revert: hold only what the sealed record names in `held_by_hash` → both redacted absences
    /// are reported → red.
    #[test]
    fn the_enumerating_walk_holds_an_applied_redaction_absent() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;
        use crate::util::gc_utils::tests::store_tree;

        let (dir, _scope) = enter_temp_root("applied-enumerate");
        let (redacted_blob, redacted_recipe, lost_blob) =
            ("1".repeat(64), "2".repeat(64), "3".repeat(64));
        let root = store_tree(&[
            ("leak.env", &redacted_blob, DirEntryType::Normal),
            ("leak.bin", &redacted_recipe, DirEntryType::NormalChunked),
            ("lost.txt", &lost_blob, DirEntryType::Normal),
        ]);
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: root,
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        parcel.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            None,
            &parcel.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        pallet_utils::write_position(&pallet_utils::BayPosition::new("main", None)).unwrap();
        crate::util::applied_redactions::apply_for_test(&[&redacted_blob, &redacted_recipe]);

        let walk = enumerate_absent_reachable(&BTreeSet::new()).unwrap();
        assert!(walk.degraded_sources.is_empty(), "{:?}", walk.degraded_sources);
        assert_eq!(walk.hashes, [lost_blob].into_iter().collect::<BTreeSet<String>>());

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-133: a staged object is the bay's own work, so its absence is a loss even when its
    /// hash is recorded. Mutation: pass the record to the staged leaves' `check_leaf` → red.
    #[test]
    fn a_recorded_staged_object_that_is_absent_stays_a_loss() {
        let (dir, _scope) = enter_temp_root("sealed-staged");
        let staged = "c".repeat(64);
        seal(&[&staged]);
        let record = sealed_utils::read_tolerated().unwrap();

        let roots = WalkRoots {
            parcels: Vec::new(),
            meta_heads: Vec::new(),
            tag_subjects: Vec::new(),
            tags_unread: None,
            pin_parcels: Vec::new(),
            haul_heads: Vec::new(),
            tombstone_heads: Vec::new(),
            mirror_roots: Vec::new(),
            shard_referenced: vec![(staged.clone(), DirEntryType::Normal)],
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
        };
        let mut reported: BTreeSet<String> = BTreeSet::new();
        {
            let mut sink = |hash: &str, _: bool| {
                reported.insert(hash.to_string());
            };
            walk_closure_for(
                &BTreeSet::new(),
                &roots,
                &BTreeSet::new(),
                &PathScope::full(),
                Some(&record),
                Some(&mut sink),
            )
            .unwrap();
        }
        assert_eq!(reported, [staged].into_iter().collect::<BTreeSet<String>>());

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// A staged entry not checked out names content the unavailable record holds, so its absence
    /// is no loss, while a sealed or redacted staged object beside it still is: nothing else holds
    /// the bay's own work. Mutation: check every staged leaf against no record → the unavailable
    /// one is reported too → red; let a redaction hold a staged leaf → it goes unreported → red.
    #[test]
    fn a_staged_object_the_unavailable_record_holds_is_no_loss() {
        let (dir, _scope) = enter_temp_root("unavailable-staged");
        let (sealed, withheld, redacted) = ("c".repeat(64), "e".repeat(64), "f".repeat(64));
        seal(&[&sealed]);
        crate::util::applied_redactions::apply_for_test(&[&redacted]);
        crate::util::unavailable::record([(
            withheld.clone(),
            "Withheld by the remote's host.".to_string(),
        )])
        .unwrap();
        let record = sealed_utils::read_tolerated().unwrap();

        let roots = WalkRoots {
            parcels: Vec::new(),
            meta_heads: Vec::new(),
            tag_subjects: Vec::new(),
            tags_unread: None,
            pin_parcels: Vec::new(),
            haul_heads: Vec::new(),
            tombstone_heads: Vec::new(),
            mirror_roots: Vec::new(),
            shard_referenced: vec![
                (sealed.clone(), DirEntryType::Normal),
                (withheld, DirEntryType::Normal),
                (redacted.clone(), DirEntryType::Normal),
            ],
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
        };
        let mut reported: BTreeSet<String> = BTreeSet::new();
        {
            let mut sink = |hash: &str, _: bool| {
                reported.insert(hash.to_string());
            };
            walk_closure_for(
                &BTreeSet::new(),
                &roots,
                &BTreeSet::new(),
                &PathScope::full(),
                Some(&record),
                Some(&mut sink),
            )
            .unwrap();
        }
        assert_eq!(reported, [sealed, redacted].into_iter().collect::<BTreeSet<String>>());

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// FORK-133: a sealed-object record that cannot be read is a degraded source, so the rescan
    /// refuses rather than clearing on a walk that cannot tell held from lost; the walk itself
    /// holds nothing. Mutation: propagate the read error → `Err` → red; or ignore it with no note →
    /// the degraded assertion reddens.
    #[test]
    fn an_unreadable_sealed_record_is_a_degraded_source_and_the_walk_holds_nothing() {
        use crate::util::gc_utils::tests::{store_root_parcel, store_tree};

        let (dir, _scope) = enter_temp_root("sealed-unreadable");
        let held = "d".repeat(64);
        store_root_parcel(&store_tree(&[("held.txt", &held, DirEntryType::Normal)]));
        pallet_utils::write_position(&pallet_utils::BayPosition::new("main", None)).unwrap();
        std::fs::write(sealed_utils::sealed_path(), b"not a sealed record").unwrap();

        let walk = enumerate_absent_reachable(&BTreeSet::new()).unwrap();
        assert!(
            walk.degraded_sources.iter().any(|note| note.contains(
                "objects held by hash alone, redacted or unavailable could not be told apart"
            )),
            "{:?}",
            walk.degraded_sources
        );
        assert_eq!(walk.hashes, [held].into_iter().collect::<BTreeSet<String>>());

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// Shared fixture for the chunked-leaf tests below: a pallet head "main" whose parcel's spine
    /// tree has one `NormalChunked` file entry naming a recipe that IS stored (present), with one
    /// chunk in its list. The chunk object itself is never stored — its hash is only ever compared
    /// (as a target) or presence-checked (in enumerating mode), never loaded, so this is a valid,
    /// realistic fixture either way. Must be called after a `StorageRootScope` is entered. Returns
    /// the chunk's hash.
    fn plant_present_recipe_with_one_chunk() -> String {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;
        use crate::model::recipe::{Recipe, RecipeChunk};
        use crate::model::tree_item::TreeItem;

        let chunk_hash = "9".repeat(64);
        let chunk_size = 10u64;

        let recipe = Recipe {
            // Never verified by this walk (or by gc) — any 64-hex value is fine here.
            content_hash: "0".repeat(64),
            total_size: chunk_size,
            chunks: vec![RecipeChunk { hash: chunk_hash.clone(), size: chunk_size }],
        };
        let mut recipe_object = LooseObjectBuilder::build_recipe(&recipe);
        recipe_object.store().unwrap();

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "big.bin".to_string(),
            recipe_object.hash.clone(),
            DirEntryType::NormalChunked,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("chunked".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        chunk_hash
    }

    /// (I3 refinement — per-chunk enumeration) `enumerate_absent_reachable` must record a raw-
    /// absent chunk hash out of a *present* recipe's chunk list, not just an absent recipe itself.
    /// Mutation: remove the per-chunk `raw_object_present`+sink check inside `check_leaf`'s chunked
    /// branch (the `if let Some(s) = reborrow_sink(&mut sink) { ... }` block after the recipe is
    /// confirmed present) → the chunk is compared against `targets` (empty, so never matches) and
    /// otherwise ignored → `absent` does not contain it → red. This is exactly the data-loss shape
    /// the coordinator flagged: a future §8.3 torn rescan would then lose this chunk from the
    /// remainder.
    #[test]
    fn enumerate_absent_reachable_records_an_absent_chunk_under_a_present_recipe() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-i3-enumerate-absent-chunk-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let chunk_hash = plant_present_recipe_with_one_chunk();

        let absent = enumerate_absent_reachable(&BTreeSet::new())
            .expect("the enumerator must not error on a present recipe with an absent chunk")
            .hashes;

        assert!(
            absent.contains(&chunk_hash),
            "a raw-absent chunk under a present recipe must be recorded by the collecting sink: {:?}",
            absent
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (I3 refinement — gating non-regression) `closure_references_any` must still find a target
    /// chunk hash under a present recipe after the leaf/chunk presence checks were gated off for
    /// the targeted walk (`sink: None`) — the gating must only skip the *presence* stat, never the
    /// *targets* comparison the walk exists to answer. Mutation: gate the targets-check itself
    /// (instead of just the presence check) on `sink.is_some()` → the target chunk is never
    /// compared and `referenced` comes back empty → red.
    #[test]
    fn closure_references_any_still_finds_a_target_chunk_under_a_present_recipe() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-i3-target-chunk-noregress-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let chunk_hash = plant_present_recipe_with_one_chunk();

        let targets: BTreeSet<String> = [chunk_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&chunk_hash),
            "a target chunk hash under a present recipe must still be found by the targeted walk"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// A pathologically deep parcel spine tree (a chain of `DEPTH` nested subtrees, one child
    /// each) must not crash the closure walk. Before `walk_tree` was made iterative (an explicit
    /// `VecDeque` work queue, mirroring `gc_utils::collect_live_set`'s own `tree_queue`), it
    /// recursed once per subtree level, and overflowed: with `walk_tree`'s body temporarily reverted to its old recursive shape (one
    /// `walk_tree` call inside the `for (_, subtree) in tree.get_subtrees()` loop instead of a
    /// queue push) and this same test run in isolation, the process aborted outright — "thread
    /// '...' has overflowed its stack", `SIGABRT`, `cargo test` reporting "process didn't exit
    /// successfully" — not a normal `Err` a `#[should_panic]` could catch, an abnormal process
    /// crash, which is the actual falsifier a stack-overflow bug produces. Re-applying the
    /// iterative fix makes the same test pass cleanly.
    ///
    /// **The walk runs on a thread with a deliberately small stack (`STACK`).** The overflow
    /// depth scales with the stack, so a small one lets a shallow tree prove the same thing a
    /// deep one would on the default stack. That keeps the fixture cheap: every level is a file
    /// written and read back, and on Windows CI 50,000 levels against the default 2 MiB stack
    /// took ~226 s. Measured on a macOS debug build with `STACK` at 256 KiB: the recursive shape
    /// survives 100 levels and dies by 150, so `DEPTH` is over 13x past it; the iterative walk,
    /// whose stack use does not grow with depth, passes on 32 KiB and overflows on 16 KiB, so
    /// `STACK` leaves it 8x headroom. The same figures passed on Linux and Windows CI.
    ///
    /// Both figures are for debug builds. An optimised test build shrinks the recursive frames,
    /// and with them the margin, so `DEPTH` at the default stack, or under `--release`, is not
    /// a proven falsifier; keep the two constants together. The test also relies on
    /// `closure_references_any` walking on the calling thread: a walk moved onto worker threads
    /// would run on their default stacks, and this test would stop catching a recursive descent.
    /// The walk's storage-root scope is entered on the small-stack thread, because the scope is
    /// thread-local.
    ///
    /// Tree objects are written directly to their final on-disk path (`write_tree_object_fast`)
    /// rather than through `LooseObject::store` (which renames through a barrier per object):
    /// at `DEPTH` writes that per-object cost buys nothing this test needs — it is exercising
    /// `walk_tree`'s traversal, not any write path. Mirrors the same fast,
    /// direct-write shape `heal_utils::tests::write_loose_object` already uses for the same
    /// reason.
    #[test]
    fn walk_tree_survives_a_pathologically_deep_tree() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        fn write_tree_object_fast(tree: &TreeItem) -> String {
            let mut object = LooseObjectBuilder::build_tree(tree);
            let compressed = object.compress().unwrap();
            let (folder, file_name) = file_utils::get_path_for_object(&object.hash).unwrap();
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(PathBuf::from(&folder).join(&file_name), &compressed).unwrap();
            object.hash.clone()
        }

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-deep-tree-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        const DEPTH: usize = 2_000;
        const STACK: usize = 256 * 1024;
        // Innermost tree: a single file entry naming the target blob. The walk only checks an
        // entry's own hash against `targets`; the blob is stored because the ref write below
        // verifies the parcel's closure.
        let mut target =
            LooseObjectBuilder::build_blob(&crate::model::blob::Blob { content: b"deep".to_vec() });
        target.store().unwrap();
        let target_hash = target.hash.clone();
        let mut innermost = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        innermost.add_child(TreeItem::new(
            "file.txt".to_string(),
            target_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut current_hash = write_tree_object_fast(&innermost);

        // Wrap it in `DEPTH` further levels, each with exactly one subtree child pointing at the
        // previous level — the deep, narrow spine shape that blows a recursive walk's stack.
        for i in 0..DEPTH {
            let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
            tree.add_child(TreeItem::new(
                format!("child-{}", i),
                current_hash.clone(),
                DirEntryType::Tree,
            ));
            current_hash = write_tree_object_fast(&tree);
        }

        let parcel = Parcel {
            tree_hash: current_hash,
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("deep".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let walk_dir = dir.clone();
        let referenced = std::thread::Builder::new()
            .stack_size(STACK)
            .spawn(move || {
                let _scope = StorageRootScope::enter(&walk_dir);
                closure_references_any(&targets)
            })
            .unwrap()
            .join()
            // A stack overflow aborts the process rather than panicking, so this only reports
            // an unrelated panic; the falsifier shows up as "has overflowed its stack".
            .expect("the walk thread must not panic")
            .expect("the closure walk must complete without crashing on a deeply nested tree")
            .hashes;

        assert!(
            referenced.contains(&target_hash),
            "the deeply nested leaf's target hash must still be found by the closure walk"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (i) A staged shard planted in bay "b" (never the active bay — no bay context is entered;
    /// every read here is path-based) references a target hash the closure walk must still find.
    /// Pins `collect_walk_roots`'s per-bay staged-shard enumeration. Red without it: the
    /// pre-fix walk only ever read the active bay's inventory (`bay_root()`, which with no
    /// active bay is `forklift_root()` itself — never bay "b"'s), so the shard planted here was
    /// invisible and `referenced` would come back empty.
    #[test]
    fn walk_finds_a_staged_shard_in_a_non_active_bay() {
        use crate::builder::inventory::InventoryBuilder;
        use crate::enums::inventory_item_state::InventoryItemState;
        use crate::globals::StorageRootScope;
        use crate::model::inventory::{Inventory, InventoryItem};

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-bay-shard-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let target_hash = "d".repeat(64);

        let mut inventory = Inventory::new();
        inventory.add_item(InventoryItem {
            metadata_change_timestamp: 0,
            content_change_timestamp: 0,
            device: 0,
            inode: 0,
            item_type: DirEntryType::Normal,
            user_id: 0,
            group_id: 0,
            file_size: 0,
            hash: target_hash.clone(),
            file_name_length: "file.txt".len() as u64,
            state: InventoryItemState::Normal,
            name: "file.txt".to_string(),
        });
        let bytes = InventoryBuilder::build(&inventory);

        // Bay "b"'s staged inventory, planted directly by path — mirrors the real on-disk shape
        // (`<bay-state-dir>/inventory/inv_/<2 hex>/<62 hex>/data`) without ever entering a bay
        // context.
        let shard_path = bay_utils::bay_state_dir("b")
            .join(FOLDER_NAME_INVENTORY_ROOT)
            .join(file_utils::shard_folder_relative(""))
            .join(file_utils::FILE_NAME_INVENTORY_DATA);
        std::fs::create_dir_all(shard_path.parent().unwrap()).unwrap();
        crate::util::pallet_utils::write_position_for(
            &Checkout::Bay("b".to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        std::fs::write(&shard_path, bytes).unwrap();

        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&target_hash),
            "a shard staged in a non-active bay must still be found by the closure walk"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (ii) A parked hash the shared parked-work record lists must be found, with a bay beside the
    /// main tree. Pins `gc_root_sources`' read of the record.
    #[test]
    fn walk_finds_a_parked_hash() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-bay-parked-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        let target_hash = "e".repeat(64);

        let bay_b_dir = bay_utils::bay_state_dir("b");
        std::fs::create_dir_all(&bay_b_dir).unwrap();
        crate::util::pallet_utils::write_position_for(
            &Checkout::Bay("b".to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        crate::util::park_utils::park_for_test(&[&target_hash]);

        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&target_hash),
            "a parked hash must be found by the closure walk"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (fail-closed/tolerant split — design call) `closure_references_any` is `forklift heal`'s
    /// own walk, and heal never deletes — so, unlike `gc_utils::collect_live_set` (still pinned
    /// fail-closed by `gc_utils::tests::
    /// gc_fails_closed_and_deletes_nothing_on_an_unreadable_parked_record`), a malformed
    /// `consolidation` file in a *non-active* bay must no longer abort this walk: it is skipped
    /// (contributing no roots) and named in the returned degraded-bay notes instead. This
    /// used to pin the opposite (fail-closed) behavior for this exact fixture, before the
    /// tolerant/fail-closed split — see `bay_utils::BayReadPolicy`'s own doc comment for why the
    /// two callers are allowed to differ. Red if `collect_walk_roots` ever went back to a single,
    /// unconditionally-propagating `?` on `collect_bay_scoped_parcel_roots`'s result.
    #[test]
    fn walk_tolerates_an_unreadable_bay_file_and_names_it_degraded() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-bay-unreadable-parked-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        let bay_b_dir = bay_utils::bay_state_dir("b");
        std::fs::create_dir_all(&bay_b_dir).unwrap();
        crate::util::pallet_utils::write_position_for(
            &Checkout::Bay("b".to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        std::fs::write(bay_b_dir.join("consolidation"), b"not a consolidation record\n").unwrap();

        let targets: BTreeSet<String> = ["a".repeat(64)].into_iter().collect();
        let walk = closure_references_any(&targets)
            .expect("an unreadable bay must be skipped, never abort heal's closure walk");

        assert!(
            walk.hashes.is_empty(),
            "the unresolvable target is not (falsely) reported referenced"
        );
        assert_eq!(
            walk.degraded_sources.len(),
            1,
            "exactly the one corrupt bay must be reported degraded"
        );
        assert!(
            walk.degraded_sources[0].contains("\"b\""),
            "the note must name the bay: {}",
            walk.degraded_sources[0]
        );
        assert!(
            walk.degraded_sources[0].contains("forklift bay remove"),
            "the note must name the in-tool cleanup route: {}",
            walk.degraded_sources[0]
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (iii) A consolidation `their_head` planted in bay "b"'s `consolidation` file must still be
    /// found. Pins `collect_walk_roots`'s addition of the consolidation source (per-bay). Red
    /// without it: pre-fix, `collect_walk_roots` never read consolidation state at all — this
    /// source did not exist in the walk yet.
    #[test]
    fn walk_finds_a_consolidation_their_head_in_a_non_active_bay() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-bay-consolidation-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        let target_hash = "f".repeat(64);

        let bay_b_dir = bay_utils::bay_state_dir("b");
        std::fs::create_dir_all(&bay_b_dir).unwrap();
        crate::util::pallet_utils::write_position_for(
            &Checkout::Bay("b".to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        let state = crate::util::merge_utils::ConsolidationState {
            their_head: target_hash.clone(),
            their_pallet: "their-pallet".to_string(),
            our_head: "e".repeat(64),
            our_pallet: "main".to_string(),
            skeleton_digest: "0".repeat(64),
        };
        std::fs::write(
            bay_b_dir.join("consolidation"),
            crate::util::merge_utils::consolidation_state_bytes(&state),
        )
        .unwrap();

        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&target_hash),
            "a consolidation their_head in a non-active bay must still be found by the closure walk"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (iv) A trust-anchor `adopts` hash (shared, warehouse-global — no bay involved) must still
    /// be found. Pins `collect_walk_roots`'s addition of the trust-anchor source. Red without it:
    /// pre-fix, `collect_walk_roots` never read the trust anchor at all.
    #[test]
    fn walk_finds_a_trust_anchor_adopts_hash() {
        use crate::globals::StorageRootScope;
        use crate::util::office_utils::{self, TrustAnchor};

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-trust-adopts-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let target_hash = "1".repeat(64);

        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: Some(target_hash.clone()),
            replaced: Vec::new(),
        })
        .unwrap();

        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&target_hash),
            "a trust-anchor adopts hash must be found by the closure walk (a re-genesis GC root)"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// (iv-b) Finding 4 (round 1, PR #120): the `walk_finds_a_trust_anchor_adopts_hash` sibling
    /// for the enrollment `boundary` snapshot — `adopts` is only one of the three trust-pin
    /// sources `office_utils::collect_trust_pin_roots` establishes, and it was the only one this
    /// test file had a falsifier for.
    #[test]
    fn walk_finds_a_trust_anchor_boundary_hash() {
        use crate::globals::StorageRootScope;
        use crate::util::office_utils::{self, TrustAnchor};

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-trust-boundary-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let target_hash = "2".repeat(64);

        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: vec![target_hash.clone()],
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&target_hash),
            "a trust-anchor boundary hash must be found by the closure walk (the enrollment \
             pre-trust-history root)"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// Finding 3 (round 2, PR #120): the two `walk_finds_a_trust_anchor_*` tests above (and
    /// `walk_finds_a_keys_distrust_boundary_hash` below) put the pin hash itself in `targets`, so
    /// they are satisfied by the `targets.contains` short-circuit at the very top of the drain
    /// loop — never actually exercising a PRESENT pin root's own descent (loading it, walking its
    /// tree, or queuing its parents). Replacing that whole block with a bare `continue;` would
    /// leave every one of those tests green. This test targets a hash *reachable through* a
    /// present pin root instead: a blob under its tree, and a parcel that is its ancestry parent —
    /// neither of which is itself a pin root or `targets` member at any point but the very last.
    ///
    /// Fixture: parcel Q (parentless, trivial tree), parcel P (tree → blob B, parent Q), neither
    /// with any pallet ref — reachable ONLY through the trust boundary `[P]`. Mutation: replace
    /// the present-branch body in `drain_parcel_queue` (the `load_parcel`/`walk_tree`/parent-queue
    /// block) with a bare `continue;` → P's tree is never walked and its parents are never queued
    /// → neither `closure_references_any({B})` nor `closure_references_any({Q})` finds its target
    /// → both assertions below go red (confirmed by hand).
    #[test]
    fn walk_finds_a_present_pin_roots_own_tree_and_ancestry_descent() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::office_utils::{self, TrustAnchor};

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-present-pin-descent-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // Q: parentless, a trivial empty tree — the ancestry target.
        let q_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        let mut q_tree_object = LooseObjectBuilder::build_tree(&q_tree);
        q_tree_object.store().unwrap();
        let mut q_object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: q_tree_object.hash,
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        q_object.store().unwrap();
        let q_hash = q_object.hash;

        // B: a blob, referenced by P's own tree — the tree-descent target.
        let mut blob_object =
            LooseObjectBuilder::build_blob(&Blob { content: b"B's content".to_vec() });
        blob_object.store().unwrap();
        let b_hash = blob_object.hash;

        // P: present, tree → B, parent → Q. Its own hash is the boundary's declared pin; neither
        // B nor Q is ever itself a boundary/targets member.
        let mut p_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        p_tree.add_child(TreeItem::new("b.txt".to_string(), b_hash.clone(), DirEntryType::Normal));
        let mut p_tree_object = LooseObjectBuilder::build_tree(&p_tree);
        p_tree_object.store().unwrap();
        let mut p_object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: p_tree_object.hash,
            parents: vec![q_hash.clone()],
            actions: Vec::new(),
            description: None,
        });
        p_object.store().unwrap();
        let p_hash = p_object.hash;

        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: vec![p_hash],
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        let b_targets: BTreeSet<String> = [b_hash.clone()].into_iter().collect();
        assert!(
            closure_references_any(&b_targets).unwrap().hashes.contains(&b_hash),
            "a blob under a present pin root's own tree must be found by descending that tree, \
             not merely by the pin root's own hash matching `targets`"
        );

        let q_targets: BTreeSet<String> = [q_hash.clone()].into_iter().collect();
        assert!(
            closure_references_any(&q_targets).unwrap().hashes.contains(&q_hash),
            "a present pin root's own parent must be found by ordinary ancestry descent, not \
             merely by the pin root's own hash matching `targets`"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// Build a minimal, unsigned office parcel recording one key whose `distrust_boundary` is
    /// `[boundary_hash]`, and point the office pallet ref at it — enough for `read_office_state`
    /// (and therefore `office_utils::collect_trust_pin_roots`) to find it, without needing a real
    /// Ed25519 signature: `read_office_state_of` never verifies one, only parses the tree and
    /// TOML records. Mirrors `office_utils::build_and_sign_office_parcel`'s tree shape
    /// (`.forklift/tracked/{users,keys}/…`) by hand, since that function's own tree-building
    /// helpers are private to `office_utils`.
    fn plant_minimal_office_pallet_with_distrust_boundary(boundary_hash: &str) {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::parcel_action_type::ParcelActionType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let key_toml = format!(
            "operator = \"op@x\"\n\
             public_key = \"deadbeef\"\n\
             issued_at = 1\n\
             distrust_boundary = [\"{}\"]\n\
             authorized_by = \"test-key-1\"\n\
             endorsement = \"ee\"\n\
             proof_of_possession = \"pp\"\n",
            boundary_hash
        );

        let mut key_blob = LooseObjectBuilder::build_blob(&Blob { content: key_toml.into_bytes() });
        key_blob.store().unwrap();

        let mut keys_tree = TreeItem::new("keys".to_string(), String::new(), DirEntryType::Tree);
        keys_tree.add_child(TreeItem::new(
            "key1.toml".to_string(),
            key_blob.hash,
            DirEntryType::Normal,
        ));
        let mut keys_object = LooseObjectBuilder::build_tree(&keys_tree);
        keys_object.store().unwrap();
        keys_tree.hash = keys_object.hash;

        let mut users_tree = TreeItem::new("users".to_string(), String::new(), DirEntryType::Tree);
        let mut users_object = LooseObjectBuilder::build_tree(&users_tree);
        users_object.store().unwrap();
        users_tree.hash = users_object.hash;

        let mut tracked_tree =
            TreeItem::new("tracked".to_string(), String::new(), DirEntryType::Tree);
        tracked_tree.add_child(users_tree);
        tracked_tree.add_child(keys_tree);
        let mut tracked_object = LooseObjectBuilder::build_tree(&tracked_tree);
        tracked_object.store().unwrap();
        tracked_tree.hash = tracked_object.hash;

        let mut forklift_tree =
            TreeItem::new(".forklift".to_string(), String::new(), DirEntryType::Tree);
        forklift_tree.add_child(tracked_tree);
        let mut forklift_object = LooseObjectBuilder::build_tree(&forklift_tree);
        forklift_object.store().unwrap();
        forklift_tree.hash = forklift_object.hash;

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(forklift_tree);
        let mut root_object = LooseObjectBuilder::build_tree(&root_tree);
        root_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: root_object.hash,
            parents: Vec::new(),
            actions: vec![crate::model::parcel_action::ParcelAction {
                operator: crate::model::operator::Operator { identifier: "op@x".to_string() },
                action: ParcelActionType::Stack,
                description: None,
                timestamp: chrono::Utc::now(),
            }],
            description: Some("test office parcel".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();

        pallet_utils::update_meta_pallet_head(
            office_utils::OFFICE_PALLET_NAME,
            pallet_utils::get_meta_pallet_head(office_utils::OFFICE_PALLET_NAME)
                .unwrap()
                .as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
    }

    /// (iv-c) Finding 4 (round 1, PR #120): the `walk_finds_a_trust_anchor_adopts_hash` sibling
    /// for a revoked key's own `distrust_boundary` pin — the one trust-pin source that needs a
    /// real office pallet in the fixture (`adopts`/`boundary` live in the trust file alone).
    /// Red without a root for it: pre-fix, `collect_walk_roots` never read the office record at
    /// all, so a key's `distrust_boundary` head was invisible to the walk.
    #[test]
    fn walk_finds_a_keys_distrust_boundary_hash() {
        use crate::globals::StorageRootScope;
        use crate::util::office_utils::{self, TrustAnchor};

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-distrust-boundary-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let target_hash = "3".repeat(64);

        // An anchor must exist — `collect_trust_pin_roots` only reads the office record once
        // signing has been established (see its own "no anchor means no roots" doc comment).
        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        plant_minimal_office_pallet_with_distrust_boundary(&target_hash);

        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&target_hash),
            "a revoked key's distrust_boundary hash must be found by the closure walk (the \
             revocation's vouched-for history root)"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// F1 (PR #120 round 3): heal's own root collection must never call the taint-**gated**
    /// presence check (`file_utils::does_object_exist`) while reading the office record for
    /// trust-pin roots — this walk necessarily runs under a root a taint may be standing for
    /// (that is the whole reason it exists), and the office pallet head this fixture plants is
    /// loose, exactly the shape `does_object_exist`'s gate consults. Pre-fix,
    /// `office_utils::load_object_classified` used `does_object_exist` for its presence check, so
    /// the very first load in `read_trust_pin_keys` (the office parcel head) tripped the standing
    /// gate and reported an `Other`-kind office-read error — `collect_walk_roots` (called with
    /// `TrustPinReadPolicy::Tolerate`) then degraded rather than reading the perfectly intact
    /// record. Mutation: swap `load_object_classified`'s `file_utils::read_object_classified` back
    /// for `file_utils::does_object_exist` → `walk.degraded_sources` is non-empty and
    /// `walk.pin_parcels` never gets the key's `distrust_boundary` hash → the two assertions below
    /// both fail → red (this is the reddening assertion, verified both directions: red on the
    /// pre-fix `does_object_exist` call, green on the post-fix `read_object_classified` call).
    #[test]
    fn collect_walk_roots_reads_the_office_record_past_a_standing_gate() {
        use crate::globals::StorageRootScope;
        use crate::util::office_utils::{self, TrustAnchor};

        let _serial = lock_activation();
        taint_utils::activate();

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-office-past-gate-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        let target_hash = "3".repeat(64);

        // An anchor must exist — `collect_trust_pin_roots` only reads the office record once
        // signing has been established.
        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        // Every object this plants (parcel, trees, key blob) is loose — never packed — matching
        // the exact shape `does_object_exist`'s gate check consults.
        plant_minimal_office_pallet_with_distrust_boundary(&target_hash);

        // A standing taint gate for this same root — the state `rescan_torn_taint`'s own step 1
        // can leave behind on a durable-write failure (see this module's own doc comment on why
        // the walk must tolerate this), reproduced directly here via the one production path that
        // sets the gate: an in-process `record_taint` call. The path itself need not exist; only
        // its root (`forklift_root()`) matters to `resolve_root_for`.
        let fabricated_path = forklift.join("objects").join("ab").join("gate-fixture-path");
        taint_utils::record_taint(&[fabricated_path.as_path()]).unwrap();
        assert!(
            taint_utils::gate_check(&forklift).is_err(),
            "sanity: the gate must actually be standing for this root before the walk runs"
        );

        let walk = collect_walk_roots()
            .expect("collect_walk_roots itself must not error even if a source degrades");

        assert!(
            walk.degraded_sources.is_empty(),
            "a standing taint gate must never degrade the office-record read — the office record \
             is fully intact and loose objects need no gate check to be read back verified: {:?}",
            walk.degraded_sources
        );
        assert!(
            walk.pin_parcels.iter().any(|(hash, _)| hash == &target_hash),
            "the key's distrust_boundary hash must still be collected as a pin root past a \
             standing gate: {:?}",
            walk.pin_parcels
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// F2 (PR #120 round 3): `HealReport::notes`'s own doc comment (`heal.rs`) is narrowed to
    /// promise a trust-pin note only when this run's closure walk actually ran and confirmed one —
    /// never unconditionally. `closure_references_any` (~:1512) early-returns before
    /// `collect_walk_roots` runs at all when `targets` is empty, which `resolve_the_rest` passes
    /// whenever nothing fell into `loose_candidates`/`pack_candidates` this run. A vanished staged
    /// inventory shard is exactly that case: `classify_vanished` routes it to `shard_vanished`
    /// (never `loose_candidates`) and it resolves unconditionally, with no recheck and no closure
    /// walk at all (see the `for relative in &shard_vanished` loop above `walk.never_held_pins`'s
    /// own fold-in). This test pins that a genuinely never-held trust pin, sitting right there in
    /// the office record, produces no note on such a run — proving the narrowed doc comment
    /// accurate rather than merely asserted. Not a red/green mutation test (no code changed for
    /// F2 — the doc was narrowed to match this pre-existing behavior, per F2's own "prefer
    /// narrowing over adding a walk to a fast path" instruction), but still a real falsifier of the
    /// *old*, unconditional doc claim: this assertion would have failed against it.
    #[test]
    fn heal_reports_no_pin_note_when_nothing_this_run_needed_the_closure_walk() {
        use crate::globals::StorageRootScope;
        use crate::util::office_utils::{self, TrustAnchor};

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-no-walk-no-pin-note-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let never_held_hash = "5".repeat(64);

        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        // A genuine Gap-policy pin this store never held: the key's `distrust_boundary` names a
        // hash that is never stored anywhere in this fixture.
        plant_minimal_office_pallet_with_distrust_boundary(&never_held_hash);

        // The taint's only recorded entry is a vanished staged-inventory shard — a path
        // `classify_vanished` recognizes and `resolve_the_rest` resolves unconditionally, never
        // touching `loose_candidates`/`truly_missing`, which is what keeps
        // `closure_references_any` on its empty-targets fast path.
        plant_complete_taint(&forklift, &["bays/main/inventory/staged/data"]);

        let outcome =
            run_heal().expect("a vanished shard with nothing else recorded must clear cleanly");
        assert!(outcome.was_tainted);
        assert!(
            outcome.resolved.iter().any(|p| p.contains("data")),
            "sanity: the vanished shard must actually resolve, confirming this run took the \
             shard-only path rather than some other one: {:?}",
            outcome.resolved
        );

        // POSITIVE CONTROL for the assertion below. Without it, a fixture that silently stopped
        // registering the pin (a changed office-pallet shape, a dropped anchor write) would leave
        // the negative assertion passing while the claim under test evaporated — the test would
        // be asserting "no note" about a warehouse that has no pin to report in the first place.
        let pins = collect_walk_roots().unwrap().pin_parcels;
        assert!(
            pins.iter().any(|(hash, _)| hash == &never_held_hash),
            "sanity: the fixture must actually hold a never-held pin for the negative assertion \
             below to mean anything: {:?}",
            pins
        );

        assert!(
            outcome.notes.iter().all(|note| !note.contains("trust pin")),
            "with nothing to drive the closure walk this run, no pin note can be produced — even \
             though a genuinely never-held pin exists in the office record — matching \
             `HealReport::notes`'s narrowed doc comment: {:?}",
            outcome.notes
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// Finding 1 (round 1, PR #120): heal's root collection must be TOLERANT of an unreadable
    /// office record — `collect_walk_roots`'s own doc comment says "Tolerant, unlike
    /// `collect_live_set`", but pre-fix it called `office_utils::collect_trust_pin_roots` with no
    /// policy at all (an unconditional `?` all the way down to `read_office_state`), so an
    /// unreadable office record aborted `collect_walk_roots` itself — every heal invocation, on
    /// every rerun. Fixture: a trust anchor exists and the office pallet ref names a parcel hash
    /// that was never actually stored — exactly the ref-advanced-before-parcel-durable crash
    /// window `recovery_utils`'s own module doc comment (lines 30-34) names as `forklift heal`'s
    /// reason to exist, now applied to the office ref itself.
    #[test]
    fn collect_walk_roots_tolerates_an_office_record_whose_head_object_is_absent() {
        use crate::globals::StorageRootScope;
        use crate::util::office_utils::{self, TrustAnchor};

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-office-head-absent-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        let never_stored_office_head = "f".repeat(64);
        pallet_utils::update_meta_pallet_head(
            office_utils::OFFICE_PALLET_NAME,
            pallet_utils::get_meta_pallet_head(office_utils::OFFICE_PALLET_NAME)
                .unwrap()
                .as_deref(),
            &never_stored_office_head,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let walk = collect_walk_roots().expect(
            "an unreadable office record must not abort heal's root collection — it must be \
             tolerated and recorded, matching this function's own \"Tolerant, unlike \
             collect_live_set\" doc comment",
        );
        assert!(
            !walk.degraded_sources.is_empty(),
            "the unreadable office record must be recorded as a degraded source, not silently \
             yield fewer roots"
        );
        assert!(
            walk.degraded_sources.iter().any(|note| note.contains("office record")),
            "the degraded-source note must name the office record: {:?}",
            walk.degraded_sources
        );
        // Finding 4 (round 2, PR #120): a never-durable object gets the "roll @office back / \
        // fetch" remedy, never the old "restage" wording (restaging cannot repair an absence —
        // there is nothing present to rewrite).
        assert!(
            walk.degraded_sources
                .iter()
                .any(|note| note.contains("@office") && note.contains("fetch")),
            "an absent-object office read failure must word the \"roll @office back, or fetch\" \
             remedy, never the old blanket \"restaged\" wording: {:?}",
            walk.degraded_sources
        );
        assert!(
            walk.degraded_sources.iter().all(|note| !note.contains("rather than blocking")),
            "the misleading \"rather than blocking\" clause must be gone — every consumer of a \
             non-empty degraded_sources actually refuses: {:?}",
            walk.degraded_sources
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// Finding 4 (round 2, PR #120), the `UnparseableRecord` sibling of the `AbsentObject` case
    /// above: a key record that loaded and verified fine but does not parse as its expected shape
    /// must word the "fix the record" remedy — restaging cannot help, since the durably-written
    /// bytes are already exactly what is on disk.
    #[test]
    fn collect_walk_roots_words_the_fix_the_record_remedy_for_an_unparseable_key_record() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::office_utils::{self, TrustAnchor};

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-unparseable-key-record-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // A key record missing its required "operator" field — present and verified as a blob,
        // but does not parse as a key record.
        let malformed_key_toml = "public_key = \"deadbeef\"\nissued_at = 1\n\
             authorized_by = \"k\"\nendorsement = \"ee\"\nproof_of_possession = \"pp\"\n";
        let mut key_blob = LooseObjectBuilder::build_blob(&Blob {
            content: malformed_key_toml.as_bytes().to_vec(),
        });
        key_blob.store().unwrap();

        let mut keys_tree = TreeItem::new("keys".to_string(), String::new(), DirEntryType::Tree);
        keys_tree.add_child(TreeItem::new(
            "broken.toml".to_string(),
            key_blob.hash,
            DirEntryType::Normal,
        ));
        let mut keys_object = LooseObjectBuilder::build_tree(&keys_tree);
        keys_object.store().unwrap();
        keys_tree.hash = keys_object.hash;

        let mut users_tree = TreeItem::new("users".to_string(), String::new(), DirEntryType::Tree);
        let mut users_object = LooseObjectBuilder::build_tree(&users_tree);
        users_object.store().unwrap();
        users_tree.hash = users_object.hash;

        let mut tracked_tree =
            TreeItem::new("tracked".to_string(), String::new(), DirEntryType::Tree);
        tracked_tree.add_child(users_tree);
        tracked_tree.add_child(keys_tree);
        let mut tracked_object = LooseObjectBuilder::build_tree(&tracked_tree);
        tracked_object.store().unwrap();
        tracked_tree.hash = tracked_object.hash;

        let mut forklift_tree =
            TreeItem::new(".forklift".to_string(), String::new(), DirEntryType::Tree);
        forklift_tree.add_child(tracked_tree);
        let mut forklift_object = LooseObjectBuilder::build_tree(&forklift_tree);
        forklift_object.store().unwrap();
        forklift_tree.hash = forklift_object.hash;

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(forklift_tree);
        let mut root_object = LooseObjectBuilder::build_tree(&root_tree);
        root_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: root_object.hash,
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("office with an unparseable key record".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_meta_pallet_head(
            office_utils::OFFICE_PALLET_NAME,
            pallet_utils::get_meta_pallet_head(office_utils::OFFICE_PALLET_NAME)
                .unwrap()
                .as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        let walk = collect_walk_roots().expect(
            "an unparseable key record must not abort heal's root collection either — tolerated \
             and recorded, exactly like an absent object",
        );
        assert!(
            walk.degraded_sources
                .iter()
                .any(|note| note.contains("fix") && note.contains("record")),
            "an unparseable-record office read failure must word the \"fix the record\" remedy, \
             never the \"roll @office back\" one (there is nothing absent to roll back to): {:?}",
            walk.degraded_sources
        );
        assert!(
            walk.degraded_sources.iter().all(|note| !note.contains("@office\" back")),
            "the absent-object remedy must not be worded for a present-but-malformed record: {:?}",
            walk.degraded_sources
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// A class as a literal the table below can be written in.
    fn class_text(class: VanishedClass) -> String {
        match class {
            VanishedClass::Loose(hash) => format!("loose {}", hash),
            VanishedClass::Shard => "shard".to_string(),
            VanishedClass::PackData(stem) => format!("pack {}", stem.to_string_lossy()),
            VanishedClass::PackIndex(stem) => format!("pack index {}", stem.to_string_lossy()),
            VanishedClass::SignatureTable => "signature table".to_string(),
            VanishedClass::Signature(hash) => format!("signature {}", hash),
            VanishedClass::Ref => "ref".to_string(),
            VanishedClass::MetaRef(name) => format!("meta ref {}", name),
            VanishedClass::MetaCopy(name) => format!("meta copy {}", name),
            VanishedClass::Keepsake => "keepsake".to_string(),
            VanishedClass::LoadMarker => "load marker".to_string(),
            VanishedClass::Position => "position".to_string(),
            VanishedClass::PositionCopy => "position copy".to_string(),
            VanishedClass::Scope => "checkout scope".to_string(),
            VanishedClass::ScopeCopy => "scope copy".to_string(),
            VanishedClass::MergeRecord => "merge record".to_string(),
            VanishedClass::MergeRecordCopy => "merge record copy".to_string(),
            VanishedClass::Journal => "journal".to_string(),
            VanishedClass::BayPath(name) => format!("bay path {}", name),
            VanishedClass::FetchScope => "fetch scope".to_string(),
            VanishedClass::FetchLedger => "fetch ledger".to_string(),
            VanishedClass::MirrorRoots => "mirror roots".to_string(),
            VanishedClass::Undisposed(description) => format!("kept: {}", description),
            VanishedClass::Unrecognized => "unrecognized".to_string(),
        }
    }

    /// One literal path per declared shape, one per class the anchored registry changes, and the
    /// undeclared paths that stay unrecognized: each classifies as written here.
    #[test]
    fn classify_vanished_classifies_each_declared_shape() {
        let shard =
            Path::new("inventory").join(file_utils::shard_folder_relative("src")).join("data");
        let cases: Vec<(PathBuf, &str)> = vec![
            // The shapes heal has a disposition for.
            ("objects/ab/cdef1234567890".into(), "loose abcdef1234567890"),
            ("objects/ab/cdef1234567890.sig".into(), "signature abcdef1234567890"),
            ("objects/pack/abc123.pack".into(), "pack objects/pack/abc123"),
            ("objects/pack/abc123.idx".into(), "pack index objects/pack/abc123"),
            ("objects/pack/abc123.sigs".into(), "signature table"),
            (shard, "shard"),
            ("bays/main/inventory/staged/data".into(), "shard"),
            ("pallets/main".into(), "ref"),
            ("pallets/team/feature".into(), "ref"),
            ("pallets-copy/team/feature".into(), "ref"),
            ("meta/office".into(), "meta ref office"),
            ("meta/tags".into(), "meta ref tags"),
            ("meta-copy/office".into(), "meta copy office"),
            // The shapes it has none for.
            ("removed-refs/side".into(), "keepsake"),
            ("removed-refs/side+2".into(), "keepsake"),
            ("meta-copy/main".into(), "kept: a copy of a ref that is no meta pallet's"),
            ("inventory/incomplete-load".into(), "load marker"),
            ("position".into(), "position"),
            ("position-copy".into(), "position copy"),
            (scope_utils::FILE_NAME_BAY_SCOPE.into(), "checkout scope"),
            ("scope-copy".into(), "scope copy"),
            ("consolidation".into(), "merge record"),
            ("consolidation-copy".into(), "merge record copy"),
            ("consolidation-skeleton".into(), "merge record"),
            ("consolidation-skeleton-copy".into(), "merge record copy"),
            ("journal.json".into(), "journal"),
            ("bays/main/inventory/incomplete-load".into(), "load marker"),
            ("bays/main/position".into(), "position"),
            ("bays/main/position-copy".into(), "position copy"),
            ("bays/main/scope".into(), "checkout scope"),
            ("bays/main/scope-copy".into(), "scope copy"),
            ("bays/main/consolidation".into(), "merge record"),
            ("bays/main/consolidation-copy".into(), "merge record copy"),
            ("bays/main/consolidation-skeleton".into(), "merge record"),
            ("bays/main/consolidation-skeleton-copy".into(), "merge record copy"),
            ("bays/main/journal.json".into(), "journal"),
            ("bays/main/path".into(), "bay path main"),
            ("bays/main/cherry-pick".into(), "merge record"),
            ("bays/main/cherry-pick-copy".into(), "merge record copy"),
            ("cherry-pick".into(), "merge record"),
            ("cherry-pick-copy".into(), "merge record copy"),
            ("config/fetch-scope".into(), "fetch scope"),
            ("fetched-heads".into(), "fetch ledger"),
            ("held-heads".into(), "kept: the held-heads record"),
            ("mirror-roots".into(), "mirror roots"),
            ("served".into(), "kept: the served record"),
            ("tombstones".into(), "kept: the tombstones record"),
            ("unvouched-heads".into(), "kept: the unvouched-heads record"),
            ("trust".into(), "kept: the trust anchor"),
            ("trust-copy".into(), "kept: the trust anchor's copy"),
            // No write records the latest bundle: its publish syncs without a taint.
            ("bundles/latest".into(), "unrecognized"),
            // Matched as the ref or keepsake it is, where the unanchored checks took it for an
            // object, a shard, a signature or a pack.
            ("pallets/data".into(), "ref"),
            ("pallets/ab/cd".into(), "ref"),
            ("removed-refs/ab/cd".into(), "keepsake"),
            ("removed-refs/side/data".into(), "keepsake"),
            ("meta/data".into(), "kept: a ref in the meta folder that is no meta pallet's"),
            ("meta-copy/data".into(), "kept: a copy of a ref that is no meta pallet's"),
            ("removed-refs/ab/cd.sig".into(), "keepsake"),
            ("removed-refs/side.pack".into(), "keepsake"),
            ("meta/side.idx".into(), "kept: a ref in the meta folder that is no meta pallet's"),
            ("meta-copy/side.sigs".into(), "kept: a copy of a ref that is no meta pallet's"),
            // Declared nowhere, including what the unanchored checks used to match at any depth.
            ("meta-copy".into(), "unrecognized"),
            ("meta-copy/office/office".into(), "unrecognized"),
            ("meta-copy/../pallets/main".into(), "unrecognized"),
            ("something/unexpected.txt".into(), "unrecognized"),
            ("elsewhere/ab/cdef1234567890".into(), "unrecognized"),
            ("elsewhere/data".into(), "unrecognized"),
            ("elsewhere/abc123.pack".into(), "unrecognized"),
            ("objects/AB/cdef1234567890".into(), "unrecognized"),
            ("objects/pack/.pack".into(), "unrecognized"),
            ("inventory/data".into(), "unrecognized"),
        ];

        for (path, expected) in cases {
            assert_eq!(
                class_text(classify_vanished(&path)),
                expected,
                "{}",
                path.to_string_lossy()
            );
        }
    }

    /// Heal over a taint naming one path that is gone, in a fresh Full warehouse: the refusal,
    /// and the record left standing.
    fn heal_over_one_vanished_path(name: &str, relative: &str) -> (CoreError, BTreeSet<PathBuf>) {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-{}-{}",
            name,
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        plant_complete_taint(&forklift, &[relative]);
        assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

        let error = run_heal().expect_err("heal has nothing that clears this path, so it refuses");
        let recorded = taint_utils::read_taints(&forklift).unwrap().recorded;

        crate::util::file_utils::remove_dir_all(&root).ok();
        (error, recorded)
    }

    /// A lost path of a declared shape heal has no recovery for is named by its kind and stated
    /// as a fact, and stays recorded.
    #[test]
    fn heal_names_a_lost_record_it_has_no_recovery_for() {
        let (error, recorded) = heal_over_one_vanished_path("lost-held-heads", "held-heads");

        assert_durability_taint(
            &error,
            &["\"held-heads\" (the held-heads record) is gone, and heal has no recovery for it"],
        );
        assert!(!error.to_string().contains("cannot auto-classify"), "{}", error);
        assert_eq!(recorded, [PathBuf::from("held-heads")].into_iter().collect());
    }

    /// A lost path no shape declares keeps today's line and a refusal, never a panic: the record
    /// sink takes an undeclared remainder.
    #[test]
    fn heal_refuses_a_lost_path_of_an_undeclared_shape() {
        let (error, recorded) =
            heal_over_one_vanished_path("lost-undeclared", "something/unexpected.txt");

        assert_durability_taint(
            &error,
            &[
                "of a shape the recovery walk does not recognize and cannot auto-classify: \"something/unexpected.txt\"",
            ],
        );
        assert_eq!(recorded, [PathBuf::from("something/unexpected.txt")].into_iter().collect());
    }

    /// A removal whose keepsake's folder sync fails taints the keepsake and stops before it
    /// removes the ref. A power loss then undoes the keepsake's birth. The ref still holds its
    /// bytes, and heal resolves the lost keepsake with a note and clears.
    ///
    /// Revert: the keepsake shape's disposition back to `None` → heal refuses → red. Revert:
    /// unlink the ref before keeping its bytes in `pallet_utils::remove_damaged_ref` → the ref
    /// is gone → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_keepsake_whose_removal_stopped_before_the_ref() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;

        let _serial = lock_activation();
        taint_utils::activate();

        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-lost-keepsake-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let unreadable = vec![0u8; 16];
        let reference =
            pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "side");
        std::fs::create_dir_all(reference.parent().unwrap()).unwrap();
        std::fs::write(&reference, &unreadable).unwrap();

        let keepsake = forklift.join("removed-refs").join("side");
        {
            let _fault = SyncDirFaultGuard::failing_exactly(&forklift.join("removed-refs"));
            pallet_utils::remove_damaged_ref(
                "side",
                &unreadable,
                &pallet_utils::MetaCopyState::Absent,
                &taint_utils::DurablePath::keepsake("side"),
            )
            .expect_err("a keepsake whose folder sync fails fails the removal");
        }
        assert_eq!(
            std::fs::read(&reference).unwrap(),
            unreadable,
            "the removal stopped before the ref"
        );
        assert_eq!(
            taint_utils::read_taints(&forklift).unwrap().recorded,
            [PathBuf::from("removed-refs/side")].into_iter().collect(),
            "the keepsake alone is recorded"
        );

        crate::util::file_utils::remove_file(&keepsake).unwrap();

        let outcome = run_heal().expect("a lost keepsake is resolved, so heal clears");
        let resolved: Vec<String> =
            outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
        assert_eq!(resolved, ["removed-refs/side".to_string()], "{:?}", outcome);
        assert!(outcome.notes.contains(&"the keepsake \"removed-refs/side\" of pallet \"side\"'s ref is gone; the removal \
            that was keeping the ref's bytes in it stopped before it removed the ref, which still stands".to_string()),
            "{:?}", outcome.notes);
        assert!(
            taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
            "nothing may remain recorded"
        );
        assert_eq!(
            std::fs::read(&reference).unwrap(),
            unreadable,
            "heal leaves the ref as it stands"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// A load's first barrier, holding its start marker, fails its folder syncs and taints the
    /// marker. A power loss then undoes the marker's birth. Heal resolves the lost marker with a
    /// note and clears, and nothing reads as an unfinished load. Where the absence cannot be made
    /// durable, the record stays and heal refuses.
    ///
    /// Revert: the marker shapes' disposition back to `None` → heal refuses → red. Revert: resolve
    /// without `sync_nearest_ancestor` → the failing-sync heal clears → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_load_marker_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::{DirSyncFaultGuard, SyncDirFaultGuard};

        for durable in [true, false] {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-load-marker-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let marker = load_guard_utils::marker_path();
            let folder = marker.as_path().parent().unwrap().to_path_buf();
            {
                let batch = file_utils::WriteBatch::new();
                load_guard_utils::stage_start_marker(&batch, "src").unwrap();
                let _fault = DirSyncFaultGuard::failing_exactly(&folder);
                batch.finish().expect_err("a barrier whose folder sync fails fails");
            }
            assert_eq!(
                taint_utils::read_taints(&forklift).unwrap().recorded,
                [PathBuf::from("inventory/incomplete-load")].into_iter().collect(),
                "the marker alone is recorded"
            );

            crate::util::file_utils::remove_file(marker.as_path()).unwrap();

            if !durable {
                let _fault = SyncDirFaultGuard::failing_exactly(&folder);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(
                    &error,
                    &[
                        "a lost incomplete-load marker whose loss could not be made durable: \"inventory/incomplete-load\"",
                    ],
                );
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from("inventory/incomplete-load")].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().expect("a lost load marker is resolved, so heal clears");
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, ["inventory/incomplete-load".to_string()], "{:?}", outcome);
            assert!(outcome.notes.contains(&"the incomplete-load marker \"inventory/incomplete-load\" is gone; it reads \
                as recording no unfinished load, as it would with no taint; if a load failed before this heal, run it again"
                .to_string()), "{:?}", outcome.notes);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );
            load_guard_utils::check_no_incomplete_load().expect("no unfinished load is recorded");

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost path of either load marker shape, a warehouse's or a bay's, is resolved.
    ///
    /// Revert: the bay shape's disposition back to `None` → its row refuses → red.
    #[test]
    fn heal_resolves_a_lost_load_marker_of_either_shape() {
        use crate::globals::StorageRootScope;

        for relative in ["inventory/incomplete-load", "bays/main/inventory/incomplete-load"] {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-marker-shape-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            plant_complete_taint(&forklift, &[relative]);
            assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

            let outcome = run_heal().unwrap_or_else(|error| panic!("{}: {}", relative, error));
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative.to_string()], "{:?}", outcome);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "{}: nothing may remain recorded",
                relative
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost undo journal of either shape is resolved with a note, and reads as an empty journal.
    /// The main tree's is lost as a delete's first append loses it: the append fails its folder
    /// sync, which taints the journal and stops the removal, and a power loss then undoes the
    /// journal's birth. A bay's is planted. Where the absence cannot be made durable, the record
    /// stays and heal refuses.
    ///
    /// Revert: either journal shape's disposition back to `None` → its rows refuse → red. Revert:
    /// resolve without `sync_nearest_ancestor` → the failing-sync rows clear → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_journal_of_either_shape_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;

        // (the path recorded, whether heal can make its absence durable, the note, or the
        // refusal's line where it cannot)
        let cases: &[(&str, bool, &str)] = &[
            (
                "journal.json",
                true,
                "the undo journal \"journal.json\" is gone; it reads as an empty journal, as it \
                would with no taint: undo finds nothing to undo there, and it keeps no deleted pallet's head",
            ),
            (
                "journal.json",
                false,
                "a lost undo journal whose loss could not be made durable: \"journal.json\"",
            ),
            (
                "bays/b/journal.json",
                true,
                "the undo journal \"bays/b/journal.json\" is gone; it reads as an empty \
                journal, as it would with no taint: undo finds nothing to undo there, and it keeps no deleted \
                pallet's head",
            ),
            (
                "bays/b/journal.json",
                false,
                "a lost undo journal whose loss could not be made durable: \
                \"bays/b/journal.json\"",
            ),
        ];

        for (relative, durable, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-journal-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let folder = forklift.join(relative).parent().unwrap().to_path_buf();
            if *relative == "journal.json" {
                pallet_utils::create_position_if_not_exists().unwrap();
                let lock = crate::util::lock_utils::RefLock::acquire().unwrap();
                let entry =
                    crate::util::journal_utils::delete_entry_for_test("side", &"1".repeat(64));
                {
                    let _fault = SyncDirFaultGuard::failing_exactly(&folder);
                    crate::util::journal_utils::append_in_hold(&lock, &entry)
                        .expect_err("an append whose folder sync fails fails");
                }
                drop(lock);
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the journal alone is recorded"
                );
            } else {
                std::fs::create_dir_all(&folder).unwrap();
                plant_complete_taint(&forklift, &[relative]);
            }

            let _ = crate::util::file_utils::remove_file(forklift.join(relative));
            assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

            if !durable {
                // Only the first sync of the folder fails: heal also syncs the root as it records
                // its remainder.
                let _fault = SyncDirFaultGuard::failing_exactly_once(&folder);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(&error, &[*note]);
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().unwrap_or_else(|error| {
                panic!("{}: a lost journal is resolved: {}", relative, error)
            });
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative.to_string()], "{:?}", outcome);
            assert!(outcome.notes.contains(&note.to_string()), "{}: {:?}", relative, outcome.notes);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );
            assert!(
                crate::util::journal_utils::read_in(&folder).unwrap().is_empty(),
                "{}: the journal reads as empty",
                relative
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A user ref's copy recorded and gone is a removed ref's kind: its absence is made durable.
    /// Where that cannot be done, the record stays and heal refuses with a line that fits a copy,
    /// naming its path.
    ///
    /// Revert: the pallet copy shape's disposition back to `None`, or the old ref-only line → red.
    #[test]
    #[cfg(unix)]
    fn a_removed_ref_copy_whose_absence_cannot_be_made_durable_is_kept() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-lost-ref-copy-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let relative = "pallets-copy/team/main";
        let folder = forklift.join(relative).parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&folder).unwrap();
        plant_complete_taint(&forklift, &[relative]);

        let error = {
            // Only the first sync of the folder fails: heal also syncs the root as it records its
            // remainder.
            let _fault = SyncDirFaultGuard::failing_exactly_once(&folder);
            run_heal().expect_err("an absence that cannot be made durable is kept")
        };

        assert_durability_taint(
            &error,
            &["a removed pallet ref or ref copy whose removal could not be made durable: \
            \"pallets-copy/team/main\""],
        );
        assert_eq!(
            taint_utils::read_taints(&forklift).unwrap().recorded,
            [PathBuf::from(relative)].into_iter().collect(),
            "the record stays"
        );
        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// A lost bay path record is resolved with a note, and the bay reads as one that records no
    /// directory. Bay "b"'s is lost as `bay add` loses it: its write fails its folder sync, which
    /// taints it and stops `bay add` before the redirect, and a power loss then undoes its birth.
    /// While the bay's state folder stands the note names `bay remove`, by hand for a name no
    /// command line spells; where the folder went too, the note says no such bay stands. Where the
    /// absence cannot be made durable, the record stays and heal refuses.
    ///
    /// Revert: the shape's disposition back to `None` → every row refuses → red. Revert: resolve
    /// without `sync_nearest_ancestor` → the failing-sync row clears → red. Revert: the folder
    /// not read → the folder-gone row's note differs → red. Revert: the entry read by its path, not
    /// matched in the listing → on a volume that folds case, the case-sibling row's note differs →
    /// red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_bay_path_record_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;

        #[derive(Clone, Copy, PartialEq)]
        enum Row {
            Listed,
            FolderGone,
            CaseSibling,
            Undurable,
        }

        // (the bay, the row, the note, or the refusal's line where heal cannot make the absence
        // durable); `{state}` stands for the bay's state folder, absolute.
        let cases: &[(&str, Row, &str)] = &[
            (
                "b",
                Row::Listed,
                "the path record of bay \"b\" (\"bays/b/path\") is gone; the bay reads as one that \
                records no directory, as it would with no taint; the way out is \"forklift bay remove b\"",
            ),
            (
                "it's",
                Row::Listed,
                "the path record of bay \"it's\" (\"bays/it's/path\") is gone; the bay reads as one \
                that records no directory, as it would with no taint; the way out is by hand: delete the folder \
                \"{state}\"",
            ),
            // A name `bay_utils::is_listed_bay` refuses, whose folder stands: removed by hand too.
            (
                "x.",
                Row::Listed,
                "the path record of bay \"x.\" (\"bays/x./path\") is gone; the bay reads as one \
                that records no directory, as it would with no taint; the way out is by hand: delete the folder \
                \"{state}\"",
            ),
            (
                "b",
                Row::FolderGone,
                "the path record of bay \"b\" (\"bays/b/path\") is gone, and so is the bay's state \
                folder: no bay of that name stands, as it would with no taint",
            ),
            // The folder went, and "B" stands beside it: on a volume that folds case a path read
            // of "bays/b" finds "B", which is another bay's.
            (
                "b",
                Row::CaseSibling,
                "the path record of bay \"b\" (\"bays/b/path\") is gone, and so is the bay's \
                state folder: no bay of that name stands, as it would with no taint",
            ),
            (
                "b",
                Row::Undurable,
                "a lost bay path record whose loss could not be made durable: \"bays/b/path\"",
            ),
        ];

        for (name, row, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-bay-path-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let relative = format!("bays/{}/path", name);
            let folder = bay_utils::bay_state_dir(name);
            std::fs::create_dir_all(&folder).unwrap();
            if *name == "b" {
                let _fault = SyncDirFaultGuard::failing_exactly(&folder);
                bay_utils::write_bay_path(name, Path::new("/elsewhere/b-dir"))
                    .expect_err("a path write whose folder sync fails fails");
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(&relative)].into_iter().collect(),
                    "the path record alone is recorded"
                );
            } else {
                plant_complete_taint(&forklift, &[&relative]);
            }

            match row {
                Row::FolderGone => crate::util::file_utils::remove_dir_all(&folder).unwrap(),
                Row::CaseSibling => {
                    crate::util::file_utils::remove_dir_all(&folder).unwrap();
                    std::fs::create_dir_all(bay_utils::bay_state_dir("B")).unwrap();
                }
                _ => {
                    let _ = crate::util::file_utils::remove_file(forklift.join(&relative));
                }
            }
            assert!(!forklift.join(&relative).exists(), "sanity: the recorded path is gone");

            if *row == Row::Undurable {
                let _fault = SyncDirFaultGuard::failing_exactly(&folder);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(&error, &[*note]);
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(&relative)].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().unwrap_or_else(|error| {
                panic!("{}: a lost bay path record is resolved: {}", relative, error)
            });
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, std::slice::from_ref(&relative), "{:?}", outcome);
            let state = std::path::absolute(&folder).unwrap();
            let note = note.replace("{state}", &state.to_string_lossy());
            assert!(outcome.notes.contains(&note), "{}: {:?}", relative, outcome.notes);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );
            assert_eq!(
                bay_utils::read_bay_path(name).unwrap(),
                None,
                "{}: the bay records no directory",
                relative
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A link or a file standing where a bay's state folder would be is said as no bay's folder,
    /// never given `bay remove`, which refuses both. Heal itself refuses a path under either as
    /// unreadable before any vanished disposition, so the note is called directly here.
    ///
    /// Revert: a link or a file taken for the folder → the note names `bay remove` → red.
    #[test]
    #[cfg(unix)]
    fn a_lost_bay_path_note_says_a_link_or_file_is_no_bay_folder() {
        use crate::globals::StorageRootScope;

        for link in [true, false] {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-bay-path-entry-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(
                root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT).join("bays"),
            )
            .unwrap();
            let _scope = StorageRootScope::enter(&root);
            let folder = bay_utils::bay_state_dir("b");
            match link {
                true => {
                    std::fs::create_dir_all(root.join("elsewhere")).unwrap();
                    std::os::unix::fs::symlink(root.join("elsewhere"), &folder).unwrap();
                }
                false => std::fs::write(&folder, b"not a folder").unwrap(),
            }

            let state = std::path::absolute(&folder).unwrap();
            assert_eq!(
                lost_bay_path_note("b", Path::new("bays/b/path")),
                format!(
                    "the path record of bay \"b\" (\"bays/b/path\") is gone, and \"{}\" is a link or a file, not a bay's \
                state folder, so no bay of that name stands; delete it by hand to drop it",
                    state.to_string_lossy()
                ),
                "link: {}",
                link
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost fetch scope is resolved with a note saying what the warehouse's mode makes of it. In
    /// a sparse warehouse it is lost as a write loses it: `set_fetch_scope`'s write fails its folder
    /// sync, which taints it, and a power loss then undoes its birth; the note names heal, which
    /// rebuilds it. A full or cache warehouse keeps none; a warehouse whose mode does not read is
    /// said so. Where the absence cannot be made durable, the record stays and heal refuses.
    ///
    /// Revert: the shape's disposition back to `None` → every row refuses → red. Revert: resolve
    /// without `sync_nearest_ancestor` → the failing-sync row clears → red. Revert: the note not
    /// read from the mode → the rows' notes agree where the test expects them to differ → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_fetch_scope_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::warehouse_utils::{self, WarehouseMode};

        // (the mode the marker records, or none; whether the absence can be made durable; the note,
        // or the refusal's line where it cannot)
        let cases: &[(Option<WarehouseMode>, bool, &str)] = &[
            (
                Some(WarehouseMode::Sparse),
                true,
                "the fetch scope \"config/fetch-scope\" is gone; the warehouse is \
                recorded as sparse, so Forklift refuses to use it until the fetch scope is rebuilt, as it would with \
                no taint: run \"forklift heal\" again, which rebuilds it from the checkouts' scopes or says what stops it",
            ),
            (
                Some(WarehouseMode::Full),
                true,
                "the fetch scope \"config/fetch-scope\" is gone; the warehouse is \
                recorded as full, which keeps no fetch scope",
            ),
            (
                Some(WarehouseMode::Cache),
                true,
                "the fetch scope \"config/fetch-scope\" is gone; the warehouse is \
                recorded as a cache, which keeps no fetch scope",
            ),
            (
                None,
                true,
                "the fetch scope \"config/fetch-scope\" is gone, and the warehouse's mode, which says \
                whether it needs one, does not read (",
            ),
            (
                Some(WarehouseMode::Sparse),
                false,
                "a lost fetch scope whose loss could not be made durable: \
                \"config/fetch-scope\"",
            ),
        ];

        for (mode, durable, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-fetch-scope-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            if let Some(mode) = mode {
                warehouse_utils::mark_for_test(*mode);
            }
            let forklift = forklift_root();
            let relative = "config/fetch-scope";
            let config = scope_utils::fetch_scope_path().parent().unwrap().to_path_buf();
            std::fs::create_dir_all(&config).unwrap();

            if *mode == Some(WarehouseMode::Sparse) {
                let _fault = SyncDirFaultGuard::failing_exactly(&config);
                scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"]))
                    .expect_err("a fetch scope write whose folder sync fails fails");
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the fetch scope alone is recorded"
                );
            } else {
                plant_complete_taint(&forklift, &[relative]);
            }
            let _ = crate::util::file_utils::remove_file(forklift.join(relative));
            assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

            if !*durable {
                let _fault = SyncDirFaultGuard::failing_exactly(&config);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(&error, &[*note]);
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().unwrap_or_else(|error| {
                panic!("{:?}: a lost fetch scope is resolved: {}", mode, error)
            });
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative], "{:?}: {:?}", mode, outcome);
            assert!(
                outcome
                    .notes
                    .iter()
                    .any(|said| said.starts_with(note) && (mode.is_none() || said == note)),
                "{:?}: {:?}",
                mode,
                outcome.notes
            );
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );
            assert!(
                !forklift.join(relative).exists(),
                "{:?}: heal writes no fetch scope back",
                mode
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost fetch ledger is resolved with a note saying what the warehouse's mode makes of it. In
    /// a sparse warehouse it is lost as a write loses it: `record_fetch`'s birth write fails its
    /// folder sync, which taints it, and a power loss then undoes the birth. A full or cache
    /// warehouse keeps none; a warehouse whose mode does not read is said so. Where the absence
    /// cannot be made durable, the record stays and heal refuses.
    ///
    /// Revert: the shape's disposition back to `None` → every row refuses → red. Revert: resolve
    /// without `sync_nearest_ancestor` → the failing-sync row clears → red. Revert: the note not
    /// read from the mode → the rows' notes agree where the test expects them to differ → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_fetch_ledger_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::warehouse_utils::{self, WarehouseMode};

        // (the mode the marker records, or none; whether the absence can be made durable; the note,
        // or the refusal's line where it cannot)
        let cases: &[(Option<WarehouseMode>, bool, &str)] = &[
            (
                Some(WarehouseMode::Sparse),
                true,
                "the fetch ledger \"fetched-heads\" is gone; the warehouse is \
                recorded as sparse, and Forklift reads a missing fetch ledger as an empty one, as it would with no \
                taint, so \"forklift scope fetch\" widens only what the base of the bay it runs in and the pallets' \
                heads reach; after that, a head no pallet holds, whether fetched earlier or left by a pallet's move or \
                removal, may be refused as incomplete",
            ),
            (
                Some(WarehouseMode::Full),
                true,
                "the fetch ledger \"fetched-heads\" is gone; the warehouse is \
                recorded as full, which keeps no fetch ledger",
            ),
            (
                Some(WarehouseMode::Cache),
                true,
                "the fetch ledger \"fetched-heads\" is gone; the warehouse is \
                recorded as a cache, which keeps no fetch ledger",
            ),
            (
                None,
                true,
                "the fetch ledger \"fetched-heads\" is gone, and the warehouse's mode, which says \
                whether it keeps one, does not read (",
            ),
            (
                Some(WarehouseMode::Sparse),
                false,
                "a lost fetch ledger whose loss could not be made durable: \
                \"fetched-heads\"",
            ),
        ];

        for (mode, durable, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-fetch-ledger-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            if let Some(mode) = mode {
                warehouse_utils::mark_for_test(*mode);
            }
            let forklift = forklift_root();
            let relative = "fetched-heads";

            if *mode == Some(WarehouseMode::Sparse) {
                let lock = crate::util::lock_utils::RefLock::acquire().unwrap();
                let _fault = SyncDirFaultGuard::failing_exactly(&forklift);
                crate::util::fetch_ledger::record_fetch(&lock, &"a".repeat(64), "main")
                    .expect_err("a ledger write whose folder sync fails fails");
                drop(_fault);
                drop(lock);
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the ledger alone is recorded"
                );
            } else {
                plant_complete_taint(&forklift, &[relative]);
            }
            let _ = crate::util::file_utils::remove_file(forklift.join(relative));
            assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

            if !*durable {
                // Once: the forklift root is also the folder heal's own record writes sync.
                let _fault = SyncDirFaultGuard::failing_exactly_once(&forklift);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(&error, &[*note]);
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().unwrap_or_else(|error| {
                panic!("{:?}: a lost fetch ledger is resolved: {}", mode, error)
            });
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative], "{:?}: {:?}", mode, outcome);
            assert!(
                outcome
                    .notes
                    .iter()
                    .any(|said| said.starts_with(note) && (mode.is_none() || said == note)),
                "{:?}: {:?}",
                mode,
                outcome.notes
            );
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );
            assert!(
                !forklift.join(relative).exists(),
                "{:?}: heal writes no fetch ledger back",
                mode
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost mirror roots record is resolved with a note. It is lost as a write loses it: the
    /// record's birth write fails its folder sync, which taints it, and a power loss then undoes
    /// the birth. Where the absence cannot be made durable, the record stays and heal refuses.
    ///
    /// Revert: the shape's disposition back to `None` → both rows refuse → red. Revert: resolve
    /// without `sync_nearest_ancestor` → the failing-sync row clears → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_mirror_roots_record_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;

        // (whether the absence can be made durable; the note, or the refusal's line where it cannot)
        let cases: &[(bool, &str)] = &[
            (
                true,
                "the git mirror's roots record \"mirror-roots\" is gone; Forklift reads a missing one as an \
                empty one, as it would with no taint, so the record no longer keeps the history it named from gc, \
                and a later mirror run records a root again only for a pallet it exports",
            ),
            (
                false,
                "a lost mirror roots record whose loss could not be made durable: \"mirror-roots\"",
            ),
        ];

        for (durable, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-mirror-roots-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();
            let relative = mirror_utils::FILE_NAME_MIRROR_ROOTS;

            {
                let _fault = SyncDirFaultGuard::failing_exactly(&forklift);
                mirror_utils::write_mirror_roots(&[("main".to_string(), "a".repeat(64))].into())
                    .expect_err("a record write whose folder sync fails fails");
            }
            assert_eq!(
                taint_utils::read_taints(&forklift).unwrap().recorded,
                [PathBuf::from(relative)].into_iter().collect(),
                "the record alone is recorded"
            );
            let _ = crate::util::file_utils::remove_file(forklift.join(relative));
            assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

            if !*durable {
                // Once: the forklift root is also the folder heal's own record writes sync.
                let _fault = SyncDirFaultGuard::failing_exactly_once(&forklift);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(&error, &[*note]);
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().unwrap_or_else(|error| {
                panic!("a lost mirror roots record is resolved: {}", error)
            });
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative], "{:?}", outcome);
            assert!(outcome.notes.iter().any(|said| said == note), "{:?}", outcome.notes);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );
            assert!(!forklift.join(relative).exists(), "heal writes no mirror roots record back");
            assert!(
                mirror_utils::read_mirror_roots().unwrap().is_empty(),
                "the record reads as an empty one"
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A bay's first position write fails its folder sync and taints the position. A power loss
    /// then undoes its birth. Heal, run from the warehouse's own working tree, resolves the lost
    /// position with a note naming the way out. Where the absence cannot be made durable, the
    /// record stays and heal refuses.
    ///
    /// Revert: the position shapes' disposition back to `None` → heal refuses → red. Revert:
    /// resolve without `sync_nearest_ancestor` → the failing-sync heal clears → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_bay_position_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;

        for durable in [true, false] {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-position-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let folder = bay_utils::bay_state_dir("b");
            std::fs::create_dir_all(&folder).unwrap();
            {
                let _fault = SyncDirFaultGuard::failing_exactly(&folder);
                pallet_utils::write_position_for(
                    &Checkout::Bay("b".to_string()),
                    &pallet_utils::BayPosition::new("b", None),
                )
                .expect_err("a position write whose folder sync fails fails");
            }
            assert_eq!(
                taint_utils::read_taints(&forklift).unwrap().recorded,
                [PathBuf::from("bays/b/position")].into_iter().collect(),
                "the position alone is recorded"
            );

            crate::util::file_utils::remove_file(folder.join(pallet_utils::FILE_NAME_POSITION))
                .unwrap();

            if !durable {
                let _fault = SyncDirFaultGuard::failing_exactly(&folder);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(
                    &error,
                    &[
                        "a lost checkout position or copy whose loss could not be made durable: \"bays/b/position\"",
                    ],
                );
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from("bays/b/position")].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().expect("a lost position is resolved, so heal clears");
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, ["bays/b/position".to_string()], "{:?}", outcome);
            assert!(outcome.notes.contains(&"the position of bay \"b\" (\"bays/b/position\") is lost, and the bay records no \
                directory; the ways out are \"forklift heal\" run in the bay's working directory, or \"forklift bay remove b\""
                .to_string()), "{:?}", outcome.notes);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );
            pallet_utils::read_position_in(&folder)
                .expect_err("the lost position is still refused by its readers");

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost path of each position shape, the warehouse's own and a bay's, position and copy, is
    /// resolved with the note for its checkout. A bay's position note states what the bay records
    /// of its directory (a directory, none, or a record that does not read) and names the ways
    /// out: heal run in the bay's working directory, or `bay remove`, or for a name no command
    /// line spells, the folders to delete by hand.
    ///
    /// Revert: any of the four shapes' disposition back to `None` → its row refuses → red. Revert:
    /// a bay's path named as the warehouse's own working tree → its note differs → red. Revert: the
    /// bay's directory record not read → the recorded and unreadable rows' notes differ → red.
    #[test]
    fn heal_resolves_a_lost_position_or_copy_of_each_shape() {
        use crate::globals::StorageRootScope;

        #[derive(Clone, Copy)]
        enum Bay {
            Absent,
            NoPath,
            Path,
            Unreadable,
        }

        // `{state}` stands for the bay's state folder under the fixture's root, absolute.
        let cases: &[(&str, Bay, &str)] = &[
            (
                "position",
                Bay::Absent,
                "the position of the warehouse's own working tree (\"position\") is lost; the way \
                out is \"forklift heal\" run in that working tree",
            ),
            (
                "position-copy",
                Bay::Absent,
                "the copy of the position of the warehouse's own working tree \
                (\"position-copy\") is gone; the next write of that position writes it again",
            ),
            (
                "bays/b/position-copy",
                Bay::Path,
                "the copy of the position of bay \"b\" (\"bays/b/position-copy\") is gone; \
                the next write of that position writes it again",
            ),
            (
                "bays/b/position",
                Bay::NoPath,
                "the position of bay \"b\" (\"bays/b/position\") is lost, and the bay records \
                no directory; the ways out are \"forklift heal\" run in the bay's working directory, or \"forklift bay \
                remove b\"",
            ),
            (
                "bays/b/position",
                Bay::Path,
                "the position of bay \"b\" (\"bays/b/position\") is lost, and the bay records \
                its directory as \"/elsewhere/b-dir\"; the ways out are \"forklift heal\" run in the bay's working \
                directory, or \"forklift bay remove b\"",
            ),
            (
                "bays/b/position",
                Bay::Unreadable,
                "the position of bay \"b\" (\"bays/b/position\") is lost, and the bay's \
                record of its directory does not read (The bay path file \"{record}\" has no format header; an older version of Forklift wrote it); the ways out are \
                \"forklift heal\" run in the bay's working directory, or \"forklift bay remove b\"",
            ),
            // A name no command line can spell names the deletions `bay remove` would make, by hand.
            (
                "bays/it's/position",
                Bay::NoPath,
                "the position of bay \"it's\" (\"bays/it's/position\") is lost, and the \
                bay records no directory; the ways out are \"forklift heal\" run in the bay's working directory, or by \
                hand: delete the folder \"{state}\"",
            ),
            (
                "bays/it's/position",
                Bay::Unreadable,
                "the position of bay \"it's\" (\"bays/it's/position\") is lost, and \
                the bay's record of its directory does not read (The bay path file \"{record}\" has no format header; an older version of Forklift wrote it); the ways \
                out are \"forklift heal\" run in the bay's working directory, or by hand: delete the \".forklift\" entry \
                in the bay's working directory if it still redirects to this bay, then the folder \"{state}\"",
            ),
            (
                "bays/it's/position",
                Bay::Path,
                "the position of bay \"it's\" (\"bays/it's/position\") is lost, and the \
                bay records its directory as \"/elsewhere/b-dir\"; the ways out are \"forklift heal\" run in the bay's \
                working directory, or by hand: delete the \".forklift\" entry in \"/elsewhere/b-dir\" if it still \
                redirects to this bay, then the folder \"{state}\"",
            ),
        ];

        for (relative, bay, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-position-shape-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            // The bay's state is set up before the taint, which refuses the writes.
            let name = relative.split('/').nth(1).unwrap_or_default();
            match bay {
                Bay::Absent => {}
                Bay::NoPath => std::fs::create_dir_all(bay_utils::bay_state_dir(name)).unwrap(),
                Bay::Path => {
                    bay_utils::write_bay_path(name, Path::new("/elsewhere/b-dir")).unwrap()
                }
                Bay::Unreadable => {
                    std::fs::create_dir_all(bay_utils::bay_state_dir(name)).unwrap();
                    std::fs::write(bay_utils::bay_state_dir(name).join("path"), b"not a record")
                        .unwrap();
                }
            }
            plant_complete_taint(&forklift, &[relative]);
            assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

            let outcome = run_heal().unwrap_or_else(|error| panic!("{}: {}", relative, error));
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative.to_string()], "{:?}", outcome);
            let state =
                std::path::absolute(root.join(".forklift").join("bays").join(name)).unwrap();
            let record = root.join(".forklift").join("bays").join(name).join("path");
            let note = note
                .replace("{state}", &state.to_string_lossy())
                .replace("{record}", &record.to_string_lossy());
            assert!(outcome.notes.contains(&note), "{}: {:?}", relative, outcome.notes);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "{}: nothing may remain recorded",
                relative
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A bay's first scope write fails a folder sync and taints what it was writing: the copy,
    /// which goes first, or the scope file after it. A power loss then undoes that file. Heal, run
    /// from the warehouse's own working tree, resolves the lost record with a note that says what
    /// the scope file beside a lost copy reads, and names the ways out. Where the absence cannot be
    /// made durable, the record stays and heal refuses.
    ///
    /// Revert: the scope shapes' disposition back to `None` → heal refuses → red. Revert: resolve
    /// without `sync_nearest_ancestor` → the failing-sync heal clears → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_bay_scope_or_copy_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;

        // (the syncs of the state folder that pass before the one that fails, the path recorded,
        // whether heal can make its absence durable, the note)
        let cases: &[(usize, &str, bool, &str)] = &[
            (
                0,
                "bays/b/scope-copy",
                true,
                "the copy of the scope of bay \"b\" (\"bays/b/scope-copy\") is gone, and the \
                scope file beside it is gone too, and the bay records no directory; the ways out are \"forklift heal\" \
                run in the bay's working directory, or \"forklift bay remove b\"",
            ),
            (
                1,
                "bays/b/scope",
                true,
                "the scope of bay \"b\" (\"bays/b/scope\") is lost, and the bay records no \
                directory; the ways out are \"forklift heal\" run in the bay's working directory, or \"forklift bay \
                remove b\"",
            ),
            (1, "bays/b/scope", false, ""),
        ];

        for (passed, relative, durable, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-scope-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let folder = bay_utils::bay_state_dir("b");
            std::fs::create_dir_all(&folder).unwrap();
            {
                let _fault = SyncDirFaultGuard::failing_exactly_after(&folder, *passed);
                scope_utils::set_bay_scope_for(&Checkout::Bay("b".to_string()), &PathScope::full())
                    .expect_err("a scope write whose folder sync fails fails");
            }
            assert_eq!(
                taint_utils::read_taints(&forklift).unwrap().recorded,
                [PathBuf::from(relative)].into_iter().collect(),
                "{}: the record written alone is recorded",
                relative
            );

            crate::util::file_utils::remove_file(forklift.join(relative)).unwrap();

            if !durable {
                let _fault = SyncDirFaultGuard::failing_exactly(&folder);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(
                    &error,
                    &[
                        "a lost checkout scope or copy whose loss could not be made durable: \"bays/b/scope\"",
                    ],
                );
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().unwrap_or_else(|error| {
                panic!("{}: a lost scope record is resolved: {}", relative, error)
            });
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative.to_string()], "{:?}", outcome);
            assert!(outcome.notes.contains(&note.to_string()), "{}: {:?}", relative, outcome.notes);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );
            scope_utils::read_bay_scope("b")
                .expect_err("the lost scope is still refused by its readers");

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost path of each scope shape is resolved with the note for its checkout. The main tree's
    /// scope in a warehouse that is not sparse is the state that working tree keeps, unless a
    /// scope file stands there. A copy's note says what the scope file beside it is, judged as
    /// heal's repair judges it: one that can be used names heal run in that checkout, one a newer
    /// Forklift wrote names that Forklift, and any other names the ways out a lost scope has. The
    /// main tree is the checkout these tests run in, so its rows never send heal back to itself.
    ///
    /// Revert: any of the four shapes' disposition back to `None` → its row refuses → red. Revert:
    /// the main tree's note not judged by the mode → the full and sparse rows' notes agree → red.
    /// Revert: the scope beside a copy judged only by whether it parses → the full-in-sparse and
    /// outside-the-fetch-scope rows name heal → red. Revert: the active checkout not told apart →
    /// the main tree's sparse rows name plain heal → red.
    #[test]
    fn heal_resolves_a_lost_scope_or_copy_of_each_shape() {
        use crate::globals::StorageRootScope;
        use crate::util::warehouse_utils::WarehouseMode;

        #[derive(Clone, Copy)]
        enum Beside {
            Nothing,
            /// A scope file naming these prefixes (none: full).
            Scope(&'static [&'static str]),
            Damaged,
            Newer,
        }

        const HEAL_SCOPE: &str = "the way out is \"forklift heal --scope <path>...\", naming the paths it held, run in \
            that working tree";
        const BAY_WAYS_OUT: &str = "the bay records no directory; the ways out are \"forklift heal\" run in the bay's \
            working directory, or \"forklift bay remove b\"";

        // (the path, the mode marked (`None`: no mark; a sparse one records the fetch scope "a"),
        // what stands at the scope file beside it, the note)
        let cases: &[(&str, Option<WarehouseMode>, Beside, String)] = &[
            (scope_utils::FILE_NAME_BAY_SCOPE, Some(WarehouseMode::Full), Beside::Nothing, "the scope of the warehouse's \
                own working tree (\"{scope}\") is gone; in a warehouse that is not sparse, that working tree records no \
                scope".to_string()),
            ("scope-copy", Some(WarehouseMode::Cache), Beside::Nothing, "the copy of the scope of the warehouse's own \
                working tree (\"scope-copy\") is gone; in a warehouse that is not sparse, that working tree records no \
                scope".to_string()),
            ("scope-copy", Some(WarehouseMode::Full), Beside::Damaged, "the copy of the scope of the warehouse's own \
                working tree (\"scope-copy\") is gone; in a warehouse that is not sparse, that working tree records no \
                scope, but a scope file stands beside it (\"{scope}\"), which its reader refuses; the way out is \
                deleting that file".to_string()),
            (scope_utils::FILE_NAME_BAY_SCOPE, Some(WarehouseMode::Sparse), Beside::Nothing, format!("the scope of the \
                warehouse's own working tree (\"{{scope}}\") is lost; {}", HEAL_SCOPE)),
            (scope_utils::FILE_NAME_BAY_SCOPE, None, Beside::Nothing, format!("the scope of the warehouse's own working \
                tree (\"{{scope}}\") is lost, and the warehouse's mode does not read ({{mode}}); {}", HEAL_SCOPE)),
            ("scope-copy", Some(WarehouseMode::Sparse), Beside::Scope(&["a"]), "the copy of the scope of the \
                warehouse's own working tree (\"scope-copy\") is gone, and the scope file beside it can be used, but \
                this heal, which runs in that checkout, left no copy of it; the next write of that scope writes the copy \
                again".to_string()),
            ("scope-copy", Some(WarehouseMode::Sparse), Beside::Scope(&[]), format!("the copy of the scope of the \
                warehouse's own working tree (\"scope-copy\") is gone, and the scope file beside it parses but names no \
                path, which only a bay of a warehouse that is not sparse may do; {}", HEAL_SCOPE)),
            ("scope-copy", Some(WarehouseMode::Sparse), Beside::Nothing, format!("the copy of the scope of the \
                warehouse's own working tree (\"scope-copy\") is gone, and the scope file beside it is gone too; {}",
                HEAL_SCOPE)),
            ("bays/b/scope-copy", Some(WarehouseMode::Full), Beside::Scope(&[]), "the copy of the scope of bay \"b\" \
                (\"bays/b/scope-copy\") is gone, and the scope file beside it can be used; the way out is \"forklift \
                heal\" run in the bay's working directory".to_string()),
            ("bays/b/scope-copy", Some(WarehouseMode::Sparse), Beside::Scope(&["a"]), "the copy of the scope of bay \
                \"b\" (\"bays/b/scope-copy\") is gone, and the scope file beside it can be used; the way out is \
                \"forklift heal\" run in the bay's working directory".to_string()),
            ("bays/b/scope-copy", Some(WarehouseMode::Sparse), Beside::Scope(&["z"]), format!("the copy of the scope \
                of bay \"b\" (\"bays/b/scope-copy\") is gone, and the scope file beside it parses but names \"z\", \
                outside the fetch scope (\"a\"), and {}", BAY_WAYS_OUT)),
            ("bays/b/scope-copy", Some(WarehouseMode::Full), Beside::Damaged, format!("the copy of the scope of bay \
                \"b\" (\"bays/b/scope-copy\") is gone, and the scope file beside it has no format header: it is damaged, or an older version of \
                Forklift wrote it, whose sparse checkouts left out the ignore files, so it cannot be read safely, and {}",
                BAY_WAYS_OUT)),
            ("bays/b/scope-copy", Some(WarehouseMode::Full), Beside::Newer, "the copy of the scope of bay \"b\" \
                (\"bays/b/scope-copy\") is gone, and the scope file beside it is in a format this version of Forklift does not know \
                (\"/forklift-scope 99\"); the way out is the Forklift that wrote it".to_string()),
            ("bays/b/scope", Some(WarehouseMode::Sparse), Beside::Nothing, format!("the scope of bay \"b\" \
                (\"bays/b/scope\") is lost, and {}", BAY_WAYS_OUT)),
        ];

        for (relative, mode, beside, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-scope-shape-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            if let Some(mode) = mode {
                crate::util::warehouse_utils::mark_for_test(*mode);
            }
            if *mode == Some(WarehouseMode::Sparse) {
                std::fs::create_dir_all(scope_utils::fetch_scope_path().parent().unwrap()).unwrap();
                scope_utils::set_fetch_scope(&PathScope::from_prefixes(["a"])).unwrap();
            }
            let forklift = forklift_root();
            let mode_error =
                crate::util::warehouse_utils::warehouse_mode().err().unwrap_or_default();

            // What stands beside the record is set up before the taint, which refuses the writes.
            let scope_file =
                forklift.join(Path::new(relative).with_file_name(scope_utils::FILE_NAME_BAY_SCOPE));
            std::fs::create_dir_all(scope_file.parent().unwrap()).unwrap();
            let checkout =
                match relative.strip_prefix("bays/").and_then(|rest| rest.split_once('/')) {
                    Some((bay, _)) => Checkout::Bay(bay.to_string()),
                    None => Checkout::Main,
                };
            match beside {
                Beside::Nothing => {}
                Beside::Scope(prefixes) => {
                    let scope = match prefixes.is_empty() {
                        true => PathScope::full(),
                        false => PathScope::from_prefixes(prefixes.iter().copied()),
                    };
                    scope_utils::write_checkout_scope(&checkout, &scope).unwrap();
                    crate::util::file_utils::remove_file(forklift.join(relative)).unwrap();
                }
                Beside::Damaged => std::fs::write(&scope_file, b"").unwrap(),
                Beside::Newer => {
                    scope_utils::write_checkout_scope(&checkout, &PathScope::from_prefixes(["a"]))
                        .unwrap();
                    crate::util::file_utils::remove_file(forklift.join(relative)).unwrap();
                    let text = String::from_utf8(std::fs::read(&scope_file).unwrap()).unwrap();
                    // The record's own kind, read from the header it was written with, at a version past this build's.
                    let header = text.lines().next().unwrap();
                    let kind =
                        header.strip_prefix("/forklift-").unwrap().rsplit_once(' ').unwrap().0;
                    std::fs::write(&scope_file, record_utils::to_bytes(kind, 99, ["a"])).unwrap();
                    assert!(
                        matches!(
                            scope_utils::read_scope_raw(&scope_file),
                            Ok(scope_utils::RawScope::Newer(_))
                        ),
                        "sanity: the scope file beside the copy reads as newer"
                    );
                }
            }
            plant_complete_taint(&forklift, &[relative]);
            assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

            let outcome = run_heal().unwrap_or_else(|error| panic!("{}: {}", relative, error));
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative.to_string()], "{:?}", outcome);
            let note = note
                .replace("{mode}", mode_error.trim_end_matches('.'))
                .replace("{scope}", scope_utils::FILE_NAME_BAY_SCOPE);
            assert!(
                outcome.notes.contains(&note),
                "{}:\n  want {}\n  got  {:?}",
                relative,
                note,
                outcome.notes
            );
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "{}: nothing may remain recorded",
                relative
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A bay's consolidation or pick record write fails a folder sync and taints what it was
    /// writing: the copy, which goes first, or the record after it. A power loss then undoes that
    /// file. Heal, run from the warehouse's own working tree, resolves the lost record with a note.
    /// Where the absence cannot be made durable, the record stays and heal refuses.
    ///
    /// Revert: the consolidation or pick shapes' disposition back to `None` → heal refuses → red.
    /// Revert: resolve without `sync_nearest_ancestor` → the failing-sync heal clears → red.
    #[test]
    #[cfg(unix)]
    fn heal_resolves_a_lost_bay_merge_record_once_its_absence_is_durable() {
        use crate::globals::StorageRootScope;
        use crate::util::file_utils::SyncDirFaultGuard;

        use crate::util::merge_state_heal::MergeRecord;
        use crate::util::taint_utils::Checkout;

        // (the record, the syncs of the state folder that pass before the one that fails, the path
        // recorded, whether heal can make its absence durable, the note, or the refusal's line where
        // it cannot)
        let cases: &[(MergeRecord, usize, &str, bool, &str)] = &[
            (
                MergeRecord::Pick,
                0,
                "bays/b/cherry-pick-copy",
                true,
                "the copy of the pick state of bay \"b\" \
                (\"bays/b/cherry-pick-copy\") is gone; only heal reads a copy, to write a damaged record back",
            ),
            (
                MergeRecord::Pick,
                1,
                "bays/b/cherry-pick",
                true,
                "the pick state of bay \"b\" (\"bays/b/cherry-pick\") is \
                gone; that checkout reads as having no pick in progress, as it would with no taint; if a \"forklift \
                undo\" putting a pick back failed there before this heal, run it again",
            ),
            (
                MergeRecord::Pick,
                1,
                "bays/b/cherry-pick",
                false,
                "a lost pick state or copy whose loss could not be made \
                durable: \"bays/b/cherry-pick\"",
            ),
            (
                MergeRecord::State,
                0,
                "bays/b/consolidation-copy",
                true,
                "the copy of the consolidation state of bay \"b\" \
                (\"bays/b/consolidation-copy\") is gone; only heal reads a copy, to write a damaged record back",
            ),
            (
                MergeRecord::State,
                1,
                "bays/b/consolidation",
                true,
                "the consolidation state of bay \"b\" \
                (\"bays/b/consolidation\") is gone; that checkout reads as having no consolidation in progress, as it \
                would with no taint; if a command that records one failed there before this heal, run it again",
            ),
            (
                MergeRecord::Skeleton,
                1,
                "bays/b/consolidation-skeleton",
                true,
                "the consolidation skeleton of bay \
                \"b\" (\"bays/b/consolidation-skeleton\") is gone, and no consolidation state stands beside it",
            ),
            (
                MergeRecord::State,
                1,
                "bays/b/consolidation",
                false,
                "a lost consolidation state or copy whose loss could \
                not be made durable: \"bays/b/consolidation\"",
            ),
        ];

        for (record, passed, relative, durable, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-merge-record-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let folder = bay_utils::bay_state_dir("b");
            std::fs::create_dir_all(&folder).unwrap();
            {
                let _fault = SyncDirFaultGuard::failing_exactly_after(&folder, *passed);
                let bay = Checkout::Bay("b".to_string());
                merge_utils::write_record_and_copy(
                    &record.durable(&bay),
                    &record.durable_copy(&bay),
                    b"bytes",
                )
                .expect_err("a record write whose folder sync fails fails");
            }
            assert_eq!(
                taint_utils::read_taints(&forklift).unwrap().recorded,
                [PathBuf::from(relative)].into_iter().collect(),
                "{}: the file written alone is recorded",
                relative
            );

            crate::util::file_utils::remove_file(forklift.join(relative)).unwrap();

            if !durable {
                let _fault = SyncDirFaultGuard::failing_exactly(&folder);
                let error = run_heal().expect_err("an absence that cannot be made durable is kept");
                assert_durability_taint(&error, &[*note]);
                assert_eq!(
                    taint_utils::read_taints(&forklift).unwrap().recorded,
                    [PathBuf::from(relative)].into_iter().collect(),
                    "the record stays"
                );
                crate::util::file_utils::remove_dir_all(&root).ok();
                continue;
            }

            let outcome = run_heal().unwrap_or_else(|error| {
                panic!("{}: a lost merge record is resolved: {}", relative, error)
            });
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative.to_string()], "{:?}", outcome);
            assert!(outcome.notes.contains(&note.to_string()), "{}: {:?}", relative, outcome.notes);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing may remain recorded"
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost path of each consolidation or pick shape is resolved with the note for its checkout. A
    /// lost state's note says whether a skeleton still stands beside it, a lost skeleton's what the
    /// state beside it reads, and a lost pick state's that no pick reads as in progress. For a
    /// checkout other than the one heal runs in, the note names heal run there where an operation
    /// marker stands, and beside a lost skeleton the step the refusal over that state names; for the
    /// one heal runs in, which these tests run in, it names neither.
    ///
    /// Revert: the pick folded into the state's note → the pick rows say consolidation → red.
    /// Revert: the pick's tail named generically → the pick rows without a marker → red.
    /// Revert: any of the shapes' disposition back to `None` → its row refuses → red. Revert: the
    /// marker not read → the marker rows say "run it again" or nothing → red. Revert: the active
    /// checkout not told apart → the main tree's rows name heal → red. Revert: the state beside a
    /// skeleton not read → the rows beside one say none stands → red. Revert: heal named beside
    /// every state → the rows naming abort are red; abort named beside every state → the copy row.
    #[test]
    fn heal_resolves_a_lost_merge_record_of_each_shape() {
        use crate::globals::StorageRootScope;
        use crate::model::tree_item::TreeItem;

        #[derive(Clone, Copy)]
        enum Beside {
            Nothing,
            /// A consolidation state that reads, and no skeleton copy.
            State,
            /// A consolidation state that reads, and a skeleton copy of the digest it records.
            StateAndSkeletonCopy,
            /// A consolidation state file a newer Forklift wrote.
            NewerState,
            /// A consolidation state file of bytes that do not parse.
            Damaged,
            /// A folder in the consolidation state's place.
            Folder,
            /// A consolidation state file of bytes that do not parse, and a usable copy of a state that
            /// agrees with the bay's position.
            DamagedWithStateCopy,
            /// A consolidation state file a newer Forklift wrote, and an operation marker.
            NewerStateAndMarker,
            /// A consolidation skeleton and an operation marker.
            SkeletonAndMarker,
            /// A consolidation skeleton.
            Skeleton,
            /// An operation marker.
            Marker,
        }

        const RUN_AGAIN: &str =
            "if a command that records one failed there before this heal, run it again";
        const NO_TAINT: &str =
            "that checkout reads as having no consolidation in progress, as it would with no taint";
        const NO_PICK: &str =
            "that checkout reads as having no pick in progress, as it would with no taint";
        const RUN_PICK_AGAIN: &str = "if a \"forklift undo\" putting a pick back failed there before this heal, run it \
            again";
        const BAY_HEAL: &str =
            "the way out is \"forklift heal\" run in the bay's working directory";
        const BAY_ABORT: &str =
            "the way out is \"forklift abort\" run in the bay's working directory";
        const BAY_ABORT_KEEPING: &str =
            "the way out is \"forklift abort --keep-files\" run in the bay's working directory";

        // (the path, what stands beside it in its checkout, the note)
        let cases: &[(&str, Beside, String)] = &[
            ("consolidation", Beside::Nothing, format!("the consolidation state of the warehouse's own working tree \
                (\"consolidation\") is gone; {}; {}", NO_TAINT, RUN_AGAIN)),
            ("consolidation", Beside::Marker, format!("the consolidation state of the warehouse's own working tree \
                (\"consolidation\") is gone; {}", NO_TAINT)),
            ("bays/b/consolidation", Beside::Nothing, format!("the consolidation state of bay \"b\" \
                (\"bays/b/consolidation\") is gone; {}; {}", NO_TAINT, RUN_AGAIN)),
            ("bays/b/consolidation", Beside::Marker, format!("the consolidation state of bay \"b\" \
                (\"bays/b/consolidation\") is gone; {}; an interrupted operation's marker stands in that checkout, and {}",
                NO_TAINT, BAY_HEAL)),
            ("consolidation-copy", Beside::State, "the copy of the consolidation state of the warehouse's own working \
                tree (\"consolidation-copy\") is gone; only heal reads a copy, to write a damaged record back".to_string()),
            ("bays/b/consolidation-skeleton-copy", Beside::Marker, "the copy of the consolidation skeleton of bay \"b\" \
                (\"bays/b/consolidation-skeleton-copy\") is gone; only heal reads a copy, to write a damaged record \
                back".to_string()),
            ("consolidation-skeleton", Beside::Nothing, "the consolidation skeleton of the warehouse's own working tree \
                (\"consolidation-skeleton\") is gone, and no consolidation state stands beside it".to_string()),
            ("consolidation-skeleton", Beside::State, "the consolidation skeleton of the warehouse's own working tree \
                (\"consolidation-skeleton\") is gone, and a consolidation state that reads stands beside it".to_string()),
            ("bays/b/consolidation-skeleton", Beside::Nothing, "the consolidation skeleton of bay \"b\" \
                (\"bays/b/consolidation-skeleton\") is gone, and no consolidation state stands beside it".to_string()),
            ("bays/b/consolidation-skeleton", Beside::State, format!("the consolidation skeleton of bay \"b\" \
                (\"bays/b/consolidation-skeleton\") is gone, and a consolidation state that reads stands beside it; {}",
                BAY_ABORT)),
            ("bays/b/consolidation-skeleton", Beside::StateAndSkeletonCopy, format!("the consolidation skeleton of bay \
                \"b\" (\"bays/b/consolidation-skeleton\") is gone, and a consolidation state that reads stands beside \
                it; {}", BAY_HEAL)),
            ("bays/b/consolidation-skeleton", Beside::NewerState, "the consolidation skeleton of bay \"b\" \
                (\"bays/b/consolidation-skeleton\") is gone, and the consolidation state beside it is in a format this \
                version of Forklift does not know (\"/forklift-consolidation 99\"); the way out is the Forklift that \
                wrote it".to_string()),
            ("consolidation-skeleton", Beside::NewerState, "the consolidation skeleton of the warehouse's own working \
                tree (\"consolidation-skeleton\") is gone, and the consolidation state beside it is in a format this \
                version of Forklift does not know (\"/forklift-consolidation 99\"); the way out is the Forklift that \
                wrote it".to_string()),
            ("bays/b/consolidation-skeleton", Beside::Damaged, format!("the consolidation skeleton of bay \"b\" \
                (\"bays/b/consolidation-skeleton\") is gone, and the consolidation state beside it has no format \
                header; an older version of Forklift wrote it; {}", BAY_ABORT_KEEPING)),
            ("bays/b/consolidation-skeleton", Beside::Folder, format!("the consolidation skeleton of bay \"b\" \
                (\"bays/b/consolidation-skeleton\") is gone, and the consolidation state beside it is not a file; {}",
                BAY_ABORT_KEEPING)),
            ("bays/b/consolidation-skeleton", Beside::DamagedWithStateCopy, format!("the consolidation skeleton of bay \
                \"b\" (\"bays/b/consolidation-skeleton\") is gone, and the consolidation state beside it has no format \
                header; an older version of Forklift wrote it; {}", BAY_HEAL)),
            // A marker standing changes neither what the record beside reads nor a newer state's way out.
            ("consolidation-skeleton", Beside::NewerStateAndMarker, "the consolidation skeleton of the warehouse's own \
                working tree (\"consolidation-skeleton\") is gone, and the consolidation state beside it is in a format \
                this version of Forklift does not know (\"/forklift-consolidation 99\"); the way out is the Forklift \
                that wrote it".to_string()),
            ("consolidation", Beside::SkeletonAndMarker, "the consolidation state of the warehouse's own working tree \
                (\"consolidation\") is gone; a consolidation skeleton still stands beside it".to_string()),
            ("consolidation", Beside::Skeleton, format!("the consolidation state of the warehouse's own working tree \
                (\"consolidation\") is gone; a consolidation skeleton still stands beside it; {}", RUN_AGAIN)),
            ("bays/b/consolidation-skeleton", Beside::Marker, format!("the consolidation skeleton of bay \"b\" \
                (\"bays/b/consolidation-skeleton\") is gone, and no consolidation state stands beside it; an interrupted \
                operation's marker stands in that checkout, and {}", BAY_HEAL)),
            ("cherry-pick", Beside::Nothing, format!("the pick state of the warehouse's own working tree \
                (\"cherry-pick\") is gone; {}; {}", NO_PICK, RUN_PICK_AGAIN)),
            ("cherry-pick", Beside::Marker, format!("the pick state of the warehouse's own working tree \
                (\"cherry-pick\") is gone; {}", NO_PICK)),
            ("bays/b/cherry-pick", Beside::Nothing, format!("the pick state of bay \"b\" (\"bays/b/cherry-pick\") is \
                gone; {}; {}", NO_PICK, RUN_PICK_AGAIN)),
            ("bays/b/cherry-pick", Beside::Marker, format!("the pick state of bay \"b\" (\"bays/b/cherry-pick\") is \
                gone; {}; an interrupted operation's marker stands in that checkout, and {}", NO_PICK, BAY_HEAL)),
            ("cherry-pick-copy", Beside::Nothing, "the copy of the pick state of the warehouse's own working tree \
                (\"cherry-pick-copy\") is gone; only heal reads a copy, to write a damaged record back".to_string()),
            ("bays/b/cherry-pick-copy", Beside::Marker, "the copy of the pick state of bay \"b\" \
                (\"bays/b/cherry-pick-copy\") is gone; only heal reads a copy, to write a damaged record back".to_string()),
        ];

        for (relative, beside, note) in cases {
            let _serial = lock_activation();
            taint_utils::activate();

            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-merge-record-shape-{}-{}",
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            // What stands beside the record is set up before the taint, which refuses the writes.
            let dir = forklift.join(relative).parent().unwrap().to_path_buf();
            std::fs::create_dir_all(&dir).unwrap();
            let state = dir.join(merge_utils::FILE_NAME_CONSOLIDATION);
            let skeleton = merge_utils::OutOfScopeSkeleton::default().to_bytes();
            // Stored parcels, since the closure walk roots both heads a state records.
            let head = store_parcel_over(
                &TreeItem::new(String::new(), String::new(), DirEntryType::Tree),
                Vec::new(),
            );
            let state_of = |skeleton_digest: String| {
                merge_utils::consolidation_state_bytes(&merge_utils::ConsolidationState {
                    their_head: head.clone(),
                    their_pallet: "side".to_string(),
                    our_head: head.clone(),
                    our_pallet: "main".to_string(),
                    skeleton_digest,
                })
            };
            match beside {
                Beside::Nothing => {}
                Beside::State => std::fs::write(&state, state_of("0".repeat(64))).unwrap(),
                Beside::StateAndSkeletonCopy => {
                    std::fs::write(&state, state_of(merge_utils::skeleton_digest(&skeleton)))
                        .unwrap();
                    std::fs::write(dir.join(merge_utils::FILE_NAME_SKELETON_COPY), &skeleton)
                        .unwrap();
                }
                Beside::NewerState => std::fs::write(
                    &state,
                    record_utils::to_bytes(
                        merge_utils::FILE_NAME_CONSOLIDATION,
                        99,
                        [head.as_str(), "side", head.as_str(), "main", "0"],
                    ),
                )
                .unwrap(),
                Beside::Damaged => std::fs::write(&state, b"not a state\n").unwrap(),
                Beside::DamagedWithStateCopy => {
                    std::fs::write(&state, b"not a state\n").unwrap();
                    std::fs::write(
                        dir.join(merge_utils::FILE_NAME_CONSOLIDATION_COPY),
                        state_of("0".repeat(64)),
                    )
                    .unwrap();
                    let checkout = match relative
                        .strip_prefix("bays/")
                        .and_then(|rest| rest.split_once('/'))
                    {
                        Some((bay, _)) => Checkout::Bay(bay.to_string()),
                        None => Checkout::Main,
                    };
                    crate::util::pallet_utils::write_position_for(
                        &checkout,
                        &crate::util::pallet_utils::BayPosition::new("main", Some(head.clone())),
                    )
                    .unwrap();
                }
                Beside::NewerStateAndMarker => {
                    std::fs::write(
                        &state,
                        record_utils::to_bytes(
                            merge_utils::FILE_NAME_CONSOLIDATION,
                            99,
                            [head.as_str(), "side", head.as_str(), "main", "0"],
                        ),
                    )
                    .unwrap();
                    std::fs::write(dir.join(operation_utils::FILE_NAME_OPERATION), b"").unwrap();
                }
                Beside::SkeletonAndMarker => {
                    std::fs::write(dir.join(merge_utils::FILE_NAME_SKELETON), &skeleton).unwrap();
                    std::fs::write(dir.join(operation_utils::FILE_NAME_OPERATION), b"").unwrap();
                }
                Beside::Folder => std::fs::create_dir_all(&state).unwrap(),
                Beside::Skeleton => {
                    std::fs::write(dir.join(merge_utils::FILE_NAME_SKELETON), &skeleton).unwrap()
                }
                Beside::Marker => {
                    std::fs::write(dir.join(operation_utils::FILE_NAME_OPERATION), b"").unwrap()
                }
            }
            plant_complete_taint(&forklift, &[relative]);
            assert!(!forklift.join(relative).exists(), "sanity: the recorded path is gone");

            let outcome = run_heal().unwrap_or_else(|error| panic!("{}: {}", relative, error));
            let resolved: Vec<String> =
                outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
            assert_eq!(resolved, [relative.to_string()], "{:?}", outcome);
            assert!(
                outcome.notes.contains(note),
                "{}:\n  want {}\n  got  {:?}",
                relative,
                note,
                outcome.notes
            );
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "{}: nothing may remain recorded",
                relative
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A lost keepsake is resolved only beside a ref file of the one pallet whose slot its name
    /// is (`ref_heal::kept_name`); beside none, or at a name that is no pallet's slot, the bytes
    /// may be in neither file, so the record stays and heal refuses.
    ///
    /// Revert: resolve without asking `keepsake_ref_standing` → the no-ref rows clear → red.
    /// Revert: drop the round trip in `kept_pallet` → "side+01" beside "side" clears → red.
    /// Revert: drop the `%2F` decoding → "team%2Fx" refuses → red. Revert: join a nested path's
    /// names → "team/x" clears → red. Revert: take any `symlink_metadata` success for a ref → the
    /// folder row clears → red.
    #[test]
    fn heal_resolves_a_lost_keepsake_only_beside_a_standing_ref_it_names() {
        use crate::globals::StorageRootScope;

        enum Stands {
            File,
            Folder,
            Link,
        }
        use Stands::{File, Folder, Link};

        // (keepsake, the pallet's ref and what stands there, the pallet the note names; None:
        // heal refuses)
        type Case<'a> = (&'a str, Option<(&'a str, Stands)>, Option<&'a str>);
        let cases: &[Case] = &[
            ("removed-refs/side", Some(("side", File)), Some("side")),
            ("removed-refs/side+1", Some(("side", File)), Some("side")),
            ("removed-refs/side+12", Some(("side", File)), Some("side")),
            ("removed-refs/side.1", Some(("side.1", File)), Some("side.1")),
            ("removed-refs/side.1+1", Some(("side.1", File)), Some("side.1")),
            ("removed-refs/team%2Fx", Some(("team/x", File)), Some("team/x")),
            // A dotted number is part of a pallet's name, never a slot.
            ("removed-refs/side.1", Some(("side", File)), None),
            ("removed-refs/side+1", Some(("side.1", File)), None),
            ("removed-refs/side", None, None),
            ("removed-refs/side+1", Some(("other", File)), None),
            // Spellings the encoder never writes are no pallet's slot.
            ("removed-refs/side+0", Some(("side", File)), None),
            ("removed-refs/side+01", Some(("side", File)), None),
            ("removed-refs/side+1+1", Some(("side", File)), None),
            ("removed-refs/side+", Some(("side", File)), None),
            ("removed-refs/team%2fx", Some(("team/x", File)), None),
            ("removed-refs/team%2F", Some(("team", File)), None),
            ("removed-refs/team/x", Some(("team/x", File)), None),
            // Only a ref file is a standing ref.
            ("removed-refs/side", Some(("side", Folder)), None),
            ("removed-refs/side", Some(("side", Link)), None),
        ];

        let _serial = lock_activation();
        taint_utils::activate();

        for (n, (keepsake, standing, named)) in cases.iter().enumerate() {
            let (keepsake, named) = (*keepsake, *named);
            #[cfg(not(unix))]
            if matches!(standing, Some((_, Link))) {
                continue;
            }
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-keepsake-{}-{}-{}",
                n,
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            if let Some((pallet, stands)) = standing {
                let reference =
                    pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, pallet);
                std::fs::create_dir_all(reference.parent().unwrap()).unwrap();
                match stands {
                    File => std::fs::write(&reference, [0u8; 16]).unwrap(),
                    Folder => std::fs::create_dir(&reference).unwrap(),
                    Link => {
                        let target = root.join("elsewhere");
                        std::fs::write(&target, [0u8; 16]).unwrap();
                        #[cfg(unix)]
                        std::os::unix::fs::symlink(&target, &reference).unwrap();
                    }
                }
            }
            plant_complete_taint(&forklift, &[keepsake]);

            let recorded = match (run_heal(), named) {
                (Ok(outcome), Some(pallet)) => {
                    let expected = format!(
                        "the keepsake \"{}\" of pallet \"{}\"'s ref is gone; ",
                        keepsake, pallet
                    );
                    assert!(
                        outcome.notes.iter().any(|note| note.starts_with(&expected)),
                        "{}: {:?}",
                        keepsake,
                        outcome.notes
                    );
                    taint_utils::read_taints(&forklift).unwrap().recorded
                }
                (Err(error), None) => {
                    assert_durability_taint(
                        &error,
                        &[&format!(
                            "a lost keepsake of a pallet's ref, beside no ref file of a pallet whose slot it is: \"{}\"",
                            keepsake
                        )],
                    );
                    let recorded = taint_utils::read_taints(&forklift).unwrap().recorded;
                    assert_eq!(
                        recorded,
                        [PathBuf::from(keepsake)].into_iter().collect(),
                        "{}: the record stays",
                        keepsake
                    );
                    BTreeSet::new()
                }
                (result, _) => {
                    panic!("row {} ({}): {:?}", n, keepsake, result.map(|outcome| outcome.notes))
                }
            };
            assert!(
                recorded.is_empty(),
                "{}: nothing else may remain recorded: {:?}",
                keepsake,
                recorded
            );

            drop(_scope);
            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// Every meta pallet names how a lost ref and copy settle, so a new meta pallet cannot
    /// resolve one without someone deciding it; and a name that is no meta pallet's has none.
    #[test]
    fn every_meta_pallet_names_how_a_lost_pair_settles() {
        for name in crate::util::meta_tree::META_PALLET_NAMES {
            assert!(
                meta_lost_pair(name).is_some(),
                "meta pallet \"{}\" names no settling of a lost pair",
                name
            );
        }
        assert_eq!(
            meta_lost_pair(crate::util::office_utils::OFFICE_PALLET_NAME),
            Some(LostPair::OfficeStep)
        );
        assert_eq!(
            meta_lost_pair(crate::util::redaction_utils::REDACTIONS_PALLET_NAME),
            Some(LostPair::Keep)
        );
        assert_eq!(meta_lost_pair("main"), None);
    }

    /// A meta pallet ref or copy recorded by a taint and gone: a write that created the file, whose
    /// folder sync failed, then a power loss. Each row names which of the two was recorded and
    /// what stands at the other (its partner); the rows cover every partner state a fixture can
    /// plant, for both kinds of record (one that cannot be read only on unix, and not as root,
    /// which reads it anyway). Beside a partner
    /// that is a file holding a head, the record resolves with no note, the partner left (for a
    /// lost ref, it still reads as lost: the meta pass after the recovery rebuilds it from the
    /// copy). Beside no partner, the pallet reads as never written and the record resolves with a
    /// note that says so and names no cause, the same whichever file was recorded; for the office
    /// beside the trust file's anchor the note names the unborn office's way back, and trust state
    /// heal does not accept keeps the record. The redactions pallet's lost pair is kept. Beside a
    /// partner that stands and holds no head the record stays, the line naming why. A name in the
    /// meta folder that is no meta pallet's is kept.
    ///
    /// Revert: the meta ref shape's disposition back to `None` → the head row refuses → red.
    /// Revert: resolve without asking `meta_partner_lacks_head` → the no-head row clears → red.
    /// Revert: keep a lost pair (`Resolve` → `Err`) → the absent rows refuse → red.
    /// Revert: skip the trust read for the office → the unaccepted-trust rows clear → red.
    /// Revert: resolve the redactions pallet's pair (`Keep` → `Resolve`) → its rows clear → red.
    /// Revert: the copy arm's `lost_meta_pair` → `Ok(None)` → the copy-only absent rows → red.
    #[test]
    fn heal_resolves_a_lost_meta_ref_beside_a_copy_holding_a_head_or_beside_none() {
        use crate::globals::StorageRootScope;
        use crate::util::office_utils::OFFICE_PALLET_NAME as OFFICE;
        use crate::util::redaction_utils::REDACTIONS_PALLET_NAME as REDACTIONS;

        enum CopyIs {
            Head,
            Absent,
            NoHead,
            Folder,
            Unreadable,
        }
        use CopyIs::{Absent, Folder, Head, NoHead, Unreadable};
        enum Beside {
            Nothing,
            Anchor,
            DamagedTrust,
        }
        use Beside::{Anchor, DamagedTrust, Nothing};
        enum Expect {
            Rebuilt,
            Note(&'static str),
            Kept(&'static str),
        }
        use Expect::{Kept, Note, Rebuilt};

        const ANCHOR: &str =
            "version = 2\ngenesis = \"genesis-hash\"\nenabled_at = 1\nboundary = []\n";
        let head = "c".repeat(64);
        const NEVER: &str = "the ref of meta pallet \"tags\" (\"meta/tags\") and its copy are both gone, so the pallet reads as never written, as it would with no taint. If a write to it just failed, run that write again. Any history it had is not reachable from here";
        // (pallet, recorded path, what stands at its partner, the record beside it, what heal does)
        let cases: &[(&str, &str, CopyIs, Beside, Expect)] = &[
            ("tags", "meta/tags", Head, Nothing, Rebuilt),
            ("tags", "meta/tags", Absent, Nothing, Note(NEVER)),
            (
                "tags",
                "meta/tags",
                NoHead,
                Nothing,
                Kept(
                    "a lost meta pallet ref whose copy (\"meta-copy/tags\") does not hold a head either: \"meta/tags\"",
                ),
            ),
            (
                "tags",
                "meta/tags",
                Folder,
                Nothing,
                Kept(
                    "a lost meta pallet ref whose copy (\"meta-copy/tags\") is not a file: \"meta/tags\"",
                ),
            ),
            (
                OFFICE,
                "meta/office",
                Absent,
                Nothing,
                Note(
                    "(\"meta/office\") and its copy are both gone, so the pallet reads as never written",
                ),
            ),
            (
                OFFICE,
                "meta/office",
                Absent,
                Anchor,
                Note(
                    "(\"meta/office\") and its copy are both gone, beside the trust file's anchor, so the office pallet reads as unborn. ",
                ),
            ),
            (
                OFFICE,
                "meta/office",
                Absent,
                DamagedTrust,
                Kept(
                    "a lost meta pallet ref whose copy (\"meta-copy/office\") is lost too, beside trust state heal does not accept (",
                ),
            ),
            (
                REDACTIONS,
                "meta/redactions",
                Absent,
                Nothing,
                Kept(
                    "a lost meta pallet ref whose copy (\"meta-copy/redactions\") is lost too, a loss heal does not settle for this pallet: \"meta/redactions\"",
                ),
            ),
            (
                "tags",
                "meta/data",
                Head,
                Nothing,
                Kept(
                    "\"meta/data\" (a ref in the meta folder that is no meta pallet's) is gone, and heal has no recovery for it",
                ),
            ),
            // Only the copy recorded: its partner is the ref.
            ("tags", "meta-copy/tags", Head, Nothing, Rebuilt),
            ("tags", "meta-copy/tags", Absent, Nothing, Note(NEVER)),
            (
                "tags",
                "meta-copy/tags",
                NoHead,
                Nothing,
                Kept(
                    "a lost meta pallet ref copy whose ref (\"meta/tags\") does not hold a head either: \"meta-copy/tags\"",
                ),
            ),
            (
                "tags",
                "meta-copy/tags",
                Folder,
                Nothing,
                Kept(
                    "a lost meta pallet ref copy whose ref (\"meta/tags\") is not a file: \"meta-copy/tags\"",
                ),
            ),
            (
                OFFICE,
                "meta-copy/office",
                Absent,
                Nothing,
                Note(
                    "(\"meta/office\") and its copy are both gone, so the pallet reads as never written",
                ),
            ),
            (
                OFFICE,
                "meta-copy/office",
                Absent,
                Anchor,
                Note(
                    "(\"meta/office\") and its copy are both gone, beside the trust file's anchor, so the office pallet reads as unborn. ",
                ),
            ),
            (
                OFFICE,
                "meta-copy/office",
                Absent,
                DamagedTrust,
                Kept(
                    "a lost meta pallet ref copy whose ref (\"meta/office\") is lost too, beside trust state heal does not accept (",
                ),
            ),
            (
                REDACTIONS,
                "meta-copy/redactions",
                Absent,
                Nothing,
                Kept(
                    "a lost meta pallet ref copy whose ref (\"meta/redactions\") is lost too, a loss heal does not settle for this pallet: \"meta-copy/redactions\"",
                ),
            ),
            // A partner holding a head that cannot be read is no head heal may stand on.
            (
                "tags",
                "meta/tags",
                Unreadable,
                Nothing,
                Kept("a lost meta pallet ref whose copy (\"meta-copy/tags\") cannot be read ("),
            ),
            (
                "tags",
                "meta-copy/tags",
                Unreadable,
                Nothing,
                Kept("a lost meta pallet ref copy whose ref (\"meta/tags\") cannot be read ("),
            ),
        ];

        let _serial = lock_activation();
        taint_utils::activate();

        for (n, (pallet, recorded, copy, beside, expect)) in cases.iter().enumerate() {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-meta-ref-{}-{}-{}",
                n,
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let ref_recorded = !recorded.starts_with(pallet_utils::FOLDER_NAME_META_COPY_ROOT);
            let partner = if ref_recorded {
                pallet_utils::get_meta_copy_path(pallet)
            } else {
                pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::Meta, pallet)
            };
            std::fs::create_dir_all(partner.parent().unwrap()).unwrap();
            match copy {
                Head => std::fs::write(&partner, format!("{}\n", head)).unwrap(),
                Absent => {}
                NoHead => std::fs::write(&partner, b"not a hash").unwrap(),
                Folder => std::fs::create_dir(&partner).unwrap(),
                Unreadable => {
                    std::fs::write(&partner, format!("{}\n", head)).unwrap();
                    #[cfg(unix)]
                    std::fs::set_permissions(
                        &partner,
                        std::os::unix::fs::PermissionsExt::from_mode(0o000),
                    )
                    .unwrap();
                    if !cfg!(unix) || std::fs::read(&partner).is_ok() {
                        eprintln!("row {}: skipped, no unreadable file can be made here", n);
                        continue;
                    }
                }
            }
            match beside {
                Nothing => {}
                Anchor => std::fs::write(
                    forklift.join(crate::util::office_utils::FILE_NAME_TRUST),
                    ANCHOR,
                )
                .unwrap(),
                DamagedTrust => std::fs::write(
                    forklift.join(crate::util::office_utils::FILE_NAME_TRUST),
                    "not a trust file",
                )
                .unwrap(),
            }
            plant_complete_taint(&forklift, &[recorded]);

            match (run_heal(), expect) {
                (Ok(outcome), Rebuilt | Note(_)) => {
                    let resolved: Vec<String> =
                        outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
                    assert_eq!(resolved, [recorded.to_string()], "row {}: {:?}", n, outcome);
                    assert!(
                        taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                        "row {}: nothing may remain recorded",
                        n
                    );
                    let reference = format!("{}/{}", pallet_utils::FOLDER_NAME_META_ROOT, pallet);
                    let named: Vec<&String> =
                        outcome.notes.iter().filter(|note| note.contains(&reference)).collect();
                    match expect {
                        Note(note) => {
                            assert_eq!(
                                named.len(),
                                1,
                                "row {}: one note names the lost write: {:?}",
                                n,
                                outcome.notes
                            );
                            assert!(
                                named[0].replace('\\', "/").contains(note),
                                "row {}: {}",
                                n,
                                named[0]
                            );
                            assert_eq!(
                                pallet_utils::get_pallet_head_in(
                                    pallet_utils::PalletNamespace::Meta,
                                    pallet
                                ),
                                Ok(None),
                                "row {}: unborn",
                                n
                            );
                        }
                        _ => {
                            assert!(named.is_empty(), "row {}: no note: {:?}", n, outcome.notes);
                            if ref_recorded {
                                let read = pallet_utils::get_pallet_head_in(
                                    pallet_utils::PalletNamespace::Meta,
                                    pallet,
                                )
                                .expect_err("the ref still reads as lost");
                                assert!(
                                    read.contains("is lost") && read.contains("its copy (\""),
                                    "row {}: {}",
                                    n,
                                    read
                                );
                            }
                            assert_eq!(
                                std::fs::read(&partner).unwrap(),
                                format!("{}\n", head).into_bytes(),
                                "row {}: the partner is left",
                                n
                            );
                        }
                    }
                }
                (Err(error), Kept(line)) => {
                    assert_durability_taint(&error, &[line]);
                    assert_eq!(
                        taint_utils::read_taints(&forklift).unwrap().recorded,
                        [PathBuf::from(recorded)].into_iter().collect(),
                        "row {}: the record stays",
                        n
                    );
                }
                (result, _) => {
                    panic!("row {} ({}): {:?}", n, recorded, result.map(|outcome| outcome.notes))
                }
            }

            drop(_scope);
            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    #[test]
    fn shard_referenced_hash_is_found_even_when_never_registered_in_the_ledger() {
        // A shard file exists on disk referencing an object, but the registration ledger
        // (`inventory_utils::ShardLedger`) does not mention it — damage, or a store written before
        // keys were registered first. The closure walk must still find the reference — it
        // enumerates shard files on disk, never the ledger. Mutation: enumerate shards from the ledger instead of disk → red (the
        // ledger here is deliberately left absent).
        use crate::builder::inventory::InventoryBuilder;
        use crate::enums::inventory_item_state::InventoryItemState;
        use crate::globals::StorageRootScope;
        use crate::model::inventory::{Inventory, InventoryItem};

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-shard-only-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let target_hash = "c".repeat(64);

        let mut inventory = Inventory::new();
        inventory.add_item(InventoryItem {
            metadata_change_timestamp: 0,
            content_change_timestamp: 0,
            device: 0,
            inode: 0,
            item_type: DirEntryType::Normal,
            user_id: 0,
            group_id: 0,
            file_size: 0,
            hash: target_hash.clone(),
            file_name_length: "file.txt".len() as u64,
            state: InventoryItemState::Normal,
            name: "file.txt".to_string(),
        });

        let bytes = InventoryBuilder::build(&inventory);
        let shard_path = file_utils::get_inventory_data_path_for_key("src").unwrap();
        std::fs::create_dir_all(shard_path.parent().unwrap()).unwrap();
        std::fs::write(&shard_path, bytes).unwrap();

        // The registration ledger was never written at all — proving there is nothing there
        // for a ledger-based enumeration to have read (a read of it is refused as damage).
        assert!(
            !file_utils::get_inventory_metadata_path().exists(),
            "the registration ledger must stay untouched by this test"
        );

        let targets: BTreeSet<String> = [target_hash.clone()].into_iter().collect();
        let referenced = closure_references_any(&targets).unwrap().hashes;

        assert!(
            referenced.contains(&target_hash),
            "a shard-only reference (absent from the ledger) must still be found by the walk"
        );
    }

    /// The lost-objects report's source names every listed ref whose head could not be read, user
    /// and meta, damaged and lost, beside the pallets that reach the objects, and skips an unborn
    /// one. Revert: skip a ref whose read errors → the unread list is empty → red.
    #[test]
    fn pallets_reaching_names_every_ref_it_could_not_read() {
        use crate::util::pallet_utils::{
            self, PalletNamespace,
            tests::{scratch, stub_parcel, update_pallet_head_unverified},
        };

        let (root, _scope) = scratch("recovery-reaching-unread");
        pallet_utils::write_position_for(
            &Checkout::Main,
            &pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        let p = stub_parcel("p");
        update_pallet_head_unverified("p", None, &p, &pallet_utils::RefPreconditions::NONE)
            .unwrap();
        // X: the tree p's head names, gone from the store.
        let x = object_utils::load_parcel(&p).unwrap().tree_hash;
        let (folder, file) = file_utils::get_path_for_object(&x).unwrap();
        file_utils::remove_file(root.join(folder).join(file)).unwrap();

        // q: a user ref that does not parse; @tags: a meta ref that does not parse; @kv: a meta ref
        // lost beside its copy; @haul: unborn.
        std::fs::write(
            pallet_utils::get_pallet_ref_path(PalletNamespace::User, "q"),
            "not a hash\n",
        )
        .unwrap();
        let tags = pallet_utils::get_pallet_ref_path(PalletNamespace::Meta, "tags");
        std::fs::create_dir_all(tags.parent().unwrap()).unwrap();
        std::fs::write(&tags, "not a hash\n").unwrap();
        let kv = pallet_utils::get_meta_copy_path("kv");
        std::fs::create_dir_all(kv.parent().unwrap()).unwrap();
        std::fs::write(&kv, format!("{}\n", p)).unwrap();

        let found = pallets_reaching(&[x].into_iter().collect()).unwrap();

        assert_eq!(found.reaching, vec!["p".to_string()]);
        let unread: Vec<&str> = found.unread.iter().map(|(pallet, _)| pallet.as_str()).collect();
        assert_eq!(unread, vec!["q", "@kv", "@tags"], "{:?}", found.unread);
        assert!(found.unread[1].1.contains("is lost"), "{:?}", found.unread);
    }

    /// A meta ref's copy left ahead of its intact ref (a crash or a failed restore between the
    /// two writes) has its head rooted beside the ref's, in GC's fail-closed read too, so the
    /// head outlives the grace period until the copy is mended.
    /// Revert: yield only the ref's own head → H2 is not among the meta heads → red.
    #[test]
    fn a_copy_left_ahead_of_its_ref_roots_its_head() {
        use crate::util::pallet_utils::{
            self,
            tests::{scratch, stub_parcel},
        };

        let (_root, _scope) = scratch("recovery-copy-ahead");
        pallet_utils::write_position_for(
            &Checkout::Main,
            &pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
        pallet_utils::update_meta_pallet_head(
            "tags",
            None,
            &h1,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        std::fs::write(pallet_utils::get_meta_copy_path("tags"), format!("{}\n", h2)).unwrap();

        let bay_dirs = bay_utils::all_bay_state_dirs().unwrap();
        let sources = gc_root_sources(
            &bay_dirs,
            bay_utils::BayReadPolicy::FailClosed,
            office_utils::TrustPinReadPolicy::FailClosed,
            NotedIn::Other,
        )
        .unwrap();

        assert!(sources.meta_heads.contains(&h1), "{:?}", sources.meta_heads);
        assert!(
            sources.meta_heads.contains(&h2),
            "the copy's head must be rooted: {:?}",
            sources.meta_heads
        );

        // A copy that does not parse adds nothing and fails nothing.
        std::fs::write(pallet_utils::get_meta_copy_path("tags"), "not a hash\n").unwrap();
        let sources = gc_root_sources(
            &bay_dirs,
            bay_utils::BayReadPolicy::FailClosed,
            office_utils::TrustPinReadPolicy::FailClosed,
            NotedIn::Other,
        )
        .unwrap();
        assert_eq!(sources.meta_heads, vec![h1.clone()]);

        // A copy that cannot be read (here its file's mode lets nobody read it) fails GC closed,
        // and is a note under heal's tolerant read. Unix only, and skipped where the mode does not
        // stop the read (run as root).
        // Revert: read an unreadable copy as absent → GC's read succeeds → red.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let copy = pallet_utils::get_meta_copy_path("tags");
            std::fs::write(&copy, format!("{}\n", h2)).unwrap();
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&copy).is_err() {
                let closed = gc_root_sources(
                    &bay_dirs,
                    bay_utils::BayReadPolicy::FailClosed,
                    office_utils::TrustPinReadPolicy::FailClosed,
                    NotedIn::Other,
                );
                assert!(
                    closed.is_err(),
                    "an unreadable copy must fail GC closed: {:?}",
                    closed.map(|s| s.meta_heads)
                );
                let tolerated = gc_root_sources(
                    &bay_dirs,
                    bay_utils::BayReadPolicy::Tolerate,
                    office_utils::TrustPinReadPolicy::FailClosed,
                    NotedIn::Heal,
                )
                .unwrap();
                assert_eq!(tolerated.meta_heads, vec![h1.clone()]);
                assert!(
                    tolerated
                        .degraded
                        .iter()
                        .any(|note| note.contains("the copy of pallet \"@tags\"")),
                    "{:?}",
                    tolerated.degraded
                );
            }
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    /// A ref that does not read is noted with its read's way out, except that inside heal a way
    /// out that is to run heal is left out, since heal is the command running. Any other way out
    /// stays, inside heal too.
    // Each mutant goes red in one cell: the heal step left in inside heal (side, heal); left out
    // in every command (side, other); every way out left out inside heal (tags, heal); the step
    // left out by namespace rather than by what it is (kv, heal: a meta ref whose copy parses
    // reads with the heal step).
    #[test]
    fn a_note_about_an_unread_ref_names_heal_only_outside_heal() {
        use crate::util::pallet_utils::{
            self, PalletNamespace,
            tests::{scratch, stub_parcel},
        };

        let (_root, _scope) = scratch("recovery-unread-ref-step");
        for (namespace, name) in [
            (PalletNamespace::User, "side"),
            (PalletNamespace::Meta, "tags"),
            (PalletNamespace::Meta, "kv"),
        ] {
            let path = pallet_utils::get_pallet_ref_path(namespace, name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "not a hash\n").unwrap();
        }
        let copy = pallet_utils::get_meta_copy_path("kv");
        std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
        std::fs::write(&copy, format!("{}\n", stub_parcel("kv"))).unwrap();

        let heal_step =
            "does not hold a parcel hash. Nothing was changed. (Next step: forklift heal))";
        let backup_step = "does not hold a parcel hash. Nothing was changed. (Next step: Restore the ref of @tags and \
            its copy from a backup, then run the command again.))";
        for (noted_in, heal_named) in [(NotedIn::Heal, false), (NotedIn::Other, true)] {
            let (mut degraded, mut unread) = (Vec::new(), Vec::new());
            pallet_ref_heads(
                &bay_utils::BayReadPolicy::Tolerate,
                UserRefs::Only,
                noted_in,
                &mut degraded,
                &mut unread,
            )
            .unwrap();
            assert_eq!(
                unread,
                vec!["side".to_string(), "@kv".to_string(), "@tags".to_string()],
                "{:?}",
                degraded
            );
            let side = degraded
                .iter()
                .find(|note| note.contains("the ref of pallet \"side\""))
                .expect("side is noted");
            assert!(
                side.contains("does not hold a parcel hash. Nothing was changed."),
                "{:?}: {}",
                noted_in,
                side
            );
            assert_eq!(side.contains(heal_step), heal_named, "{:?}: {}", noted_in, side);
            let tags = degraded
                .iter()
                .find(|note| note.contains("the ref of pallet \"@tags\""))
                .expect("@tags is noted");
            assert!(tags.contains(backup_step), "{:?}: {}", noted_in, tags);
            let kv = degraded
                .iter()
                .find(|note| note.contains("the ref of pallet \"@kv\" could not be read"))
                .expect("@kv is noted");
            assert!(
                kv.contains("does not hold a parcel hash. Nothing was changed."),
                "{:?}: {}",
                noted_in,
                kv
            );
            assert_eq!(kv.contains(heal_step), heal_named, "{:?}: {}", noted_in, kv);
        }
    }

    // ---- §8.3 torn rescan (I5) ----

    /// Serializes every test (in this module or `taint_utils`'s own) that touches the process-
    /// global taint activation switch — see `taint_utils::ACTIVATION_TEST_LOCK`'s own doc comment.
    fn lock_activation() -> std::sync::MutexGuard<'static, ()> {
        taint_utils::ACTIVATION_TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Drive [`run`] (the async recovery verb) from a plain `#[test]` fn — mirrors
    /// `heal_utils::tests`' own `runtime.block_on(recovery_utils::run(...))` pattern. `None`
    /// progress: these tests assert on the returned [`HealOutcome`]/[`CoreError`], not on status
    /// chatter.
    fn run_heal() -> Result<HealOutcome, CoreError> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(run(None)).map_err(CoreError::from)
    }

    fn assert_durability_taint(error: &CoreError, contains: &[&str]) {
        match error {
            CoreError::Refusal { code, message, .. } => {
                assert_eq!(*code, RefusalCode::DurabilityTaint, "wrong code, message: {}", message);
                for &needle in contains {
                    // The refusal message renders paths with the platform's native separator
                    // (built via `PathBuf`/`Display`), while the durable taint record itself is
                    // always canonical `/` (see `taint_utils`'s format section). A needle built
                    // from a relative path's `Display`/`to_string_lossy` therefore comes out
                    // mixed on Windows (`objects/ff\ffff...`) against a fully native message
                    // (`objects\ff\ffff...`). Both are display-only strings, so normalize both
                    // sides to `/` before comparing — but keep the panic output showing the
                    // original, un-normalized strings so a real failure stays readable.
                    let normalized_message = message.replace('\\', "/");
                    let normalized_needle = needle.replace('\\', "/");
                    assert!(
                        normalized_message.contains(&normalized_needle),
                        "expected {:?} in message: {}",
                        needle,
                        message
                    );
                }
            }
            other => panic!("expected a DurabilityTaint refusal, got {:?}", other),
        }
    }

    /// Hand-write a torn taint file (this version's header, no digest line) recording
    /// `surviving_lines` — mirrors `heal_utils::tests::plant_taint`'s complete-file counterpart,
    /// but deliberately omits the digest so `taint_utils::read_taints` reports `torn: true` and
    /// still salvages the surviving lines.
    fn plant_torn_taint(forklift_root: &Path, surviving_lines: &[&str]) {
        let taint_dir = forklift_root.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        let mut content = format!(
            "{}\n",
            record_utils::header(taint_utils::TAINT_RECORD, taint_utils::TAINT_VERSION)
        );
        for line in surviving_lines {
            content.push_str(line);
            content.push('\n');
        }
        std::fs::write(taint_dir.join("taint-88888-0"), content).unwrap();
    }

    /// Write a genuinely corrupt loose object at `hash`'s own fan-out path: valid zstd bytes whose
    /// decompressed content does not hash to `hash` — the exact shape
    /// `tests::a_present_but_corrupt_pallet_head_fails_the_walk_loudly` already uses, reused here
    /// for the §8.3 corrupt-present fixtures. Returns the root-relative path.
    fn write_corrupt_loose_object(forklift_root: &Path, hash: &str) -> PathBuf {
        let mismatched_bytes =
            zstd::encode_all(b"these bytes do not correspond to this hash at all".as_slice(), 0)
                .unwrap();
        let (folder, file_name) = file_utils::get_path_for_object(hash).unwrap();
        std::fs::create_dir_all(&folder).unwrap();
        let absolute = PathBuf::from(&folder).join(&file_name);
        std::fs::write(&absolute, &mismatched_bytes).unwrap();
        absolute.strip_prefix(forklift_root).unwrap().to_path_buf()
    }

    /// (memo §8.5 test 7, I5) A torn taint over a fully intact store must be resolved
    /// automatically — no exit 21. Mutation: keep the torn early-return (`if state.torn { return
    /// Err(torn_refusal(&root)); }`, the pre-§8.3 shape of `run`) → `run_heal()` returns `Err`
    /// instead of clearing → the `.expect` below panics → red.
    #[test]
    fn torn_taint_over_a_fully_intact_store_rescans_and_clears() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-torn-intact-clears-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        // A real, intact, otherwise-unreferenced object — directory-driven step 1 must restage it
        // regardless of reachability (an unreachable present-but-unproven object is still dedup
        // bait for a future write), and it must not, by itself, cause any dangling report.
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::blob::Blob;
        let mut blob_object = LooseObjectBuilder::build_blob(&Blob {
            content: b"an intact, unreferenced object".to_vec(),
        });
        blob_object.store().unwrap();

        // Torn: no terminator at all (an empty file, or any content missing "END\n" as its exact
        // suffix, reads as torn — see `taint_utils`'s own format tests).
        plant_torn_taint(&forklift, &[]);
        assert!(taint_utils::read_taints(&forklift).unwrap().torn, "sanity: the fixture is torn");

        let outcome =
            run_heal().expect("a torn taint over a fully intact store must clear, not refuse");
        assert!(outcome.was_tainted);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn, "the taint must no longer be torn after a clean rescan");
        assert!(state.recorded.is_empty(), "nothing may remain recorded after a clean rescan");
        assert!(taint_utils::gate_check(&forklift).is_ok(), "the in-memory gate must clear too");

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// Enter a fresh Full warehouse with a position, for the torn-rescan fixtures below.
    fn enter_torn_root(name: &str) -> (PathBuf, crate::globals::StorageRootScope) {
        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-{}-{}",
            name,
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        (root, scope)
    }

    /// A torn rescan keeps every recorded path its store walks do not cover: one the torn file
    /// still reads, and one a complete file beside it records. Each is gone, so the rescan
    /// refuses, and the replaced record names them while the gate stands.
    ///
    /// Revert: build `carried` as an empty set in `rescan_torn_taint` → the rescan clears → red.
    /// Revert: answer `true` for `Disposition::Ref` in `rescan_walks_cover` → the pallet ref is
    /// dropped from the remainder → red.
    /// Revert: answer `true` for a signature table the walk did not list → the gone `.sigs` is
    /// dropped → red.
    #[test]
    fn a_torn_rescan_keeps_the_recorded_paths_its_walks_do_not_cover() {
        let _serial = lock_activation();
        taint_utils::activate();
        let (root, _scope) = enter_torn_root("torn-keeps-recorded");
        let forklift = forklift_root();

        plant_torn_taint(&forklift, &["held-heads", "pallets/gone", "objects/pack/gone.sigs"]);
        plant_complete_taint(&forklift, &["mirror-roots"]);
        assert!(taint_utils::read_taints(&forklift).unwrap().torn, "sanity: the fixture is torn");

        let error = run_heal()
            .expect_err("a torn rescan must not clear over recorded paths it cannot account for");
        assert_durability_taint(
            &error,
            &[
                "named by the taint record and no longer present: \"held-heads\"",
                "named by the taint record and no longer present: \"pallets/gone\"",
                "named by the taint record and no longer present: \"mirror-roots\"",
                "named by the taint record and no longer present: \"objects/pack/gone.sigs\"",
            ],
        );

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn, "the replaced record is complete");
        let expected: BTreeSet<PathBuf> =
            ["held-heads", "pallets/gone", "mirror-roots", "objects/pack/gone.sigs"]
                .iter()
                .map(PathBuf::from)
                .collect();
        assert_eq!(
            state.recorded, expected,
            "the replaced record keeps exactly the uncovered paths"
        );
        assert!(taint_utils::gate_check(&forklift).is_err(), "the gate must stand");

        // A second heal reads the replaced record as it reads any complete one. With the two
        // records put back, it restages them, makes the ref's removal durable, notes the lost
        // signature table, and clears.
        std::fs::write(forklift.join("held-heads"), b"held heads, put back").unwrap();
        std::fs::write(forklift.join("mirror-roots"), b"mirror roots, put back").unwrap();
        let outcome = run_heal().expect("a complete record whose every path has a verdict clears");
        let restaged: BTreeSet<&str> = outcome.restaged.iter().map(String::as_str).collect();
        assert_eq!(restaged, BTreeSet::from(["held-heads", "mirror-roots"]), "{:?}", outcome);
        let resolved: BTreeSet<String> =
            outcome.resolved.iter().map(|path| path.replace('\\', "/")).collect();
        assert_eq!(
            resolved,
            BTreeSet::from(["pallets/gone".to_string(), "objects/pack/gone.sigs".to_string()]),
            "{:?}",
            outcome
        );
        assert!(
            outcome.notes.iter().any(|note| note
                .replace('\\', "/")
                .starts_with("the signature table \"objects/pack/gone.sigs\" is gone")),
            "the lost signature table must be noted: {:?}",
            outcome.notes
        );
        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn && state.recorded.is_empty(), "nothing may remain recorded");

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// The positive half: an uncovered recorded path that is still present is restaged by the
    /// rescan itself, which then clears and counts it.
    ///
    /// Revert: drop `carried_attempt.restaged` from the rescan's restaged set → the count reads
    /// 0 → red.
    #[test]
    fn a_torn_rescan_restages_a_present_recorded_path_its_walks_do_not_cover() {
        let _serial = lock_activation();
        taint_utils::activate();
        let (root, _scope) = enter_torn_root("torn-restages-recorded");
        let forklift = forklift_root();

        std::fs::write(forklift.join("held-heads"), b"held heads, still present").unwrap();
        plant_torn_taint(&forklift, &["held-heads"]);

        let outcome = run_heal().expect("a present uncovered path restages, so the rescan clears");

        assert!(
            outcome
                .notes
                .iter()
                .any(|note| note.contains("1 other path(s)") && note.contains("of which 1 were")),
            "the rescan must restage the recorded path: {:?}",
            outcome.notes
        );
        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn && state.recorded.is_empty(), "nothing may remain recorded");
        assert_eq!(
            std::fs::read(forklift.join("held-heads")).unwrap(),
            b"held heads, still present"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// A torn taint over a store whose only absent reachable object is one a redaction applied
    /// here names clears, and its outcome notes the redacted absence rather than passing over it.
    ///
    /// Revert: leave the note out of the clearing outcome → the notes never name it → red.
    #[test]
    fn torn_taint_clears_over_an_applied_redaction_and_notes_it() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::util::gc_utils::tests::store_tree;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-torn-redacted-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        let redacted = "1".repeat(64);
        let tree = store_tree(&[("leak.env", &redacted, DirEntryType::Normal)]);
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree,
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        parcel.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            None,
            &parcel.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        crate::util::applied_redactions::apply_for_test(&[&redacted]);

        plant_torn_taint(&forklift, &[]);
        let outcome = run_heal().expect("a redacted absence is no loss, so the rescan clears");
        assert!(outcome.was_tainted);
        assert!(
            outcome.notes.iter().any(|note| note.starts_with(
                "1 object(s) that redactions applied in this warehouse name are absent"
            )),
            "{:?}",
            outcome.notes
        );
        assert!(taint_utils::read_taints(&forklift).unwrap().recorded.is_empty());

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// FORK-617: a torn rescan that replaces the torn record with a remainder and refuses still
    /// carries what its walk noted, since the torn record it would otherwise rescan is gone. So
    /// does one whose replacement fails on the taint folder's second sync, the one after it
    /// removed the torn record (unix only: a folder sync is a no-op elsewhere).
    ///
    /// Revert: refuse with no notes in `rescan_torn_taint`'s dangling refusal → the first case is
    /// red; drop them from its replacement-failure refusal → the second case is red.
    #[test]
    fn a_refusing_torn_rescan_carries_its_walk_notes() {
        let cases: &[(&str, bool)] = &[
            ("dangling", false),
            #[cfg(unix)]
            ("sync-fails", true),
        ];
        for &(case, sync_fails) in cases {
            a_refusing_torn_rescan_carries_its_walk_notes_case(case, sync_fails);
        }
    }

    fn a_refusing_torn_rescan_carries_its_walk_notes_case(case: &str, sync_fails: bool) {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::util::gc_utils::tests::store_tree;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-torn-refusal-notes-{}-{}",
            case,
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        let redacted = "2".repeat(64);
        let tree = store_tree(&[("leak.env", &redacted, DirEntryType::Normal)]);
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree,
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        parcel.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            None,
            &parcel.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        crate::util::applied_redactions::apply_for_test(&[&redacted]);

        // The torn record still names a held-heads record that is gone: the rescan keeps it.
        plant_torn_taint(&forklift, &["held-heads"]);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let refused = {
            // The first sync of the taint folder is the remainder's own; the second is the one
            // after the torn record's removal.
            let _fault = sync_fails.then(|| {
                file_utils::SyncDirFaultGuard::failing_exactly_after(&forklift.join("taint"), 1)
            });
            runtime.block_on(run(None)).expect_err("the rescan refuses")
        };

        match sync_fails {
            false => assert_durability_taint(&refused.error, &["still unresolved", "held-heads"]),
            true => assert_durability_taint(&refused.error, &["making it durable"]),
        }
        assert!(
            refused.notes.iter().any(|note| note.starts_with(
                "1 object(s) that redactions applied in this warehouse name are absent"
            )),
            "{}: the refusal must carry the walk's redaction note: {:?}",
            case,
            refused.notes
        );
        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn, "{}: the torn record is replaced by the remainder", case);
        assert_eq!(state.recorded, [PathBuf::from("held-heads")].into_iter().collect(), "{}", case);

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// Finding 2 (round 1, PR #120) falsifier: a trust boundary can legitimately name a head this
    /// store never actually fetched (`office enroll`/`office revoke` snapshot a remote's or a
    /// revoker's *declared* heads by hash, not by pulling their history first) — so a torn
    /// taint's store-wide rescan must still clear when the only "referenced but absent" hash it
    /// would otherwise find is a never-held pin. Mutation: treat an absent `roots.pin_parcels`
    /// root the same as an absent `roots.parcels` root (fold the pin loop back into the ordinary
    /// drain, or drop the gap branch in `walk_closure_for`) → the never-held boundary hash is
    /// reported via `sink` → it enters the remainder → `run_heal()` returns
    /// `Err(torn_rescan_dangling_refusal)` instead of clearing → red at the `.expect` below (that
    /// is the assertion this falsifier reddens on; verified both directions per Finding 2/1's
    /// falsification discipline).
    #[test]
    fn torn_taint_clears_when_the_only_reference_is_a_never_held_trust_pin() {
        use crate::globals::StorageRootScope;
        use crate::util::office_utils::{self, TrustAnchor};

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-torn-never-held-pin-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        // A trust boundary naming a head this store never actually fetched — the never-held pin
        // shape `office enroll`/`office revoke` can produce (a remote's or a revoker's *declared*
        // heads, pinned by hash, never fetched).
        let never_held = "9".repeat(64);
        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: vec![never_held.clone()],
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        // Torn: no terminator at all — the store-wide rescan runs regardless of the (untrusted)
        // recorded set.
        plant_torn_taint(&forklift, &[]);
        assert!(taint_utils::read_taints(&forklift).unwrap().torn, "sanity: the fixture is torn");

        let outcome = run_heal().expect(
            "a torn taint must clear when the only trust-pin root is a hash this store never \
             held — a never-held pin is a gap, not a dangling reference",
        );
        assert!(outcome.was_tainted);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn, "the taint must no longer be torn after a clean rescan");
        assert!(
            state.recorded.is_empty(),
            "the never-held pin must not be folded into the remainder as a dangling reference"
        );

        // THE POSITIVE SIDE of `HealReport::notes`'s narrowed promise. Its sibling
        // `heal_reports_no_pin_note_when_nothing_this_run_needed_the_closure_walk` asserts only
        // the ABSENCE of a pin note; without this assertion both fold-in sites
        // (`resolve_the_rest` and `rescan_torn_taint`) could be deleted outright and the whole
        // suite would stay green, leaving the doc comment — and the committed JSON schema that
        // mirrors it — with no falsifier at all. This is that fixture: a Gap pin the store never
        // held, on the rescan path, which is exactly when the note must be produced.
        assert!(
            outcome.notes.iter().any(|note| note.contains(&never_held)),
            "the run must NAME the never-held pin it tolerated, or clearing silently hides the \
             very state the next `forklift audit` will refuse over: {:?}",
            outcome.notes
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// Every walk of the root sources starts from each root field: a field added later names
    /// itself in this literal before it compiles, and is either among the heads or among the
    /// fields `heads()` leaves out (staged leaves, which a walk takes by type, and notes).
    ///
    /// Revert: drop the copy heads from `heads()` → red.
    #[test]
    fn the_heads_of_the_root_sources_hold_every_root_field() {
        let hash = |n: u8| format!("{:02x}", n).repeat(32);
        let sources = GcRootSources {
            parcels: vec![hash(1)],
            copy_heads: vec![hash(2)],
            meta_heads: vec![hash(3)],
            haul_heads: vec![hash(4)],
            tombstone_heads: vec![hash(5)],
            mirror_roots: vec![hash(6)],
            pin_parcels: vec![
                (hash(7), office_utils::PinAbsencePolicy::Loss),
                (hash(8), office_utils::PinAbsencePolicy::Gap),
            ],
            shard_leaves: vec![(hash(9), DirEntryType::Normal)],
            degraded: vec!["a note".to_string()],
            unread_refs: vec!["side".to_string()],
        };

        let heads: BTreeSet<String> = sources.heads().into_iter().collect();
        assert_eq!(heads, (1..=8).map(hash).collect::<BTreeSet<String>>());
    }

    /// Heal's walk and the tombstone repair's durable roots read no copy of a pallet ref: a
    /// collection keeps what a copy names, but heal rebuilds a ref from a copy only at a head
    /// whose closure it has verified, so a copy's lost tree is no reference heal must keep a taint
    /// for. Fixture: an orphan copy names a present parcel whose tree is gone, and a taint names
    /// that tree.
    ///
    /// Revert: read copies under the tolerant policy too → heal's walk reaches the tree and keeps
    /// its taint; the durable roots name the copy's head.
    #[test]
    fn heal_and_the_durable_roots_read_no_copy_of_a_pallet_ref() {
        use crate::util::gc_utils::tests::{store_blob, store_tree};

        let _serial = lock_activation();
        taint_utils::activate();
        let (root, _scope) = enter_torn_root("copy-heads-tolerate");
        let forklift = forklift_root();

        let tree = store_tree(&[(
            "a.txt",
            &store_blob("only a lost tree holds me\n"),
            DirEntryType::Normal,
        )]);
        let mut orphan =
            crate::builder::object::loose_object_builder::LooseObjectBuilder::build_parcel(
                &crate::model::parcel::Parcel {
                    tree_hash: tree.clone(),
                    parents: Vec::new(),
                    actions: Vec::new(),
                    description: Some("orphan".to_string()),
                },
            );
        orphan.store().unwrap();
        let copy = pallet_utils::copy_durable_path(pallet_utils::PalletNamespace::User, "lost")
            .as_path()
            .to_path_buf();
        std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
        std::fs::write(&copy, format!("{}\n", orphan.hash)).unwrap();

        let mut failures = Vec::new();
        let durable = durable_root_sources(Vec::new()).unwrap();
        if durable.heads().contains(&orphan.hash) {
            failures.push(format!("the durable roots name the copy's head: {:?}", durable.heads()));
        }

        let (folder, file_name) = file_utils::get_path_for_object(&tree).unwrap();
        let absolute = PathBuf::from(&folder).join(&file_name);
        file_utils::remove_file(&absolute).unwrap();
        let relative = absolute.strip_prefix(&forklift).unwrap().to_path_buf();
        plant_complete_taint(&forklift, &[relative.to_string_lossy().as_ref()]);

        match run_heal() {
            Ok(outcome)
                if outcome.was_tainted
                    && taint_utils::read_taints(&forklift).unwrap().recorded.is_empty() => {}
            Ok(outcome) => {
                failures.push(format!("heal kept the taint on the copy's lost tree: {:?}", outcome))
            }
            Err(error) => {
                failures.push(format!("heal refused over the copy's lost tree: {}", error))
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// FORK-256: a haul's proposed head is declared, so heal never reports it absent, while a
    /// present one's history is walked like any root: its lost parent is reported. Mutation: queue
    /// `roots.haul_heads` with `AbsencePolicy::Report` in `walk_closure_for` → the absent head
    /// reaches the sink → red; drop them from the queue → the lost parent is never reported → red.
    #[test]
    fn an_absent_haul_head_is_a_gap_and_a_present_one_is_walked() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-haul-heads-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let mut tree_object = LooseObjectBuilder::build_tree(&TreeItem::new(
            String::new(),
            String::new(),
            DirEntryType::Tree,
        ));
        tree_object.store().unwrap();
        let lost_parent = "b".repeat(64);
        let mut proposed = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: vec![lost_parent.clone()],
            actions: Vec::new(),
            description: None,
        });
        proposed.store().unwrap();

        let never_fetched = "a".repeat(64);
        let roots = WalkRoots {
            parcels: Vec::new(),
            meta_heads: Vec::new(),
            tag_subjects: Vec::new(),
            tags_unread: None,
            pin_parcels: Vec::new(),
            haul_heads: vec![never_fetched.clone(), proposed.hash.clone()],
            tombstone_heads: Vec::new(),
            mirror_roots: Vec::new(),
            shard_referenced: Vec::new(),
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
        };
        let mut reported: Vec<String> = Vec::new();
        {
            let mut sink = |hash: &str, _: bool| reported.push(hash.to_string());
            walk_closure_for(
                &BTreeSet::new(),
                &roots,
                &BTreeSet::new(),
                &PathScope::full(),
                None,
                Some(&mut sink),
            )
            .unwrap();
        }
        assert_eq!(reported, vec![lost_parent.clone()]);

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// FORK-255: a tombstone head was a ref of this served root, which held its whole history, so
    /// one lost to damage is reported, as a pallet head is. Mutation: queue `roots.tombstone_heads`
    /// with `AbsencePolicy::Gap` in `walk_closure_for` → nothing reaches the sink → red.
    #[test]
    fn an_absent_tombstone_head_is_reported_never_a_gap() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-tombstone-heads-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let lost = "c".repeat(64);
        let roots = WalkRoots {
            parcels: Vec::new(),
            meta_heads: Vec::new(),
            tag_subjects: Vec::new(),
            tags_unread: None,
            pin_parcels: Vec::new(),
            haul_heads: Vec::new(),
            tombstone_heads: vec![lost.clone()],
            mirror_roots: Vec::new(),
            shard_referenced: Vec::new(),
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
        };
        let mut reported: Vec<String> = Vec::new();
        {
            let mut sink = |hash: &str, _: bool| reported.push(hash.to_string());
            walk_closure_for(
                &BTreeSet::new(),
                &roots,
                &BTreeSet::new(),
                &PathScope::full(),
                None,
                Some(&mut sink),
            )
            .unwrap();
        }
        assert_eq!(reported, vec![lost]);

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// FORK-83: tags are never walked, only classified for notes. A present tag-only parcel's
    /// own absent parent is never reported and never counts as a referenced target (gc may
    /// collect anything only a tag reaches), and neither does an absent tag subject that is
    /// itself a target. An absent subject, a non-hex one and an uppercase spelling of a held hash
    /// come back as notes with the right reason; a present subject gets none. Mutations: push tag
    /// subjects into `parcels` in `collect_walk_roots`' shape (here: into `roots.parcels`) → the
    /// parent and the absent subject reach the sink → red; drop the canonical-form check → the
    /// non-hex probe errors into `Unchecked` → red at the `never_held_tags` equality.
    #[test]
    fn tags_are_never_walked_and_an_absent_or_non_canonical_subject_is_only_noted() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-tag-notes-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let mut tree_object = LooseObjectBuilder::build_tree(&TreeItem::new(
            String::new(),
            String::new(),
            DirEntryType::Tree,
        ));
        tree_object.store().unwrap();

        // A present parcel only a tag names, whose parent was never held.
        let lost_parent = "b".repeat(64);
        let mut tagged_object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: vec![lost_parent.clone()],
            actions: Vec::new(),
            description: None,
        });
        tagged_object.store().unwrap();
        let tagged = tagged_object.hash.clone();

        let absent = "a".repeat(64);
        let roots = WalkRoots {
            parcels: Vec::new(),
            meta_heads: Vec::new(),
            tag_subjects: vec![
                ("present".to_string(), tagged.clone()),
                ("v1.0".to_string(), absent.clone()),
            ],
            tags_unread: None,
            pin_parcels: Vec::new(),
            haul_heads: Vec::new(),
            tombstone_heads: Vec::new(),
            mirror_roots: Vec::new(),
            shard_referenced: Vec::new(),
            degraded_sources: Vec::new(),
            unread_refs: Vec::new(),
        };
        let mut reported: Vec<String> = Vec::new();
        let outcome = {
            let mut sink = |hash: &str, _: bool| reported.push(hash.to_string());
            walk_closure_for(
                &BTreeSet::new(),
                &roots,
                &BTreeSet::new(),
                &PathScope::full(),
                None,
                Some(&mut sink),
            )
            .expect("tag subjects must never abort the walk")
        };

        assert!(
            reported.is_empty(),
            "nothing only a tag reaches may be reported; got {:?}",
            reported
        );
        assert_eq!(
            outcome.never_held_tags,
            vec![("v1.0".to_string(), absent.clone(), TagGap::Absent),],
        );

        let targets: BTreeSet<String> = [absent.clone(), lost_parent.clone()].into_iter().collect();
        let targeted =
            walk_closure_for(&targets, &roots, &BTreeSet::new(), &PathScope::full(), None, None)
                .expect("the targeted walk runs");
        assert!(
            targeted.referenced.is_empty(),
            "a target only a tag reaches must not be referenced; got {:?}",
            targeted.referenced
        );

        let note = never_held_tag_note(
            "v1.0",
            &absent,
            &TagGap::Unchecked("bad \x1b[2K disk".to_string()),
        );
        assert!(
            !note.chars().any(|c| c.is_control()),
            "a probe error must be sanitized: {:?}",
            note
        );
        let note = tags_unread_note("bad \x1b[2K record");
        assert!(
            !note.chars().any(|c| c.is_control()),
            "a quoted record must be sanitized: {:?}",
            note
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// Finding 1 (round 2, PR #120): a lost parcel that is reachable BOTH as its own boundary pin
    /// AND as the parent of a present sibling pin must still be reported dangling — never silently
    /// tolerated as a gap just because it also happens to be independently declared. Before this
    /// fix, the pin pass's own `for hash in &roots.pin_parcels` loop marked an absent pin visited
    /// the instant it decided "gap" (whichever of the two boundary entries the loop happened to
    /// reach first): when the SAME hash was ALSO reached moments later as the OTHER entry's
    /// genuine parent, the trailing drain's `visited_parcels.insert` failed and the real reference
    /// was silently dropped — regardless of which of the two boundary entries was processed
    /// first (verified both orderings by hand while designing this fixture; both reddened).
    ///
    /// Fixture: boundary = [P1, P2], P1 present with parent P2, P2 itself a second boundary entry
    /// AND deleted after being stored once ("held once and lost", per this finding's own scenario).
    /// Contrast with `torn_taint_clears_when_the_only_reference_is_a_never_held_trust_pin` above,
    /// where the only reference to the lost hash IS its own boundary declaration (correctly a
    /// gap) — here P2 is ALSO a genuine ancestor of P1, which must win.
    ///
    /// Mutation: revert `drain_parcel_queue` to mark a `Gap`-policy absence visited immediately
    /// (the pre-fix behavior — i.e. move the `visited_parcels.insert` above the `match policy`
    /// instead of only inside the `Report` arm) → P2's absence is silently dropped → `run_heal()`
    /// returns `Ok` with `recorded: []` instead of refusing → both assertions below go red
    /// (confirmed by hand: reverting produces exactly that, for both boundary orderings).
    #[test]
    fn a_lost_parcel_reachable_both_as_its_own_boundary_pin_and_as_a_present_sibling_pins_parent_is_still_reported()
     {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::office_utils::{self, TrustAnchor};

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-pin-to-pin-edge-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        // A trivial, shared tree for both parcels — its own content does not matter to this
        // fixture.
        let root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();
        let tree_hash = tree_object.hash;

        // P2: stored once (so its hash is real and content-addressed), then deleted — "held once
        // and lost", never a pallet ref, reachable only through the boundary and P1's own parent
        // list.
        let mut p2_object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        p2_object.store().unwrap();
        let p2_hash = p2_object.hash.clone();
        let (folder, file_name) = file_utils::get_path_for_object(&p2_hash).unwrap();
        let p2_absolute = PathBuf::from(&folder).join(&file_name);
        let p2_relative = p2_absolute.strip_prefix(&forklift).unwrap().to_path_buf();
        crate::util::file_utils::remove_file(&p2_absolute).unwrap();

        // P1: present, and its own parent IS P2 — a genuine ancestry edge to the same hash the
        // boundary also declares.
        let mut p1_object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash,
            parents: vec![p2_hash.clone()],
            actions: Vec::new(),
            description: None,
        });
        p1_object.store().unwrap();
        let p1_hash = p1_object.hash;

        // Neither parcel is a pallet ref — both are reachable ONLY through the trust boundary
        // (and, for P2, P1's own ancestry), exactly like `office enroll`/`office revoke`'s
        // declared-heads shape this whole gap rule exists for.
        office_utils::write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: vec![p1_hash, p2_hash.clone()],
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        plant_torn_taint(&forklift, &[]);
        assert!(taint_utils::read_taints(&forklift).unwrap().torn, "sanity: the fixture is torn");

        let error = run_heal().expect_err(
            "a lost parcel reachable both as its own boundary pin AND as a present sibling \
             pin's genuine parent must still be reported dangling — the ancestry edge is a real \
             local reference, and the gap rule must never suppress it just because the SAME hash \
             also happens to be independently declared as a boundary pin",
        );
        assert_durability_taint(&error, &[p2_hash.as_str()]);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn, "the taint must no longer be torn — the rescan resolved its scope");
        let expected: BTreeSet<PathBuf> = [p2_relative].into_iter().collect();
        assert_eq!(
            state.recorded, expected,
            "the remainder must name exactly P2's loose path — reached via P1's genuine \
             ancestry, never silently swallowed by the gap rule for P2's OWN boundary \
             declaration"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// `adopts` is reported when absent, exactly like an ordinary ref — never the `Gap` tolerance
    /// `boundary`/`distrust_boundary` get. Every warehouse holding a re-genesis anchor holds its
    /// adopted history: the one that ran `office regenesis` by construction, every other one
    /// because clone and `office accept-regenesis` fetch it before writing the anchor. Its
    /// absence is genuine local loss, not a "maybe never fetched" declared snapshot.
    /// Contrast with `torn_taint_clears_when_the_only_reference_is_a_never_held_trust_pin` above
    /// (a `boundary` hash, correctly a gap) — this fixture is the same shape but for `adopts`, and
    /// must refuse instead of clearing. So must an office head named only in
    /// `replaced`, which this warehouse held as `adopts` before its next re-genesis.
    ///
    /// Mutation: change `PinAbsencePolicy::Loss` to `PinAbsencePolicy::Gap` for the `adopts` push
    /// in `office_utils::collect_trust_pin_roots` → the lost `adopts` target is silently tolerated
    /// → `run_heal()` returns `Ok` with `recorded: []` instead of refusing → both assertions below
    /// go red (confirmed by hand). The same change to the `replaced` push turns the second row red.
    #[test]
    fn torn_taint_reports_a_lost_adopts_target_as_dangling_not_a_gap() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::office_utils::{self, TrustAnchor};

        let _serial = lock_activation();
        taint_utils::activate();

        for named_in in ["adopts", "replaced"] {
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-lost-{}-{}",
                named_in,
                std::process::id()
            ));
            let _ = crate::util::file_utils::remove_dir_all(&root);
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            crate::util::pallet_utils::create_position_if_not_exists().unwrap();
            let forklift = forklift_root();

            let root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
            let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
            tree_object.store().unwrap();

            // The adopted office head: stored once (a real, content-addressed hash — this warehouse
            // genuinely held it, matching `adopts`'s own re-genesis provenance), then lost.
            let mut adopted_object = LooseObjectBuilder::build_parcel(&Parcel {
                tree_hash: tree_object.hash,
                parents: Vec::new(),
                actions: Vec::new(),
                description: None,
            });
            adopted_object.store().unwrap();
            let adopted_hash = adopted_object.hash.clone();
            let (folder, file_name) = file_utils::get_path_for_object(&adopted_hash).unwrap();
            let adopted_absolute = PathBuf::from(&folder).join(&file_name);
            let adopted_relative = adopted_absolute.strip_prefix(&forklift).unwrap().to_path_buf();
            crate::util::file_utils::remove_file(&adopted_absolute).unwrap();

            office_utils::write_trust_anchor(&TrustAnchor {
                genesis: "0".repeat(64),
                enabled_at: 0,
                boundary: Vec::new(),
                prior_genesis: None,
                adopts: (named_in == "adopts").then(|| adopted_hash.clone()),
                replaced: (named_in == "replaced")
                    .then(|| office_utils::ReplacedAnchor {
                        genesis: "1".repeat(64),
                        adopted: adopted_hash.clone(),
                    })
                    .into_iter()
                    .collect(),
            })
            .unwrap();

            plant_torn_taint(&forklift, &[]);
            assert!(
                taint_utils::read_taints(&forklift).unwrap().torn,
                "sanity: the fixture is torn"
            );

            let error = run_heal().expect_err(
                "a lost `adopts` target must be reported dangling — this warehouse's own commands \
                 set it, so its absence is genuine local loss, not a legitimately-never-fetched \
                 boundary snapshot",
            );
            assert_durability_taint(&error, &[adopted_hash.as_str()]);

            let state = taint_utils::read_taints(&forklift).unwrap();
            assert!(
                !state.torn,
                "the taint must no longer be torn — the rescan resolved its scope"
            );
            let expected: BTreeSet<PathBuf> = [adopted_relative].into_iter().collect();
            assert_eq!(
                state.recorded, expected,
                "{}: the remainder must name exactly the lost head's loose path",
                named_in
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// (memo §8.5 test 8, I5) A torn taint whose surviving recorded prefix does **not** name blob
    /// B; a real pallet head's tree references B; B's loose file is then deleted. `heal` must
    /// produce a remainder naming **exactly** B's loose fan-out path — not empty (torn must not
    /// clear over a genuinely dangling reference) and not the whole store (everything else is
    /// intact). Mutation: drive step 2 with the target-driven `closure_references_any` over the
    /// torn record's surviving prefix instead of the targetless `enumerate_absent_reachable` (or
    /// skip step 2 outright) → B, absent from that prefix, is never discovered as referenced → the
    /// remainder comes back empty → torn clears over a dangling reference → both the `Err`
    /// assertion and the exact-remainder assertion below go red.
    #[test]
    fn torn_taint_dangling_remainder_names_exactly_the_referenced_absent_object() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-torn-dangling-remainder-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        let mut blob_object =
            LooseObjectBuilder::build_blob(&Blob { content: b"blob B's content".to_vec() });
        blob_object.store().unwrap();
        let b_hash = blob_object.hash.clone();
        let (folder, file_name) = file_utils::get_path_for_object(&b_hash).unwrap();
        let b_absolute = PathBuf::from(&folder).join(&file_name);
        let b_relative = b_absolute.strip_prefix(&forklift).unwrap().to_path_buf();

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "b.txt".to_string(),
            b_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("references B".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // B vanishes — the crash-lost dentry this whole mechanism exists for.
        crate::util::file_utils::remove_file(&b_absolute).unwrap();

        // Torn, and its surviving prefix deliberately does NOT mention B: it names an unrelated,
        // absent and unreferenced loose object, a shape the walks cover, so it is not carried.
        let unrelated = format!("objects/aa/{}", "a".repeat(62));
        plant_torn_taint(&forklift, &[&unrelated]);
        assert!(taint_utils::read_taints(&forklift).unwrap().torn, "sanity: the fixture is torn");

        let error = run_heal().expect_err(
            "a torn taint over a store with a genuinely dangling reference must not clear",
        );
        // The refusal message names the dangling *hash* (matching `resolve_the_rest`'s own
        // "vanished and still referenced" wording); the exact-path assertion below (on the
        // on-disk remainder itself, which the taint schema records as paths) is the stronger,
        // more load-bearing check that this names exactly B and nothing else.
        assert_durability_taint(&error, &[b_hash.as_str()]);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn, "the taint must no longer be torn — the rescan resolved its scope");
        let expected: BTreeSet<PathBuf> = [b_relative].into_iter().collect();
        assert_eq!(
            state.recorded, expected,
            "the remainder must name exactly B's loose path — not empty, and not the whole store"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (memo §8.5 test 12, I5) Two corrupt-present loose objects under an otherwise intact,
    /// torn-tainted store: one an orphan (referenced by nothing), one reachable (a real pallet
    /// head's tree references it as a subtree). `heal` must (a) put the orphan's path in the
    /// remainder **unconditionally** — even though nothing references it, a corrupt object is
    /// dedup bait either way — and (b) **not abort** the rescan over the corrupt reachable tree
    /// (the step-2 corrupt-boundary carve-out). Mutations:
    ///  - skip step 1's hash-verify (treat a present, wrong-content object as clean), or otherwise
    ///    exonerate an unreferenced corrupt object → the orphan never lands in the remainder → the
    ///    exact-remainder assertion below goes red;
    ///  - revert the corrupt-boundary carve-out in `walk_tree` (`corrupt.contains(&tree_hash) ||`
    ///    back to a bare presence check) → loading the corrupt reachable tree fails loud →
    ///    `run_heal()` still returns `Err`, but from `rescan_failure_refusal`, not
    ///    `torn_rescan_dangling_refusal` — the `"still unresolved"` substring assertion below
    ///    (unique to the latter) goes red.
    #[test]
    fn torn_taint_corrupt_present_is_unconditional_remainder_and_never_aborts_on_a_corrupt_reachable_tree()
     {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-torn-corrupt-present-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        // An orphan corrupt object — referenced by nothing at all.
        let orphan_hash = "f".repeat(64);
        let orphan_relative = write_corrupt_loose_object(&forklift, &orphan_hash);

        // A second corrupt object, used as a REACHABLE subtree from a real pallet head's spine
        // tree — reachable, but its own bytes are garbage, so loading it without the
        // corrupt-boundary carve-out would fail the whole walk loudly.
        let corrupt_tree_hash = "1".repeat(64);
        let corrupt_tree_relative = write_corrupt_loose_object(&forklift, &corrupt_tree_hash);

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "corrupt-sub".to_string(),
            corrupt_tree_hash.clone(),
            DirEntryType::Tree,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("corrupt reachable subtree".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // Torn; the surviving prefix is irrelevant here (empty) — directory-driven step 1 finds
        // both corrupt objects regardless of what the torn record itself happens to name.
        plant_torn_taint(&forklift, &[]);
        assert!(taint_utils::read_taints(&forklift).unwrap().torn, "sanity: the fixture is torn");

        let error =
            run_heal().expect_err("a corrupt-present object must never let a torn taint clear");
        assert_durability_taint(
            &error,
            &[
                "still unresolved",
                orphan_relative.to_string_lossy().as_ref(),
                corrupt_tree_relative.to_string_lossy().as_ref(),
            ],
        );

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn);
        let expected: BTreeSet<PathBuf> =
            [orphan_relative, corrupt_tree_relative].into_iter().collect();
        assert_eq!(
            state.recorded, expected,
            "the remainder must name exactly the two corrupt objects — nothing more (never the \
            whole store — the walk must not have aborted), nothing less (never empty)"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    // ---- D4 (force-fetch a corrupt remainder entry): reachable vs. unreachable remote ----
    //
    // DESIGN.html §3.1.1: a corrupt loose object's dentry is never deleted before its
    // replacement is fetched (see `resolve_the_rest`'s own doc comment). These pin both
    // directions: an unreachable remote must never destroy the corrupt bytes it could not
    // replace, and a reachable one actually serving the real bytes must genuinely recover the
    // object — content-verified, not merely "something is at the path again."

    /// A minimal HTTP endpoint serving exactly `GET /v1/objects/{hash}` from a fixed table of
    /// hash → bytes — everything the D4 positive-path tests below need from a "remote," and
    /// nothing else (no handshake, no batch endpoint): `fetch_corrupt_replacements` only ever
    /// issues per-hash loose `GET`s, never a batch/bundle request. Same raw-TCP-listener,
    /// thread-per-connection pattern `remote_utils`'s own test fakes use — written fresh here
    /// because those are private to that module's own `#[cfg(test)]` mod.
    fn start_object_remote(objects: HashMap<String, Vec<u8>>) -> String {
        start_object_remote_with_gate(objects, None)
    }

    /// The synchronisation gate [`start_object_remote_with_gate`]'s fake remote uses to hold back
    /// one hash's response until it has actually observed a *different* hash's request landing.
    /// Replaces a fixed sleep as the race window
    /// `d4_mixed_remote_recovers_the_served_object_despite_the_unserved_ones_failure` needs: a
    /// fixed sleep is a load-dependent lower bound only — on a slow enough machine the 404 request
    /// it is meant to wait for may not even have arrived by the time the sleep expires, letting the
    /// pre-fix, abort-on-first-error `join_all` win the race and the test pass for the wrong
    /// reason. Waiting for the request to actually be *observed*, rather than for a fixed duration
    /// to elapse, removes that specific load-dependent weakening.
    ///
    /// This does not make the test fully deterministic, and no claim to the contrary belongs here:
    /// the residual window, even with the gate, is "the client processes the 404 and calls
    /// `abort_all`" versus "the server writes the served hash's 200 response" — an ordering only
    /// tokio's own task-abort scheduling could pin, and hooking that scheduler is out of bounds for
    /// this test. [`GATE_RELEASE_TAIL`] below is that residual window's only mitigation, and it
    /// runs in the *strengthening* direction only: under the mutation (abort-on-first-error) a fast
    /// abort can still occasionally beat the tail and let the test pass when it should fail, but
    /// the reverse never happens — with the fix in place nothing here ever aborts anything, so
    /// there is nothing left for the tail to race and the test is never flaky when the code under
    /// test is actually correct.
    struct ResponseGate {
        unserved_seen: std::sync::Mutex<bool>,
        condvar: std::sync::Condvar,
    }

    impl ResponseGate {
        fn new() -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                unserved_seen: std::sync::Mutex::new(false),
                condvar: std::sync::Condvar::new(),
            })
        }

        /// Called from the thread handling the signalling hash's own request, once its request is
        /// parsed — "observed", not "responded to": the gate exists to prove the request arrived,
        /// not to serialize the two responses.
        fn signal(&self) {
            let mut seen = self.unserved_seen.lock().unwrap_or_else(|p| p.into_inner());
            *seen = true;
            self.condvar.notify_all();
        }

        /// A bounded wait: a gate that is never signalled (the paired request never arrives — a
        /// fixture bug, not the scenario this test means to exercise) must fail loudly, not hang
        /// this test forever.
        fn wait(&self) {
            let seen = self.unserved_seen.lock().unwrap_or_else(|p| p.into_inner());
            let (_guard, result) = self
                .condvar
                .wait_timeout_while(seen, std::time::Duration::from_secs(5), |seen| !*seen)
                .unwrap_or_else(|p| p.into_inner());
            assert!(
                !result.timed_out(),
                "the gate's paired request never arrived within the 5s bound — the fake remote \
                would otherwise hang this test forever"
            );
        }
    }

    /// Held after the gate releases, before the served hash's response is actually written — the
    /// only mitigation for the residual, un-pinnable race described in [`ResponseGate`]'s own doc.
    const GATE_RELEASE_TAIL: std::time::Duration = std::time::Duration::from_millis(50);

    /// Ties [`ResponseGate`] to the two hashes it mediates between: `signal_hash`'s request opens
    /// the gate, `served_hash`'s response waits on it.
    struct GatedResponse {
        served_hash: String,
        signal_hash: String,
        gate: std::sync::Arc<ResponseGate>,
    }

    /// Same fake as [`start_object_remote`], but optionally holds back one hash's response until
    /// another hash's request has actually been observed — see [`ResponseGate`]'s own doc for why
    /// and what residual race remains.
    fn start_object_remote_with_gate(
        objects: HashMap<String, Vec<u8>>,
        gated: Option<GatedResponse>,
    ) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let objects = std::sync::Arc::new(objects);
        let gated = std::sync::Arc::new(gated);

        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let objects = std::sync::Arc::clone(&objects);
                let gated = std::sync::Arc::clone(&gated);
                std::thread::spawn(move || handle_object_remote_request(stream, &objects, &gated));
            }
        });

        url
    }

    /// Handle exactly one connection for [`start_object_remote`]/[`start_object_remote_with_gate`].
    fn handle_object_remote_request(
        mut stream: std::net::TcpStream,
        objects: &HashMap<String, Vec<u8>>,
        gated: &Option<GatedResponse>,
    ) {
        use std::io::{Read, Write};

        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break position + 4;
            }
            match stream.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                Err(_) => return,
            }
        };

        let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
        let Some(start_line) = head.lines().next() else { return };
        let path = start_line.split_whitespace().nth(1).unwrap_or("");
        let requested_hash = path.strip_prefix("/v1/objects/").unwrap_or("");

        if let Some(gated) = gated {
            if gated.signal_hash == requested_hash {
                gated.gate.signal();
            }
            if gated.served_hash == requested_hash {
                gated.gate.wait();
                std::thread::sleep(GATE_RELEASE_TAIL);
            }
        }

        let found = objects.get(requested_hash);

        match found {
            Some(bytes) => {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                    Content-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(bytes);
            }
            None => {
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        }
        let _ = stream.flush();
    }

    /// (D4 negative, loose path) One corrupt object, a remote that is configured but genuinely
    /// unreachable (`TcpListener` bound then immediately dropped without accepting — a
    /// deterministic, immediate `ECONNREFUSED`; the literal `127.0.0.1`, never `localhost`, which
    /// would add a spurious `::1` attempt). Mutation: restore the unconditional `remove_file`
    /// this fix deletes — the corrupt bytes vanish before the failed fetch even runs, so the
    /// "still present, byte-for-byte" assertion below goes red.
    #[test]
    fn d4_unreachable_remote_never_destroys_a_single_corrupt_object() {
        use crate::enums::config_scope::ConfigScope;
        use crate::globals::StorageRootScope;
        use crate::util::config_utils;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-d4-offline-one-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let hash = "a".repeat(64);
        let relative = write_corrupt_loose_object(&forklift, &hash);
        let before = std::fs::read(forklift.join(&relative)).unwrap();

        // Configure the remote and run heal immediately after dropping the listener — narrows
        // (does not eliminate) the ephemeral-port-reuse window; the assertions below hold
        // regardless of *why* the fetch failed.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        config_utils::set_value(config_utils::KEY_REMOTE_URL, &url, ConfigScope::Warehouse)
            .unwrap();

        plant_complete_taint(&forklift, &[relative.to_string_lossy().as_ref()]);

        let error =
            run_heal().expect_err("an unrecovered corrupt object must never let the taint clear");
        assert_durability_taint(
            &error,
            &[
                "cannot be read back verified",
                "content-addressing violated",
                relative.to_string_lossy().as_ref(),
            ],
        );

        let after = std::fs::read(forklift.join(&relative)).unwrap();
        assert_eq!(
            before, after,
            "the corrupt object's bytes must be byte-for-byte untouched when the fetch that was \
            supposed to replace them never even connected"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (D4 negative, two objects) The same claim with two corrupt objects at once — before this
    /// fix, two-or-more travelled `fetch_missing_objects`'s batch/bundle branch; D4 candidates now
    /// never enter that function at all, but the shape is still worth pinning independently of
    /// the single-object case. Both objects must survive an unreachable remote untouched.
    #[test]
    fn d4_unreachable_remote_never_destroys_two_corrupt_objects() {
        use crate::enums::config_scope::ConfigScope;
        use crate::globals::StorageRootScope;
        use crate::util::config_utils;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-d4-offline-two-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let hash_a = "a".repeat(64);
        let hash_b = "b".repeat(64);
        let relative_a = write_corrupt_loose_object(&forklift, &hash_a);
        let relative_b = write_corrupt_loose_object(&forklift, &hash_b);
        let before_a = std::fs::read(forklift.join(&relative_a)).unwrap();
        let before_b = std::fs::read(forklift.join(&relative_b)).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        config_utils::set_value(config_utils::KEY_REMOTE_URL, &url, ConfigScope::Warehouse)
            .unwrap();

        plant_complete_taint(
            &forklift,
            &[relative_a.to_string_lossy().as_ref(), relative_b.to_string_lossy().as_ref()],
        );

        let error =
            run_heal().expect_err("neither unrecovered corrupt object may let the taint clear");
        assert_durability_taint(
            &error,
            &[relative_a.to_string_lossy().as_ref(), relative_b.to_string_lossy().as_ref()],
        );

        assert_eq!(
            before_a,
            std::fs::read(forklift.join(&relative_a)).unwrap(),
            "the first corrupt object's bytes must be untouched"
        );
        assert_eq!(
            before_b,
            std::fs::read(forklift.join(&relative_b)).unwrap(),
            "the second corrupt object's bytes must be untouched"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (D4 positive, one object) A remote that is actually reachable and has the real bytes: the
    /// corrupt object must be genuinely recovered — content-verifying afterwards, and its path
    /// named in the outcome's `resolved` list. Mutation: revert `force_store_object_bytes` back
    /// to the gated `store_object_bytes` — the presence gate sees the (still corrupt) object as
    /// already "there" and discards the freshly fetched good bytes, so this test goes red.
    #[test]
    fn d4_reachable_remote_recovers_a_single_corrupt_object() {
        use crate::enums::config_scope::ConfigScope;
        use crate::globals::StorageRootScope;
        use crate::util::config_utils;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-d4-online-one-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let good_content =
            crate::util::object_utils::blob_bytes(b"the genuinely correct content for this object");
        let hash = object_utils::hash_object_bytes(&good_content);
        let relative = write_corrupt_loose_object(&forklift, &hash);

        let mut objects = HashMap::new();
        objects.insert(hash.clone(), good_content.clone());
        let url = start_object_remote(objects);
        config_utils::set_value(config_utils::KEY_REMOTE_URL, &url, ConfigScope::Warehouse)
            .unwrap();

        plant_complete_taint(&forklift, &[relative.to_string_lossy().as_ref()]);

        let outcome =
            run_heal().expect("a corrupt object a reachable remote actually has must be recovered");
        let relative_display = relative.to_string_lossy().into_owned();
        assert!(
            outcome.resolved.iter().any(|r| r == &relative_display),
            "the recovered object's path must be named in `resolved`: {:?}",
            outcome.resolved
        );

        let stored = std::fs::read(forklift.join(&relative)).unwrap();
        // Trusted bytes: this test's own fixture content, read back to check the recovery.
        #[allow(clippy::disallowed_methods)]
        let decompressed = zstd::stream::decode_all(stored.as_slice()).unwrap();
        assert_eq!(decompressed, good_content, "the stored bytes must now be the real content");
        object_utils::verify_object_bytes(&hash, &decompressed)
            .expect("the on-disk bytes must content-verify against the object's own hash");

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (D4 positive, two objects — the partial-bypass witness) Two corrupt objects, both actually
    /// recoverable. This is the case that reddens
    /// under a *partial* gate bypass — an implementation that removes the delete but bypasses
    /// only the fetch-side filter (or only the store-side gate) can still make a single corrupt
    /// object look recovered by accident in some shapes, but not two independently force-stored
    /// objects landing correctly at once.
    #[test]
    fn d4_reachable_remote_recovers_two_corrupt_objects() {
        use crate::enums::config_scope::ConfigScope;
        use crate::globals::StorageRootScope;
        use crate::util::config_utils;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-d4-online-two-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let good_a =
            crate::util::object_utils::blob_bytes(b"the first genuinely correct object's content");
        let good_b =
            crate::util::object_utils::blob_bytes(b"the second genuinely correct object's content");
        let hash_a = object_utils::hash_object_bytes(&good_a);
        let hash_b = object_utils::hash_object_bytes(&good_b);
        let relative_a = write_corrupt_loose_object(&forklift, &hash_a);
        let relative_b = write_corrupt_loose_object(&forklift, &hash_b);

        let mut objects = HashMap::new();
        objects.insert(hash_a.clone(), good_a.clone());
        objects.insert(hash_b.clone(), good_b.clone());
        let url = start_object_remote(objects);
        config_utils::set_value(config_utils::KEY_REMOTE_URL, &url, ConfigScope::Warehouse)
            .unwrap();

        plant_complete_taint(
            &forklift,
            &[relative_a.to_string_lossy().as_ref(), relative_b.to_string_lossy().as_ref()],
        );

        let outcome = run_heal()
            .expect("both corrupt objects a reachable remote actually has must be recovered");
        let display_a = relative_a.to_string_lossy().into_owned();
        let display_b = relative_b.to_string_lossy().into_owned();
        assert!(outcome.resolved.iter().any(|r| r == &display_a), "{:?}", outcome.resolved);
        assert!(outcome.resolved.iter().any(|r| r == &display_b), "{:?}", outcome.resolved);

        for (relative, hash, good) in
            [(&relative_a, &hash_a, &good_a), (&relative_b, &hash_b, &good_b)]
        {
            let stored = std::fs::read(forklift.join(relative)).unwrap();
            // Trusted bytes: this test's own fixture content, read back to check the recovery.
            #[allow(clippy::disallowed_methods)]
            let decompressed = zstd::stream::decode_all(stored.as_slice()).unwrap();
            assert_eq!(&decompressed, good);
            object_utils::verify_object_bytes(hash, &decompressed).unwrap();
        }

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (D4, mixed reachable remote — the partial-recovery witness) Two corrupt objects, one remote
    /// that serves the first's real bytes and 404s the second. `fetch_corrupt_replacements` fetches
    /// every flagged hash as an independent task; one hash's 404 must never cancel a sibling's task
    /// before it force-stores its own recovered bytes. Pins that: the served object is genuinely
    /// recovered (content-verifies, cleared from the taint) even though the run as a whole still
    /// refuses (the unserved object legitimately remains dangling, now naming its own fetch
    /// failure — see the assertion below). Mutation: revert `fetch_corrupt_replacements` to the
    /// shared `join_all` (abort-the-rest on first error) — the served object's task can be
    /// cancelled mid-fetch by the 404'd sibling's failure, so it stays corrupt and this test goes
    /// red. A second, independent mutation this test also pins: collapse `fetch_corrupt_replacements`'s
    /// per-hash failure map back to a joined string (or drop it entirely) — the "own fetch failure"
    /// assertion below goes red even though the recovery assertions above it stay green.
    #[test]
    fn d4_mixed_remote_recovers_the_served_object_despite_the_unserved_ones_failure() {
        use crate::enums::config_scope::ConfigScope;
        use crate::globals::StorageRootScope;
        use crate::util::config_utils;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-d4-mixed-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let good_served =
            crate::util::object_utils::blob_bytes(b"the object the remote actually has");
        let hash_served = object_utils::hash_object_bytes(&good_served);
        let relative_served = write_corrupt_loose_object(&forklift, &hash_served);

        // Never inserted into the remote's table, so `handle_object_remote_request` 404s it.
        let hash_unserved = "c".repeat(64);
        let relative_unserved = write_corrupt_loose_object(&forklift, &hash_unserved);
        let before_unserved = std::fs::read(forklift.join(&relative_unserved)).unwrap();

        let mut objects = HashMap::new();
        objects.insert(hash_served.clone(), good_served.clone());
        // The served hash's response is held back by the gate until the fake remote has actually
        // observed the unserved hash's request — its fetch must still be parked on an actual
        // await point (awaiting the HTTP response) at the moment the unserved hash's 404 fails —
        // the exact window a pre-fix, abort-on-first-error `join_all` would use to cancel it
        // before it force-stores. See `ResponseGate`'s own doc for why this is not a fully
        // deterministic wait and what residual race remains even with it.
        let url = start_object_remote_with_gate(
            objects,
            Some(GatedResponse {
                served_hash: hash_served.clone(),
                signal_hash: hash_unserved.clone(),
                gate: ResponseGate::new(),
            }),
        );
        config_utils::set_value(config_utils::KEY_REMOTE_URL, &url, ConfigScope::Warehouse)
            .unwrap();

        plant_complete_taint(
            &forklift,
            &[
                relative_served.to_string_lossy().as_ref(),
                relative_unserved.to_string_lossy().as_ref(),
            ],
        );

        let error = run_heal()
            .expect_err("the unserved object's persisting corruption must keep the run refusing");
        assert_durability_taint(&error, &[relative_unserved.to_string_lossy().as_ref()]);
        // The unserved object's own dangling line must carry its own fetch failure, not just the
        // generic remote-consultation wording — pins `fetch_corrupt_replacements`'s per-hash
        // failure map actually reaching the refusal text.
        assert_durability_taint(&error, &["the automatic refetch of this object failed", "404"]);

        // The served object must be genuinely recovered on disk...
        let stored = std::fs::read(forklift.join(&relative_served)).unwrap();
        // Trusted bytes: this test's own fixture content, read back to check the recovery.
        #[allow(clippy::disallowed_methods)]
        let decompressed = zstd::stream::decode_all(stored.as_slice()).unwrap();
        assert_eq!(
            decompressed, good_served,
            "the served object's stored bytes must now be the real content"
        );
        object_utils::verify_object_bytes(&hash_served, &decompressed)
            .expect("the served object's on-disk bytes must content-verify");

        // ...and reported resolved: cleared from the taint, leaving only the unserved object
        // recorded — proof that the 404'd sibling's failure never cancelled this one's recovery.
        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn);
        let expected: BTreeSet<PathBuf> = [relative_unserved.clone()].into_iter().collect();
        assert_eq!(
            state.recorded, expected,
            "the served object must be cleared from the taint while the unserved one remains"
        );

        // The unserved object's bytes are untouched — never partially overwritten by a cancelled
        // or otherwise incomplete fetch.
        assert_eq!(
            before_unserved,
            std::fs::read(forklift.join(&relative_unserved)).unwrap(),
            "the unserved object's bytes must be untouched"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (D4, pack-side content check) A corrupt candidate's hash is a *hit* in a pack index, but
    /// the pack's own record for it can never be reconstructed (a delta against a base object that
    /// exists nowhere) — so its content can never be verified either. Index membership alone
    /// (`pack_utils::is_in_packs`) says "present"; only actually reading the record through
    /// [`file_utils::read_object_classified`] can tell a genuine recovery apart from a stale
    /// corrupt dentry sitting next to an unrelated, unreadable pack hit. The remote is configured
    /// but unreachable (as in the offline D4 tests above), so nothing here can be fixed by a fetch
    /// — the recheck below is the only thing that can decide the outcome. Mutation: revert the
    /// corrupt-candidate recheck in `resolve_the_rest` back to a bare `pack_utils::is_in_packs`
    /// membership check — it trusts the index hit alone, reports "recovered" without ever reading
    /// the record, and this test goes red (the taint incorrectly clears even though the loose file
    /// is still corrupt garbage and the pack record cannot be reconstructed).
    #[test]
    fn d4_pack_hit_whose_content_does_not_verify_is_never_reported_recovered() {
        use crate::enums::config_scope::ConfigScope;
        use crate::globals::StorageRootScope;
        use crate::util::config_utils;
        use crate::util::pack_utils::TransportPackBuilder;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-d4-pack-corrupt-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let hash = "e".repeat(64);
        let relative = write_corrupt_loose_object(&forklift, &hash);
        let before = std::fs::read(forklift.join(&relative)).unwrap();

        // A delta record against a base hash stored nowhere: `retrieve_from_packs(hash)` will
        // locate this record (so `is_in_packs(hash)` is `true`) but fail to reconstruct it, since
        // resolving the delta base is itself a store read that comes up empty.
        let never_stored_base = "f".repeat(64);
        let mut builder = TransportPackBuilder::new(&pack_utils::pack_folder()).unwrap();
        builder.append_delta(&hash, &never_stored_base, 10, b"not a real delta payload").unwrap();
        builder.finish().unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        config_utils::set_value(config_utils::KEY_REMOTE_URL, &url, ConfigScope::Warehouse)
            .unwrap();

        plant_complete_taint(&forklift, &[relative.to_string_lossy().as_ref()]);

        let error = run_heal().expect_err(
            "a pack hit whose record cannot be reconstructed must never be reported recovered",
        );
        assert_durability_taint(
            &error,
            &["cannot be read back verified", relative.to_string_lossy().as_ref()],
        );
        // The failure never actually reached a hash-compare on this hash's own bytes — the delta
        // base itself could not be read — so the refusal must never claim the fixed "corrupt
        // (content does not match its own hash)" wording (message honesty, DESIGN.html §3.1.1).
        if let CoreError::Refusal { message, .. } = &error {
            assert!(
                !message.contains("corrupt (content does not match its own hash)"),
                "must not claim a hash-compare that never happened: {}",
                message
            );
        }

        let after = std::fs::read(forklift.join(&relative)).unwrap();
        assert_eq!(before, after, "the still-corrupt loose object's bytes must be untouched");

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (DESIGN.html §3.1.1 — the classifying-read core) H's recorded loose taint path is
    /// genuinely vanished (nothing was ever written there); H's *only* copy anywhere is a pack
    /// delta record whose base was never stored, so it can never actually be reconstructed — an
    /// ordinary read of H can never succeed. H is referenced from a real pallet head's tree.
    /// Before this fix, the truly-missing filter in `resolve_the_rest` (recovery_utils.rs, the
    /// loop just above `mark_still_dangling`) asked only whether H was present in *some* pack's
    /// index (`file_utils::raw_object_present`, a bare membership check) — true here — and
    /// reported H recovered without ever reading it back: a taint over an object nothing can
    /// actually serve silently cleared. This test is RED against the pre-fix code (confirmed and
    /// reported separately, not asserted here — the fixture is unchanged either way). After the
    /// fix, `file_utils::read_object_classified` decides `Unverifiable` for H (present, but an
    /// ordinary read fails), so it stays dangling and the refusal names the actual reconstruction
    /// failure rather than the generic "vanished" wording. Mutation: revert the truly-missing loop
    /// back to `file_utils::raw_object_present` → this test goes red again (the taint incorrectly
    /// clears, `run_heal()` returns `Ok`).
    #[test]
    fn a_vanished_loose_path_whose_only_pack_record_cannot_reconstruct_is_never_reported_recovered()
    {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::pack_utils::TransportPackBuilder;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-514-vanished-unreconstructable-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let h_hash = "c".repeat(64);
        let (folder, file_name) = file_utils::get_path_for_object(&h_hash).unwrap();
        let h_absolute = PathBuf::from(&folder).join(&file_name);
        let h_relative = h_absolute.strip_prefix(&forklift).unwrap().to_path_buf();
        // H is never written loose at all — genuinely vanished from the moment the taint fires,
        // not merely deleted after the fact.

        // H's only copy: a pack delta record against a base that was never stored anywhere —
        // reconstruction (and so an ordinary read) can never succeed, even though index membership
        // alone says "present." Built *before* anything below stores a loose object: a `store()`
        // dedup check is itself the pack registry's first load in this fresh scratch root, and
        // that load result stays cached (nothing here calls `compact`, the only thing that would
        // invalidate it) — so the pack must exist before the first such load or `is_in_packs`
        // would keep answering from a stale, pre-pack snapshot for the rest of this test.
        let never_stored_base = "d".repeat(64);
        let mut builder = TransportPackBuilder::new(&pack_utils::pack_folder()).unwrap();
        builder.append_delta(&h_hash, &never_stored_base, 10, b"not a real delta payload").unwrap();
        builder.finish().unwrap();
        assert!(pack_utils::is_in_packs(&h_hash).unwrap(), "sanity: H is a pack membership hit");
        assert!(
            matches!(
                pack_utils::retrieve_from_packs(&h_hash).unwrap(),
                pack_utils::PackRetrieval::Failed(..)
            ),
            "sanity: H's record cannot actually be reconstructed"
        );

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "h.txt".to_string(),
            h_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("references H".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        // The head was whole when the ref moved there; H's base was lost later.
        pallet_utils::tests::update_pallet_head_in_unverified(
            pallet_utils::PalletNamespace::User,
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        plant_complete_taint(&forklift, &[h_relative.to_string_lossy().as_ref()]);

        let error = run_heal().expect_err(
            "a vanished loose path whose only pack record cannot reconstruct must never be reported recovered"
        );
        assert_durability_taint(&error, &["cannot be read back verified", h_hash.as_str()]);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(
            !state.recorded.is_empty(),
            "the taint must survive — H was never actually recovered"
        );
        assert!(state.recorded.contains(&h_relative));

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (DESIGN.html §3.1.1, I6 — superseded fixture) The classifying read core's fall-through is
    /// *verification-gated*, not unconditional: once every pack record for a hash has failed to
    /// resolve, a genuinely hash-verified loose copy sitting at that hash's own fan-out path now
    /// legitimately wins (`Verified`), replacing the old "no fall-through, ever" rule this test
    /// used to pin (see `read_object_classified`'s own doc comment for why a *stale/unrelated*
    /// loose file still can never win — only bytes that content-verify to the address can). Same
    /// fixture as before the fix: H's only pack record is a delta against a base that was never
    /// stored (unreconstructable); H's own loose fan-out path simultaneously holds a
    /// *verified-good* copy of H, written directly at that path (`store_object_bytes`'s dedup gate
    /// would skip the write once H is already a pack member, so this bypasses it).
    ///
    /// `resolve_the_rest` is driven directly here (bypassing `attempt_restage_all`, via a
    /// hand-built [`heal_utils::RestageAttempt`] whose `hash_mismatch` set names H's own path) —
    /// the shape a real taint would only reach this way if a remote is configured (§3.2 D4's
    /// corrupt-candidate path). This isolates exactly the recheck's own pack→loose question:
    /// `attempt_restage_all` itself never runs here, so nothing about *how* H's path was classified
    /// initially can confound what the recheck alone decides once it runs. The remote is configured
    /// but unreachable, so the recovery this test pins is served by the fall-through alone, never
    /// by a fetch.
    ///
    /// Mutation that must redden: drop the `Failed`→loose fall-through inside
    /// `read_object_classified` (restore the pre-fix "no fall-through, ever" behavior) — H would
    /// stay `Unverifiable`, `resolve_the_rest` would return `Err` instead of `Ok`, and this test's
    /// `.expect(...)` would panic.
    #[test]
    fn a_broken_pack_record_falls_through_to_a_verified_loose_copy_and_the_recheck_clears_it() {
        use crate::enums::config_scope::ConfigScope;
        use crate::globals::StorageRootScope;
        use crate::util::config_utils;
        use crate::util::pack_utils::TransportPackBuilder;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-pack-failed-loose-fallthrough-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let good_content = b"a perfectly good copy of H, sitting right where the fan-out path says";
        let h_hash = object_utils::hash_object_bytes(good_content);
        let (folder, file_name) = file_utils::get_path_for_object(&h_hash).unwrap();
        std::fs::create_dir_all(&folder).unwrap();
        let h_absolute = PathBuf::from(&folder).join(&file_name);
        // Written directly at the fan-out path (not through `store_object_bytes`, whose dedup
        // gate would skip the write once H is a pack member) — a real, verified-good loose copy.
        let compressed = zstd::encode_all(good_content.as_slice(), 0).unwrap();
        std::fs::write(&h_absolute, &compressed).unwrap();
        let h_relative = h_absolute.strip_prefix(&forklift).unwrap().to_path_buf();

        // H's only pack record: a delta against a base that was never stored — unreconstructable.
        let never_stored_base = "b".repeat(64);
        let mut builder = TransportPackBuilder::new(&pack_utils::pack_folder()).unwrap();
        builder.append_delta(&h_hash, &never_stored_base, 10, b"not a real delta payload").unwrap();
        builder.finish().unwrap();
        assert!(pack_utils::is_in_packs(&h_hash).unwrap(), "sanity: H is a pack membership hit");
        assert!(
            matches!(
                pack_utils::retrieve_from_packs(&h_hash).unwrap(),
                pack_utils::PackRetrieval::Failed(..)
            ),
            "sanity: H's pack record cannot actually be reconstructed"
        );

        // Read-path witness: the ordinary read now succeeds, served by the verified loose copy
        // once the pack record has failed to resolve — `read_object_classified` must agree with
        // it exactly (that agreement is the whole point).
        let ordinary_read = file_utils::retrieve_object_by_hash_uncached(&h_hash).unwrap();
        assert_eq!(
            ordinary_read, good_content,
            "the ordinary read must serve the verified loose \
            copy once the pack record has failed to resolve"
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        config_utils::set_value(config_utils::KEY_REMOTE_URL, &url, ConfigScope::Warehouse)
            .unwrap();

        let mut attempt = heal_utils::RestageAttempt::default();
        attempt.hash_mismatch.insert(h_relative.clone());

        plant_complete_taint(&forklift, &[h_relative.to_string_lossy().as_ref()]);
        let state = taint_utils::read_taints(&forklift).unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let outcome = runtime
            .block_on(resolve_the_rest(&forklift, &state.recorded, &attempt, &state.files))
            .expect(
                "H must be recovered — its verified loose copy is a genuine, servable \
                substitute for its broken pack record",
            );

        assert!(
            outcome.resolved.iter().any(|entry| entry == &h_relative.to_string_lossy()),
            "H's own path must be reported resolved: {:?}",
            outcome.resolved
        );

        let after_state = taint_utils::read_taints(&forklift).unwrap();
        assert!(
            !after_state.recorded.contains(&h_relative),
            "the taint over H must clear — a genuinely verified copy was found"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (FORK-45 finding #1) A per-candidate environment failure reading one recorded path back
    /// during the content-recheck (`file_utils::read_object_classified`, built on `std::fs::read`)
    /// must not abort the whole run: it must be treated as *that one candidate's* non-recovery,
    /// while every sibling candidate is still resolved on its own merits — the same
    /// sibling-independence principle `join_all_independent` established on the fetch side
    /// (`remote_utils`, commit 3733024).
    ///
    /// Fixture: two vanished loose-shaped candidates, hand-fed into `resolve_the_rest` via a
    /// hand-built `RestageAttempt` (bypassing `attempt_restage_all`, which already contains this
    /// exact failure mode per-path — see `restage_object`'s own `Unreadable` handling — so this
    /// isolates the *separate*, later content-recheck this function runs on its own). Candidate A
    /// has no file anywhere and nothing references it — it must resolve cleanly. Candidate B's own
    /// canonical fan-out path holds a file with its read permission bit stripped, so
    /// `read_object_classified` hits a genuine (non-`NotFound`) I/O error for it alone.
    ///
    /// Mutation that must redden: revert the per-candidate `Err` handling in `resolve_the_rest`'s
    /// truly-missing loop back to `Err(e) => return Err(walk_failure_refusal(root, &e))` → this
    /// whole function returns before ever reaching candidate A, before the closure walk, and
    /// before `taint_utils::resolve_taints` ever runs — so A's path is never dropped from the
    /// taint (still `recorded` afterward) and the refusal message reverts to the generic
    /// walk-wide wording instead of naming B specifically.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_candidate_does_not_abort_recovery_of_its_siblings() {
        use crate::globals::StorageRootScope;
        use std::os::unix::fs::PermissionsExt;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-unreadable-candidate-sibling-independence-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        // Candidate A: genuinely absent everywhere, unreferenced by anything — must resolve.
        let hash_a = "1".repeat(64);
        let (folder_a, file_name_a) = file_utils::get_path_for_object(&hash_a).unwrap();
        let absolute_a = PathBuf::from(&folder_a).join(&file_name_a);
        let relative_a = absolute_a.strip_prefix(&forklift).unwrap().to_path_buf();

        // Candidate B: a real file sits at its own canonical fan-out path, but with its read
        // permission bit stripped — `read_object_classified` hits a genuine I/O error for it,
        // distinct from `NotFound`.
        let hash_b = "2".repeat(64);
        let (folder_b, file_name_b) = file_utils::get_path_for_object(&hash_b).unwrap();
        std::fs::create_dir_all(&folder_b).unwrap();
        let absolute_b = PathBuf::from(&folder_b).join(&file_name_b);
        std::fs::write(&absolute_b, b"irrelevant bytes, never actually read").unwrap();
        std::fs::set_permissions(&absolute_b, std::fs::Permissions::from_mode(0o000)).unwrap();
        let relative_b = absolute_b.strip_prefix(&forklift).unwrap().to_path_buf();

        let mut attempt = heal_utils::RestageAttempt::default();
        attempt.vanished.insert(relative_a.clone());
        attempt.vanished.insert(relative_b.clone());

        plant_complete_taint(
            &forklift,
            &[relative_a.to_string_lossy().as_ref(), relative_b.to_string_lossy().as_ref()],
        );
        let state = taint_utils::read_taints(&forklift).unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let error = runtime
            .block_on(resolve_the_rest(&forklift, &state.recorded, &attempt, &state.files))
            .expect_err("B's own read error must still leave it unrecovered")
            .error;

        // The refusal must name B specifically, by the per-candidate wording this fix introduces —
        // never the generic, whole-walk-aborted wording `walk_failure_refusal` produces (that
        // wording only belongs to a failure of the closure walk itself, not one candidate's read).
        assert_durability_taint(&error, &["could not be checked this run", hash_b.as_str()]);
        if let CoreError::Refusal { message, .. } = &error {
            assert!(
                !message.contains("the recovery walk over this warehouse's durable references"),
                "B's own read failure must never be reported as a whole-walk abort: {}",
                message
            );
        }

        let after_state = taint_utils::read_taints(&forklift).unwrap();
        assert!(
            !after_state.recorded.contains(&relative_a),
            "A must be resolved and dropped from the taint — its sibling's read failure must not \
            block its own, independent recovery"
        );
        assert!(
            after_state.recorded.contains(&relative_b),
            "B must stay dangling — its read outcome genuinely could not be determined this run, \
            which must never read as \"recovered\""
        );

        std::fs::set_permissions(&absolute_b, std::fs::Permissions::from_mode(0o644)).unwrap();
        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (FORK-45 finding #1, corrected scope) The corrupt-candidates loop has the identical
    /// abort-surface bug the truly-missing loop above had: a per-hash environment failure
    /// re-reading a corrupt candidate's own bytes back for the D4 recheck must not abort the
    /// whole run either. Fixture: two corrupt-shaped candidates fed via a hand-built
    /// `RestageAttempt.hash_mismatch`, with a remote configured but unreachable (so the
    /// dedicated corrupt-fetch pass fails for both — same setup as
    /// `no_pack_to_loose_fall_through_even_with_a_good_loose_copy_present` above). C's own
    /// canonical fan-out path holds a file with its read permission stripped — a genuine,
    /// non-`NotFound` I/O error from `read_object_classified`. D's own canonical fan-out path
    /// holds a perfectly good, correctly-hashed object — `read_object_classified` reports it
    /// `Verified`, so D must still resolve regardless of C's own read failure.
    ///
    /// Mutation that must redden: revert the corrupt-candidates loop's `Err` arm back to
    /// `Err(e) => return Err(walk_failure_refusal(root, &e))` → the function returns before D is
    /// ever checked, so D's path is never dropped from the taint, and the refusal message
    /// reverts to the generic walk-wide wording instead of naming C specifically.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_corrupt_candidate_does_not_abort_recovery_of_its_siblings() {
        use crate::enums::config_scope::ConfigScope;
        use crate::globals::StorageRootScope;
        use crate::util::config_utils;
        use std::os::unix::fs::PermissionsExt;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-unreadable-corrupt-candidate-sibling-independence-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        // Candidate C: a real file sits at its own canonical fan-out path, but with its read
        // permission bit stripped — `read_object_classified` hits a genuine I/O error for it.
        let hash_c = "3".repeat(64);
        let (folder_c, file_name_c) = file_utils::get_path_for_object(&hash_c).unwrap();
        std::fs::create_dir_all(&folder_c).unwrap();
        let absolute_c = PathBuf::from(&folder_c).join(&file_name_c);
        std::fs::write(&absolute_c, b"irrelevant bytes, never actually read").unwrap();
        std::fs::set_permissions(&absolute_c, std::fs::Permissions::from_mode(0o000)).unwrap();
        let relative_c = absolute_c.strip_prefix(&forklift).unwrap().to_path_buf();

        // Candidate D: a perfectly good, correctly-hashed object sits at its own canonical
        // path — must still resolve regardless of C's own read failure.
        let good_content = b"a perfectly good corrupt-candidate sibling, recovered independently";
        let hash_d = object_utils::hash_object_bytes(good_content);
        let (folder_d, file_name_d) = file_utils::get_path_for_object(&hash_d).unwrap();
        std::fs::create_dir_all(&folder_d).unwrap();
        let absolute_d = PathBuf::from(&folder_d).join(&file_name_d);
        let compressed = zstd::encode_all(good_content.as_slice(), 0).unwrap();
        std::fs::write(&absolute_d, &compressed).unwrap();
        let relative_d = absolute_d.strip_prefix(&forklift).unwrap().to_path_buf();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        config_utils::set_value(config_utils::KEY_REMOTE_URL, &url, ConfigScope::Warehouse)
            .unwrap();

        let mut attempt = heal_utils::RestageAttempt::default();
        attempt.hash_mismatch.insert(relative_c.clone());
        attempt.hash_mismatch.insert(relative_d.clone());

        plant_complete_taint(
            &forklift,
            &[relative_c.to_string_lossy().as_ref(), relative_d.to_string_lossy().as_ref()],
        );
        let state = taint_utils::read_taints(&forklift).unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let error = runtime
            .block_on(resolve_the_rest(&forklift, &state.recorded, &attempt, &state.files))
            .expect_err("C's own read error must still leave it unrecovered")
            .error;

        // The refusal must name C specifically, by the per-candidate wording this fix
        // introduces — never the generic, whole-walk-aborted wording `walk_failure_refusal`
        // produces (that wording only belongs to a failure of the closure walk itself, not one
        // corrupt candidate's recheck).
        assert_durability_taint(
            &error,
            &["could not be checked this run", relative_c.to_string_lossy().as_ref()],
        );
        if let CoreError::Refusal { message, .. } = &error {
            assert!(
                !message.contains("the recovery walk over this warehouse's durable references"),
                "C's own read failure must never be reported as a whole-walk abort: {}",
                message
            );
        }

        let after_state = taint_utils::read_taints(&forklift).unwrap();
        assert!(
            after_state.recorded.contains(&relative_c),
            "C must stay dangling — its read outcome genuinely could not be determined this \
            run, which must never read as \"recovered\""
        );
        assert!(
            !after_state.recorded.contains(&relative_d),
            "D must be resolved and dropped from the taint — its sibling's read failure must \
            not block its own, independent recovery"
        );

        std::fs::set_permissions(&absolute_c, std::fs::Permissions::from_mode(0o644)).unwrap();
        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (memo §8.5 test 10) Entry-heal's own torn refusal is completely unaffected by §8.3 — it
    /// still refuses immediately, lock-free, never attempting a rescan itself. This is
    /// `heal_utils::tests::a_torn_taint_refuses_immediately_and_survives`, unchanged; re-asserted
    /// here, alongside the verb's own torn tests, so the invariant "entry-heal still refuses torn"
    /// has a witness in the same module that made the verb itself auto-heal it.
    #[test]
    fn entry_heal_still_refuses_torn_even_though_the_verb_now_rescans_it() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-entry-heal-still-refuses-torn-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        plant_torn_taint(&forklift, &["objects/ab/cdef"]);

        let error = heal_utils::heal_if_tainted()
            .expect_err("entry-heal must still refuse a torn taint immediately, lock-free");
        assert_durability_taint(&error, &["record is itself incomplete"]);
        assert!(
            taint_utils::read_taints(&forklift).unwrap().torn,
            "entry-heal must never attempt the store-wide rescan itself — the taint stays torn"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    // ---- Multi-bay ref-pointer resurrection audit ----
    //
    // §10.3's claim: `forklift heal` verbatim-restaging a tainted pallet ref pointer could
    // silently revert a concurrent, legitimate head move in another bay (heal's restage is not a
    // compare-and-set: it rewrites the ref file's current bytes, under the shared `RefLock`).
    // The two tests below settle what `restage_object` actually does with a recorded ref path,
    // constructed deterministically (no real concurrency needed — see each test's own comment
    // for why the sequencing alone decides the outcome, with no timing dependence at all).

    /// Hand-write a complete (non-torn) taint file recording `paths` — the terminated counterpart
    /// of [`plant_torn_taint`] above, mirroring `heal_utils::tests::plant_taint`'s on-disk format
    /// exactly (this module already has the torn variant; this is the "clean, well-formed record"
    /// shape the §10.3 tests below need).
    fn plant_complete_taint(forklift_root: &Path, paths: &[&str]) {
        let taint_dir = forklift_root.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        std::fs::write(taint_dir.join("taint-77777-0"), taint_utils::taint_file_bytes(paths))
            .unwrap();
    }

    /// (§10.3, mechanism check 1 — the literal claim) Taint a pallet ref pointer while it holds
    /// V0; advance the head to V1 via an ordinary, successful `update_pallet_head` call (standing
    /// in for a legitimate `stack`/`lift` in another bay, sharing the same ref file); then run
    /// `heal`. If §10.3's mechanism is right, `heal`'s verbatim restage of the taint's recorded
    /// path resurrects V0 and the head silently reverts.
    ///
    /// No timing is needed to settle this, because `restage_object` (`heal_utils.rs`) never
    /// stores or replays a byte *snapshot* — it re-reads whatever is CURRENTLY at the recorded
    /// path when `heal` actually runs and rewrites exactly those bytes fresh (see its own doc
    /// comment: "reads them back... then writes them fresh"). The taint schema itself records
    /// only the *path*, never a payload (`taint_utils`'s module doc comment, "Format" section: one
    /// line per path, no bytes). So whichever value is *durably current* at the path when `heal`
    /// runs is what survives — the sequencing below (V0, taint, THEN V1, THEN heal) already forces
    /// the interleaving the claim needs (V1 written after the taint, before heal) with no race at
    /// all: if this reverts to V0 it will revert to V0 every single run, deterministically.
    ///
    /// Mutation: make `restage_object` special-case a ref-shaped path by restoring some stored
    /// snapshot of V0 instead of re-reading the live file → `head_after` comes back V0 → red.
    ///
    /// The V1 write is made under the self-trip exemption: with the taint standing,
    /// `write_file_atomically` refuses any other write before its rename, so an unexempted V1
    /// write would never land and the test would restage V0 with nothing to revert. The
    /// exemption stands for any writer the taint does not stop, such as heal's own.
    #[test]
    fn heal_restaging_a_tainted_pallet_ref_never_reverts_a_later_legitimate_head_move() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-ref-resurrection-overwrite-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let v0 = pallet_utils::tests::stub_parcel("0");
        let v1 = pallet_utils::tests::stub_parcel("1");

        // V0: the value standing at the moment of the (simulated) failed post-rename directory
        // sync for this ref's own write.
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &v0,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // The taint records the ref's *path* only ("pallets/main") — see this test's own doc
        // comment on why that already rules out a stored-snapshot mechanism.
        plant_complete_taint(&forklift, &["pallets/main"]);

        // A head move to V1 after the taint, through the exact same `write_file_atomically`-backed
        // primitive any real pallet-advancing command uses, made under the exemption (see this
        // test's own doc comment) so it lands and reports Ok.
        {
            let _exempt = crate::util::file_utils::SelfTripExemptionGuard::arm();
            pallet_utils::update_pallet_head(
                "main",
                pallet_utils::get_pallet_head("main").unwrap().as_deref(),
                &v1,
                &pallet_utils::RefPreconditions::NONE,
            )
            .expect("an exempted head move lands under the taint");
        }
        assert_eq!(
            pallet_utils::get_pallet_head("main").unwrap().unwrap(),
            v1,
            "sanity: the head moved to V1"
        );

        let outcome =
            run_heal().expect("a present, readable, non-content-addressed path restages cleanly");
        assert!(outcome.was_tainted);
        assert!(
            outcome.restaged.iter().any(|p| p == "pallets/main"),
            "the ref path must actually go through the restage path this test is auditing: {:?}",
            outcome.restaged
        );

        let head_after = pallet_utils::get_pallet_head("main").unwrap().unwrap();
        assert_eq!(
            head_after, v1,
            "heal must never revert a ref pointer to a stale recorded value: restage_object \
            rewrites whatever bytes it reads back from the CURRENT file at heal time, and the \
            taint schema records only the path, never a byte snapshot — so V1 (written after the \
            taint, before heal ran) survives untouched, exactly like restaging any other file \
            that was legitimately overwritten in place after it was tainted"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// A removed path's removal is synced in the deepest folder its names open and in every folder
    /// above it up to the root, so whichever folder held the entry is synced. A name the volume
    /// opens under another spelling (case or Unicode normalization, as probed on folders no row
    /// names) or through a link syncs the folder it opens, and `pallets`, which lists it exactly,
    /// above it. The other rows: a folder one and two deep, an absent name, a top-level path (the
    /// root, spelled exactly), a file, and a trailing `.` (absent on the volumes this suite runs
    /// on).
    ///
    /// Mutation: the sync bounded by the process's storage root instead of `root` (main's
    /// `sync_dir`) → no folder above the opened one is synced → red.
    #[cfg(unix)]
    #[test]
    fn a_removal_is_synced_in_every_folder_that_could_hold_it() {
        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-nearest-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        let pallets = root.join("pallets");
        std::fs::create_dir_all(pallets.join("real").join("deep")).unwrap();
        std::fs::create_dir_all(pallets.join("foo")).unwrap();
        std::fs::create_dir_all(pallets.join("a")).unwrap();
        // "café" stored decomposed; its row asks for it composed.
        std::fs::create_dir_all(pallets.join("cafe\u{301}")).unwrap();
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::fs::write(pallets.join("plain"), "a file").unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), pallets.join("link")).unwrap();

        // The volume's own answers, probed on folders no row names: whether it opens a name under
        // another case, or under another Unicode normalization.
        std::fs::create_dir_all(root.join("probe-case")).unwrap();
        std::fs::create_dir_all(root.join("probe-e\u{301}")).unwrap();
        let folds_case = root.join("PROBE-CASE").is_dir();
        let folds_normalization = root.join("probe-\u{e9}").is_dir();
        let opened_when = |opens: bool, name: &str| {
            if opens {
                vec![pallets.clone(), root.clone(), pallets.join(name)]
            } else {
                vec![root.clone(), pallets.clone()]
            }
        };

        let real = pallets.join("real");
        let exact = [
            ("pallets/real/x", vec![pallets.clone(), root.clone(), real.clone()]),
            (
                "pallets/real/deep/x",
                vec![real.clone(), pallets.clone(), root.clone(), real.join("deep")],
            ),
            ("pallets/real/gone/x", vec![pallets.clone(), root.clone(), real.clone()]),
            ("pallets/gone/x", vec![root.clone(), pallets.clone()]),
            ("x", vec![root.clone()]),
            ("gone/x", vec![root.clone()]),
            ("pallets/plain/x", vec![root.clone(), pallets.clone()]),
            ("pallets/link/x", vec![pallets.clone(), root.clone(), pallets.join("link")]),
            // The volumes this suite runs on do not open `a.` as `a`.
            ("pallets/a./x", vec![root.clone(), pallets.clone()]),
            ("pallets/Foo/x", opened_when(folds_case, "Foo")),
            ("pallets/caf\u{e9}/x", opened_when(folds_normalization, "caf\u{e9}")),
        ];

        for (relative, expected) in exact {
            let _syncs = file_utils::SyncDirFaultGuard::recording();
            sync_nearest_ancestor_when(true, &root, Path::new(relative))
                .unwrap_or_else(|e| panic!("{}: {}", relative, e));
            assert_eq!(
                file_utils::sync_dir_attempts(),
                expected,
                "{} (folds case: {}, normalization: {})",
                relative,
                folds_case,
                folds_normalization
            );
        }

        file_utils::remove_dir_all(&root).ok();
    }

    /// A recorded path that is not plain names (`.`, `..`, a root) is refused whether or not a
    /// sync would run, never walked past: the record is not understood, so it is kept.
    ///
    /// Mutation: the check dropped → the arm without syncs returns `Ok` → red.
    #[test]
    fn a_recorded_path_that_is_not_plain_names_is_refused() {
        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-plain-{}", std::process::id()));
        let absolute = root.join("pallets").join("x");

        for relative in [
            Path::new("./pallets/x"),
            Path::new("pallets/../x"),
            Path::new("pallets/.."),
            absolute.as_path(),
        ] {
            for syncs in [true, false] {
                let error = sync_nearest_ancestor_when(syncs, &root, relative)
                    .expect_err(&format!("{} (syncs: {})", relative.to_string_lossy(), syncs));
                assert!(
                    error.contains("which is not a plain name"),
                    "{}: {}",
                    relative.to_string_lossy(),
                    error
                );
            }
        }
    }

    /// A folder on the way that cannot be examined (a host limit, a spelling too long to pass or a
    /// link chain the host stopped following, or no search permission) is an error, never taken
    /// for absent: it may stand and hold the entry, so nothing is synced and the caller keeps the
    /// record. Once the link chain is gone the same path is absent and syncs, so the error clears.
    /// Where a sync does nothing, nothing is examined, and the same state is `Ok`.
    ///
    /// Mutations: any metadata error taken as absent → `pallets` synced and `Ok` → red (each host
    /// limit row too); the probe run where a sync does nothing → that arm's `Ok` is an error → red.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_examined_fails_the_sync() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-nearest-unsearchable-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        let pallets = root.join("pallets");
        std::fs::create_dir_all(pallets.join("real")).unwrap();

        // Host limits: the host answers a path over its length limit, and a chain over its hop
        // limit, as it answers these, with the folder standing, so the record is kept.
        std::os::unix::fs::symlink(pallets.join("loop"), pallets.join("loop")).unwrap();
        let too_long = "n".repeat(300);
        for (relative, examined) in [
            (Path::new("pallets").join(&too_long).join("x"), pallets.join(&too_long)),
            (PathBuf::from("pallets/loop/x"), pallets.join("loop")),
            (PathBuf::from("pallets/loop/deeper/x"), pallets.join("loop").join("deeper")),
        ] {
            let _syncs = file_utils::SyncDirFaultGuard::recording();
            let error = sync_nearest_ancestor_when(true, &root, &relative).expect_err(&format!(
                "{}: a host limit must fail the sync",
                relative.to_string_lossy()
            ));
            assert!(error.contains(&format!("\"{}\"", examined.to_string_lossy())), "{}", error);
            assert_eq!(
                file_utils::sync_dir_attempts(),
                Vec::<PathBuf>::new(),
                "{}",
                relative.to_string_lossy()
            );
        }

        // The way out: with the chain removed, the same path is absent and its parent syncs.
        file_utils::remove_file(pallets.join("loop")).unwrap();
        {
            let _syncs = file_utils::SyncDirFaultGuard::recording();
            sync_nearest_ancestor_when(true, &root, Path::new("pallets/loop/x")).unwrap();
            assert_eq!(file_utils::sync_dir_attempts(), vec![root.clone(), pallets.clone()]);
        }

        // Readable but not searchable: `pallets` opens, `pallets/real` cannot be examined.
        std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o600)).unwrap();

        // A process that examines it anyway (root does) has no such folder to test.
        if std::fs::metadata(pallets.join("real")).is_ok() {
            std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o755)).unwrap();
            file_utils::remove_dir_all(&root).ok();
            eprintln!("skipped: this process examines a folder it has no search permission on");
            return;
        }

        let syncs = file_utils::SyncDirFaultGuard::recording();
        let outcome = sync_nearest_ancestor_when(true, &root, Path::new("pallets/real/x"));
        let attempts = file_utils::sync_dir_attempts();
        let without_syncs = sync_nearest_ancestor_when(false, &root, Path::new("pallets/real/x"));
        drop(syncs);
        std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(without_syncs, Ok(()), "where a sync does nothing, nothing may be examined");
        let error = outcome.expect_err("a folder that cannot be examined must fail the sync");
        assert!(
            error.contains(&format!("\"{}\"", pallets.join("real").to_string_lossy())),
            "{}",
            error
        );
        assert_eq!(attempts, Vec::<PathBuf>::new());

        file_utils::remove_dir_all(&root).ok();
    }

    /// (§10.3, mechanism check 2 — the delete variant) The complementary case to the test above:
    /// the tainted ref path is *removed* before heal runs — a pallet delete whose directory sync
    /// failed, or a later delete of the same pallet. `restage_object` has no hash to fall back on
    /// for a ref path, so it reports it vanished and never recreates the file; `classify_vanished`
    /// files it as [`VanishedClass::Ref`], whose absence is the visible state: heal syncs the
    /// nearest folder that still exists and clears the record. Pinned for a flat name and for a
    /// nested one whose emptied parent folder went with it. Mutation: classify a ref path as
    /// `Unrecognized` again → red (heal refuses with the path kept).
    #[test]
    fn heal_clears_a_tainted_pallet_ref_whose_path_was_since_deleted_and_never_recreates_it() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        for (pallet, emptied) in [("main", None), ("team/feature", Some("team"))] {
            let root = std::env::temp_dir()
                .join(format!("forklift-recovery-utils-ref-delete-{}", std::process::id()));
            let _ = crate::util::file_utils::remove_dir_all(&root);
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            pallet_utils::tests::update_pallet_head_unverified(
                pallet,
                None,
                &"0".repeat(64),
                &pallet_utils::RefPreconditions::NONE,
            )
            .unwrap();
            let recorded = format!("pallets/{}", pallet);
            plant_complete_taint(&forklift, &[recorded.as_str()]);

            // The ref file vanishes entirely, with a nested name's emptied folder, before heal runs.
            let ref_path =
                pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, pallet);
            crate::util::file_utils::remove_file(&ref_path).unwrap();
            if let Some(folder) = emptied {
                crate::util::file_utils::remove_dir(forklift.join("pallets").join(folder)).unwrap();
            }

            run_heal().unwrap_or_else(|error| {
                panic!("{}: a removed ref must heal, got {}", pallet, error)
            });

            assert!(!ref_path.exists(), "{}: heal must never recreate a removed ref", pallet);
            assert_eq!(pallet_utils::get_pallet_head(pallet).unwrap(), None, "{}", pallet);

            let state = taint_utils::read_taints(&forklift).unwrap();
            assert!(
                state.recorded.is_empty(),
                "{}: the removed ref's taint must clear: {:?}",
                pallet,
                state.recorded
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A nested pallet ref whose last two names spell a stored object's hash, `pallets/<ab>/<cd…>`,
    /// is healed as the ref it is, whether it is present or gone. Present, its bytes are restaged
    /// verbatim; read as object `<ab><cd…>`, they fail to decode and heal refuses a healthy ref as
    /// corrupt. Gone, its removal is made durable by a sync of its folder; read as that object, it
    /// is settled as recovered from the store, and the folder is never synced.
    ///
    /// Mutation: `loose_object_hash` back to a bare `hash_from_object_path` in `restage_object`.
    /// The present half then refuses, and the gone half clears without the folder's sync (seen
    /// on unix only, where folders are synced).
    #[test]
    fn heal_treats_a_pallet_ref_named_like_a_stored_object_as_a_ref() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let content = object_utils::blob_bytes(b"an object whose hash a pallet name spells");
        let hash = object_utils::hash_object_bytes(&content);
        let (fan, rest) = hash.split_at(2);
        let pallet = format!("{}/{}", fan, rest);
        let recorded = format!("pallets/{}", pallet);
        let head = "1".repeat(64);

        for gone in [false, true] {
            let root = std::env::temp_dir().join(format!(
                "forklift-recovery-utils-ref-named-like-object-{}-{}",
                gone,
                std::process::id()
            ));
            let _ = crate::util::file_utils::remove_dir_all(&root);
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            assert!(
                object_utils::store_object_bytes(&hash, &content).unwrap(),
                "sanity: the object is stored"
            );
            pallet_utils::tests::update_pallet_head_unverified(
                &pallet,
                None,
                &head,
                &pallet_utils::RefPreconditions::NONE,
            )
            .unwrap();
            let ref_path =
                pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, &pallet);
            assert_eq!(
                ref_path,
                forklift.join(&recorded),
                "sanity: the record names the ref's own file"
            );
            plant_complete_taint(&forklift, &[recorded.as_str()]);

            if gone {
                crate::util::file_utils::remove_file(&ref_path).unwrap();
                #[cfg(unix)]
                let folder = forklift.join("pallets").join(fan);
                let _syncs = crate::util::file_utils::SyncDirFaultGuard::recording();

                let outcome = run_heal()
                    .unwrap_or_else(|error| panic!("a removed ref must heal, got {}", error));
                assert!(outcome.resolved.contains(&recorded), "{:?}", outcome.resolved);
                // Folder syncs, and so their recording, happen on unix only; elsewhere this half
                // cannot tell the two readings apart.
                #[cfg(unix)]
                assert!(
                    crate::util::file_utils::sync_dir_attempts().contains(&folder),
                    "the removal is made durable through the ref's folder: {:?}",
                    crate::util::file_utils::sync_dir_attempts()
                );
                assert!(!ref_path.exists(), "heal must never recreate a removed ref");
            } else {
                let outcome = run_heal()
                    .unwrap_or_else(|error| panic!("a healthy ref must heal, got {}", error));
                assert!(outcome.restaged.contains(&recorded), "{:?}", outcome.restaged);
                assert_eq!(
                    pallet_utils::get_pallet_head(&pallet).unwrap().as_deref(),
                    Some(head.as_str())
                );
            }

            let state = taint_utils::read_taints(&forklift).unwrap();
            assert!(
                state.recorded.is_empty(),
                "gone={}: the ref's taint must clear: {:?}",
                gone,
                state.recorded
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    // ---- Fail-closed/tolerant split on an unreadable bay (design call) ----

    /// A single fixture pinning BOTH halves of the split this fix makes, on the exact same
    /// corrupt bay: `forklift heal` (this crate's `run`, exercised end to end here — not just its
    /// inner `closure_references_any`) must still RUN past the unreadable bay — restaging what it
    /// can and reporting the bay by name — rather than bricking outright with an opaque failure,
    /// the way it did before this fix. `gc`/`compact`, which DO delete, must keep refusing
    /// outright on that same file, because sweeping with an incompletely known live set risks
    /// real data loss.
    ///
    /// A follow-up correction on this same fixture: heal itself must NOT clear the taint
    /// here. A genuinely vanished object cannot be positively proven unreferenced while any bay's
    /// state is unreadable — even one, like this fixture's, that has nothing to do with the
    /// object in question — because heal has no general way to tell "this hash's only possible
    /// reference lived in the bay I could not read" apart from "it definitely does not." "Ran but
    /// refused, naming the bay" is the correct outcome; "bricked with no usable detail" is not —
    /// this fixture pins the difference, not merely "heal returns `Ok`."
    ///
    /// Revert the heal-side tolerance (`bay_utils::collect_walk_roots`'s call passing
    /// `BayReadPolicy::Tolerate`) and the first assertion below reddens differently: `run_heal()`
    /// still returns `Err`, but the message loses the bay's name and its cleanup route (it
    /// becomes the old, generic "the recovery walk ... could not complete" refusal instead).
    /// Revert the fail-closed-verdict fix (`resolve_the_rest`'s `roots_incomplete` branch) and the
    /// same assertion reddens the other way: `run_heal()` returns `Ok`, clearing the taint.
    /// Weaken either `gc_utils::collect_live_set`'s or `pack_utils::compact`'s fail-closed policy
    /// and the final two assertions redden (`Ok` where an `Err` is required) — so this test cannot
    /// pass by drifting in any of these three directions.
    #[test]
    fn heal_tolerates_a_corrupt_bay_while_gc_and_compact_still_refuse() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let dir = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-heal-tolerates-gc-refuses-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        // Bay "b"'s `consolidation` file is malformed — the exact same corrupt-file shape both
        // halves of this fix are about.
        let bay_b_dir = bay_utils::bay_state_dir("b");
        std::fs::create_dir_all(&bay_b_dir).unwrap();
        crate::util::pallet_utils::write_position_for(
            &Checkout::Bay("b".to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        std::fs::write(bay_b_dir.join("consolidation"), b"not a consolidation record\n").unwrap();

        // A genuinely vanished object recorded as tainted, unrelated to bay "b"'s own state — so
        // this run actually drives the closure walk (and so `collect_walk_roots`'s tolerance)
        // rather than taking an early-return shortcut.
        let vanished_hash = "9".repeat(64);
        let vanished_path = loose_remainder_path(&forklift, &vanished_hash).unwrap();
        plant_complete_taint(&forklift, &[vanished_path.to_str().unwrap()]);

        let error = run_heal().expect_err(
            "with any bay's state unreadable this run, heal must never clear a taint on the \
            strength of a narrowed root set — even for an object this specific bay has nothing to \
            do with, since heal cannot tell that in general",
        );
        assert_durability_taint(&error, &[vanished_hash.as_str(), "\"b\"", "forklift bay remove"]);

        // The critical positive: heal still RAN — it did not brick on the unreadable bay the way
        // it did before this fix (which failed the whole closure walk outright with no usable
        // detail). The refusal above already proves it named the bay and the cleanup route; here,
        // the taint record itself must still be on disk, complete (not torn), and still naming
        // the object — a well-formed remainder, not a wedge.
        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn, "heal's own rewrite must leave a complete, non-torn remainder");
        assert!(
            state.recorded.contains(&vanished_path),
            "the unproven object must still be named in the remainder: {:?}",
            state.recorded
        );

        // The other half: gc and compact must still refuse outright on the exact same corrupt
        // file — never weakened by this fix.
        let gc_result = crate::util::gc_utils::collect_garbage(0);
        assert!(gc_result.is_err(), "gc must still fail closed on an unreadable bay file");

        // `compact --all` (`all: true`) is the variant that actually computes the live set
        // (`collect_targets` only calls `collect_live_set` under `all` — an incremental compact
        // never repacks against the live set at all, so it would not exercise this fail-closed
        // path). This is `compact --all`'s own fail-closed check, unweakened by this fix.
        let compact_all_result = pack_utils::compact(true, false, true, &Progress::NONE);
        assert!(
            compact_all_result.is_err(),
            "compact --all must still fail closed on an unreadable bay file"
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// The core Fix-A regression fixture — the sharper version of the one above, and the one that
    /// actually demonstrates permanent data loss rather than an overly broad refusal. Bay "b"'s
    /// `consolidation` file is malformed, so the walk never sees anything it would have named as
    /// a root, exactly as if bay "b" had simply never existed. Bay "b" is therefore the object's
    /// *only* durable reference.
    ///
    /// Before this fix, a narrower root set (missing exactly this one reference) made the walk's
    /// "not referenced" answer come back positive, not refused — so heal would call the object
    /// safe to drop and durably delete the only remaining record that it was ever missing. Once
    /// bay "b" is later repaired, nothing durable points back at the loss anymore: gone for good.
    ///
    /// Revert the fail-closed-verdict fix (`resolve_the_rest`'s `roots_incomplete` branch, letting
    /// the `else` arm fall through to an unconditional `resolved.push`) and this reddens:
    /// `run_heal()` returns `Ok`, clearing the taint over the still-referenced-in-principle object.
    #[test]
    fn heal_must_not_clear_a_taint_whose_only_reference_lived_in_a_degraded_bay() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let dir = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-degraded-bay-sole-ref-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let vanished_hash = "9".repeat(64);

        // Bay "b" is the *only* durable reference to `vanished_hash` — and its own file is
        // corrupt, so that one reference is unreadable along with the rest of the file.
        let bay_b_dir = bay_utils::bay_state_dir("b");
        std::fs::create_dir_all(&bay_b_dir).unwrap();
        crate::util::pallet_utils::write_position_for(
            &Checkout::Bay("b".to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        std::fs::write(bay_b_dir.join("consolidation"), b"not a consolidation record\n").unwrap();

        let vanished_path = loose_remainder_path(&forklift, &vanished_hash).unwrap();
        plant_complete_taint(&forklift, &[vanished_path.to_str().unwrap()]);

        let error = run_heal().expect_err(
            "a degraded bay must never authorize clearing a taint — a narrower root set can only \
            make the walk's negative answer less trustworthy, never more",
        );
        assert_durability_taint(&error, &[vanished_hash.as_str(), "\"b\"", "forklift bay remove"]);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(
            state.recorded.contains(&vanished_path),
            "the object must still be named in the remainder after this run: {:?}",
            state.recorded
        );

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// An unreadable git mirror roots record follows the caller's policy, like a bay: gc and prune
    /// refuse naming the record and the step that clears it, heal reads past it as a degraded
    /// source (so it keeps the taint it cannot prove, with the same step in its note), and once the
    /// record is deleted heal clears the taint. Revert the record's arm in `gc_root_sources` to
    /// `unwrap_or_default` and the gc/prune half reddens; make it fail closed for heal too and the
    /// heal half does.
    #[test]
    fn an_unreadable_mirror_record_blocks_gc_and_prune_while_heal_reads_past_it() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let dir = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-unreadable-mirror-record-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let record = mirror_utils::mirror_roots_path();
        std::fs::create_dir_all(forklift.join(crate::globals::FOLDER_NAME_OBJECTS_ROOT)).unwrap();
        crate::util::pallet_utils::write_position_for(
            &Checkout::Main,
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        std::fs::write(&record, b"/forklift-mirror-roots 99\n").unwrap();
        let record_name = record.display().to_string();

        let vanished_hash = "9".repeat(64);
        let vanished_path = loose_remainder_path(&forklift, &vanished_hash).unwrap();
        plant_complete_taint(&forklift, &[vanished_path.to_str().unwrap()]);

        let gc_error = crate::util::gc_utils::collect_garbage(0)
            .err()
            .expect("gc must fail closed on an unreadable mirror roots record");
        assert!(gc_error.contains(&record_name) && gc_error.contains("delete it"), "{}", gc_error);

        // Prune reads its roots through the same call under the same policy.
        let bay_dirs = bay_utils::all_bay_state_dirs().unwrap();
        let prune_error = gc_root_sources(
            &bay_dirs,
            bay_utils::BayReadPolicy::FailClosed,
            office_utils::TrustPinReadPolicy::FailClosed,
            NotedIn::Other,
        )
        .err()
        .expect("prune's root read must fail closed on an unreadable mirror roots record");
        assert!(
            prune_error.contains(&record_name) && prune_error.contains("delete it"),
            "{}",
            prune_error
        );

        let error = run_heal().expect_err(
            "a degraded mirror record must never authorize clearing a taint, since its parcels \
            may be the only reference to the object",
        );
        assert_durability_taint(
            &error,
            &[vanished_hash.as_str(), record_name.as_str(), "delete it"],
        );
        assert!(taint_utils::read_taints(&forklift).unwrap().recorded.contains(&vanished_path));

        crate::util::file_utils::remove_file(&record).unwrap();
        run_heal().expect(
            "with the record deleted, nothing references the object and heal clears the taint",
        );
        assert!(!taint_utils::read_taints(&forklift).unwrap().recorded.contains(&vanished_path));

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    /// §8.3's degraded-bay counterpart: a torn taint's rescan must refuse rather than silently
    /// downgrade "unknown scope" into a known-but-possibly-incomplete one when a bay's state
    /// cannot be read this run — see `rescan_torn_taint`'s own degraded-bay guard for why there is
    /// no narrower "unproven" remainder to fall back to here, unlike the ordinary (non-torn)
    /// pipeline `heal_must_not_clear_a_taint_whose_only_reference_lived_in_a_degraded_bay` pins.
    ///
    /// Revert the degraded-bay guard in `rescan_torn_taint` (the early `Err` return on a non-empty
    /// `walk.degraded_sources`) and this reddens: the rescan proceeds, finds nothing referenced-and-
    /// absent (bay "b" being the only would-be source), and clears the torn taint outright.
    #[test]
    fn torn_rescan_leaves_the_record_standing_when_a_bay_is_degraded() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let dir = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-torn-rescan-degraded-bay-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        let bay_b_dir = bay_utils::bay_state_dir("b");
        std::fs::create_dir_all(&bay_b_dir).unwrap();
        crate::util::pallet_utils::write_position_for(
            &Checkout::Bay("b".to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        std::fs::write(bay_b_dir.join("consolidation"), b"not a consolidation record\n").unwrap();

        plant_torn_taint(&forklift, &[]);

        let error = run_heal().expect_err(
            "a torn taint's rescan must refuse rather than downgrade to a known-but-possibly-\
            incomplete remainder while a bay's state is unreadable",
        );
        assert_durability_taint(&error, &["\"b\"", "forklift bay remove", "torn"]);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(state.torn, "the original torn record must be left standing, untouched");

        crate::util::file_utils::remove_dir_all(&dir).ok();
    }

    // ---- "not configured" vs "configured but unusable" (design call) ----

    /// `RemoteClient::from_config()` returns the same `Err` shape for two different situations —
    /// nothing is set, or something is set but unreadable/unparseable/unusable. Before this fix,
    /// both `resolve_the_rest`'s `remote_configured` gate and `attempt_heal_driven_refetch`'s own
    /// early return treated the two identically as "not configured," which steers a user whose
    /// remote is merely *broken* toward the heavyweight remedies (clone / reproduce / accept
    /// the loss) — wording that overclaims when a fixable, real remote might still have the
    /// object. This fixture makes the warehouse config file itself unparseable (not merely unset)
    /// and asserts the refusal reports the remote as configured but not asked, naming the file that
    /// could not be read ([`RemoteConsultation::NotAsked`]), never `NotConfigured`'s wording, and
    /// never a connectivity failure a re-run would cure.
    ///
    /// Revert: map a client that cannot be built to `NotConfigured`, or to `ConsultedWithErrors`
    /// → this reddens.
    #[test]
    fn heal_reports_a_broken_remote_config_as_unconsultable_not_unconfigured() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::config_utils;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-broken-remote-config-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        // A real, still-referenced object that vanishes — the ordinary "dangling, remote-refetch-
        // eligible" shape needed to actually reach the `consultation`/`remedy_text` code path
        // this fix touches (mirrors `torn_taint_dangling_remainder_names_exactly_the_
        // referenced_absent_object`'s fixture, complete rather than torn).
        let mut blob_object =
            LooseObjectBuilder::build_blob(&Blob { content: b"referenced content".to_vec() });
        blob_object.store().unwrap();
        let b_hash = blob_object.hash.clone();
        let (folder, file_name) = file_utils::get_path_for_object(&b_hash).unwrap();
        let b_absolute = PathBuf::from(&folder).join(&file_name);
        let b_relative = b_absolute.strip_prefix(&forklift).unwrap().to_path_buf();

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "b.txt".to_string(),
            b_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("references B".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        crate::util::file_utils::remove_file(&b_absolute).unwrap();
        plant_complete_taint(&forklift, &[b_relative.to_str().unwrap()]);

        // A remote IS configured, in the sense that something real is on disk at `remote.url`'s
        // scope — it just cannot be read: the warehouse config file itself is unparseable.
        let config_folder = config_utils::get_warehouse_config_folder();
        std::fs::create_dir_all(&config_folder).unwrap();
        std::fs::write(config_folder.join("warehouse.toml"), "not valid toml {{{\n").unwrap();

        let error = run_heal().expect_err(
            "a genuinely dangling reference must not clear just because the remote config is broken"
        );
        assert_durability_taint(&error, &[b_hash.as_str()]);

        let message = match &error {
            CoreError::Refusal { message, .. } => message.clone(),
            other => panic!("expected a DurabilityTaint refusal, got {:?}", other),
        };
        assert!(
            !message.contains("no remote is configured"),
            "a broken (but real) remote config must never be reported as though nothing were \
            configured: {}",
            message
        );
        assert!(
            message.contains("did not ask the configured remote")
                && message.contains("warehouse.toml")
                && !message.contains("connectivity"),
            "a broken remote config must be reported as configured but not asked, naming the file: {}",
            message
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// A partial warehouse's heal asks only its origin: pointed at another remote, it reports the
    /// refusal and its way out, and fetches nothing, though that remote serves the missing object.
    ///
    /// Revert: build heal's client with `from_config` again → the object is refetched from the
    /// other remote and the heal clears.
    #[test]
    fn a_partial_warehouses_heal_asks_no_remote_but_its_origin() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::config_utils;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-non-origin-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Cache,
        );
        let forklift = forklift_root();

        let content = b"referenced content".to_vec();
        let mut blob_object = LooseObjectBuilder::build_blob(&Blob { content: content.clone() });
        blob_object.store().unwrap();
        let b_hash = blob_object.hash.clone();
        let (folder, file_name) = file_utils::get_path_for_object(&b_hash).unwrap();
        let b_absolute = PathBuf::from(&folder).join(&file_name);
        let b_relative = b_absolute.strip_prefix(&forklift).unwrap().to_path_buf();

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "b.txt".to_string(),
            b_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("references B".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            None,
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        crate::util::file_utils::remove_file(&b_absolute).unwrap();
        plant_complete_taint(&forklift, &[b_relative.to_str().unwrap()]);

        let mut objects = HashMap::new();
        objects.insert(b_hash.clone(), content);
        let other = start_object_remote(objects);
        config_utils::set_value(
            config_utils::KEY_REMOTE_URL,
            &other,
            crate::enums::config_scope::ConfigScope::Warehouse,
        )
        .unwrap();

        let error =
            run_heal().expect_err("the object is not fetched from a remote other than the origin");
        assert_durability_taint(&error, &[b_hash.as_str()]);
        let message = match &error {
            CoreError::Refusal { message, .. } => message.clone(),
            other => panic!("expected a DurabilityTaint refusal, got {:?}", other),
        };
        assert!(message.contains("did not ask the configured remote"), "{}", message);
        assert!(
            message.contains(crate::util::warehouse_utils::TEST_ORIGIN) && message.contains(&other),
            "{}",
            message
        );
        assert!(!b_absolute.exists(), "nothing was fetched from the other remote");

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    // ---- FORK-47 leg 2: pack-health surfacing + heal liveness (I4 surfacing half, I7) ----

    /// (I4, surfacing half — DESIGN.html §3.1.1) An unenumerable (unparseable) pack index is not
    /// only inert (leg 1's `pack_utils::tests::an_unenumerable_index_is_inert` pins that half) but
    /// **surfaced**, unconditionally: `store` lists it with its parse error, and every clean
    /// `forklift heal` run warns about it in `HealOutcome::notes` — even one whose own taint has
    /// nothing to do with it (an ordinary, resolvable pallet-ref taint here).
    ///
    /// Reverts:
    /// - Drop the `pack_health_snapshot`/`quarantine_reason` reads from `store_status` (route it
    ///   back through `load_packs_from_disk(&pack_folder())?.packs` alone) → the
    ///   `unenumerable_indexes` assertion goes red.
    /// - Drop the `pack_health_warning_lines` call in `run`, or stop folding it into the `Ok`
    ///   branch of `run`'s own match on `run_pass`'s result → the heal-notes assertion goes red.
    #[test]
    fn an_unenumerable_pack_index_is_surfaced_by_store_status_and_every_heal_run() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-unenumerable-surfacing-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        // A stray, unparseable index: no corresponding `.pack`, garbage where the magic belongs.
        let pack_folder = pack_utils::pack_folder();
        std::fs::create_dir_all(&pack_folder).unwrap();
        let stray_index = pack_folder.join("stray-corrupt.idx");
        std::fs::write(&stray_index, b"not a pack index, just garbage bytes").unwrap();
        let stray_name = stray_index.file_name().unwrap().to_str().unwrap().to_string();

        assert!(
            pack_utils::store_status()
                .unwrap()
                .unenumerable_indexes
                .iter()
                .any(|issue| issue.index_path.contains(&stray_name)),
            "sanity: store_status must list the stray index as unenumerable before heal ever runs"
        );

        // An ordinary, unrelated, cleanly-resolvable taint (mirrors
        // `heal_restaging_a_tainted_pallet_ref_never_reverts_a_later_legitimate_head_move`'s
        // fixture) — present and readable, so `attempt.all_clean()` is true and `run` never even
        // reaches the closure walk. The pack-health warning must still appear.
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &"0".repeat(64),
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        plant_complete_taint(&forklift, &["pallets/main"]);

        let outcome = run_heal().expect("an ordinary, present, readable taint must clear cleanly");
        assert!(
            outcome.notes.iter().any(|note| note.contains(&stray_name)),
            "a clean heal run must still warn about the unrelated unenumerable index by name: {:?}",
            outcome.notes
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// **T7a** (I7) An orphaned pack pair no longer wedges the whole heal run: a sibling taint
    /// (an intact, present loose-shaped path) still resolves cleanly, and the orphaned pack's own
    /// hash is reported dangling with the quarantine wording naming its surviving index — never
    /// the generic "could not be checked this run" the pre-leg-1 whole-registry-load failure
    /// produced.
    ///
    /// Fixture: pack B holds Y (referenced from a real pallet head's tree, so it does not simply
    /// resolve as unreferenced); the taint records B's `.pack` path *and* a genuinely present loose
    /// object H's path. B's `.pack` is deleted (its `.idx` survives) — before anything in this
    /// fixture ever touches the pack registry, so the very first load already sees the orphan (an
    /// already-cached, already-mmap'd pack keeps serving through `remove_file` on POSIX; see the
    /// sanity assertion below).
    ///
    /// Revert (leg 1's I1 quarantine fallback — restore the bare `?` on `load_pack_pair` in
    /// `pack_utils::load_packs_from_disk`): the pack registry load itself now fails outright, so
    /// `read_object_classified(Y)` returns `Err` (H is unaffected — a content-addressed path
    /// restages directly, without ever consulting the registry) and Y's dangling line degrades to
    /// "could not be checked this run" instead of naming the quarantined index → red.
    #[test]
    fn heal_resolves_siblings_and_names_the_orphan_instead_of_wedging() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::pack_utils::TransportPackBuilder;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-t7a-orphan-sibling-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        // Pack B holds Y — a lone full record in its own pack pair. Orphaned *immediately*,
        // before anything below ever calls `does_object_exist`/`is_in_packs`: that call is the
        // pack registry's first load in this fresh scratch root, and (on POSIX) an already-mmap'd
        // pack keeps serving through a still-live cache entry even after its file is unlinked —
        // see `pack_utils::compact`'s own "release the source packs' mmaps" comment. The orphan
        // must exist before the *first* load, exactly like leg 1's own quarantine fixtures, or the
        // cached registry never sees it and this test would silently exercise the wrong path.
        let y_content = b"Y, B's only object, about to be orphaned".to_vec();
        let y_hash = blake3::hash(&y_content).to_hex().to_string();
        let mut builder = TransportPackBuilder::new(&pack_utils::pack_folder()).unwrap();
        builder.append_full(&y_hash, &y_content).unwrap();
        let artifacts = builder.finish().unwrap();
        assert_eq!(artifacts.len(), 1, "test fixture expects exactly one pack pair for B");
        let b_data_relative = artifacts[0].data_path.strip_prefix(&forklift).unwrap().to_path_buf();
        let b_index_name =
            artifacts[0].index_path.file_name().unwrap().to_str().unwrap().to_string();
        crate::util::file_utils::remove_file(&artifacts[0].data_path).unwrap();

        assert!(
            !pack_utils::is_in_packs(&y_hash).unwrap(),
            "sanity: the very first registry load must already see B as quarantined, not loaded"
        );

        // Y is referenced from a real pallet head's tree — the "still referenced" shape that makes
        // it land in the dangling remainder rather than clear as unreferenced.
        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "y.bin".to_string(),
            y_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();
        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("references Y".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // The sibling: a genuinely present, intact loose object H — unrelated to Y, tainted
        // alongside B's pack path so both are recorded in the same taint file.
        let mut h_blob =
            LooseObjectBuilder::build_blob(&Blob { content: b"H, present and intact".to_vec() });
        h_blob.store().unwrap();
        let (h_folder, h_file_name) = file_utils::get_path_for_object(&h_blob.hash).unwrap();
        let h_relative = PathBuf::from(&h_folder)
            .join(&h_file_name)
            .strip_prefix(&forklift)
            .unwrap()
            .to_path_buf();

        plant_complete_taint(
            &forklift,
            &[b_data_relative.to_str().unwrap(), h_relative.to_str().unwrap()],
        );

        let error = run_heal().expect_err(
            "Y is still referenced through B's now-orphaned pack, so the taint must not fully clear"
        );

        let message = match &error {
            CoreError::Refusal { message, .. } => message.clone(),
            other => panic!("expected a DurabilityTaint refusal, got {:?}", other),
        };
        assert!(message.contains(&y_hash), "the refusal must name Y: {}", message);
        assert!(
            message.contains(&b_index_name),
            "Y's dangling line must name B's surviving index, the quarantine wording (I2): {}",
            message
        );
        assert!(
            !message.contains("could not be checked this run"),
            "Y must never degrade to the generic could-not-be-checked wording once quarantined: {}",
            message
        );

        // The sibling H actually resolved: the taint record left standing no longer names it.
        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(
            !state.recorded.contains(&h_relative),
            "H (present, intact, unrelated to B) must have restaged cleanly and left the remainder"
        );
        assert!(
            state.recorded.contains(&b_data_relative),
            "B's pack data path must remain the unresolved remainder"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// **T7b** (I7, the Finding-1 discriminator) A stray, unparseable pack index sitting in the
    /// store must never wedge an otherwise-ordinary heal run: a taint whose candidate is genuinely
    /// vanished and unreferenced still clears, exactly as it would with no broken index present at
    /// all.
    ///
    /// Fixture disjointness: the corrupt index never parses, so it cannot possibly *name* any
    /// hash, including the candidate's — the discrimination below is purely poison-vs-no-poison,
    /// never an accidental membership overlap.
    ///
    /// Revert (re-add an `Absent → Err` poison on any non-empty `unenumerable` set at the single
    /// `Absent` gate in `file_utils::read_object_classified`): the candidate's classified read
    /// becomes `Err`, `resolve_the_rest`'s truly-missing loop takes the `Err` arm ("could not be
    /// checked this run") instead of `Absent`, the candidate never reaches the closure walk, and
    /// the taint stands instead of clearing → `run_heal()` returns `Err` instead of `Ok` → red.
    #[test]
    fn a_stray_unparseable_index_never_wedges_heal() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir()
            .join(format!("forklift-recovery-utils-t7b-stray-unenumerable-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        let forklift = forklift_root();

        // A stray, unparseable index — unrelated to (and incapable of naming) the candidate below.
        let pack_folder = pack_utils::pack_folder();
        std::fs::create_dir_all(&pack_folder).unwrap();
        std::fs::write(pack_folder.join("stray-corrupt.idx"), b"garbage, not a real index")
            .unwrap();

        // A candidate that is genuinely vanished (never written) and unreferenced by anything
        // durable — the taint records its loose fan-out path directly, with nothing ever written
        // there and no pallet/tree/tag/park/consolidation pointing at its hash.
        let candidate_hash = "f".repeat(64);
        let (folder, file_name) = file_utils::get_path_for_object(&candidate_hash).unwrap();
        let candidate_relative =
            PathBuf::from(&folder).join(&file_name).strip_prefix(&forklift).unwrap().to_path_buf();
        plant_complete_taint(&forklift, &[candidate_relative.to_str().unwrap()]);

        let outcome = run_heal().expect(
            "a vanished-and-unreferenced candidate must clear despite an unrelated unenumerable \
            index — an unparseable index must never poison the Absent gate",
        );
        assert!(
            outcome.resolved.iter().any(|h| h == &candidate_hash),
            "the candidate must resolve as vanished-and-unreferenced: {:?}",
            outcome.resolved
        );

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(state.recorded.is_empty(), "the taint must be fully cleared");

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (§2a implementation note, closed per review) Pack-health warnings are warehouse *state*,
    /// not part of the heal verdict — they must survive a `DurabilityTaint` refusal exactly like
    /// they survive a clean `Ok`. Without this, a genuinely degraded warehouse (a broken index
    /// **and** a standing taint heal cannot resolve) is precisely the case an operator staring at
    /// the refusal never learns about the broken index at all — the one case this warning matters
    /// most, since an unenumerable/quarantined index is otherwise inert and never itself causes a
    /// refusal.
    ///
    /// Fixture: a stray, unparseable `.idx` (unrelated to, and incapable of naming, anything
    /// below) plus a candidate that is vanished-and-*referenced* (a real pallet head's tree points
    /// at it, and it is never written anywhere) — the shape that makes `run_heal()` refuse rather
    /// than clear, so this pins the refusal path specifically, not the already-covered success
    /// path (`an_unenumerable_pack_index_is_surfaced_by_store_status_and_every_heal_run`).
    ///
    /// Revert (stop threading `pack_warnings` into the refusal — drop the `Err` arm's
    /// `with_pack_warnings` call in `run`, e.g. `Err(error) => Err(error)`): the refusal's message
    /// no longer names the stray index → red.
    #[test]
    fn heal_surfaces_pack_index_warnings_even_when_it_refuses() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-warnings-survive-refusal-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        // A stray, unparseable index — unrelated to (and incapable of naming) anything below.
        let pack_folder = pack_utils::pack_folder();
        std::fs::create_dir_all(&pack_folder).unwrap();
        std::fs::write(pack_folder.join("stray-corrupt.idx"), b"garbage, not a real index")
            .unwrap();
        assert!(
            pack_utils::store_status()
                .unwrap()
                .unenumerable_indexes
                .iter()
                .any(|issue| issue.index_path.contains("stray-corrupt.idx")),
            "sanity: store_status must already list the stray index as unenumerable"
        );

        // A candidate that is genuinely vanished (never written) but still *referenced* from a
        // real pallet head's tree — the shape that makes the taint stay dangling rather than
        // clear, so `run_heal()` refuses.
        let candidate_hash = "b".repeat(64);
        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            "vanished.bin".to_string(),
            candidate_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&root_tree);
        tree_object.store().unwrap();
        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("references the vanished candidate".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let (folder, file_name) = file_utils::get_path_for_object(&candidate_hash).unwrap();
        let candidate_relative =
            PathBuf::from(&folder).join(&file_name).strip_prefix(&forklift).unwrap().to_path_buf();
        plant_complete_taint(&forklift, &[candidate_relative.to_str().unwrap()]);

        let error = run_heal().expect_err(
            "a vanished-and-referenced candidate must not clear — this fixture needs a refusal",
        );

        let message = match &error {
            CoreError::Refusal { message, .. } => message.clone(),
            other => panic!("expected a DurabilityTaint refusal, got {:?}", other),
        };
        assert!(
            message.contains(&candidate_hash),
            "sanity: the refusal must still name the actual dangling candidate: {}",
            message
        );
        assert!(
            message.contains("stray-corrupt.idx"),
            "the refusal must also name the unrelated stray index — pack-health warnings must \
            survive a refusal, not only a clean Ok: {}",
            message
        );
        assert!(
            message.contains("Pack index problems in this store (clear each as its line says): "),
            "the pack-health warning must be in a clearly-separated section, never read as the \
            refusal's own cause: {}",
            message
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (Code review finding 3) Pack-health gathering is advisory, decorating the recovery verb —
    /// it must never itself block that verb: a transient failure reading the pack folder must
    /// degrade to an honest fallback line, not refuse the whole heal run before it has even looked
    /// at the taint.
    ///
    /// Fixture (portable, no fault hooks): the pack-folder path is a **regular file** instead of a
    /// directory, so `std::fs::read_dir` fails with a real, non-`NotFound` error on every
    /// platform — `load_packs_from_disk` cannot treat "not a directory" as "no packs yet". An
    /// ordinary, present, ref-shaped taint (never itself touches the pack registry to restage)
    /// gives heal real work to do independent of the broken pack folder.
    ///
    /// Revert: restore `pack_health_warning_lines().map_err(|e| read_failure_refusal(&root, &e))?`
    /// in `run` (drop the degrade-to-fallback-line match) → heal refuses at entry, before ever
    /// reading the taint → the "returns an outcome" assertion goes red.
    #[test]
    fn a_pack_folder_read_failure_degrades_heal_instead_of_refusing_it() {
        use crate::globals::StorageRootScope;

        let _serial = lock_activation();
        taint_utils::activate();

        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-pack-folder-read-failure-{}",
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = forklift_root();

        // The pack folder path is a regular file, not a directory — `read_dir` on it fails with a
        // real error (never `NotFound`, so `load_packs_from_disk` cannot treat it as "no packs").
        let pack_folder = pack_utils::pack_folder();
        std::fs::create_dir_all(pack_folder.parent().unwrap()).unwrap();
        std::fs::write(&pack_folder, b"not a directory").unwrap();

        // An ordinary, present, ref-shaped taint — `restage_object` never queries the pack
        // registry for a non-content-addressed path — so heal has real work to do, independent
        // of the broken pack folder.
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &"0".repeat(64),
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        plant_complete_taint(&forklift, &["pallets/main"]);

        let outcome = run_heal().expect(
            "a broken pack folder is advisory-only; it must never refuse the recovery verb itself",
        );
        assert!(
            outcome
                .notes
                .iter()
                .any(|note| note.contains("pack health could not be determined this run")),
            "the degrade fallback line must be reported, not silently dropped: {:?}",
            outcome.notes
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// A fresh warehouse whose staging registers `keys`, each with a one-entry shard.
    fn staged_warehouse(name: &str, keys: &[&str]) -> (PathBuf, crate::globals::StorageRootScope) {
        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-{}-{}",
            name,
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let shards = keys
            .iter()
            .map(|key| {
                let mut inventory = crate::model::inventory::Inventory::new();
                inventory.add_item(crate::model::inventory::InventoryItem {
                    metadata_change_timestamp: 0,
                    content_change_timestamp: 0,
                    device: 0,
                    inode: 0,
                    item_type: DirEntryType::Normal,
                    user_id: 0,
                    group_id: 0,
                    file_size: 0,
                    hash: "a".repeat(64),
                    file_name_length: "file.txt".len() as u64,
                    state: crate::enums::inventory_item_state::InventoryItemState::Normal,
                    name: "file.txt".to_string(),
                });
                (key.to_string(), inventory)
            })
            .collect();
        crate::util::operation_utils::raise_for_fixture();
        inventory_utils::replace_all_inventories(&shards).unwrap();

        (root, scope)
    }

    fn shard_data_path(key: &str) -> PathBuf {
        file_utils::get_path_inventory_root()
            .join(file_utils::shard_folder_relative(key))
            .join(file_utils::FILE_NAME_INVENTORY_DATA)
    }

    /// A shard's path no longer spells its directory, so a walker error names the directory by
    /// the registered key whose address the shard is at, or says that none is.
    #[test]
    fn a_walker_error_names_the_directory_a_shard_belongs_to() {
        let (root, _scope) = staged_warehouse("walker-names-key", &["", "docs"]);
        let inventory_root = file_utils::get_path_inventory_root();

        std::fs::write(shard_data_path("docs"), b"not a shard").unwrap();
        let error = walk_shard_files(&inventory_root, &mut Vec::new()).unwrap_err();
        assert!(error.contains("parsing the inventory of folder \"docs\""), "{}", error);

        crate::util::file_utils::remove_dir_all(shard_data_path("docs").parent().unwrap()).unwrap();
        std::fs::create_dir_all(shard_data_path("ghost").parent().unwrap()).unwrap();
        std::fs::write(shard_data_path("ghost"), b"not a shard").unwrap();
        let error = walk_shard_files(&inventory_root, &mut Vec::new()).unwrap_err();
        assert!(error.contains("which matches no registered directory"), "{}", error);
        assert!(!error.contains("ghost"), "{}", error);

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// An inventory root that is a link to a folder out of reach holds an unknown set of shards, so
    /// a walk that must see every one of them fails rather than find none.
    #[test]
    fn a_walk_over_an_inventory_root_out_of_reach_fails() {
        let (root, _scope) = staged_warehouse("walker-root-out-of-reach", &["", "docs"]);
        let inventory_root = file_utils::get_path_inventory_root();
        file_utils::rename(&inventory_root, root.join("drive")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("unmounted"), &inventory_root).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(root.join("unmounted"), &inventory_root).unwrap();

        let error =
            walk_shard_files(&inventory_root, &mut Vec::new()).expect_err("an unreachable root");
        assert!(error.contains("does not resolve to a folder"), "{error}");
        assert!(
            error.contains(&format!("belongs to the checkout \"{}\"", root.to_string_lossy())),
            "{error}"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// Without a storage root, as in the main tree's CLI, the state folder is the relative
    /// `.forklift`, and the checkout a refusal names is still the absolute folder holding it.
    #[test]
    fn a_relative_main_tree_names_its_checkout_absolutely() {
        let owner = staging_area_owner(&forklift_root().join(FOLDER_NAME_INVENTORY_ROOT));

        let checkout = std::env::current_dir().unwrap();
        assert!(
            owner.contains(&format!("belongs to the checkout \"{}\"", checkout.to_string_lossy())),
            "{owner}"
        );
    }

    /// A link in the store stops a walk rather than be followed, whether it stands in for a shard's
    /// folder or its data file: a valid shard behind it is never counted as staged.
    #[test]
    fn a_walker_never_follows_a_link_in_the_store() {
        for level in ["slot", "data"] {
            let (root, _scope) = staged_warehouse(&format!("walker-link-{level}"), &["", "docs"]);
            let data = shard_data_path("docs");
            let linked =
                if level == "slot" { data.parent().unwrap().to_path_buf() } else { data.clone() };

            let outside = root.join("outside");
            file_utils::rename(&linked, &outside).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&outside, &linked).unwrap();
            #[cfg(windows)]
            if level == "slot" {
                std::os::windows::fs::symlink_dir(&outside, &linked).unwrap();
            } else {
                std::os::windows::fs::symlink_file(&outside, &linked).unwrap();
            }

            let mut hashes = Vec::new();
            let walked = walk_shard_files(&file_utils::get_path_inventory_root(), &mut hashes);

            let error = walked.expect_err(level);
            assert!(error.contains("is a link") && error.contains("unload ."), "{level}: {error}");
            assert!(
                error.contains(&format!("belongs to the checkout \"{}\"", root.to_string_lossy())),
                "{level}: {error}"
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_walker_read_error_names_the_directory_a_shard_belongs_to() {
        use std::os::unix::fs::PermissionsExt;

        let (root, _scope) = staged_warehouse("walker-read-names-key", &["", "docs"]);
        let data = shard_data_path("docs");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Root reads through any mode, so there is no read error to name.
        if std::fs::read(&data).is_err() {
            let error = walk_shard_files(&file_utils::get_path_inventory_root(), &mut Vec::new())
                .unwrap_err();
            assert!(error.contains("reading the inventory of folder \"docs\""), "{}", error);
        }

        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o644)).unwrap();
        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// Heal's note on a vanished shard names its directory when a registered key addresses it,
    /// and otherwise says it matches none, whether the key was never registered or was
    /// unregistered since.
    #[test]
    fn heal_names_the_directory_of_a_vanished_shard_or_says_none_matches() {
        let _serial = lock_activation();
        taint_utils::activate();

        let (root, _scope) = staged_warehouse("heal-names-key", &["", "docs", "old"]);
        inventory_utils::remove_inventories_under("old").unwrap();
        crate::util::file_utils::remove_file(shard_data_path("docs")).unwrap();

        let relative = |key: &str| {
            shard_data_path(key)
                .strip_prefix(forklift_root())
                .unwrap()
                .to_string_lossy()
                .into_owned()
        };
        let (docs, never, old) = (relative("docs"), relative("never"), relative("old"));
        plant_complete_taint(&forklift_root(), &[&docs, &never, &old]);

        let outcome = run_heal().expect("vanished shards never block clearing a taint");
        let note_for = |path: &str| {
            outcome
                .notes
                .iter()
                .find(|note| note.contains(path))
                .cloned()
                .unwrap_or_else(|| panic!("no note for {}: {:?}", path, outcome.notes))
        };

        assert!(note_for(&docs).contains("inventory of folder \"docs\""), "{}", note_for(&docs));
        for path in [&never, &old] {
            assert!(
                note_for(path).contains("it matches no registered directory"),
                "{}",
                note_for(path)
            );
        }

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    // ---- FORK-217: a node only an unreadable pack index might hold ----

    /// A fresh, empty scratch root for one arm of an unreadable-index test.
    fn unreadable_scratch(name: &str, how: pack_utils::tests::Unreadable) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-{}-{:?}-{}",
            name,
            how,
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// What is wrong with a targeted walk over a node only an unreadable index holds, if anything:
    /// the target beneath it must not read referenced (the walk cannot see it), and the node must
    /// be named in `unwalked`, which is what keeps heal from calling the target unreferenced.
    fn unwalked_outcome(
        how: pack_utils::tests::Unreadable,
        unreadable: &str,
        target: &str,
    ) -> Option<String> {
        let targets: BTreeSet<String> = [target.to_string()].into_iter().collect();
        match closure_references_any(&targets) {
            Err(error) => {
                Some(format!("{:?}: the walk must not fail on an unreadable node: {}", how, error))
            }
            Ok(walk) if walk.hashes.contains(target) => Some(format!(
                "{:?}: sanity: the target is beneath the unreadable node, out of sight",
                how
            )),
            Ok(walk) if !walk.unwalked.iter().any(|note| note.contains(unreadable)) => {
                Some(format!(
                    "{:?}: the walk must name {} as unwalked, got {:?}",
                    how, unreadable, walk.unwalked
                ))
            }
            Ok(_) => None,
        }
    }

    /// One stray index can hold back every absent boundary of a sparse warehouse, so the notes are
    /// one per reason, each naming at most `MAX_NAMED_DANGLING` objects.
    ///
    /// Mutation: one note per node (the pre-grouping shape) → 21 notes, not 2 (red).
    #[test]
    fn unwalked_notes_are_one_per_reason_and_capped() {
        let mut unwalked = BTreeMap::new();
        for n in 0..20 {
            unwalked
                .insert(format!("{:064x}", n), "possibly held by pack index \"a.idx\"".to_string());
        }
        unwalked.insert("f".repeat(64), "named by pack index \"b.idx\"".to_string());

        let notes = unwalked_notes(&unwalked);
        assert_eq!(notes.len(), 2, "{:?}", notes);
        let a = notes.iter().find(|note| note.contains("a.idx")).unwrap();
        assert!(
            a.starts_with("20 object(s)")
                && a.contains(&format!("{:064x}", MAX_NAMED_DANGLING - 1)),
            "{}",
            a
        );
        assert!(
            !a.contains(&format!("{:064x}", MAX_NAMED_DANGLING)) && a.ends_with(" and 4 more."),
            "{}",
            a
        );
        let b = notes.iter().find(|note| note.contains("b.idx")).unwrap();
        assert!(
            b.starts_with("1 object(s)") && b.ends_with(&format!("\"{}\".", "f".repeat(64))),
            "{}",
            b
        );
    }

    /// (FORK-194) The warning for a damaged pack names `forklift store compact --all` as the repack that
    /// salvages it, and says what it means when that repack keeps the pack or refuses.
    ///
    /// Revert: restore the wording that named no salvage → red.
    #[test]
    fn the_damaged_pack_warning_names_the_salvaging_repack() {
        use crate::globals::StorageRootScope;
        use crate::util::gc_utils::tests::store_chunk;
        use crate::util::pack_utils::tests::{Unreadable, pack_as_unreadable};

        let dir = unreadable_scratch("damaged-pack-warning", Unreadable::CorruptBucket);
        let lines = {
            let _scope = StorageRootScope::enter(&dir);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let chunk = store_chunk(b"a chunk in a damaged pack");
            pack_as_unreadable(&chunk, Unreadable::CorruptBucket);
            pack_health_warning_lines(&pack_utils::IndexRebuild::default(), &IndexRebuildRun::Ran)
                .unwrap()
        };
        crate::util::file_utils::remove_dir_all(&dir).ok();

        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].contains("is damaged"), "{}", lines[0]);
        assert!(
            lines[0].contains(
                "\"forklift store compact --all\" salvages what the pack's data file still holds"
            ),
            "{}",
            lines[0]
        );
        assert!(
            lines[0].contains("refuses because the pack could not be completely salvaged"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("cannot be recovered from this store"), "{}", lines[0]);
    }

    /// Mutation: in `drain_parcel_queue`, read `Descent::Unwalkable` as `Absent` → the head parcel
    /// is skipped silently and `unwalked` stays empty (red).
    #[test]
    fn the_walk_names_a_parcel_only_an_unreadable_index_holds_as_unwalked() {
        use crate::globals::StorageRootScope;
        use crate::util::gc_utils::tests::{store_root_parcel, store_tree};
        use crate::util::pack_utils::tests::{for_each_unreadable, pack_as_unreadable};

        for_each_unreadable(|how| {
            let dir = unreadable_scratch("walk-unreadable-parcel", how);
            let failure = {
                let _scope = StorageRootScope::enter(&dir);
                crate::util::warehouse_utils::mark_for_test(
                    crate::util::warehouse_utils::WarehouseMode::Full,
                );
                let target = "9".repeat(64);
                let root_tree = store_tree(&[("x.bin", &target, DirEntryType::Normal)]);
                let parcel = store_root_parcel(&root_tree);
                pack_as_unreadable(&parcel, how);

                unwalked_outcome(how, &parcel, &target)
            };
            crate::util::file_utils::remove_dir_all(&dir).ok();
            failure
        });
    }

    /// Mutation: in `check_leaf`, read `Descent::Unwalkable` as `Absent` → the recipe is skipped
    /// silently and `unwalked` stays empty (red).
    #[test]
    fn the_walk_names_a_recipe_only_an_unreadable_index_holds_as_unwalked() {
        use crate::globals::StorageRootScope;
        use crate::util::gc_utils::tests::{
            store_chunk, store_recipe, store_root_parcel, store_tree,
        };
        use crate::util::pack_utils::tests::{for_each_unreadable, pack_as_unreadable};

        for_each_unreadable(|how| {
            let dir = unreadable_scratch("walk-unreadable-recipe", how);
            let failure = {
                let _scope = StorageRootScope::enter(&dir);
                crate::util::warehouse_utils::mark_for_test(
                    crate::util::warehouse_utils::WarehouseMode::Full,
                );
                let chunk = store_chunk(b"chunk under an unreadable recipe");
                let recipe = store_recipe(&[(chunk.clone(), 32)]);
                let root_tree = store_tree(&[("big.bin", &recipe, DirEntryType::NormalChunked)]);
                store_root_parcel(&root_tree);
                pack_as_unreadable(&recipe, how);

                unwalked_outcome(how, &recipe, &chunk)
            };
            crate::util::file_utils::remove_dir_all(&dir).ok();
            failure
        });
    }

    /// Store `main` → root tree → `web` subtree → `x.bin` = `target`, and leave the subtree held
    /// only by an unreadable index. Returns the subtree's hash. The bay gets a position file, so
    /// its saved state reads cleanly and the unreadable subtree is the only gap in the walk.
    fn plant_target_beneath_an_unreadable_tree(
        how: pack_utils::tests::Unreadable,
        target: &str,
    ) -> String {
        use crate::util::gc_utils::tests::{store_root_parcel, store_tree};

        let web_tree = store_tree(&[("x.bin", target, DirEntryType::Normal)]);
        let root_tree = store_tree(&[("web", &web_tree, DirEntryType::Tree)]);
        store_root_parcel(&root_tree);
        crate::util::pallet_utils::write_position(&crate::util::pallet_utils::BayPosition::new(
            "main", None,
        ))
        .unwrap();
        pack_utils::tests::pack_as_unreadable(&web_tree, how);
        web_tree
    }

    /// Heal says where a rebuilt index's replaced copy was kept, and, for an index put in place
    /// whose folder could not be synced, that it is in place, the sync's error, and that a taint
    /// records it only when the error does not say its record failed.
    /// Revert: drop the unsynced lines → the last two lines are missing, red; say a taint records
    /// every one → the unrecorded line claims it, red.
    #[test]
    fn the_rebuild_lines_name_an_unsynced_index_and_where_its_old_copy_is() {
        let unrecorded = "EIO (additionally, while recording a durability taint for the affected object(s): ENOSPC)";
        let rebuild = pack_utils::IndexRebuild {
            rebuilt: vec![
                (PathBuf::from("p/a.idx"), Some(PathBuf::from("p/a.idx.damaged-7"))),
                (PathBuf::from("p/b.idx"), None),
            ],
            unsynced: vec![
                (PathBuf::from("p/a.idx"), "EIO".to_string()),
                (PathBuf::from("p/b.idx"), unrecorded.to_string()),
            ],
            ..pack_utils::IndexRebuild::default()
        };

        assert_eq!(index_rebuild_lines(&rebuild), vec![
            "pack index \"p/a.idx\" was rebuilt from its data file; the index it replaced was kept as \"p/a.idx.damaged-7\"".to_string(),
            "pack index \"p/b.idx\" was rebuilt from its data file".to_string(),
            "pack index \"p/a.idx\" is in place, but its folder could not be synced after it: EIO; a durability taint recorded it".to_string(),
            format!("pack index \"p/b.idx\" is in place, but its folder could not be synced after it: {}", unrecorded),
        ]);
    }

    /// FORK-217: a vanished object whose only reference lies beneath a tree only an unreadable
    /// index holds must stay tainted. gc refuses at that tree rather than collect beneath it, so
    /// the walk has not shown the object unreferenced. The record is checked first, since clearing
    /// it is the loss the refusal exists to prevent.
    ///
    /// Mutations, each red on its own: in `walk_tree`, read `Descent::Unwalkable` as `Absent` (the
    /// tree is skipped silently); or drop `walk.unwalked` from `resolve_the_rest`'s
    /// `incomplete_reasons` (the unwalked tree no longer blocks the clear). Either way heal clears
    /// the taint.
    #[test]
    fn heal_keeps_a_taint_whose_only_reference_lies_beneath_an_unreadable_tree() {
        use crate::globals::StorageRootScope;
        use crate::util::pack_utils::tests::{for_each_unreadable, heal_rebuilds};

        let _serial = lock_activation();
        taint_utils::activate();

        for_each_unreadable(|how| {
            let dir = unreadable_scratch("heal-unreadable-tree", how);
            let failure = {
                let _scope = StorageRootScope::enter(&dir);
                crate::util::warehouse_utils::mark_for_test(
                    crate::util::warehouse_utils::WarehouseMode::Full,
                );
                let forklift = forklift_root();
                let vanished_hash = "9".repeat(64);
                let web_tree = plant_target_beneath_an_unreadable_tree(how, &vanished_hash);

                let vanished_path = loose_remainder_path(&forklift, &vanished_hash).unwrap();
                plant_complete_taint(&forklift, &[vanished_path.to_str().unwrap()]);

                let result = run_heal();
                let state = taint_utils::read_taints(&forklift).unwrap();
                if !state.recorded.contains(&vanished_path) {
                    Some(format!(
                        "{:?}: heal cleared {}, which the unreadable tree references",
                        how, vanished_hash
                    ))
                } else {
                    match result {
                        Ok(_) => Some(format!(
                            "{:?}: heal must refuse while the tree is unreadable",
                            how
                        )),
                        Err(CoreError::Refusal { code, message, .. }) => {
                            if message.contains("saved state could not be read") {
                                Some(format!(
                                    "{:?}: sanity: the bay's saved state must read cleanly: {}",
                                    how, message
                                ))
                            } else if code != RefusalCode::DurabilityTaint {
                                Some(format!("{:?}: wrong code {:?}: {}", how, code, message))
                            } else if heal_rebuilds(how) {
                                // Heal rebuilt the index first, so the tree reads and names the
                                // vanished object as still referenced.
                                (!(message.contains(&vanished_hash) && message.contains("vanished and still referenced")
                                    && message.contains("was rebuilt from its data file")))
                                    .then(|| format!("{:?}: the rebuilt tree must name the object as referenced: {}", how, message))
                            } else if !(message.contains(&vanished_hash)
                                && message.contains(&web_tree)
                                && message.contains("could not confirm it is safe to drop"))
                            {
                                Some(format!(
                                    "{:?}: the refusal must name the object, the unreadable tree and \
                                    that it is unconfirmed: {}",
                                    how, message
                                ))
                            } else {
                                None
                            }
                        }
                        Err(other) => {
                            Some(format!("{:?}: expected a refusal, got {:?}", how, other))
                        }
                    }
                }
            };
            crate::util::file_utils::remove_dir_all(&dir).ok();
            failure
        });
    }

    /// FORK-217, the torn rescan: an enumeration that could not descend a node is no more complete
    /// than one that skipped a bay, so the torn record must be left standing.
    ///
    /// Mutation: drop `walk.unwalked` from `rescan_torn_taint`'s `incomplete_reasons` → the rescan
    /// finds nothing absent (the tree is unwalked, not absent) and replaces the torn record with an
    /// empty one (red).
    #[test]
    fn torn_rescan_leaves_the_record_standing_over_an_unreadable_tree() {
        use crate::globals::StorageRootScope;
        use crate::util::pack_utils::tests::{for_each_unreadable, heal_rebuilds};

        let _serial = lock_activation();
        taint_utils::activate();

        for_each_unreadable(|how| {
            let dir = unreadable_scratch("torn-unreadable-tree", how);
            let failure = {
                let _scope = StorageRootScope::enter(&dir);
                crate::util::warehouse_utils::mark_for_test(
                    crate::util::warehouse_utils::WarehouseMode::Full,
                );
                let forklift = forklift_root();
                let web_tree = plant_target_beneath_an_unreadable_tree(how, &"9".repeat(64));
                plant_torn_taint(&forklift, &[]);

                let result = run_heal();
                let state = taint_utils::read_taints(&forklift).unwrap();
                if heal_rebuilds(how) {
                    // Heal rebuilt the index first, so the rescan finishes and records exactly what
                    // the tree still references.
                    let vanished = format!("objects/99/{}", "9".repeat(62));
                    (state.torn || state.recorded.len() != 1 || !state.recorded.iter().any(|path| *path == vanished) || result.is_ok())
                        .then(|| format!("{:?}: the rescan over the rebuilt index must record the vanished object: {:?}", how, state.recorded))
                } else if !state.torn {
                    Some(format!(
                        "{:?}: the torn record must be left standing, got {:?}",
                        how, state.recorded
                    ))
                } else {
                    match result {
                        Ok(_) => Some(format!(
                            "{:?}: the rescan must refuse while the tree is unreadable",
                            how
                        )),
                        Err(CoreError::Refusal { message, .. })
                            if message.contains("saved state could not be read") =>
                        {
                            Some(format!(
                                "{:?}: sanity: the bay's saved state must read cleanly: {}",
                                how, message
                            ))
                        }
                        Err(CoreError::Refusal { message, .. })
                            if !(message.contains(&web_tree) && message.contains("torn")) =>
                        {
                            Some(format!(
                                "{:?}: the refusal must name the unreadable tree: {}",
                                how, message
                            ))
                        }
                        Err(_) => None,
                    }
                }
            };
            crate::util::file_utils::remove_dir_all(&dir).ok();
            failure
        });
    }

    // FORK-333: signature tables and sidecars under recovery.

    /// A fresh, activated, full-mode storage root for a signature recovery test, entered.
    fn enter_signature_heal_root(name: &str) -> (PathBuf, crate::globals::StorageRootScope) {
        let root = std::env::temp_dir().join(format!(
            "forklift-recovery-utils-{}-{}",
            name,
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        std::fs::create_dir_all(pack_utils::pack_folder()).unwrap();
        (root, scope)
    }

    /// A well-formed signature (never verified here).
    fn some_signature() -> Vec<u8> {
        let mut bytes = vec![1, 8];
        bytes.extend_from_slice(b"test-key");
        bytes.push(64);
        bytes.extend_from_slice(&[5; 64]);
        bytes
    }

    /// (xiii) The torn rescan knows a signature table: it restages it with the packs.
    ///
    /// Revert: drop the `.sigs` extension from `walk_pack_paths` → the table is not restaged → red.
    #[test]
    fn a_torn_rescan_restages_a_signature_table() {
        let _serial = lock_activation();
        taint_utils::activate();
        let (root, _scope) = enter_signature_heal_root("torn-sigs");
        let forklift = forklift_root();

        let hash = "ab".repeat(32);
        let entries = vec![(pack_utils::hash_to_bytes(&hash).unwrap(), some_signature())];
        let name = format!(
            "{}.{}",
            signature_table::table_id(&entries),
            signature_table::FILE_EXTENSION_SIGNATURE_TABLE
        );
        std::fs::write(pack_utils::pack_folder().join(name), signature_table::build(&entries))
            .unwrap();

        plant_torn_taint(&forklift, &[]);
        let outcome = run_heal().expect("a torn taint over an intact store must clear");

        // The rescan reports counts, not paths: the table is the only pack-folder file here.
        assert!(
            outcome
                .notes
                .iter()
                .any(|note| note.contains("1 pack file(s)") && note.contains("of which 1 were")),
            "the torn rescan must restage the table: {:?}",
            outcome.notes
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (xv) A recorded signature table that has vanished resolves with a note naming the loss and
    /// leaves no taint standing; a compaction's table that vanished before its sweep ran loses no
    /// signature, since the sidecars it would have replaced are still there.
    ///
    /// Revert: classify a vanished table into the gating remainder (as an unrecognized path) →
    /// heal refuses → red.
    #[test]
    fn heal_resolves_a_vanished_signature_table_with_a_loss_note() {
        let _serial = lock_activation();
        taint_utils::activate();
        let (root, _scope) = enter_signature_heal_root("vanished-sigs");
        let forklift = forklift_root();

        let hash = "cd".repeat(32);
        sign_utils::store_raw_parcel_signature(&hash, &some_signature()).unwrap();
        let relative = format!("objects/pack/{}.sigs", "e".repeat(64));
        plant_complete_taint(&forklift, &[&relative]);

        let outcome = run_heal().expect("a vanished signature table must not gate the store");

        assert!(
            outcome.resolved.iter().any(|path| path.replace('\\', "/") == relative),
            "{:?}",
            outcome.resolved
        );
        assert!(
            outcome
                .notes
                .iter()
                .any(|note| note.contains("signature table") && note.contains("lost locally")),
            "{:?}",
            outcome.notes
        );
        assert!(
            taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
            "no taint may stand"
        );
        assert_eq!(
            sign_utils::load_raw_parcel_signature(&hash).unwrap(),
            Some(some_signature()),
            "the sidecar the table would have replaced still answers"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// (xvii) A recorded loose signature sidecar that has vanished, with no table holding its
    /// parcel, resolves with the same loss note and leaves no taint standing.
    ///
    /// Revert: leave a `.sig` path unrecognized in `classify_vanished` → heal refuses → red.
    #[test]
    fn heal_resolves_a_vanished_signature_sidecar_with_a_loss_note() {
        let _serial = lock_activation();
        taint_utils::activate();
        let (root, _scope) = enter_signature_heal_root("vanished-sig");
        let forklift = forklift_root();

        let hash = "ef".repeat(32);
        let relative = format!("objects/{}/{}.sig", &hash[..2], &hash[2..]);
        plant_complete_taint(&forklift, &[&relative]);

        let outcome = run_heal().expect("a vanished signature sidecar must not gate the store");

        assert!(
            outcome.resolved.iter().any(|path| path.replace('\\', "/") == relative),
            "{:?}",
            outcome.resolved
        );
        assert!(
            outcome.notes.iter().any(|note| note.contains(&hash) && note.contains("lost locally")),
            "{:?}",
            outcome.notes
        );
        assert!(
            taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
            "no taint may stand"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// FORK-617: a run that resolves one record with a note and keeps another refuses carrying the
    /// note, since the rewrite has already dropped the resolved record and no later run sees it.
    /// So does a run whose rewrite fails on the taint folder's second sync, the one after it
    /// removed the old record (unix only: a folder sync is a no-op elsewhere).
    ///
    /// Revert: refuse with no notes in `resolve_the_rest`'s dangling refusal → the first case is
    /// red; drop them from its rewrite-failure refusal → the second case is red.
    #[test]
    fn a_refusing_heal_carries_the_notes_of_what_it_resolved() {
        let cases: &[(&str, bool)] = &[
            ("dangling", false),
            #[cfg(unix)]
            ("sync-fails", true),
        ];
        for &(case, sync_fails) in cases {
            let _serial = lock_activation();
            taint_utils::activate();
            let (root, _scope) = enter_signature_heal_root(&format!("refusal-notes-{}", case));
            let forklift = forklift_root();

            let hash = "e1".repeat(32);
            let sidecar = format!("objects/{}/{}.sig", &hash[..2], &hash[2..]);
            let kept = "something/unexpected.txt";
            plant_complete_taint(&forklift, &[&sidecar, kept]);

            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let refused = {
                // The first sync of the taint folder is the remainder's own; the second is the
                // one after the old record's removal.
                let _fault = sync_fails.then(|| {
                    file_utils::SyncDirFaultGuard::failing_exactly_after(&forklift.join("taint"), 1)
                });
                runtime.block_on(run(None)).expect_err("heal refuses")
            };

            match sync_fails {
                false => assert_durability_taint(&refused.error, &[kept]),
                true => assert_durability_taint(&refused.error, &["making it durable"]),
            }
            assert!(
                refused
                    .notes
                    .iter()
                    .any(|note| note.contains(&format!("parcel {}'s signature", hash))
                        && note.contains("lost locally")),
                "{}: the refusal must carry the resolved sidecar's note: {:?}",
                case,
                refused.notes
            );
            assert_eq!(
                taint_utils::read_taints(&forklift).unwrap().recorded,
                [PathBuf::from(kept)].into_iter().collect(),
                "{}: the sidecar's record is resolved and gone; only the unrecognized path stays",
                case
            );

            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }

    /// A recorded path that is a link, even a dangling one, is never read through: heal refuses,
    /// names the link and keeps the taint. Once it is no longer a link, heal reads it again, here
    /// as a vanished sidecar that clears.
    ///
    /// Revert: drop the `link_under_root` guard in `restage_object` → the dangling link reads as
    /// vanished and the first heal clears → red.
    #[test]
    fn heal_refuses_a_linked_recorded_path_until_it_is_no_longer_a_link() {
        let _serial = lock_activation();
        taint_utils::activate();
        let (root, _scope) = enter_signature_heal_root("linked-sig");
        let forklift = forklift_root();

        let hash = "ab".repeat(32);
        let relative = format!("objects/{}/{}.sig", &hash[..2], &hash[2..]);
        let path = forklift.join(&relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        crate::util::file_utils::link_for_test(&root.join("nowhere"), &path, false);
        plant_complete_taint(&forklift, &[&relative]);

        let error = run_heal().expect_err("a linked recorded path must not clear");
        assert!(error.to_string().contains(&format!(
            "\"{relative}\" is a link, which is never followed under the storage root, so \"{relative}\" was not read"
        )), "{error}");
        assert!(
            !taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
            "the taint must stand"
        );

        crate::util::file_utils::remove_file_or_link(&path).unwrap();
        let outcome = run_heal().expect("with the link removed, the path is a vanished sidecar");
        assert!(
            outcome.resolved.iter().any(|resolved| resolved.replace('\\', "/") == relative),
            "{:?}",
            outcome.resolved
        );
        assert!(
            taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
            "no taint may stand"
        );

        crate::util::file_utils::remove_dir_all(&root).ok();
    }

    /// The next step of the dangling refusal, over every shape of its ways out: none, or one
    /// covering every dangling record or only some, each with no degraded source or one. With no
    /// way out the step is the heavyweight one alone; a way out comes first, and the heavyweight
    /// text follows it, speaking of "every other" reference, unless the ways out cover every record
    /// with nothing degraded. (No way out covering every record would need no records at all, which
    /// never reaches this refusal.)
    #[test]
    fn the_dangling_refusal_opens_with_the_records_own_ways_out() {
        const HEAVY: &str = "clone afresh from a configured remote if one still has what is missing (\"forklift clone\"), \
            reproduce it by re-running whatever operation created it if its content still exists in your working tree \
            (\"forklift load\" then \"forklift stack\"), or accept the loss — Forklift has no in-tool way to drop a single \
            dangling reference yet, so an object neither remedy reaches stays lost until one of those two applies.";
        let plain = format!(
            "Every dangling reference needs a heavyweight resolution: {} Re-run \"forklift heal\" once you have resolved \
            what you can; it reports exactly what is left.",
            HEAVY
        );
        let other = format!(
            "Every other dangling reference needs a heavyweight resolution: {} Re-run \"forklift heal\" once you have \
            resolved what you can; it reports exactly what is left.",
            HEAVY
        );
        let degraded_step = format!(
            "At least one of these could not be conclusively checked because a source of durable references (a bay's saved \
            state, the office record, or a pallet ref), or a pack index holding objects they reach, could not be read this \
            run — fix it (for a pack index: restore its pack files from a good copy, move an index that does not parse out \
            of the pack folder only if it holds nothing this warehouse needs, or re-create the warehouse for one of another \
            format version; for a pallet ref: restore it and its copy, with the parcels they name, from a backup of the \
            warehouse), then re-run \"forklift heal\"; it may resolve on its own once everything is readable. Whatever is \
            still dangling after that needs a heavyweight resolution: {}",
            HEAVY
        );
        let way = "For the link at \"/w/l\": Put a folder there, then run \"forklift heal\" again.";
        let lines = vec!["one".to_string(), "two".to_string()];
        let none: Vec<String> = Vec::new();
        let ways = vec![way.to_string()];
        let degraded = vec!["a bay could not be read.".to_string()];

        // (row, ways out, covered, degraded, the expected next step)
        type Row<'a> = (&'a str, &'a [String], usize, &'a [String], String);
        let rows: [Row; 6] = [
            ("no ways, none degraded", &none, 0, &none, plain.clone()),
            ("no ways, degraded", &none, 0, &degraded, degraded_step.clone()),
            ("one way covering all, none degraded", &ways, 2, &none, way.to_string()),
            (
                "one way covering all, degraded",
                &ways,
                2,
                &degraded,
                format!("{} {}", way, degraded_step),
            ),
            ("one way covering some, none degraded", &ways, 1, &none, format!("{} {}", way, other)),
            (
                "one way covering some, degraded",
                &ways,
                1,
                &degraded,
                format!("{} {}", way, degraded_step),
            ),
        ];
        for (row, ways_out, covered, degraded, expected) in rows {
            match dangling_refusal(Path::new("/w"), &lines, degraded, ways_out, covered) {
                CoreError::Refusal { code, next_step, .. } => {
                    assert_eq!(code, RefusalCode::DurabilityTaint, "{}", row);
                    assert_eq!(next_step, expected, "{}", row);
                }
                other => panic!("{}: not a refusal: {:?}", row, other),
            }
        }
    }

    /// A keepsake's ref is read only where no link stands on the way to it.
    #[cfg(unix)]
    mod keepsake_ref_behind_a_link {
        use super::*;
        use crate::globals::StorageRootScope;

        fn scratch(tag: &str) -> PathBuf {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base = std::env::temp_dir().canonicalize().unwrap();
            let root = base.join(format!(
                "forklift-keepsake-link-{}-{}-{}",
                tag,
                std::process::id(),
                nanos
            ));
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            root
        }

        /// A link at `pallets/a` is the ref of `a/b` behind a link, named by the link's absolute
        /// path, whatever it points to: a folder holding `b`, a file, nothing, or itself. Mutation:
        /// answer behind a link only for a link to a folder → the file and nothing rows read as no
        /// ref and the loop row as an error, red.
        #[test]
        fn a_keepsake_ref_behind_any_link_is_named_as_such() {
            let root = scratch("standing");
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );

            let outside = root.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("b"), b"anything\n").unwrap();
            let file = root.join("file");
            std::fs::write(&file, b"anything\n").unwrap();
            let at = pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "a");
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            let relative =
                Path::new("removed-refs").join(crate::util::ref_heal::kept_name("a/b", 0));

            let behind = || KeepsakeRef::BehindLink { pallet: "a/b".to_string(), link: at.clone() };
            let rows: [(&str, &Path); 4] = [
                ("a link to a folder", &outside),
                ("a link to a file", &file),
                ("a link to nothing", &root.join("nothing")),
                ("a link to itself", &at),
            ];
            for (row, target) in rows {
                std::os::unix::fs::symlink(target, &at).unwrap();
                assert_eq!(keepsake_ref_standing(&relative), Ok(behind()), "{}", row);
                crate::util::file_utils::remove_file_or_link(&at).unwrap();
            }
            assert!(at.is_absolute(), "the link is named by its absolute path: {:?}", at);
            crate::util::file_utils::remove_dir_all(&root).ok();
        }

        /// A way to the ref that cannot be judged is an error, never "no ref file". This checks the
        /// answer: a link judgment error read as "no link" would still err here, since the ref's
        /// own stat reads the same folders and fails the same way.
        #[test]
        fn a_keepsake_ref_whose_way_cannot_be_read_is_an_error() {
            use std::os::unix::fs::PermissionsExt;

            if unsafe { libc::geteuid() } == 0 {
                return;
            }
            let root = scratch("unreadable");
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );

            let pallets =
                pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "a")
                    .parent()
                    .unwrap()
                    .to_path_buf();
            std::fs::create_dir_all(pallets.join("a")).unwrap();
            std::fs::write(pallets.join("a").join("b"), b"anything\n").unwrap();
            std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o000)).unwrap();
            let relative =
                Path::new("removed-refs").join(crate::util::ref_heal::kept_name("a/b", 0));
            let read = keepsake_ref_standing(&relative);
            std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o755)).unwrap();

            assert!(read.is_err(), "an unreadable way to the ref is never an answer: {:?}", read);
            crate::util::file_utils::remove_dir_all(&root).ok();
        }

        /// Heal keeps the record of a lost keepsake whose ref lies behind a link to a folder,
        /// refusing with that link's own way out; once a folder stands where the link stood, the
        /// next heal resolves it.
        #[test]
        fn heal_keeps_a_keepsake_whose_ref_lies_behind_a_link() {
            use crate::util::file_utils::SyncDirFaultGuard;

            let _serial = lock_activation();
            taint_utils::activate();
            let root = scratch("heal");
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let unreadable = vec![0u8; 16];
            let reference =
                pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "a/b");
            std::fs::create_dir_all(reference.parent().unwrap()).unwrap();
            std::fs::write(&reference, &unreadable).unwrap();
            let kept = crate::util::ref_heal::kept_name("a/b", 0);
            {
                let _fault = SyncDirFaultGuard::failing_exactly(&forklift.join("removed-refs"));
                pallet_utils::remove_damaged_ref(
                    "a/b",
                    &unreadable,
                    &pallet_utils::MetaCopyState::Absent,
                    &taint_utils::DurablePath::keepsake(&kept),
                )
                .expect_err("a keepsake whose folder sync fails fails the removal");
            }
            crate::util::file_utils::remove_file(forklift.join("removed-refs").join(&kept))
                .unwrap();
            // A second lost keepsake, of a/c, whose ref stands beside a/b's: two records lie behind
            // the one link below and share its way out. (The standing taint refuses a second
            // removal, so its record is planted as the first one left its own.)
            std::fs::write(
                pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "a/c"),
                &unreadable,
            )
            .unwrap();
            let kept_c = crate::util::ref_heal::kept_name("a/c", 0);
            taint_utils::record_taint(&[&forklift.join("removed-refs").join(&kept_c)]).unwrap();

            // The folder holding the refs moves out of the warehouse and a link takes its place.
            let folder = reference.parent().unwrap().to_path_buf();
            let outside = root.join("outside");
            crate::util::file_utils::rename(&folder, &outside).unwrap();
            std::os::unix::fs::symlink(&outside, &folder).unwrap();

            let refused =
                run_heal().expect_err("a keepsake whose ref lies behind a link is not resolved");
            let recorded = taint_utils::read_taints(&forklift).unwrap().recorded;
            for kept in [&kept, &kept_c] {
                assert!(
                    recorded.iter().any(|path| path.to_string_lossy().ends_with(kept.as_str())),
                    "the record of {} stays recorded: {:?}",
                    kept,
                    recorded
                );
            }
            match refused {
                CoreError::Refusal { code, message, next_step, .. } => {
                    assert_eq!(code, RefusalCode::DurabilityTaint);
                    assert!(
                        message.contains(": 2 reference(s) remain dangling"),
                        "both records dangle: {}",
                        message
                    );
                    assert!(
                        message.contains(&format!("\"{}\"", folder.to_string_lossy())),
                        "the message names the link: {}",
                        message
                    );
                    assert_eq!(
                        next_step,
                        format!(
                            "For the link at \"{}\": Put a folder where the link stands, moving the link aside (with what it \
                        points to copied into the folder, if it belongs to this warehouse), then run \"forklift heal\" again.",
                            folder.to_string_lossy()
                        )
                    );
                }
                other => panic!("not a refusal: {:?}", other),
            }

            // The way out: a folder holding what the link pointed to, where the link stood.
            crate::util::file_utils::remove_file_or_link(&folder).unwrap();
            crate::util::file_utils::rename(&outside, &folder).unwrap();
            let outcome = run_heal().expect("with a folder where the link stood, the ref stands");
            assert!(
                outcome.notes.iter().any(|note| note.contains("which still stands")),
                "{:?}",
                outcome.notes
            );
            assert!(
                taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
                "nothing stays recorded"
            );
            crate::util::file_utils::remove_dir_all(&root).ok();
        }

        /// Heal keeps the record of a lost keepsake whose ref lies behind a link to nothing (such
        /// as an unmounted volume), and separately behind a link to itself, naming the link and
        /// giving its own way out: the link moved aside, never the folder step and never the
        /// heavyweight exits. Mutation: give every link the folder step → red at the step.
        #[test]
        fn heal_names_a_dangling_or_looped_link_before_a_keepsake_ref() {
            use crate::util::file_utils::SyncDirFaultGuard;

            let _serial = lock_activation();
            taint_utils::activate();
            let root = scratch("heal-not-folder");
            let _scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            let forklift = forklift_root();

            let unreadable = vec![0u8; 16];
            let reference =
                pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "a/b");
            std::fs::create_dir_all(reference.parent().unwrap()).unwrap();
            std::fs::write(&reference, &unreadable).unwrap();
            let kept = crate::util::ref_heal::kept_name("a/b", 0);
            {
                let _fault = SyncDirFaultGuard::failing_exactly(&forklift.join("removed-refs"));
                pallet_utils::remove_damaged_ref(
                    "a/b",
                    &unreadable,
                    &pallet_utils::MetaCopyState::Absent,
                    &taint_utils::DurablePath::keepsake(&kept),
                )
                .expect_err("a keepsake whose folder sync fails fails the removal");
            }
            crate::util::file_utils::remove_file(forklift.join("removed-refs").join(&kept))
                .unwrap();

            let folder = reference.parent().unwrap().to_path_buf();
            crate::util::file_utils::remove_dir_all(&folder).unwrap();
            for (row, target) in
                [("a dangling link", root.join("unmounted")), ("a link loop", folder.clone())]
            {
                std::os::unix::fs::symlink(&target, &folder).unwrap();
                match run_heal().expect_err("the record stays") {
                    CoreError::Refusal { code, message, next_step, .. } => {
                        assert_eq!(code, RefusalCode::DurabilityTaint, "{}", row);
                        assert!(message.contains(&format!(
                            "a lost keepsake of pallet \"a/b\"'s ref, which lies behind a link at \"{}\"", folder.to_string_lossy()
                        )), "{}: the message names the link: {}", row, message);
                        assert_eq!(
                            next_step,
                            format!(
                                "For the link at \"{}\": Move the link aside, then run \"forklift heal\" again.",
                                folder.to_string_lossy()
                            ),
                            "{}",
                            row
                        );
                    }
                    other => panic!("{}: not a refusal: {:?}", row, other),
                }
                let recorded = taint_utils::read_taints(&forklift).unwrap().recorded;
                assert!(
                    recorded.iter().any(|path| path.to_string_lossy().ends_with(kept.as_str())),
                    "{}: the record stays recorded: {:?}",
                    row,
                    recorded
                );
                crate::util::file_utils::remove_file_or_link(&folder).unwrap();
            }
            crate::util::file_utils::remove_dir_all(&root).ok();
        }
    }
}
