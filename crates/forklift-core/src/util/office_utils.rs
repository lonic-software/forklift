//! The warehouse office: users and keys as tracked metadata.
//!
//! Identity records live on a reserved pallet (the "office") as ordinary blobs under a
//! reserved tree namespace (`.forklift/tracked/…`) — a path normal loads can never
//! produce, because the `.forklift` folder itself is never tracked. Being ordinary
//! objects, the records inherit hashing, signing and (later) transport for free, and the
//! office pallet's parcel history *is* the audit trail of every user and key change.

use std::collections::HashSet;

use crate::builder::object::loose_object_builder::LooseObjectBuilder;
use crate::enums::dir_entry_type::DirEntryType;
use crate::enums::parcel_action_type::ParcelActionType;
use crate::error::{CoreError, RefusalCode};
use crate::globals::forklift_root;
use crate::model::blob::Blob;
use crate::model::operator::Operator;
use crate::model::parcel::Parcel;
use crate::model::parcel_action::ParcelAction;
use crate::model::tree_item::TreeItem;
use crate::util::pallet_utils::{
    AnchorPrecondition, OfficePrecondition, PalletsPrecondition, RefPreconditions, RefUpdateError,
};
use crate::util::taint_utils::DurablePath;
use crate::util::{
    alias_utils, cell_value, file_utils, object_utils, pallet_utils, sign_utils, toml_spelling,
};
use chrono::Utc;
use toml_edit::{DocumentMut, value};

/// The name of the office meta pallet — the tracked-metadata pallet holding users and
/// keys. It lives in the meta namespace (`.forklift/meta/office`, not `.forklift/pallets/`),
/// so it is reached with the `@` qualifier (`@office`) and no user pallet name is reserved
/// by it (DESIGN.html §3.3). Use the `*_meta_*` pallet functions to read/write its ref.
pub const OFFICE_PALLET_NAME: &str = "office";

/// The office pallet's reference string (the wire and revision form): `@office`.
pub fn office_wire_key() -> String {
    pallet_utils::PalletRef::meta(OFFICE_PALLET_NAME).to_wire()
}

/// The tree namespace components of tracked metadata: `.forklift/tracked/…`.
const TREE_NAME_FORKLIFT: &str = ".forklift";
const TREE_NAME_TRACKED: &str = "tracked";
const TREE_NAME_USERS: &str = "users";
const TREE_NAME_KEYS: &str = "keys";

/// The file suffix of tracked metadata records.
const RECORD_SUFFIX: &str = ".toml";

/// The trust anchor file inside the forklift root. Its presence means signing is
/// required — a one-way door (nothing ever removes it).
pub(crate) const FILE_NAME_TRUST: &str = "trust";

/// The copy of the trust file, beside it. Its presence is a witness that trust was established,
/// so a lost trust file is refused, not read as "never enrolled" ([`read_trust_anchor`]).
pub(crate) const FILE_NAME_TRUST_COPY: &str = "trust-copy";

/// The version of the trust file's shape, its required `version` entry. TOML lets a reader pass
/// over a key it does not know, so without it a later shape would be read as this one.
const TRUST_VERSION: i64 = 2;

/// What an operator may do. Recorded in the user's tracked office record, so
/// privileges are signed, audited metadata like everything else in the office.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// Manage the office (admissions, roles, others' keys) and write any pallet.
    Admin,

    /// Write working pallets (all of them, or the granted list); manage own keys.
    Writer,

    /// Read only; may still manage own keys (rotation is self-service).
    Reader,
}

impl Role {
    /// The TOML value of the role.
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Writer => "writer",
            Role::Reader => "reader",
        }
    }

    /// Parse a role from its TOML value.
    pub fn parse(value: &str) -> Result<Role, String> {
        match value {
            "admin" => Ok(Role::Admin),
            "writer" => Ok(Role::Writer),
            "reader" => Ok(Role::Reader),
            other => Err(format!(
                "\"{}\" is not a role (expected \"admin\", \"writer\" or \"reader\").",
                other
            )),
        }
    }
}

/// What kind of principal an operator is (§7.1). Orthogonal to [`Role`] (which is
/// *authority*): the class is *provenance* — is this a person, or automation, and if
/// automation, what kind. It rides in the signed office record, so "an agent wrote
/// this, supervised by Alice" is forge-proof and offline-verifiable. The class also
/// carries the expectation about keys: a human identity is meant to hold a
/// passphrase-protected key (a per-action human gate), automated ones sign freely
/// under their own passphraseless key — automation signs *as itself*, never as a human.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IdentityClass {
    /// A person.
    Human,

    /// An AI agent, bound to a supervising human.
    Agent,

    /// A non-human automation (a scripted bot: dependency bumps, changelog, mirrors).
    Bot,

    /// A service/CI identity (a build or release pipeline).
    Service,
}

impl IdentityClass {
    /// The TOML value of the class.
    pub fn as_str(&self) -> &'static str {
        match self {
            IdentityClass::Human => "human",
            IdentityClass::Agent => "agent",
            IdentityClass::Bot => "bot",
            IdentityClass::Service => "service",
        }
    }

    /// Parse a class from its TOML value.
    pub fn parse(value: &str) -> Result<IdentityClass, String> {
        match value {
            "human" => Ok(IdentityClass::Human),
            "agent" => Ok(IdentityClass::Agent),
            "bot" => Ok(IdentityClass::Bot),
            "service" => Ok(IdentityClass::Service),
            other => Err(format!(
                "\"{}\" is not an identity class (expected \"human\", \"agent\", \"bot\" or \"service\").",
                other
            )),
        }
    }

    /// Whether this is an automated (non-human) identity.
    pub fn is_automated(&self) -> bool {
        !matches!(self, IdentityClass::Human)
    }
}

/// Why a key was revoked (§8.11). The mechanics are identical — signatures by the key
/// are vouched only within its distrust boundary — but the reason tells humans and
/// tooling how alarmed to be about what sits inside it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RevocationReason {
    /// A routine goodbye (rotation, decommissioned machine): nothing inside the
    /// boundary is suspect.
    Retirement,

    /// The key may be in someone else's hands: everything it signed deserves a look,
    /// and anything outside the boundary is refused outright.
    Compromise,
}

impl RevocationReason {
    /// The TOML value of the reason.
    pub fn as_str(&self) -> &'static str {
        match self {
            RevocationReason::Retirement => "retirement",
            RevocationReason::Compromise => "compromise",
        }
    }

    /// Parse a reason from its TOML value.
    pub fn parse(value: &str) -> Result<RevocationReason, String> {
        match value {
            "retirement" => Ok(RevocationReason::Retirement),
            "compromise" => Ok(RevocationReason::Compromise),
            other => Err(format!(
                "\"{}\" is not a revocation reason (expected \"retirement\" or \"compromise\").",
                other
            )),
        }
    }
}

/// An enrolled user. Records carry only the opaque operator id — no display data ever
/// goes on-chain (a hosting provider resolves ids to names behind its own policy).
///
/// `PartialEq` is derived (not hand-projected) deliberately: `verify_self_service_change`
/// compares whole records so that a field added here is protected by default, rather
/// than needing a matching update to a separate projection (see FORK-76 — a hand-built
/// projection of five of these seven fields let `class` and `supervisor` drift silently
/// unguarded for a release).
#[derive(Clone, PartialEq, Debug)]
pub struct UserRecord {
    /// The operator id the chain sees: an opaque string (a minted UUID by default).
    pub identifier: String,

    pub enrolled_at: i64,

    /// The user's role.
    pub role: Role,

    /// The pallets a writer may move (empty = every working pallet). Ignored for
    /// admins (who may move any) and readers (who may move none).
    pub pallets: Vec<String>,

    /// The id of the user's identity-root key (§8.5 of the design): the office enrolls
    /// the identity root, and every further key must chain to it through sigchain
    /// endorsements (or be authorized by an admin).
    pub identity_root: String,

    /// What kind of principal this is (§7.1). `Human` by default (and when the field is
    /// absent from an older record); set at admission and never changed by `role`.
    pub class: IdentityClass,

    /// For an automated identity, the operator responsible for it (an agent's
    /// supervising human). Absent for humans and for unsupervised bots/services.
    pub supervisor: Option<String>,
}

impl UserRecord {
    /// Whether the user may move the given working pallet (the office pallet has its
    /// own rules — see `audit_utils::verify_office_chain`).
    pub fn may_write_pallet(&self, pallet: &str) -> bool {
        match self.role {
            Role::Admin => true,
            Role::Writer => self.pallets.is_empty() || self.pallets.iter().any(|p| p == pallet),
            Role::Reader => false,
        }
    }
}

/// A tracked (public) key. Retired keys are retained forever: they still verify the
/// parcels that were signed while they were active.
#[derive(Clone)]
pub struct KeyRecord {
    /// The key id: the Blake3 hex hash of the raw public key bytes. Never stored in the
    /// record: [`parse_key_record`] derives it from `public_key`, and the record's file name
    /// is `<key_id>.toml`.
    pub key_id: String,

    /// The identifier of the operator the key belongs to.
    pub operator: String,

    /// The Ed25519 public key (hex).
    pub public_key: String,

    pub issued_at: i64,

    /// When the key was retired; `None` means the key is active. Display metadata —
    /// validity questions are decided by the distrust boundary, never by time.
    pub retired_at: Option<i64>,

    /// Why the key was revoked. Present exactly when `retired_at` is.
    pub revocation_reason: Option<RevocationReason>,

    /// The revocation's distrust boundary (§8.11): the pallet heads the revoker
    /// vouched for at revocation. Signatures by this key are valid only on parcels
    /// reachable from these heads — exact ancestry, like the trust boundary, immune
    /// to forged or shifted clocks. Empty while the key is active.
    pub distrust_boundary: Vec<String>,

    /// The id of the key that authorized this one (§8.5/8.6 of the design): one of the
    /// operator's own keys (a sigchain endorsement — self only for the identity root),
    /// or an admin's key (an admin-authorized key, scoped to this office).
    pub authorized_by: String,

    /// The authorizer's Ed25519 signature (hex) over `key_endorsement_payload`.
    pub endorsement: String,

    /// The new key's own Ed25519 signature (hex) over `key_pop_payload` — the
    /// proof-of-possession that closes the gap where someone enrolls a key the
    /// operator does not control.
    pub proof_of_possession: String,
}

impl KeyRecord {
    /// Check whether the key is active (not retired).
    pub fn is_active(&self) -> bool {
        self.retired_at.is_none()
    }
}

/// The full state of the office: every user and every key ever tracked.
#[derive(Clone)]
pub struct OfficeState {
    pub users: Vec<UserRecord>,
    pub keys: Vec<KeyRecord>,
}

impl OfficeState {
    /// Find a user by identifier.
    pub fn find_user(&self, identifier: &str) -> Option<&UserRecord> {
        self.users.iter().find(|user| user.identifier == identifier)
    }

    /// Find a key by id.
    pub fn find_key(&self, key_id: &str) -> Option<&KeyRecord> {
        self.keys.iter().find(|key| key.key_id == key_id)
    }

    /// The active keys of an operator.
    pub fn active_keys_of(&self, identifier: &str) -> Vec<&KeyRecord> {
        self.keys.iter().filter(|key| key.operator == identifier && key.is_active()).collect()
    }

    /// The key an operator can sign with right now: an active key of theirs whose
    /// private half is present on this machine.
    pub fn signing_key_of(&self, identifier: &str) -> Option<&KeyRecord> {
        self.active_keys_of(identifier)
            .into_iter()
            .find(|key| sign_utils::has_private_key(&key.key_id))
    }
}

/// The message a new key's authorizer signs (§8.6 of the design): the key, who it
/// belongs to, who authorized it and when. Recorded in the key record as `endorsement`.
///
/// # Arguments
/// * `public_key_hex` - The endorsed public key (hex).
/// * `operator`       - The operator id the key belongs to.
/// * `authorized_by`  - The id of the authorizing key.
/// * `issued_at`      - When the key was issued (Unix seconds).
///
/// # Returns
/// * `Vec<u8>` - The canonical payload bytes.
pub fn key_endorsement_payload(
    public_key_hex: &str,
    operator: &str,
    authorized_by: &str,
    issued_at: i64,
) -> Vec<u8> {
    format!(
        "forklift key endorsement v1\nkey: {}\noperator: {}\nauthorized_by: {}\nissued_at: {}\n",
        public_key_hex, operator, authorized_by, issued_at
    )
    .into_bytes()
}

/// The message a new key signs about itself: the proof-of-possession (§8.6). It binds
/// the key to the operator id, so an admission cannot re-attribute a consenting key to
/// someone else. Recorded in the key record as `proof_of_possession`.
///
/// # Arguments
/// * `public_key_hex` - The public key (hex).
/// * `operator`       - The operator id the key claims to belong to.
///
/// # Returns
/// * `Vec<u8>` - The canonical payload bytes.
pub fn key_pop_payload(public_key_hex: &str, operator: &str) -> Vec<u8> {
    format!(
        "forklift key proof-of-possession v1\nkey: {}\noperator: {}\n",
        public_key_hex, operator
    )
    .into_bytes()
}

/// Sign a proof-of-possession for a locally held key.
///
/// # Arguments
/// * `key_id`         - The id of the key (its private half must be local).
/// * `public_key_hex` - The public key (hex).
/// * `operator`       - The operator id the key belongs to.
///
/// # Returns
/// * `Ok(String)`  - The proof-of-possession signature (hex).
/// * `Err(String)` - If the private key is missing or invalid.
pub fn sign_key_pop(key_id: &str, public_key_hex: &str, operator: &str) -> Result<String, String> {
    sign_utils::sign_message(key_id, &key_pop_payload(public_key_hex, operator))
        .map(|signature| sign_utils::to_hex(&signature))
}

/// Build a fully endorsed key record: verify the proof-of-possession, then sign the
/// endorsement with the (locally held) authorizing key. Every path that adds a key —
/// genesis, admission, rotation, device linking — goes through this.
///
/// # Arguments
/// * `public_key_hex` - The new public key (hex, lowercase).
/// * `operator`       - The operator id the key belongs to.
/// * `authorized_by`  - The id of the authorizing key (its private half must be local).
/// * `pop_hex`        - The new key's proof-of-possession signature (hex).
/// * `issued_at`      - When the key is issued (Unix seconds).
///
/// # Returns
/// * `Ok(KeyRecord)`  - The endorsed record (active).
/// * `Err(String)`    - If the proof-of-possession does not verify, or signing failed.
pub fn endorse_key(
    public_key_hex: &str,
    operator: &str,
    authorized_by: &str,
    pop_hex: &str,
    issued_at: i64,
) -> Result<KeyRecord, String> {
    let pop_signature = sign_utils::from_hex(pop_hex)
        .ok_or_else(|| "The proof-of-possession is not lower-case hex.".to_string())?;

    let pop_valid = sign_utils::verify_message(
        public_key_hex,
        &key_pop_payload(public_key_hex, operator),
        &pop_signature,
    )?;

    if !pop_valid {
        return Err(format!(
            "The proof-of-possession does not verify: the key holder did not sign for \
            operator \"{}\" with this key. Make sure the operator id and the public key \
            come from the same \"forklift profile keygen\" run.",
            operator
        ));
    }

    let endorsement = sign_utils::sign_message(
        authorized_by,
        &key_endorsement_payload(public_key_hex, operator, authorized_by, issued_at),
    )?;

    Ok(KeyRecord {
        key_id: key_id_of(public_key_hex)?,
        operator: operator.to_string(),
        public_key: public_key_hex.to_string(),
        issued_at,
        retired_at: None,
        revocation_reason: None,
        distrust_boundary: Vec::new(),
        authorized_by: authorized_by.to_string(),
        endorsement: sign_utils::to_hex(&endorsement),
        proof_of_possession: pop_hex.to_string(),
    })
}

/// The trust anchor: the genesis office parcel that established signing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TrustAnchor {
    /// The hash of the genesis office parcel.
    pub genesis: String,

    /// When signing was established (Unix seconds).
    pub enabled_at: i64,

    /// The heads of every pallet at the moment trust was established. Parcels reachable
    /// from these are the pre-trust (legacy) history and may be unsigned; everything
    /// else must carry a signature. An exact, ancestry-based boundary — timestamps have
    /// second granularity and can be forged, so they never decide. A remote's anchor can list
    /// more heads than the one it was made from, each behind a head both list
    /// (`remote_utils::push_local_trust`). Where that lift passed over a reset, the remote's lists the
    /// office head its `adopts` names in place of the one this file's does.
    pub boundary: Vec<String>,

    /// The genesis of the chain this anchor replaced (§8.7 re-genesis). `None` for an
    /// original enrollment. Old-anchor holders use it to verify the chain of custody
    /// before consciously re-accepting the new anchor.
    pub prior_genesis: Option<String>,

    /// The office head of the replaced chain at the moment of re-genesis: the pin that
    /// freezes the prior history as *attested* — not gone, but the guarantee over it
    /// degrades from verified-by-chain to attested-by-this-anchor.
    pub adopts: Option<String>,

    /// The anchors replaced before the one `prior_genesis` names, oldest first, as far as this
    /// warehouse knows them: what the anchor it replaced listed, then that anchor's own prior, whether
    /// `office regenesis` made the re-genesis or `office accept-regenesis` took it from a remote
    /// ([`TrustAnchor::replaced_before`]). A local record, never sent: a lift finds in it a remote that
    /// still holds one of them (`remote_utils::push_local_trust`). Empty in an anchor first taken from
    /// a remote, where no anchor was held before, and in one a server installed from a client.
    pub replaced: Vec<ReplacedAnchor>,
}

/// An anchor that a re-genesis replaced, as [`TrustAnchor::replaced`] lists it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReplacedAnchor {
    /// Its genesis.
    pub genesis: String,

    /// The office head the re-genesis that replaced it adopted.
    pub adopted: String,
}

impl TrustAnchor {
    /// What the re-genesis that replaces this anchor lists as [`TrustAnchor::replaced`]: this
    /// anchor's list, then the anchor it replaced itself.
    pub fn replaced_before(&self) -> Vec<ReplacedAnchor> {
        let direct = self
            .prior_genesis
            .clone()
            .zip(self.adopts.clone())
            .map(|(genesis, adopted)| ReplacedAnchor { genesis, adopted });

        self.replaced.iter().cloned().chain(direct).collect()
    }

    /// This anchor as a remote that holds the anchor of `genesis` takes it: the direct re-genesis of
    /// that one. Where other resets lie between the two, its prior is `genesis`, and the office head
    /// it adopts, in its boundary too, is the one the first of those resets adopted.
    ///
    /// # Returns
    /// * `Some(TrustAnchor)` - The anchor to send.
    /// * `None`              - This warehouse has no record of an anchor of `genesis` being replaced.
    pub fn as_reset_of(&self, genesis: &str) -> Option<TrustAnchor> {
        if self.prior_genesis.as_deref() == Some(genesis) {
            return Some(self.clone());
        }

        let passed_over = self.replaced.iter().find(|replaced| replaced.genesis == genesis)?;
        let mut boundary: Vec<String> = self
            .boundary
            .iter()
            .filter(|head| Some(*head) != self.adopts.as_ref())
            .cloned()
            .collect();
        boundary.push(passed_over.adopted.clone());

        Some(TrustAnchor {
            boundary,
            prior_genesis: Some(passed_over.genesis.clone()),
            adopts: Some(passed_over.adopted.clone()),
            ..self.clone()
        })
    }
}

/// Ensure a tree is a normal content tree: meta pallet trees (the office and the meta-tree pallets) carry a
/// top-level `.forklift` entry and must never be materialized into a working directory, where
/// that entry would land in the warehouse's own metadata folder.
///
/// # Arguments
/// * `root_tree_hash` - The hash of the tree to check.
///
/// # Returns
/// * `Ok(())`      - If the tree carries no tracked-metadata namespace.
/// * `Err(String)` - If it does (or could not be read).
pub fn ensure_not_metadata_tree(root_tree_hash: &str) -> Result<(), String> {
    ensure_not_metadata_root(&object_utils::load_tree(root_tree_hash)?)
}

/// Whether a working-directory name, at any depth, opens a warehouse's metadata folder on some file
/// system: at the top level the warehouse's own, below it another working tree's. The match is wider than the exact name, after git's `verify_path` (`is_ntfs_dotgit`,
/// `is_hfs_dotgit`):
/// * a file system that ignores case (macOS, Windows) opens `.forklift` for `.ForkLift`. Case is
///   folded by Unicode rules, as those file systems fold it, so `.for\u{212A}lift` (KELVIN SIGN)
///   matches;
/// * Windows drops trailing dots and spaces (`.forklift.`), and reads what follows a `:` as a data
///   stream of the folder itself (`.forklift::$INDEX_ALLOCATION`);
/// * HFS+ skips the code points [`is_hfs_ignorable`] lists, wherever they sit (`.fork\u{200C}lift`);
/// * NTFS gives the folder an 8.3 short name, `FORKLI~1` (`~2` to `~4` when siblings share the
///   prefix). Past `~4` it hashes the long name instead, into [`HASHED_SHORT_NAME_PREFIX`] and an
///   ordinal (`FOCBB9~1`), or a shorter cut of that prefix, matched as git's `is_ntfs_dot_generic`
///   matches `gi7eba~1` for `.gitmodules`.
///
/// The hash is undocumented, so [`opens_metadata_folder`] also asks the volume about a path in the
/// working directory itself.
pub fn is_metadata_folder_name(name: &str) -> bool {
    let name = name.split(':').next().unwrap_or(name);
    let name: String = name.chars().filter(|c| !is_hfs_ignorable(*c)).collect();
    let name = name.trim_end_matches(['.', ' ']).to_lowercase();

    name == TREE_NAME_FORKLIFT
        || name
            .strip_prefix("forkli~")
            .is_some_and(|ordinal| matches!(ordinal, "1" | "2" | "3" | "4"))
        || is_hashed_short_name(&name)
}

/// The six characters NTFS hashes `.forklift` to when it cannot give it `FORKLI~1` to `~4`, as a
/// Windows volume reported it (`FOCBB9~1`), lowercased.
const HASHED_SHORT_NAME_PREFIX: &str = "focbb9";

/// Whether the lowercased `name` is a hashed 8.3 short name of `.forklift`: a cut of
/// [`HASHED_SHORT_NAME_PREFIX`], a `~`, then an ordinal not starting with `0`, eight characters in
/// all (the ordinal grows into the prefix: `focbb~10`).
fn is_hashed_short_name(name: &str) -> bool {
    let Some((prefix, ordinal)) = name.split_once('~') else {
        return false;
    };

    name.len() == 8
        && !prefix.is_empty()
        && HASHED_SHORT_NAME_PREFIX.starts_with(prefix)
        && ordinal.starts_with(|c: char| ('1'..='9').contains(&c))
        && ordinal.chars().all(|c| c.is_ascii_digit())
}

/// The code points HFS+ ignores in a file name, so `.fork\u{200C}lift` opens `.forklift` there: the
/// list git's `is_hfs_dotgit` skips (CVE-2014-9390).
fn is_hfs_ignorable(c: char) -> bool {
    matches!(c, '\u{200C}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{206A}'..='\u{206F}' | '\u{FEFF}')
}

/// Whether the working-directory entry `name` in the directory `parent` opens a metadata folder
/// there: by [`is_metadata_folder_name`], or, for a name holding a `~` (the mark of every 8.3 short
/// name, hashed ones included), because it resolves to the same entry as `parent/.forklift` on this
/// volume. A `.forklift` in the root is the warehouse's own metadata folder; one in any directory
/// below it is another working tree's, which warehouse discovery from inside that directory stops at.
///
/// `parent` is relative to the current directory, which is the working directory's root (empty for
/// the root itself): every working-directory read and write resolves there, so the volume is asked
/// about the very entry the caller touches. Every check of a name that ends in the working directory
/// (load, stack, every materializer) asks this one, so they agree on which names are the metadata
/// folder.
///
/// # Arguments
/// * `parent` - The directory holding the entry, relative to the working directory's root.
/// * `name`   - The entry's name.
///
/// # Returns
/// * `Ok(bool)`    - Whether `name` opens a metadata folder.
/// * `Err(String)` - If the volume could not say: an entry that cannot be identified is never
///   taken for a different one.
pub fn opens_metadata_folder(parent: &std::path::Path, name: &str) -> Result<bool, String> {
    use crate::globals::FOLDER_NAME_FORKLIFT_ROOT;

    if is_metadata_folder_name(name) {
        return Ok(true);
    }
    if !name.contains('~') {
        return Ok(false);
    }

    alias_utils::same_entry(&parent.join(name), &parent.join(FOLDER_NAME_FORKLIFT_ROOT))
}

/// The first component of the `/`-separated warehouse path `path` that opens a metadata folder in
/// the directory above it (see [`opens_metadata_folder`]), at any depth: git's `verify_path` rule,
/// which refuses `.git` in every component, not only the first.
///
/// # Arguments
/// * `path` - The warehouse path, relative to the working directory's root.
///
/// # Returns
/// * `Ok(Some((depth, component)))` - The first component that names a metadata folder, and its
///   depth: 0 for the top level, where it is this warehouse's own.
/// * `Ok(None)`                     - If none does.
/// * `Err(String)`                  - If the volume could not say for some component.
pub fn metadata_folder_component(path: &str) -> Result<Option<(usize, &str)>, String> {
    let mut parent = std::path::PathBuf::new();

    for (depth, component) in path.split('/').enumerate() {
        if opens_metadata_folder(&parent, component)? {
            return Ok(Some((depth, component)));
        }

        parent.push(component);
    }

    Ok(None)
}

/// [`ensure_not_metadata_tree`] over a root tree already loaded, matching names with
/// [`opens_metadata_folder`], so a short name the volume resolves to the metadata folder is refused
/// by name here rather than left to whatever later check trips over the folder it opens.
///
/// # Arguments
/// * `root` - The root tree to check.
///
/// # Returns
/// * `Ok(())`      - If no top-level entry names the metadata folder.
/// * `Err(String)` - The refusal, naming the entry Debug-quoted.
pub fn ensure_not_metadata_root(root: &TreeItem) -> Result<(), String> {
    let found = root
        .get_subtrees()
        .chain(root.get_files())
        .map(|(name, _)| name)
        .find_map(|name| match opens_metadata_folder(std::path::Path::new(""), name) {
            Ok(true) => Some(Ok(name)),
            Ok(false) => None,
            Err(error) => Some(Err(error)),
        })
        .transpose()?;

    match found {
        Some(name) => Err(format!(
            "This parcel's tree has a top-level entry {:?}, which is the warehouse's metadata \
            folder (a meta pallet's tree, or a crafted one); it cannot be materialized into a \
            working directory.",
            name
        )),
        None => Ok(()),
    }
}

/// Read the trust anchor, if signing has been established.
///
/// A missing trust file reads as "never enrolled" only when nothing says trust was established:
/// no copy of the file stands ([`FILE_NAME_TRUST_COPY`]) and the office pallet is unborn. With
/// either witness, the file was lost, and that is refused rather than read as no trust, since a
/// reader that took it for "never enrolled" would stack unsigned or accept unsigned heads.
///
/// # Returns
/// * `Ok(Some(TrustAnchor))` - The anchor.
/// * `Ok(None)`              - If signing has not been established.
/// * `Err(String)`           - A [`RefusalCode::TrustDamaged`] refusal if the trust file is lost,
///   is not a file, does not parse, or names an older version; an
///   uncoded error if it could not be read, or a newer version of
///   Forklift wrote it.
pub fn read_trust_anchor() -> Result<Option<TrustAnchor>, String> {
    Ok(read_trust_anchor_with_bytes()?.map(|(anchor, _)| anchor))
}

/// [`read_trust_anchor`], with the trust file's bytes the anchor was decoded from: one read, so
/// a writer conditioned on the bytes ([`AnchorPrecondition::Bytes`]) is conditioned on exactly
/// the anchor it judged.
///
/// # Returns
/// * `Ok(Some((TrustAnchor, Vec<u8>)))` - The anchor, and the file's bytes.
/// * `Ok(None)`                         - If signing has not been established.
/// * `Err(String)`                      - As [`read_trust_anchor`].
pub fn read_trust_anchor_with_bytes() -> Result<Option<(TrustAnchor, Vec<u8>)>, String> {
    read_trust_anchor_in(TrustReadMode::Checked)
}

/// How a trust read treats a missing trust file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrustReadMode {
    /// [`read_trust_anchor`]'s: a missing file is "never enrolled" only with no witness that trust
    /// was established.
    Checked,

    /// A missing file with no copy beside it is "no anchor held", however the office stands: what
    /// `forklift lower` reads, since adopting the remote's anchor, after verifying the office
    /// against it, is the way out of a lost one. A copy standing still refuses, so the adoption
    /// never writes a remote's anchor over the one local witness of this warehouse's own.
    Adopt,
}

/// The trust anchor and its bytes, read as `mode` says ([`TrustReadMode`]).
pub fn read_trust_anchor_in(mode: TrustReadMode) -> Result<Option<(TrustAnchor, Vec<u8>)>, String> {
    read_trust_anchor_judged(mode).map_err(String::from)
}

/// Why the trust anchor could not be read, by what that says of the trust state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TrustReadError {
    /// The trust state reads, and refuses: trust was established here and its anchor is lost, or
    /// what stands at the trust file's path is not a file, does not parse, or names an older
    /// version, which this version does not read. The refusal names its ways out.
    Refused(String),

    /// The trust file reads whole but names a version this build does not know: a newer Forklift
    /// may have written it.
    Newer(String),

    /// What the read needs (the trust file, its copy, the office's ref) could not be read.
    Unread(String),
}

impl From<TrustReadError> for String {
    fn from(error: TrustReadError) -> String {
        match error {
            TrustReadError::Refused(message)
            | TrustReadError::Newer(message)
            | TrustReadError::Unread(message) => message,
        }
    }
}

/// [`read_trust_anchor_in`], its refusal typed by what it says of the trust state.
pub(crate) fn read_trust_anchor_judged(
    mode: TrustReadMode,
) -> Result<Option<(TrustAnchor, Vec<u8>)>, TrustReadError> {
    if let Some(bytes) = read_trust_anchor_bytes_judged()? {
        return decode_trust_file_judged(&bytes).map(|anchor| Some((anchor, bytes)));
    }

    let copy = trust_copy_stands().map_err(TrustReadError::Unread)?;
    let office = match mode {
        TrustReadMode::Checked if !copy => pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)
            .map_err(TrustReadError::Unread)?
            .is_some(),
        _ => false,
    };

    if !copy && !office {
        return Ok(None);
    }

    // An install writes the trust file before either witness, and this read takes no lock: a
    // witness seen after the file read absent may be an install that landed in between.
    #[cfg(test)]
    tests::BEFORE_TRUST_REREAD.with(|seam| seam.take().map(|seam| seam()));

    if let Some(bytes) = read_trust_anchor_bytes_judged()? {
        return decode_trust_file_judged(&bytes).map(|anchor| Some((anchor, bytes)));
    }

    let ways_out = heal_trust_verdict();
    let trust_path = forklift_root().join(FILE_NAME_TRUST);
    let said = match (copy, ways_out) {
        (true, TrustWaysOut::Unverified { .. }) => format!(
            "The warehouse's trust file (\"{}\") is missing, and its copy beside it holds an anchor that \
            does not verify the office pallet.",
            trust_path.to_string_lossy()
        ),
        (true, TrustWaysOut::Unjudged) => format!(
            "The warehouse's trust file (\"{}\") is missing, and its copy beside it could not be judged.",
            trust_path.to_string_lossy()
        ),
        (true, _) => format!(
            "The warehouse's trust file (\"{}\") is missing, but its copy stands beside it: trust was \
            established here and its anchor was lost.",
            trust_path.to_string_lossy()
        ),
        (false, _) => format!(
            "The warehouse's trust file (\"{}\") is missing, but the office pallet is born: trust was \
            established here and its anchor was lost.",
            trust_path.to_string_lossy()
        ),
    };
    Err(TrustReadError::Refused(
        CoreError::refusal(
            RefusalCode::TrustDamaged,
            format!("{} Nothing was changed. {}", said, ways_out.ways_out()),
            ways_out.next_step(),
        )
        .into(),
    ))
}

/// The ways out of a trust anchor no repair restores, on a client's root.
const LOST_ANCHOR_WAYS_OUT: &str = "Restore the trust file from a backup if you have one. Otherwise \
    move aside whichever of the trust file and its copy stands, then \"forklift lower\" takes the anchor of \
    the configured remote, with nothing here to compare it against, so use it only with a remote you trust; \
    if that remote has reset its trust, clone it again instead. With neither, trust cannot be re-established \
    here: run \"forklift prepare\" in another folder, which starts without this warehouse's history, and \
    enroll there.";

/// Decode the trust file's `bytes`, refusing a file that does not parse as damaged
/// ([`TrustReadError::Refused`], coded), and one whose version entry names an older version
/// under the same code, said to be an older version's and not damaged. A file a newer version wrote is not damage, and is refused
/// uncoded ([`TrustReadError::Newer`]).
fn decode_trust_file_judged(bytes: &[u8]) -> Result<TrustAnchor, TrustReadError> {
    let decoded = std::str::from_utf8(bytes)
        .map_err(|e| TrustDecodeError::Damaged(format!("The trust file is not valid UTF-8: {}", e)))
        .and_then(parse_trust_anchor_classified);

    decoded.map_err(|error| {
        let (why, said) = match error {
            TrustDecodeError::Newer(message) => return TrustReadError::Newer(message),
            TrustDecodeError::Damaged(why) => (why, "does not read as an anchor"),
            TrustDecodeError::Older(why) => (
                why,
                "was written by an older version of Forklift, which this version does not read",
            ),
        };
        let ways_out = heal_trust_verdict();
        TrustReadError::Refused(
            CoreError::refusal(
                RefusalCode::TrustDamaged,
                format!(
                    "{}. So the warehouse's trust file (\"{}\") {}.{} Nothing was changed. {}",
                    why.trim_end().trim_end_matches('.'),
                    forklift_root().join(FILE_NAME_TRUST).to_string_lossy(),
                    said,
                    ways_out.copy_said(),
                    ways_out.ways_out()
                ),
                ways_out.next_step(),
            )
            .into(),
        )
    })
}

/// Whether the trust file's copy stands, by its path alone: anything there, a file or not, is the
/// witness, since only an install that finished leaves one.
fn trust_copy_stands() -> Result<bool, String> {
    match std::fs::symlink_metadata(forklift_root().join(FILE_NAME_TRUST_COPY)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("Error while reading the trust file's copy: {}", e)),
    }
}

/// The trust file's bytes, undecoded (`None`: there is no trust file). This is the read that sees
/// a lost trust file as absent, so its production callers are an exact set the tests pin; every
/// other reader takes [`read_trust_anchor`].
///
/// # Returns
/// * `Ok(None)` - Nothing stands at the trust file's path.
/// * `Err`      - `trust_damaged` if something other than a file stands there (a folder, or a link
///   that reaches no file, a dangling one included); an uncoded error if it could not
///   be read.
pub(crate) fn read_trust_anchor_bytes() -> Result<Option<Vec<u8>>, String> {
    read_trust_anchor_bytes_judged().map_err(String::from)
}

/// [`read_trust_anchor_bytes`], its refusal typed.
fn read_trust_anchor_bytes_judged() -> Result<Option<Vec<u8>>, TrustReadError> {
    match read_trust_file(FILE_NAME_TRUST) {
        Ok(bytes) => Ok(bytes),
        // heal does not write over what stands there, so the next step is never heal's.
        Err(TrustFileError::NotAFile(path)) => {
            let ways_out = heal_trust_verdict();
            Err(TrustReadError::Refused(CoreError::refusal(
                RefusalCode::TrustDamaged,
                format!(
                    "The warehouse's trust file (\"{}\") is not a file or a link to one, so its anchor \
                    cannot be read.{} Nothing was changed. {}",
                    path, ways_out.copy_said(), ways_out.ways_out()
                ),
                "",
            ).into()))
        }
        Err(TrustFileError::Unreadable(why)) => Err(TrustReadError::Unread(why)),
    }
}

/// What stands at the trust file's path and at its copy's, in that order: what heal judges a
/// rebuilt office head against ([`office_rebuild_anchor`]), and what a write conditioned on that
/// judgement compares under the lock
/// ([`AnchorPrecondition::Files`](pallet_utils::AnchorPrecondition::Files)).
///
/// # Returns
/// * `Err` - If either could not be read.
pub(crate) fn observe_trust_files()
-> Result<(pallet_utils::TrustEntryState, pallet_utils::TrustEntryState), String> {
    let observe = |name: &str| -> Result<pallet_utils::TrustEntryState, String> {
        Ok(match read_trust_entry(name)? {
            None => pallet_utils::TrustEntryState::Absent,
            Some(Err(_)) => pallet_utils::TrustEntryState::NotAFile,
            Some(Ok(bytes)) => pallet_utils::TrustEntryState::Bytes(bytes),
        })
    };

    Ok((observe(FILE_NAME_TRUST)?, observe(FILE_NAME_TRUST_COPY)?))
}

/// The anchor precondition of heal's rebuild of the office ref at `head`: the trust file and its
/// copy as they stand, once the anchor of the trust file or, where that one does not serve, of
/// its copy verifies `head` as the office's history. Each is judged as the trust file repair
/// judges it ([`anchor_serves`]), so the two never disagree on which anchor serves. The anchor
/// never chooses the head.
///
/// # Returns
/// * `Ok((AnchorPrecondition::Files, anchor))`
///   Both files, as judged, and the anchor that verified
///   `head`, which what is judged beside the office is
///   verified against.
/// * `Err((String, AnchorRefusal))`  - Why the head is not written, as a refusal's reason, and
///   whose that is ([`AnchorRefusal`]).
pub(crate) fn office_rebuild_anchor(
    head: &str,
) -> Result<(pallet_utils::AnchorPrecondition, TrustAnchor), (String, AnchorRefusal)> {
    let unjudged = |why: String| {
        (
            format!(
                "parcel {} could not be verified against the anchor: {}",
                head,
                why.trim_end_matches('.')
            ),
            AnchorRefusal::Unread,
        )
    };
    let (trust, copy) = observe_trust_files().map_err(unjudged)?;
    let served = crate::util::tombstone_utils::served_state().map_err(unjudged)?
        != crate::util::tombstone_utils::ServedState::Never;
    // What each file says of the head, and whose that is.
    let mut said: Vec<(String, AnchorRefusal)> = Vec::new();

    // What a newer version wrote is that version's to judge, the file not reached included: an
    // office written beside it would stand where only that version reads the anchor.
    for (entry, name) in [(&trust, FILE_NAME_TRUST), (&copy, FILE_NAME_TRUST_COPY)] {
        if let pallet_utils::TrustEntryState::Bytes(bytes) = entry {
            if newer_refusal_in(bytes).is_some() {
                return Err((
                    format!(
                        "\"{}\" was written by a newer version of Forklift, so heal does not verify the office against it",
                        forklift_root().join(name).to_string_lossy()
                    ),
                    AnchorRefusal::Newer,
                ));
            }
        }
    }

    for entry in [&trust, &copy] {
        let bytes = match entry {
            pallet_utils::TrustEntryState::Absent => {
                said.push(("is lost".to_string(), AnchorRefusal::Unread));
                continue;
            }
            pallet_utils::TrustEntryState::NotAFile => {
                said.push(("is not a file or a link to one".to_string(), AnchorRefusal::Unread));
                continue;
            }
            pallet_utils::TrustEntryState::Bytes(bytes) => bytes,
        };

        let anchor = match std::str::from_utf8(bytes).map(parse_trust_anchor_classified) {
            Ok(Ok(anchor)) => anchor,
            // A newer version's file refused above.
            Ok(Err(_)) | Err(_) => {
                said.push(("does not read as an anchor".to_string(), AnchorRefusal::Unread));
                continue;
            }
        };

        // A chain that reads and does not verify, or one with a parcel the store decided about, is
        // this anchor's verdict on the head: it cannot verify it. One the store could not give,
        // one crossing a damaged signature, or one crossing a signature a newer version may have
        // written, says nothing of it. Either way the other file's anchor is still tried: it may
        // verify the head.
        match anchor_serves(&Ok(bytes.clone()), &anchor, Some(head), served) {
            Ok(true) => return Ok((pallet_utils::AnchorPrecondition::Files { trust: trust.clone(), copy: copy.clone() }, anchor)),
            Ok(false) => said.push((UNVERIFIED_ANCHOR.to_string(), AnchorRefusal::Refused)),
            Err(ChainUnjudged::Unread(why, crate::util::audit_utils::ChainFault::Decided(_))) => said.push((format!(
                "holds an anchor whose chain to the head the store holds damaged or absent ({})",
                crate::error::frames_without_steps(&why).trim_end_matches('.')
            ), AnchorRefusal::Refused)),
            Err(ChainUnjudged::SignatureDamaged(why)) => said.push((format!(
                "holds an anchor whose chain to the head crosses a damaged signature ({})",
                crate::error::frames_without_steps(&why).trim_end_matches('.')
            ), AnchorRefusal::Unread)),
            Err(ChainUnjudged::Unread(why, crate::util::audit_utils::ChainFault::Untold)) => said.push((format!(
                "holds an anchor whose chain to the head could not be read ({})",
                crate::error::frames_without_steps(&why).trim_end_matches('.')
            ), AnchorRefusal::Unread)),
            Err(ChainUnjudged::Newer(why)) => said.push((format!(
                "holds an anchor whose chain to the head is in a version this Forklift does not read ({})",
                crate::error::frames_without_steps(&why).trim_end_matches('.')
            ), AnchorRefusal::Newer)),
        }
    }

    // Only two anchors that both read and both refuse the head judge it, the trust file's verdict
    // standing for both; a file that does not hold one, or whose chain could not be read, may be
    // the one that would have verified it. One a newer version may read is that version's to
    // judge, before what could not be read.
    let refusal = match said.as_slice() {
        [(_, AnchorRefusal::Refused), (_, AnchorRefusal::Refused)] => AnchorRefusal::Refused,
        _ if said.iter().any(|(_, whose)| *whose == AnchorRefusal::Newer) => AnchorRefusal::Newer,
        _ => AnchorRefusal::Unread,
    };
    let trust_path = forklift_root().join(FILE_NAME_TRUST);
    let copy_path = forklift_root().join(FILE_NAME_TRUST_COPY);
    Err((
        match refusal == AnchorRefusal::Refused {
            true => format!(
                "parcel {} does not verify as the office's history against an anchor heal can read: the trust file (\"{}\") {}, and its copy (\"{}\") {}",
                head,
                trust_path.to_string_lossy(),
                said[0].0,
                copy_path.to_string_lossy(),
                said[1].0
            ),
            false => format!(
                "parcel {} could not be verified as the office's history: the trust file (\"{}\") {}, and its copy (\"{}\") {}",
                head,
                trust_path.to_string_lossy(),
                said[0].0,
                copy_path.to_string_lossy(),
                said[1].0
            ),
        },
        refusal,
    ))
}

/// Whose an [`office_rebuild_anchor`] refusal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnchorRefusal {
    /// Both files hold an anchor and neither verifies the head (its chain reads and does not reach
    /// the head, or the store decided about a parcel of that chain).
    Refused,

    /// A newer version may judge it: it wrote a file, or a signature of a file's chain to the
    /// head, in a version this build does not know.
    Newer,

    /// Nothing of the head: a file is lost, is not a file or does not read as an anchor (damage
    /// to the trust files, which the trust file repair judges), or a file, the served state or a
    /// chain could not be read.
    Unread,
}

/// What [`office_rebuild_anchor`] says of a trust file whose anchor reads but does not verify the
/// head.
const UNVERIFIED_ANCHOR: &str = "holds an anchor it does not verify against";

/// Whether the anchor `anchor`, parsed from the trust-file `bytes` (`Err`: the entry is not a
/// file), serves beside the office head `office_head` (`None`: unborn) of a root that has been
/// `served` or not.
///
/// # Returns
/// * `Ok(bool)`             - Whether it serves.
/// * `Err(ChainUnjudged)`   - The office chain could not be judged ([`judge_trust_bytes`]),
///   which says nothing of the anchor.
fn anchor_serves(
    bytes: &Result<Vec<u8>, String>,
    anchor: &TrustAnchor,
    office_head: Option<&str>,
    served: bool,
) -> Result<bool, ChainUnjudged> {
    match office_head {
        None => Ok(served),
        Some(head) if served && is_server_regenesis_of(anchor, head) => Ok(true),
        Some(head) => Ok(judge_trust_bytes(bytes, head)? == TrustJudged::Usable),
    }
}

/// Whether `anchor` is a server's re-genesis over the office head `office_head`, which a served
/// root's anchor serves by ([`anchor_serves`]): it adopts that head and names the genesis it
/// succeeds; an anchor that names none is no re-genesis. The named genesis is not required to
/// root the head: a second re-genesis before the office moves names the first one's, which roots
/// nothing, and the server reads its trust file through this same window.
fn is_server_regenesis_of(anchor: &TrustAnchor, office_head: &str) -> bool {
    anchor.prior_genesis.is_some() && anchor.adopts.as_deref() == Some(office_head)
}

/// Whether a root that was never served, by its witness files, holds what only a served root's
/// server installs: a trust file and an equal copy holding a server's re-genesis over the office
/// head as it stands ([`is_server_regenesis_of`]). A finished re-genesis wrote its copy too, and a
/// client's moves the office before it writes its copy, so this is a served root whose served mark
/// and tombstone list were lost. Both the first serve and heal judge it so ([`TrustWaysOut::LostWitness`]).
fn lost_served_witnesses(
    trust: &[u8],
    copy: Option<&Result<Vec<u8>, String>>,
    office_head: &str,
) -> bool {
    let anchor =
        std::str::from_utf8(trust).ok().and_then(|text| parse_trust_anchor_classified(text).ok());
    anchor.is_some_and(|anchor| is_server_regenesis_of(&anchor, office_head))
        && copy.is_some_and(|copy| copy.as_ref().is_ok_and(|copy| copy == trust))
}

/// Why the trust file's bytes could not be read.
enum TrustFileError {
    /// Something other than a file, or a link to one, stands at its path, named here: damage,
    /// like a file that does not parse.
    NotAFile(String),

    /// The filesystem failed to read it, which is not damage.
    Unreadable(String),
}

/// The bytes of `name` under the forklift root, the trust file ([`FILE_NAME_TRUST`]) or its copy
/// ([`FILE_NAME_TRUST_COPY`]) (`None`: nothing stands at its path), with an entry that is not a
/// file told apart from a read that failed. A link is judged by what it reaches, so one to a file
/// reads it, and a dangling one is not mistaken for a file that is gone.
fn read_trust_file(name: &str) -> Result<Option<Vec<u8>>, TrustFileError> {
    let path = forklift_root().join(name);
    let not_a_file = || TrustFileError::NotAFile(path.to_string_lossy().into_owned());

    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(meta) if meta.file_type().is_symlink() => match std::fs::metadata(&path) {
            Ok(target) if target.is_file() => {}
            _ => return Err(not_a_file()),
        },
        Ok(meta) if !meta.is_file() => return Err(not_a_file()),
        _ => {}
    }

    match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        // Gone between the two reads: absent, as a read just after would say.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => match std::fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_file() => Err(not_a_file()),
            _ => Err(TrustFileError::Unreadable(format!(
                "Error while reading \"{}\": {}",
                path.to_string_lossy(),
                e
            ))),
        },
    }
}

/// Why the trust file did not decode.
enum TrustDecodeError {
    /// A newer version of Forklift wrote it.
    Newer(String),

    /// It does not parse.
    Damaged(String),

    /// An older version of Forklift wrote it, which this version does not read: nothing upgrades
    /// it. It is refused under the code a damaged one is, and the refusal says an older version
    /// wrote it.
    Older(String),
}

/// [`parse_trust_anchor`], telling a file a newer version wrote, and one an older version wrote,
/// from a damaged one. A file with no version entry names no version, so it is damage.
fn parse_trust_anchor_classified(content: &str) -> Result<TrustAnchor, TrustDecodeError> {
    let doc: DocumentMut = content.parse().map_err(|e| {
        TrustDecodeError::Damaged(format!("The trust file is not valid TOML: {}", e))
    })?;

    if let Some(Some(version)) = doc.get("version").map(|item| item.as_integer()) {
        if version > TRUST_VERSION {
            return Err(TrustDecodeError::Newer(format!(
                "The trust file has version {}, which this version of Forklift does not read.",
                version
            )));
        }
        if (1..TRUST_VERSION).contains(&version) {
            // What wrote it is said by the reader that refuses it.
            return Err(TrustDecodeError::Older(format!("The trust file has version {}", version)));
        }
    }

    parse_trust_anchor(content).map_err(TrustDecodeError::Damaged)
}

fn parse_trust_anchor(content: &str) -> Result<TrustAnchor, String> {
    let doc: DocumentMut =
        content.parse().map_err(|e| format!("The trust file is not valid TOML: {}", e))?;

    match doc.get("version").map(|item| item.as_integer()) {
        Some(Some(TRUST_VERSION)) => {}
        None => return Err("The trust file has no version entry.".to_string()),
        Some(Some(version)) => {
            return Err(format!(
                "The trust file has version {}, which this version of Forklift does not read.",
                version
            ));
        }
        Some(None) => {
            return Err(
                "The trust file's version entry is present but is not an integer.".to_string()
            );
        }
    }

    let genesis = read_string(&doc, "genesis", "trust file")?;
    let enabled_at = read_integer(&doc, "enabled_at", "trust file")?;

    // Required and strict: `encode_trust_anchor` always writes this key, even when the
    // boundary is empty (an empty array, never an omitted key) — so a trust file missing it, or
    // carrying a non-string entry, is corrupt, never merely "an old/lenient shape" to shrug off.
    // Silently dropping a non-string entry (the previous `filter_map` behavior) would under-count
    // roots and let `gc` collect a pinned head — exactly what this helper's callers rely on this
    // parse never doing (CLAUDE.md: fail loudly on anything no longer understood, never fall back
    // to a permissive default).
    let boundary = read_required_string_array(&doc, "boundary", "trust file")?;

    // Optional, unlike `boundary`: `encode_trust_anchor` writes these two only for a
    // re-genesis anchor, so an absent key is the normal (original-enrollment) shape and must
    // parse as `None`. A *present* value that is not a string, though, must still fail loudly
    // rather than be silently treated the same as absent — `.and_then(as_str)` would conflate
    // "no re-genesis" with "a corrupt re-genesis pin" and hand `collect_trust_pin_roots` a
    // silently missing `adopts` root (FORK-81 follow-up; same lenience `pallets` had).
    let prior_genesis = read_optional_string(&doc, "prior_genesis", "trust file")?;
    let adopts = read_optional_string(&doc, "adopts", "trust file")?;
    let replaced = read_replaced_anchors(&doc)?;

    Ok(TrustAnchor { genesis, enabled_at, boundary, prior_genesis, adopts, replaced })
}

/// Read the trust file's `replaced`: an array of `[genesis, adopted office head]` pairs, strictly, as
/// its heads are gc roots. An absent key is an empty list, as [`encode_trust_anchor`] writes one.
fn read_replaced_anchors(doc: &DocumentMut) -> Result<Vec<ReplacedAnchor>, String> {
    let Some(item) = doc.get("replaced") else {
        return Ok(Vec::new());
    };
    let array = item
        .as_array()
        .ok_or("The trust file's \"replaced\" entry is present but is not an array.")?;

    array
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let pair: Option<Vec<&str>> =
                entry.as_array().and_then(|pair| pair.iter().map(|value| value.as_str()).collect());

            match pair.as_deref() {
                Some([genesis, adopted]) => Ok(ReplacedAnchor {
                    genesis: genesis.to_string(),
                    adopted: adopted.to_string(),
                }),
                _ => Err(format!(
                    "The trust file's \"replaced\" entry at index {} is not a pair of strings.",
                    index
                )),
            }
        })
        .collect()
}

/// How [`collect_trust_pin_roots`] treats an unreadable office record (the parcel history that
/// carries every revoked key's own `distrust_boundary` pin) — mirrors
/// [`bay_utils::BayReadPolicy`](crate::util::bay_utils::BayReadPolicy)'s `FailClosed`/`Tolerate`
/// split, and for the same underlying reason: the office chain can be unreadable *exactly* when
/// it is mid-crash — `office admit`/`office rotate`/`office revoke` advance the office pallet ref
/// before its parcel object is durable, the textbook case `forklift heal` exists to recover from
/// (DESIGN.html §3.1.1) — so a caller that always failed closed on that would brick the very
/// command a standing taint tells the operator to run.
///
/// The trust *file* itself (`read_trust_anchor`, and therefore the `adopts`/`replaced`/`boundary` pins) is
/// never covered by this policy: it is a plain local file, not an object-store parcel subject to
/// the ref-before-parcel crash window, so an unreadable trust file stays an unconditional `Err`
/// under both variants.
pub enum TrustPinReadPolicy {
    /// Abort on an unreadable office record. Required wherever the result feeds a destructive
    /// sweep ([`gc_utils::collect_live_set`](crate::util::gc_utils::collect_live_set)) — an
    /// unreadable source cannot be proven not to pin some object, so skipping it to keep a sweep
    /// going would silently under-count roots.
    FailClosed,
    /// Skip an unreadable office record — contributing only the trust anchor's own `adopts`,
    /// `replaced` and `boundary` pins, never a revoked key's `distrust_boundary` (that requires reading the
    /// office record itself) — and report the omission via the returned outcome's `degraded`,
    /// instead of aborting. Sound only for a caller — `forklift heal`
    /// ([`recovery_utils::collect_walk_roots`](crate::util::recovery_utils::collect_walk_roots))
    /// — that treats a `Some` `degraded` the same way it already treats a degraded bay: as "this
    /// run's negative answers are not proof," never as license to clear or delete anything.
    Tolerate,
}

/// Whether a trust-pin root's own absence, if genuine, is real local loss (report it, exactly
/// like an ordinary ref this warehouse's own commands set) or a legitimate gap (a snapshot of a
/// remote's or a revoker's *declared* heads, never pulled first — see each variant's own doc
/// comment for which pin gets which and why). Carried per pin entry in
/// [`TrustPinRootsOutcome::roots`] rather than one policy for the whole call, because the
/// pin sources do not share this property: `adopts` and `replaced` name history this warehouse held
/// when it wrote the anchor (see [`PinAbsencePolicy::Loss`]), so folding them into the gap treatment
/// `boundary`/`distrust_boundary` get would silently tolerate real loss.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PinAbsencePolicy {
    /// The pin names history every warehouse holding the anchor holds, by construction: the
    /// re-genesis `adopts` pin. `office regenesis` (office.rs) sets it to this warehouse's own
    /// prior office head; every other way an anchor with `adopts` arrives fetches that history
    /// before writing the anchor (`remote_utils::fetch_adopted_history`, on clone and on
    /// `office accept-regenesis`), and a remote refuses an anchor whose adopted history it
    /// does not hold. Its absence is therefore genuine local loss, reported exactly like any
    /// ordinary ref. The same holds of every office head in the anchor's `replaced`: this warehouse
    /// pinned each as `adopts` before the re-genesis that moved it there.
    Loss,
    /// This pin names a head *declared* by a remote or a revoker at the moment of enrollment or
    /// revocation, never pulled first (`office enroll`/`office revoke`, DESIGN.html §8.7/§8.11):
    /// the trust anchor's `boundary` snapshot and every key's own `distrust_boundary`. Its absence
    /// can be entirely legitimate, so it is never reported as a dangling reference.
    Gap,
}

/// [`collect_trust_pin_roots`]'s result.
pub struct TrustPinRootsOutcome {
    /// Every trust/distrust pin hash this call could establish, paired with its
    /// [`PinAbsencePolicy`], in no particular order and with no deduplication (callers push these
    /// onto a larger root bag alongside other sources, which already tolerates duplicates). Empty
    /// if no trust anchor exists.
    pub roots: Vec<(String, PinAbsencePolicy)>,
    /// A plain-language note if the office record could not be read this run — only ever
    /// populated under [`TrustPinReadPolicy::Tolerate`] (`FailClosed` returns `Err` instead of
    /// populating this). `None` on the common path.
    pub degraded: Option<String>,
}

/// Every durable hash pin the trust anchor and the key registry hold: the re-genesis
/// `adopts` pin, the office heads of its `replaced` list, which a later lift may have to send, the
/// enrollment `boundary` snapshot, and every key's revocation `distrust_boundary` (§8.11). All are
/// pallet-head hashes a record commits to by value, with no other pointer keeping them alive — a pallet ref that moves away
/// (or is deleted) leaves nothing else naming them, so a walk that only follows refs
/// would collect the very history these pins attest.
///
/// Shared by [`gc_utils::collect_live_set`](crate::util::gc_utils::collect_live_set) and
/// [`recovery_utils::collect_walk_roots`](crate::util::recovery_utils::collect_walk_roots)
/// so the two root lists can never drift apart on this portion — the same reason
/// [`bay_utils::collect_bay_scoped_parcel_roots`](crate::util::bay_utils::collect_bay_scoped_parcel_roots)
/// is shared between them for the bay-scoped portion; see
/// [`recovery_utils::collect_walk_roots`](crate::util::recovery_utils::collect_walk_roots)'s own
/// doc comment for the superset invariant this helper's callers must both keep true — that is the
/// single place the full invariant is actually stated; `bay_utils`'s own doc comment covers only
/// the bay-scoped portion.
///
/// `policy` decides what an unreadable **office record** does — see [`TrustPinReadPolicy`]. The
/// trust file itself (`adopts`/`boundary`) is unconditionally fail-closed regardless of `policy` —
/// see that enum's own doc comment for why. **No anchor means no roots**: signing has not been
/// established, so there is no boundary snapshot and (since a key can only be revoked once the
/// office pallet exists) no revocation to pin either.
///
/// Reads only the office record's **keys**, never its users (F5, PR #120 round 2): only a key's
/// own `distrust_boundary` is a pin this call needs, so it walks the tracked-keys tree directly
/// ([`read_trust_pin_keys`]) instead of [`read_office_state`]'s full user-and-key parse — which
/// would otherwise cost every gc/heal/compact run U extra object loads for user records this call
/// never reads, and (under [`TrustPinReadPolicy::FailClosed`]) can abort a sweep on a malformed
/// user record that pins nothing at all.
///
/// # Returns
/// * `Ok(TrustPinRootsOutcome)` - The pin hashes this call could establish, plus (under
///   `Tolerate`) a note if the office record itself was unreadable.
/// * `Err(String)`              - If the trust file could not be read, or (under `FailClosed`)
///   the office record could not be read.
pub fn collect_trust_pin_roots(policy: TrustPinReadPolicy) -> Result<TrustPinRootsOutcome, String> {
    let Some(anchor) = read_trust_anchor()? else {
        return Ok(TrustPinRootsOutcome { roots: Vec::new(), degraded: None });
    };

    let mut roots: Vec<(String, PinAbsencePolicy)> = Vec::new();

    if let Some(adopts) = anchor.adopts {
        roots.push((adopts, PinAbsencePolicy::Loss));
    }

    roots.extend(
        anchor.replaced.into_iter().map(|replaced| (replaced.adopted, PinAbsencePolicy::Loss)),
    );

    roots.extend(anchor.boundary.into_iter().map(|hash| (hash, PinAbsencePolicy::Gap)));

    match read_trust_pin_keys() {
        Ok(keys) => {
            for key in &keys {
                roots.extend(
                    key.distrust_boundary.iter().cloned().map(|hash| (hash, PinAbsencePolicy::Gap)),
                );
            }

            Ok(TrustPinRootsOutcome { roots, degraded: None })
        }
        Err(office_error) => match policy {
            TrustPinReadPolicy::FailClosed => Err(office_error.message),
            TrustPinReadPolicy::Tolerate => Ok(TrustPinRootsOutcome {
                roots,
                degraded: Some(degraded_office_note(office_error.kind, &office_error.message)),
            }),
        },
    }
}

/// Refuse a parcel that is not of office shape: at most one parent; a root tree holding exactly
/// `.forklift`, that holding exactly `tracked`, that holding exactly the `users` and `keys` folders,
/// which hold only files that parse as records under their bound names. Office history is walked in
/// full under any fetch scope, so this is what stops a remote naming anything else as office history.
///
/// # Arguments
/// * `office_parcel_hash` - The hash of the office parcel.
///
/// # Returns
/// * `Ok((Parcel, OfficeState))` - The parcel and the state its records hold.
/// * `Err(String)`               - The refusal, or why an object could not be read.
pub fn check_office_parcel_shape(
    office_parcel_hash: &str,
) -> Result<(Parcel, OfficeState), String> {
    check_office_parcel_shape_faulted(office_parcel_hash).map_err(String::from)
}

/// Why [`check_office_parcel_shape_faulted`] refused.
#[derive(Debug)]
pub(crate) enum OfficeShapeError {
    /// What the store gave is not of office shape: a verdict on the parcel.
    NotOffice(String),

    /// An object could not be read, with what the store's answer says of it.
    Unread(crate::util::audit_utils::WalkFailure, crate::util::file_utils::ReadFault),

    /// A record the store gave whole does not parse: this build cannot read it, which is never
    /// damage. The text names the record, and no file of the store's.
    Unparsed(String),
}

impl OfficeShapeError {
    /// The `kind` object `hash`, which the store did not give as one, as its read found.
    fn unread(
        kind: &str,
        hash: &str,
        (error, fault): (String, crate::util::file_utils::ReadFault),
    ) -> OfficeShapeError {
        let told = format!("{} {} is missing or unreadable.", kind, hash);

        OfficeShapeError::Unread(
            crate::util::audit_utils::WalkFailure::of_read(told, error, fault),
            fault,
        )
    }
}

/// Load a parcel of the office's own history.
fn load_office_parcel(hash: &str) -> Result<Parcel, OfficeShapeError> {
    object_utils::load_parcel_faulted(hash)
        .map_err(|error| OfficeShapeError::unread("Parcel", hash, error))
}

/// Load a tree of an office parcel.
fn load_office_tree(hash: &str) -> Result<TreeItem, OfficeShapeError> {
    object_utils::load_tree_faulted(hash)
        .map_err(|error| OfficeShapeError::unread("Tree", hash, error))
}

impl From<OfficeShapeError> for String {
    fn from(error: OfficeShapeError) -> String {
        match error {
            OfficeShapeError::NotOffice(message) | OfficeShapeError::Unparsed(message) => message,
            OfficeShapeError::Unread(failure, _) => failure.into(),
        }
    }
}

/// [`check_office_parcel_shape`], telling a refusal of what the store gave from a read it could
/// not make.
pub(crate) fn check_office_parcel_shape_faulted(
    office_parcel_hash: &str,
) -> Result<(Parcel, OfficeState), OfficeShapeError> {
    use OfficeShapeError::NotOffice;

    let parcel = load_office_parcel(office_parcel_hash)?;

    if parcel.parents.len() > 1 {
        return Err(NotOffice(not_office_shape(
            office_parcel_hash,
            &format!("has {} parents", parcel.parents.len()),
        )));
    }

    let mut tree_hash = parcel.tree_hash.clone();

    for (at, expected) in [
        ("its root", &[TREE_NAME_FORKLIFT][..]),
        (TREE_NAME_FORKLIFT, &[TREE_NAME_TRACKED][..]),
        (TREE_NAME_TRACKED, &[TREE_NAME_USERS, TREE_NAME_KEYS][..]),
    ] {
        let tree = load_office_tree(&tree_hash)?;

        if let Some((file, _)) = tree.get_files().next() {
            return Err(NotOffice(not_office_shape(
                office_parcel_hash,
                &format!("holds a file {} in {}", file, at),
            )));
        }

        if let Some((other, _)) =
            tree.get_subtrees().find(|(name, _)| !expected.contains(&name.as_str()))
        {
            return Err(NotOffice(not_office_shape(
                office_parcel_hash,
                &format!("holds a folder {} in {}", other, at),
            )));
        }

        for wanted in expected {
            let Some((_, subtree)) = tree.get_subtrees().find(|(name, _)| name == wanted) else {
                return Err(NotOffice(not_office_shape(
                    office_parcel_hash,
                    &format!("has no folder {} in {}", wanted, at),
                )));
            };

            tree_hash = subtree.hash.clone();
        }
    }

    // What `users` and `keys` hold: only record files, named for what they hold.
    let state = read_office_state_of_faulted(office_parcel_hash)?;

    Ok((parcel, state))
}

/// The refusal of a parcel [`check_office_parcel_shape`] finds is not of office shape.
fn not_office_shape(office_parcel_hash: &str, what: &str) -> String {
    format!(
        "The office parcel {} {}, which Forklift never writes, so this office may have been tampered with.",
        office_parcel_hash, what
    )
}

/// Walk an adopted office chain to its root under [`check_office_parcel_shape`] alone. Its
/// signatures are not checked, since it is frozen and may predate the keys. Run wherever a remote's
/// anchor is taken, never in [`install_trust`]: a local re-genesis has to stay usable over damaged
/// older history.
///
/// # Arguments
/// * `adopts` - The head of the adopted chain.
///
/// # Returns
/// * `Ok(())`      - Every parcel of the chain is of office shape.
/// * `Err(String)` - The refusal, or why an object could not be read.
pub fn check_adopted_office_chain(adopts: &str) -> Result<(), String> {
    adopted_office_chain(adopts).map_err(String::from)
}

/// [`check_adopted_office_chain`], telling a read that failed from a refusal of what was read.
pub(crate) fn adopted_office_chain(
    adopts: &str,
) -> Result<(), crate::util::audit_utils::WalkFailure> {
    use crate::util::audit_utils::WalkFailure;

    let mut cursor = adopts.to_string();

    loop {
        let checked = check_office_parcel_shape_faulted(&cursor).map_err(|error| match error {
            OfficeShapeError::NotOffice(message) | OfficeShapeError::Unparsed(message) => {
                WalkFailure::told(message)
            }
            OfficeShapeError::Unread(failure, _) => failure,
        })?;

        match checked.0.parents.into_iter().next() {
            Some(parent) => cursor = parent,
            None => return Ok(()),
        }
    }
}

/// Why an office-record read failed — see [`read_trust_pin_keys`] and
/// [`degraded_office_note`] (F4, PR #120 round 2). Replaces one opaque error string: the previous
/// single "restage" remedy never actually fit either real cause (a never-durable object cannot be
/// restaged — there is nothing present to rewrite — and a strictly-rejected record is rewritten
/// byte for byte, so restaging changes nothing about it either), so the note now says something
/// that can actually be acted on, chosen by which of these a run actually hit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OfficeReadErrorKind {
    /// An object the read needs — the office pallet's own head parcel, a tracked-tree node, or a
    /// key record blob — is not present in this store at all. The textbook shape: `office
    /// admit`/`office rotate`/`office revoke` advance the office ref before its parcel object is
    /// durable, and a crash in that window leaves exactly this (`forklift heal`'s own reason to
    /// exist, DESIGN.html §3.1.1). Remedy: roll `@office` back to a durable head this warehouse
    /// actually holds, or fetch the missing object from a configured remote.
    AbsentObject,
    /// Every object along the path loaded and verified, but a key record's own content does not
    /// parse as its expected shape (bad TOML, a missing/invalid required field, a non-string
    /// `distrust_boundary` entry — see `parse_key_record`). The bytes on disk are exactly what was
    /// durably written; restaging cannot change them. Remedy: fix (or hand-restore a good copy of)
    /// the record itself.
    UnparseableRecord,
    /// Every object loaded, but the office tree holds a file where Forklift only ever writes a
    /// folder (`.forklift`, `tracked` or `keys`). No record is at fault, so there is no record to
    /// fix, and heal cannot change the tree. Remedy: roll `@office` back to a good head.
    MalformedOffice,
    /// Any other read failure (a present-but-corrupt object, an I/O error) that does not fit
    /// any of the three more specific — and more actionable — kinds above.
    Other,
}

/// [`OfficeReadErrorKind`] paired with the underlying plain-language error.
pub struct OfficeReadError {
    pub kind: OfficeReadErrorKind,
    pub message: String,
}

impl OfficeReadError {
    fn other(message: String) -> Self {
        OfficeReadError { kind: OfficeReadErrorKind::Other, message }
    }
}

/// Load an object by hash, classifying an absence explicitly — via a single classified read
/// ([`file_utils::read_object_classified`]) rather than trying to infer "absent" from whatever a
/// deeper loader's error text happens to say. The one distinction [`read_trust_pin_keys`] actually
/// needs in order to word [`degraded_office_note`]'s remedy correctly (F4, PR #120 round 2). A
/// present object that still fails to parse (wrong object type, corrupt content) is
/// [`OfficeReadErrorKind::Other`] — it is not the "restage the missing dentry" case
/// [`OfficeReadErrorKind::AbsentObject`] names, but it is also not a record *parse* failure, since
/// nothing here has reached record content yet.
///
/// **Gate-free, deliberately (F1, PR #120 round 3).** This is reached from
/// [`recovery_utils::collect_walk_roots`](crate::util::recovery_utils::collect_walk_roots) — the
/// durability-taint recovery walk, which necessarily runs while a taint gate may be standing under
/// this very root (that is the walk's whole reason to exist; see that module's own doc comment).
/// [`file_utils::does_object_exist`] would refuse on its very first loose-object call under a
/// standing gate, degrading a perfectly intact office record for no reason — exactly the class of
/// bug [`file_utils::raw_object_present`]'s own doc comment already names as its "one sanctioned
/// exception." [`file_utils::read_object_classified`] is the same core the ordinary read path is
/// itself expressed through and never consults the gate at all, so using it here both fixes that
/// and — as a byproduct — folds the old two-step "check, then separately load" window into one
/// classified read: `Verified` hands back bytes to parse directly, rather than this function's
/// caller re-reading the same hash a second time through `loader`.
fn load_object_classified<T>(
    hash: &str,
    parse: impl FnOnce(&str, &[u8]) -> Result<T, String>,
) -> Result<T, OfficeReadError> {
    match file_utils::read_object_classified(hash) {
        Ok(file_utils::StoreReadOutcome::Verified(bytes)) => {
            parse(hash, &bytes).map_err(OfficeReadError::other)
        }
        Ok(file_utils::StoreReadOutcome::Absent) => Err(OfficeReadError {
            kind: OfficeReadErrorKind::AbsentObject,
            message: format!("object {} is not present", hash),
        }),
        Ok(file_utils::StoreReadOutcome::Unverifiable(reason, _)) => {
            Err(OfficeReadError::other(reason))
        }
        Err(e) => Err(OfficeReadError::other(e)),
    }
}

/// [`resolve_subtree_faulted`], classified the same way [`load_object_classified`] classifies a single
/// object load — each tree along `path` is read through the one classified read, so an absent one
/// is [`OfficeReadErrorKind::AbsentObject`] by construction (from
/// [`file_utils::StoreReadOutcome::Absent`]), never guessed from a deeper loader's error text.
/// There is deliberately no separate presence check before the load: that check-then-load shape
/// used the taint-gated predicate and had a window between the two, both of which round 3 removed.
fn resolve_subtree_classified(
    office_parcel_hash: &str,
    root_tree_hash: &str,
    path: &[&str],
) -> Result<Option<TreeItem>, OfficeReadError> {
    let mut current = load_object_classified(root_tree_hash, object_utils::parse_local_tree_bytes)?;

    for (depth, component) in path.iter().enumerate() {
        if current.get_files().any(|(name, _)| name == component) {
            return Err(OfficeReadError {
                kind: OfficeReadErrorKind::MalformedOffice,
                message: file_in_place_of_folder(office_parcel_hash, &path[..=depth]),
            });
        }

        let subtree_hash = current
            .get_subtrees()
            .find(|(name, _)| name == component)
            .map(|(_, item)| item.hash.clone());

        match subtree_hash {
            Some(hash) => {
                current = load_object_classified(&hash, object_utils::parse_local_tree_bytes)?
            }
            None => return Ok(None),
        }
    }

    Ok(Some(current))
}

/// The refusal for an office tree that holds a file where Forklift only ever writes a folder:
/// read as an absent folder instead, it would drop every record below it.
fn file_in_place_of_folder(office_parcel_hash: &str, path: &[&str]) -> String {
    let path = path.join("/");
    format!(
        "The office parcel {} holds a file {}, but {} is a folder. Forklift never writes a \
        file there, so this office may have been tampered with.",
        office_parcel_hash, path, path
    )
}

/// The trust-pin-relevant slice of the office record: every key's own `distrust_boundary` — the
/// only thing [`collect_trust_pin_roots`] consumes from the office chain, never a user record (F5,
/// PR #120 round 2 — see [`collect_trust_pin_roots`]'s own doc comment for why that matters).
/// Walks `.forklift/tracked/keys` and every folder under it directly, rather than
/// [`read_office_state`]'s full users-and-keys parse: an absent folder on the way holds no pins,
/// while a file in a folder's place is refused ([`resolve_subtree_classified`]). Classified per [`OfficeReadErrorKind`] so
/// [`collect_trust_pin_roots`]'s `Tolerate` branch can word its remedy correctly (F4, same round).
fn read_trust_pin_keys() -> Result<Vec<KeyRecord>, OfficeReadError> {
    let head =
        pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).map_err(OfficeReadError::other)?;
    let Some(head) = head else {
        return Ok(Vec::new());
    };

    let parcel = load_object_classified(&head, object_utils::parse_local_parcel_bytes)?;

    let Some(keys_tree) = resolve_subtree_classified(
        &head,
        &parcel.tree_hash,
        &[TREE_NAME_FORKLIFT, TREE_NAME_TRACKED, TREE_NAME_KEYS],
    )?
    else {
        return Ok(Vec::new());
    };

    let mut keys = Vec::new();

    // File names and folder shape are deliberately not checked here, unlike in
    // `read_office_state_of`: this reader only gathers pins that keep history alive, so a
    // misfiled or nested record's pins are kept (the union of every record's) rather than the
    // office refused — judging the office's integrity is the verifying readers' job.
    let mut pending = vec![keys_tree];
    while let Some(tree) = pending.pop() {
        for (_, item) in tree.get_subtrees() {
            pending.push(load_object_classified(&item.hash, object_utils::parse_local_tree_bytes)?);
        }
        for (_, file) in tree.get_files() {
            let record = load_object_classified(&file.hash, parse_record_bytes)?;
            keys.push(parse_key_record(&record).map_err(|e| OfficeReadError {
                kind: OfficeReadErrorKind::UnparseableRecord,
                message: e,
            })?);
        }
    }

    keys.sort_by_key(|a| a.issued_at);

    Ok(keys)
}

/// Plain-language note for an office record [`collect_trust_pin_roots`] could not read under
/// [`TrustPinReadPolicy::Tolerate`] — names the mechanical error and, per `kind`, the remedy that
/// actually applies to it (F4, PR #120 round 2). The previous version's "restage" wording never
/// matched either real cause — a never-durable object cannot be restaged (there is nothing present
/// to rewrite) and a strictly-rejected record is rewritten byte for byte — and its "treated as
/// missing rather than blocking this command" clause was actively misleading: every consumer of a
/// non-empty `degraded_sources` refuses (see `recovery_utils::collect_walk_roots`'s own doc
/// comment), so this note only ever appears *inside* a refusal, never instead of one. Mirrors
/// `bay_utils::degraded_bay_note`'s shape.
fn degraded_office_note(kind: OfficeReadErrorKind, error: &str) -> String {
    let remedy = match kind {
        OfficeReadErrorKind::AbsentObject => {
            "roll \"@office\" back to a durable head this warehouse actually holds, or fetch the \
             missing object from a configured remote, then re-run \"forklift heal\""
        }
        OfficeReadErrorKind::UnparseableRecord => {
            "fix (or hand-restore a good copy of) the record itself — its bytes are exactly what \
             was durably written, so re-running heal alone will not change them"
        }
        OfficeReadErrorKind::MalformedOffice => {
            "roll \"@office\" back to a head whose office tree is well formed, then re-run \
             \"forklift heal\""
        }
        OfficeReadErrorKind::Other => "resolve that error, then re-run \"forklift heal\"",
    };

    format!(
        "the office record could not be read this run ({}); every revoked key's own distrust \
        boundary pin could not be established (the trust anchor's own \"adopts\"/\"boundary\" \
        pins are unaffected). {}.",
        error, remedy
    )
}

/// One trust install: a new trust anchor, and the office head it governs, written together
/// (see [`install_trust`]).
pub struct TrustInstall<'a> {
    /// The anchor to install.
    pub anchor: &'a TrustAnchor,

    /// The trust file's bytes as the caller's decision read them (`None`: no anchor was held).
    /// `Some` makes this a re-genesis: `anchor` must name the replaced anchor's genesis as its
    /// prior and pin the office head it adopts.
    pub replaces: Option<&'a [u8]>,

    /// The office head the caller's decision read (`None`: unborn).
    pub office: Option<&'a str>,

    /// The office head the anchor governs (`None`: the office stays at `office`).
    pub new_office: Option<&'a str>,

    /// The office head the remote served in this same command, when the install takes the
    /// remote's office (a lower's first contact or an accepted re-genesis): the history it reaches
    /// is not judged against this warehouse's redactions, since the remote judged it (see
    /// [`check_head_write`](crate::util::redaction_utils::check_head_write)). `None` for every
    /// other install, a remote's own included.
    pub served: Option<&'a str>,

    /// The boundary the anchor records, as a precondition on the pallet heads
    /// ([`PalletsPrecondition::NotConsumed`] for an anchor adopted from a remote, whose boundary
    /// is the remote's).
    pub pallets: PalletsPrecondition,

    /// How an install that replaces nothing re-reads the missing anchor under the hold: `Adopt`
    /// only for the adoption that may take a remote's anchor over a born office whose own was lost.
    pub mode: TrustReadMode,
}

/// Why a server refuses a re-genesis anchor whose `adopts` does not name the office head it holds.
/// Over an unborn office there is no head to be in sync with: the step named is the lift that
/// brings the adopted history first (`remote_utils::push_local_trust`).
pub fn adopts_mismatch(adopts: Option<&str>, office_head: Option<&str>) -> String {
    let adopts = adopts.unwrap_or("(none)");

    match office_head {
        Some(office_head) => format!(
            "The re-genesis anchor adopts office head {}, but this warehouse's office head is {}. The \
            reset would drop history; re-run the re-genesis from a warehouse in sync with this one.",
            adopts, office_head
        ),
        None => format!(
            "The re-genesis anchor adopts office head {}, but this warehouse has no office pallet yet. \
            The office history up to that head has to be lifted before the reset: \"forklift lift\", run \
            where the re-genesis was made, sends both in that order.",
            adopts
        ),
    }
}

/// Why a re-genesis anchor that adopts no office head is refused, by [`install_trust`] and wherever
/// an anchor is read off the wire
/// ([`TrustAnchorDto::validate`](crate::model::remote::TrustAnchorDto::validate)).
pub const REGENESIS_ADOPTS_NOTHING: &str =
    "A re-genesis anchor must pin the office head it adopts.";

/// What a successful [`install_trust`] did: a caller announcing a trust change tells its own write
/// from one that was already in place, which another bay or request made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustInstalled {
    /// This call wrote the anchor (and moved the office, if the install named one).
    Written,

    /// The anchor and the office already carried the install; neither was written. Carries what
    /// was done with the trust file's copy, which an earlier install may have left behind.
    AlreadyInPlace(TrustCopyLevel),
}

/// Install a trust anchor and move the office to the head it governs, in one hold of the ref
/// lock: the only way an anchor is written. The one-way door: an anchor is replaced only by a
/// re-genesis whose chain of custody matches (`replaces`), never removed.
///
/// Under the hold, the anchor, the boundary and the office are checked against what the caller
/// read, then the anchor is written, then the office moves. So no other bay ever sees the new
/// anchor beside the old office, and a refused precondition writes nothing. A re-genesis checks
/// the office last, so its `OfficeMoved` means that nothing but the office's position refused: a
/// client a server answers so may lift the office to where the anchor needs it and send the anchor
/// again (`remote_utils::push_local_trust`). Before the anchor is written, a copy left behind the
/// one it replaces is brought level where heal would write it ([`level_trust_copy`]). Its parcels
/// are built and signed before, outside the hold. A write can land and still fail, so on any error
/// both files are read back before anything is decided: both new stands but still reports the
/// failure (a write that landed may not be durable), a new anchor beside the old office puts the old
/// anchor back (still inside the hold), and anything else fails naming both.
///
/// An install whose anchor and office are both already in place succeeds without moving either:
/// another bay or request installed the same trust (accepted the same re-genesis) first, or an
/// install stopped before its copy write, whose copy this one writes where heal would
/// ([`level_trust_copy`]). A copy heal would not write over refuses nothing here: it is left, and
/// the answer says so.
///
/// # Returns
/// * `Ok(Written)`                        - This call wrote the install; the anchor and the office
///   both carry it.
/// * `Ok(AlreadyInPlace(TrustCopyLevel))` - The anchor and the office already carried the install;
///   neither was written and no precondition was checked.
///   The level says whether the copy was.
/// * `Err(RefUpdateError)`                - `OfficeMoved`, `AnchorMoved` or `PalletsMoved` if what
///   the caller read moved (nothing was written); `Failed`
///   if the chain of custody does not match or a write
///   failed (the anchor and the office are as before, unless
///   the message says otherwise; a copy left behind may
///   already be level with the anchor).
pub fn install_trust(install: &TrustInstall) -> Result<TrustInstalled, RefUpdateError> {
    if let Some(replaced) = install.replaces {
        let replaced = std::str::from_utf8(replaced)
            .map_err(|e| format!("The trust file is not valid UTF-8: {}", e))
            .and_then(parse_trust_anchor)?;

        if install.anchor.prior_genesis.as_deref() != Some(replaced.genesis.as_str()) {
            return Err(RefUpdateError::Failed(format!(
                "The new anchor does not name this warehouse's genesis ({}) as its prior; \
                the chain of custody does not match.",
                replaced.genesis
            )));
        }

        if install.anchor.adopts.is_none() {
            return Err(RefUpdateError::Failed(REGENESIS_ADOPTS_NOTHING.to_string()));
        }
    }

    let bytes = encode_trust_anchor(install.anchor).into_bytes();
    let office_target = install.new_office.or(install.office);
    let office_write = install.new_office.filter(|new| Some(*new) != install.office);

    // The office's move is checked against the redactions before the hold, and again (by the
    // `@redactions` head it was checked against) inside it.
    let (lock, redaction) = loop {
        let redaction = office_write.map(|new| {
            crate::util::redaction_utils::check_head_write(
                pallet_utils::PalletNamespace::Meta,
                OFFICE_PALLET_NAME,
                install.office,
                new,
                install.served.map(crate::util::redaction_utils::Served::chain),
            )
        });

        let lock = crate::util::lock_utils::RefLock::acquire()?;

        match &redaction {
            Some(redaction) if !redaction.stands(&lock)? => drop(lock),
            _ => break (lock, redaction),
        }
    };

    // An install already in place moves nothing, so it is answered on a served root too; one that
    // stopped before its copy was written leaves the copy to this retry.
    if read_trust_anchor_bytes()?.as_deref() == Some(bytes.as_slice())
        && pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)?.as_deref() == office_target
    {
        return Ok(TrustInstalled::AlreadyInPlace(level_trust_copy(&lock, &bytes)?));
    }

    // A served root's clients take its trust from its office: an install here that moved the
    // office would hand them a chain the server never vouched for. Its own installs leave the
    // office where it stands.
    if office_write.is_some()
        && crate::util::tombstone_utils::served_state()?
            != crate::util::tombstone_utils::ServedState::Never
    {
        return Err(RefUpdateError::Failed(SERVED_TRUST_REFUSAL.to_string()));
    }

    // The copy is the install's last write: one it would refuse to write over refuses the install
    // before its first.
    refuse_unwritable_copy()?;

    let check_office = || {
        pallet_utils::check_preconditions(
            &lock,
            &RefPreconditions {
                office: OfficePrecondition::At(install.office.map(str::to_string)),
                ..RefPreconditions::NONE
            },
        )
    };

    // A re-genesis checks the anchor, then the pallets, then the copy, and the office after
    // everything that does not depend on it. An install that replaces nothing needs there to be
    // still no anchor, read in its own mode: the checked read of `AnchorPrecondition::Absent` would
    // refuse the adoption that is the way out of a lost one. It checks the office before that
    // read, which takes an office born meanwhile with no trust file beside it for a lost one.
    pallet_utils::check_preconditions(
        &lock,
        &RefPreconditions {
            anchor: match install.replaces {
                Some(replaced) => AnchorPrecondition::Bytes(replaced.to_vec()),
                None => AnchorPrecondition::NotConsumed,
            },
            ..RefPreconditions::NONE
        },
    )?;

    if install.replaces.is_none() {
        check_office()?;

        if read_trust_anchor_in(install.mode)?.is_some() {
            return Err(RefUpdateError::AnchorMoved);
        }
    }

    pallet_utils::check_preconditions(
        &lock,
        &RefPreconditions { pallets: install.pallets.clone(), ..RefPreconditions::NONE },
    )?;

    if let Some(TrustCopyLevel::Unread(why)) = install.replaces.and_then(judge_trust_copy) {
        return Err(copy_unread(why));
    }

    if install.replaces.is_some() {
        check_office()?;
    }

    // The check's refusal, or a walk that failed, counts only once the trust install is known to be
    // still wanted and the office and anchor not to have moved.
    let redaction = redaction
        .as_ref()
        .map(crate::util::redaction_utils::HeadWriteCheck::outcome)
        .transpose()?;

    // An earlier change that stopped before its copy write left the copy behind the anchor this one
    // replaces. Levelled first, a copy an install left is either the anchor the trust file directly
    // succeeds, or one that does not verify the office: the two states heal writes it in. On a
    // served root that holds while its served witnesses stand.
    if let Some(replaced) = install.replaces {
        match level_trust_copy(&lock, replaced)? {
            TrustCopyLevel::Unchanged | TrustCopyLevel::Written => {}
            // Not a copy an install left, or the office moved since the anchor it holds, which
            // then does not verify it. Refusing would stop the change that is the way out.
            TrustCopyLevel::LeftForHeal => {}
            TrustCopyLevel::Unread(why) => return Err(copy_unread(why)),
        }
    }

    let error = match write_trust_install(&lock, install, &bytes, redaction) {
        Ok(()) => return Ok(TrustInstalled::Written),
        Err(error) => error,
    };

    // Read back, still inside the hold: what a failed write left decides what to put back. An
    // entry that is not a file is said plainly here, not refused: this install may have written.
    let anchor_now = read_trust_file(FILE_NAME_TRUST).map_err(|why| match why {
        TrustFileError::NotAFile(path) => {
            format!("the trust file (\"{}\") is not a file or a link to one", path)
        }
        TrustFileError::Unreadable(why) => why,
    });
    let office_now = pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME);

    let (anchor_now, office_now) = match (anchor_now, office_now) {
        (Ok(anchor_now), Ok(office_now)) => (anchor_now, office_now),
        (anchor_now, office_now) => {
            return Err(RefUpdateError::Failed(format!(
                "{} The trust file and the office could not be read back ({}), so neither was put \
            back; the trust anchor may not match the office.",
                error,
                [anchor_now.err(), office_now.err()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        }
    };

    let anchor_is_new = anchor_now.as_deref() == Some(bytes.as_slice());

    if anchor_is_new && office_now.as_deref() == office_target {
        return Err(RefUpdateError::Failed(format!(
            "{} The trust anchor and the office were both written and stand, so nothing was put \
            back, but they may not be on disk durably yet, and the trust file's copy may not be written; \
            \"forklift heal\", run in the warehouse's folder, writes it.",
            error
        )));
    }

    if anchor_now.as_deref() == install.replaces && office_now.as_deref() == install.office {
        return Err(error);
    }

    if anchor_is_new && office_now.as_deref() == install.office {
        return match restore_trust_file(install.replaces) {
            Ok(()) => Err(error),
            Err(e) => Err(RefUpdateError::Failed(put_back_failed_message(
                &error,
                &e,
                install.replaces,
                &bytes,
            ))),
        };
    }

    Err(RefUpdateError::Failed(format!(
        "{} The trust file and the office were left in a state this install did not write (the \
        trust anchor is {}, the office head is {}); run \"forklift audit\" to see whether they \
        match.",
        error,
        if anchor_is_new { "the new one" } else { "not the new one" },
        office_now.as_deref().unwrap_or("unborn")
    )))
}

/// What [`install_trust`] says when putting the trust file back returned an error. The error can
/// come after the put-back landed (its folder sync failed), so the trust file is read back and
/// the message names what stands.
fn put_back_failed_message(
    error: &RefUpdateError,
    why: &str,
    previous: Option<&[u8]>,
    new: &[u8],
) -> String {
    match read_trust_file(FILE_NAME_TRUST) {
        Ok(now) if now.as_deref() == previous => match previous {
            Some(_) => format!(
                "{} The previous trust anchor was put back, but it may not be on disk durably yet ({}).",
                error, why
            ),
            None => format!(
                "{} The trust file this install created was removed again, but the removal may not \
                be on disk durably yet ({}).",
                error, why
            ),
        },
        Ok(Some(now)) if now == new => format!(
            "{} The previous trust anchor could not be put back either ({}): the trust anchor is \
            the new one while the office is not.",
            error, why
        ),
        _ => format!(
            "{} The previous trust anchor could not be put back either ({}), and the trust file \
            holds neither the previous anchor nor the new one; run \"forklift audit\" to see \
            whether it matches the office.",
            error, why
        ),
    }
}

/// The writes of [`install_trust`], under its hold: the anchor, then the office, then the copy.
///
/// The copy comes last, so it is only ever the anchor of an install whose other writes landed (its
/// own, or the next install's levelling, wrote it), and a copy
/// standing without the trust file is loss, never an install in flight. Nothing after the copy
/// write fails the install back, so [`restore_trust_file`] never has a copy to undo.
fn write_trust_install(
    lock: &crate::util::lock_utils::RefLock,
    install: &TrustInstall,
    bytes: &[u8],
    redaction: Option<&crate::util::redaction_utils::RedactionCheck>,
) -> Result<(), RefUpdateError> {
    file_utils::write_file_atomically(&DurablePath::trust(), bytes)?;

    #[cfg(test)]
    tests::BETWEEN_TRUST_WRITES.with(|seam| seam.take().map(|seam| seam()));

    if let Some(new_office) = install.new_office.filter(|new| Some(*new) != install.office) {
        write_trust_office(lock, install, new_office, redaction)?;
    }

    #[cfg(test)]
    tests::BEFORE_TRUST_COPY_WRITE.with(|seam| seam.take().map(|seam| seam()));

    Ok(write_trust_copy(lock, bytes)?)
}

/// The office write of [`write_trust_install`]: the office moves to `new_office`.
fn write_trust_office(
    lock: &crate::util::lock_utils::RefLock,
    install: &TrustInstall,
    new_office: &str,
    redaction: Option<&crate::util::redaction_utils::RedactionCheck>,
) -> Result<(), RefUpdateError> {
    #[cfg(test)]
    let fault =
        tests::OFFICE_WRITE_FAULT.with(|fault| fault.replace(tests::OfficeWriteFault::None));

    #[cfg(test)]
    if fault == tests::OfficeWriteFault::Refuse {
        return Err(RefUpdateError::Failed("injected office write refusal".to_string()));
    }

    let redaction = redaction.ok_or_else(|| {
        RefUpdateError::Failed(
            "The office's move was not checked against the redactions; nothing was written."
                .to_string(),
        )
    })?;

    let written = pallet_utils::update_pallet_head_locked(
        lock,
        pallet_utils::PalletNamespace::Meta,
        OFFICE_PALLET_NAME,
        install.office,
        new_office,
        None,
        redaction,
    );

    #[cfg(test)]
    if written.is_ok() && fault == tests::OfficeWriteFault::AfterLanding {
        return Err(RefUpdateError::Failed("injected office write failure".to_string()));
    }

    written
}

/// Put the trust file back to `previous` (`None`: remove it), under [`install_trust`]'s hold. The
/// copy is left as it is: an install fails back only before its copy write
/// ([`write_trust_install`]), so the copy is the one the install found, or the anchor put back
/// here, which the install levelled it with before it wrote. Putting a previous
/// anchor back is a compensating write ([`file_utils::write_file_compensating`]): a taint the
/// failed install left standing does not stop it, and a failed folder sync records one.
fn restore_trust_file(previous: Option<&[u8]>) -> Result<(), String> {
    let path = DurablePath::trust();

    match previous {
        Some(previous) => file_utils::write_file_compensating(&path, previous),
        None => {
            file_utils::remove_file(path.as_path())
                .map_err(|e| format!("Error while removing the trust file: {}", e))?;
            // A bare sync, unlike a meta copy's removal: heal cannot classify a taint naming a
            // trust file that is gone, so this arm adds none. A taint the forward write's own sync
            // recorded can still name the file this removes; that state is FORK-573's.
            file_utils::sync_dir(&forklift_root())
        }
    }
}

/// Write the trust file's copy ([`FILE_NAME_TRUST_COPY`]) as `bytes`, durably. Only under the ref
/// lock, and only with the bytes the trust file holds.
fn write_trust_copy(_lock: &crate::util::lock_utils::RefLock, bytes: &[u8]) -> Result<(), String> {
    file_utils::write_file_atomically(&DurablePath::trust_copy(), bytes)
}

/// What [`level_trust_copy`] did with the trust file's copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustCopyLevel {
    /// Nothing was written: the copy already matches, or the trust file no longer holds the bytes
    /// the caller judged.
    Unchanged,
    /// The copy was written from the trust file.
    Written,
    /// Nothing was written to a copy that does not match: heal judges the two files otherwise (it
    /// refuses them, notes them, or writes the trust file instead), or the office chain could not
    /// be read to judge them.
    LeftForHeal,
    /// Nothing was judged or written: one of the two files, the office head or the served state
    /// could not be read, for this reason.
    Unread(String),
}

/// Write the trust file's copy from the trust file exactly where `forklift heal` would
/// ([`plan_trust_repair`]), and only while the trust file holds `anchor_bytes`, the bytes the
/// caller judged. Under the ref lock, `lock`. An install that stopped after its last trust or
/// office write and before its copy write leaves the copy to this. It never writes over a copy heal
/// would refuse to choose between, and never refuses for a copy heal would not write over: it
/// leaves both to heal.
///
/// # Returns
/// * `Ok(TrustCopyLevel)` - What was done, `Unread` when what the copy is judged by did not read.
/// * `Err(String)`        - The copy heal would write could not be written.
pub fn level_trust_copy(
    lock: &crate::util::lock_utils::RefLock,
    anchor_bytes: &[u8],
) -> Result<TrustCopyLevel, String> {
    match judge_trust_copy(anchor_bytes) {
        Some(level) => Ok(level),
        None => {
            write_trust_copy(lock, anchor_bytes)?;
            Ok(TrustCopyLevel::Written)
        }
    }
}

/// What [`level_trust_copy`] would do, writing nothing. Asked without the ref lock, it is only a
/// look ahead: whether there is anything to take the lock for, with the office chains the decision
/// walks verified, and so remembered, before it is taken.
///
/// # Returns
/// * `None`        - The copy would be written.
/// * `Some(level)` - Nothing would be, for this reason.
pub fn judge_trust_copy(anchor_bytes: &[u8]) -> Option<TrustCopyLevel> {
    // A copy that is the trust file needs nothing, whatever else does not read and whatever heal
    // would note of the anchor both hold.
    let holds =
        |name: &str| matches!(read_trust_file(name), Ok(Some(bytes)) if bytes == anchor_bytes);
    if holds(FILE_NAME_TRUST) && holds(FILE_NAME_TRUST_COPY) {
        return Some(TrustCopyLevel::Unchanged);
    }

    let files = match read_trust_files() {
        Ok(TrustRead::Files(files)) => files,
        Ok(TrustRead::Unchecked(why)) => return Some(TrustCopyLevel::Unread(why)),
        Ok(TrustRead::Neither) | Err(_) => return Some(TrustCopyLevel::LeftForHeal),
    };

    match &files.trust {
        Some(Ok(trust)) if trust.as_slice() == anchor_bytes => {}
        _ => return Some(TrustCopyLevel::Unchanged),
    }

    let mut notes = Vec::new();
    match plan_trust_repair(&files, &mut notes).outcome {
        Ok(Some(TrustFileWritten::Copy)) => None,
        _ => Some(TrustCopyLevel::LeftForHeal),
    }
}

/// [`install_trust`]'s refusal of a trust file copy that could not be judged.
fn copy_unread(why: String) -> RefUpdateError {
    RefUpdateError::Failed(crate::error::append_to_message(
        why,
        "The trust file's copy could not be checked, so nothing was written.",
    ))
}

/// Refuse to write the trust file's copy over what stands at its path when that is not a file,
/// does not read, or was written by a newer version of Forklift, which is never written over.
fn refuse_unwritable_copy() -> Result<(), String> {
    refuse_unwritable_copy_in(read_trust_file(FILE_NAME_TRUST_COPY))
}

/// [`refuse_unwritable_copy`], over the copy's read `copy`.
fn refuse_unwritable_copy_in(copy: Result<Option<Vec<u8>>, TrustFileError>) -> Result<(), String> {
    let path = forklift_root().join(FILE_NAME_TRUST_COPY);
    let bytes = match copy {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(()),
        Err(TrustFileError::NotAFile(_)) => return Err(CoreError::refusal(
            RefusalCode::TrustDamaged,
            format!(
                "The trust file's copy (\"{}\") is not a file or a link to one, so it is not written over, \
                and nothing was changed. Move it aside, then run the command again.",
                path.to_string_lossy()
            ),
            String::new(),
        ).into()),
        Err(TrustFileError::Unreadable(why)) => return Err(why),
    };

    match newer_refusal_in(&bytes) {
        Some(refusal) => Err(newer_copy_refusal(&refusal, &path)),
        None => Ok(()),
    }
}

/// Whether a newer version of Forklift wrote the trust file, or, at a `first_serve`, its copy: the
/// refusal that says so, naming the file by its path, or `None`. A server asks before it serves a
/// root, since every read of the anchor refuses such a trust file, uncoded. The copy is asked about
/// as [`refuse_unsettled_trust`] judges it at a first serve: only beside something standing at the
/// trust file's path, since a missing trust file is the coded read's to judge.
///
/// # Returns
/// * `Ok(Some(String))` - The refusal, for the trust file when both were written by a newer
///   version.
/// * `Ok(None)`         - Neither file asked about is one a newer version wrote, or neither
///   stands.
/// * `Err(String)`      - A file asked about could not be read.
pub fn trust_written_by_newer(first_serve: bool) -> Result<Option<String>, String> {
    let Some(trust) = read_trust_entry(FILE_NAME_TRUST)? else {
        return Ok(None);
    };
    if let Some(refusal) = trust.as_ref().ok().and_then(|bytes| newer_refusal_in(bytes)) {
        let path = forklift_root().join(FILE_NAME_TRUST);
        return Ok(Some(format!("{} It stands at \"{}\".", refusal, path.to_string_lossy())));
    }

    match first_serve {
        true => copy_written_by_newer(),
        false => Ok(None),
    }
}

/// Whether a newer version of Forklift wrote the trust file's copy: the refusal that says so,
/// naming the copy by its path, or `None`. [`install_trust`] refuses to write over such a copy,
/// uncoded, so a server asks before an install.
///
/// # Returns
/// * `Ok(Some(String))` - The refusal.
/// * `Ok(None)`         - The copy is not one a newer version wrote, or no file stands there.
/// * `Err(String)`      - It could not be read.
pub fn copy_written_by_newer() -> Result<Option<String>, String> {
    let Some(Ok(bytes)) = read_trust_entry(FILE_NAME_TRUST_COPY)? else {
        return Ok(None);
    };

    Ok(newer_refusal_in(&bytes)
        .map(|refusal| newer_copy_refusal(&refusal, &forklift_root().join(FILE_NAME_TRUST_COPY))))
}

/// The refusal of trust-file `bytes` a newer version of Forklift wrote, which only that version
/// judges; `None` for any others.
fn newer_refusal_in(bytes: &[u8]) -> Option<String> {
    match std::str::from_utf8(bytes).map(parse_trust_anchor_classified) {
        Ok(Err(TrustDecodeError::Newer(refusal))) => Some(refusal),
        _ => None,
    }
}

/// The Newer refusal `refusal`, which names the trust file, said of its copy at `path`.
fn newer_copy_refusal(refusal: &str, path: &std::path::Path) -> String {
    format!(
        "{} It stands at \"{}\".",
        refusal.replacen("The trust file", "The trust file's copy", 1),
        path.to_string_lossy()
    )
}

/// How a trust file, or its copy, stands against the current office head, as a client judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TrustJudged {
    /// It parses, and its anchor verifies the office head.
    Usable,

    /// It parses, but its anchor does not verify the office head.
    Unverified(TrustAnchor),

    /// It is not a file, or does not parse.
    Unusable,

    /// A newer version of Forklift wrote it, so it is never used or written over: the refusal
    /// that says so.
    Newer(String),
}

/// Why an office chain could not be judged against an anchor: nothing of the anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChainUnjudged {
    /// The store could not give a part of it; the fault says whether the store decided about that
    /// part ([`OfficeChainError::Unreadable`](crate::util::audit_utils::OfficeChainError::Unreadable)).
    Unread(String, crate::util::audit_utils::ChainFault),

    /// A signature of it reads but is damaged: no verdict on the history it signs.
    SignatureDamaged(String),

    /// A signature of it names a version this build does not know: the refusal, which says so.
    Newer(String),
}

impl ChainUnjudged {
    /// The refusal, phrased for the user.
    fn into_message(self) -> String {
        match self {
            ChainUnjudged::Unread(message, _)
            | ChainUnjudged::SignatureDamaged(message)
            | ChainUnjudged::Newer(message) => message,
        }
    }
}

/// Judge the trust-file `bytes` (`Err`: the entry is not a file) against `office_head`.
///
/// # Returns
/// * `Ok(TrustJudged)`       - The judgement.
/// * `Err(ChainUnjudged)`    - The office chain could not be judged, which says nothing about the
///   trust file, so it is neither used nor written over.
fn judge_trust_bytes(
    bytes: &Result<Vec<u8>, String>,
    office_head: &str,
) -> Result<TrustJudged, ChainUnjudged> {
    let Ok(bytes) = bytes else {
        return Ok(TrustJudged::Unusable);
    };

    let anchor = match std::str::from_utf8(bytes).map(parse_trust_anchor_classified) {
        Ok(Ok(anchor)) => anchor,
        Ok(Err(TrustDecodeError::Newer(refusal))) => return Ok(TrustJudged::Newer(refusal)),
        Ok(Err(TrustDecodeError::Damaged(_) | TrustDecodeError::Older(_))) | Err(_) => {
            return Ok(TrustJudged::Unusable);
        }
    };

    match crate::util::audit_utils::verify_office_chain_memoized(&anchor, office_head) {
        Ok(_) => Ok(TrustJudged::Usable),
        // An object the store could not give keeps what its read said, a damaged signature says
        // nothing of the history it signs, and a signature a newer version may have written is
        // that version's to judge; the rest is the walk's verdict on what it read.
        Err(crate::util::audit_utils::OfficeChainError::Unreadable(why, fault)) => {
            Err(ChainUnjudged::Unread(why, fault))
        }
        Err(crate::util::audit_utils::OfficeChainError::SignatureDamaged(why)) => {
            Err(ChainUnjudged::SignatureDamaged(why))
        }
        Err(crate::util::audit_utils::OfficeChainError::Newer(why)) => {
            Err(ChainUnjudged::Newer(why))
        }
        Err(
            crate::util::audit_utils::OfficeChainError::Inauthentic(_)
            | crate::util::audit_utils::OfficeChainError::Unauthorized { .. },
        ) => Ok(TrustJudged::Unverified(anchor)),
    }
}

/// Refuse to begin serving a root whose trust a client left unsettled: the first serve's check,
/// under the ref lock, `lock`, before the served mark is written
/// ([`mark_served`](crate::util::tombstone_utils::mark_served)). Once served, the root sees only
/// installs that leave the office where it stands ([`install_trust`]), so this is where a client
/// install that stopped part way, or a trust file damaged meanwhile, is caught. Refused when a
/// trust file stands beside a born office and holds no anchor that verifies the office, or a copy
/// stands that differs from it; when a trust file is missing where trust was established; and
/// when a trust file stands beside an unborn office with no copy that matches it.
///
/// # Returns
/// * `Ok(())`      - No trust file and no trace of established trust; a trust file and an equal
///   copy, both readable, beside an unborn office; or a trust file that verifies
///   the office, with any copy matching it.
/// * `Err(String)` - A [`RefusalCode::TrustDamaged`] refusal (a lost trust file is the coded
///   trust read's), a [`RefusalCode::TombstonesDamaged`] one for a server's
///   re-genesis (one that succeeds a genesis and adopts the office head) standing,
///   in both files, where the served witnesses were lost, or a
///   [`RefusalCode::RefDamaged`] one for a trust file beside an unborn office; a
///   newer version's refusal of a file it wrote; or why the store or a file could
///   not be read.
pub(crate) fn refuse_unsettled_trust(
    _lock: &crate::util::lock_utils::RefLock,
) -> Result<(), String> {
    let not_served = "So the warehouse is not served, and nothing was written.";

    // A missing trust file is the coded read's to judge: it refuses one lost where trust was
    // established, beside a born office or a standing copy.
    let Some(trust) = read_trust_entry(FILE_NAME_TRUST)? else {
        read_trust_anchor().map_err(|refused| {
            crate::error::append_to_message(refused, "The warehouse is not served.")
        })?;
        return Ok(());
    };
    let trust_path = forklift_root().join(FILE_NAME_TRUST).to_string_lossy().into_owned();
    let copy_path = forklift_root().join(FILE_NAME_TRUST_COPY).to_string_lossy().into_owned();

    let copy = read_trust_entry(FILE_NAME_TRUST_COPY)?;

    // What a newer version wrote is that version's to judge.
    if let Some(refusal) = trust.as_ref().ok().and_then(|bytes| newer_refusal_in(bytes)) {
        return Err(format!("{} It stands at \"{}\". {}", refusal, trust_path, not_served));
    }
    if let Some(Ok(bytes)) = &copy {
        if let Some(refusal) = newer_refusal_in(bytes) {
            return Err(format!(
                "{} {}",
                newer_copy_refusal(&refusal, std::path::Path::new(&copy_path)),
                not_served
            ));
        }
    }

    let Some(office_head) = pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)? else {
        // A trust change writes its copy last, so a trust file with an equal copy beside an unborn
        // office is an anchor put before its office was lifted: a clone taken from a server in
        // the window its first anchor was put and its office not yet lifted. The office ref of a
        // finished install lost since reads the same, and nothing here tells the two apart, so
        // that loss is let through too: a lower from the remote holding the office mends it.
        let reads = |bytes: &[u8]| {
            std::str::from_utf8(bytes).is_ok_and(|text| parse_trust_anchor_classified(text).is_ok())
        };
        if trust.as_ref().is_ok_and(|bytes| reads(bytes)) && copy.as_ref() == Some(&trust) {
            return Ok(());
        }
        // An older version's file is said to be one, and its trust file not to be damaged.
        let older = OlderFiles::of(
            trust.as_ref().is_ok_and(|bytes| older_trust_bytes(bytes)),
            matches!(&copy, Some(Ok(bytes)) if older_trust_bytes(bytes)),
        );
        let (damaged, older_said) = match older {
            Some(files) => (
                match files {
                    OlderFiles::Copy => " the trust file was damaged,",
                    _ => "",
                },
                format!(
                    " {} written by an older version of Forklift, which this version does not read.",
                    files.said()
                ),
            ),
            None => (" the trust file was damaged,", String::new()),
        };
        // Without one, an enrollment or a first lower stopped between its writes.
        return Err(CoreError::refusal(
            RefusalCode::RefDamaged,
            format!(
                "The trust file (\"{}\") stands beside an unborn office pallet, with no copy that matches it \
                or not reading as an anchor: an enrollment or a first \"forklift lower\" stopped between its \
                writes,{} or the office pallet's ref was lost.{} {} To run the enrollment or the lower again, move the trust file aside, and its \
                copy (\"{}\") if one stands, then run it; where it was the office pallet's ref that was lost, \
                that starts a new office, and nothing signed under the old one verifies again, so restore \
                the ref from a backup instead if you have one. Where a remote holds this warehouse's \
                office, \"forklift lower\" takes it instead, and verifies it against the trust file.",
                trust_path, damaged, older_said, not_served, copy_path
            ),
            String::new(),
        ).into());
    };

    let trust_judged =
        judge_trust_bytes(&trust, &office_head).map_err(ChainUnjudged::into_message)?;
    let copy_judged = copy
        .as_ref()
        .map(|copy| judge_trust_bytes(copy, &office_head))
        .transpose()
        .map_err(ChainUnjudged::into_message)?;

    let copy_differs = copy.as_ref().is_some_and(|copy| match (copy, &trust) {
        (Ok(copy), Ok(trust)) => copy != trust,
        _ => true,
    });

    if trust_judged == TrustJudged::Usable && !copy_differs {
        return Ok(());
    }

    let copy_usable = copy_judged == Some(TrustJudged::Usable);

    // Ways out no one command takes are told in the message, after it, as the coded trust read
    // tells them.
    let (code, why, ways_out, next_step) = match (&trust_judged, copy_usable) {
        // Both verify the office, and they differ: a change of bytes can leave an anchor that
        // still verifies, so nothing here tells which to keep.
        (TrustJudged::Usable, true) => (
            RefusalCode::TrustDamaged,
            format!(
                "The trust file (\"{}\") and its copy (\"{}\") both verify the office pallet, but they differ.",
                trust_path, copy_path
            ),
            DIFFER_WAYS_OUT.into(),
            String::new(),
        ),
        // Heal does not write the copy over what is not a file: that is moved aside first.
        (TrustJudged::Usable, false) if matches!(copy, Some(Err(_))) => (
            RefusalCode::TrustDamaged,
            format!(
                "The trust file (\"{}\") verifies the office pallet, but its copy (\"{}\") is not a file or a link to one.",
                trust_path, copy_path
            ),
            MOVE_COPY_ASIDE.into(),
            String::new(),
        ),
        (TrustJudged::Usable, false) => (
            RefusalCode::TrustDamaged,
            format!(
                "The trust file (\"{}\") verifies the office pallet, but its copy (\"{}\") differs from it.",
                trust_path, copy_path
            ),
            "".into(),
            "forklift heal".to_string(),
        ),
        // A server's re-genesis adopts the office as it stands and leaves it there, so its anchor
        // verifies no office until the office moves on: a served root whose witnesses were lost.
        (TrustJudged::Unverified(_), false)
            if trust
                .as_ref()
                .is_ok_and(|bytes| lost_served_witnesses(bytes, copy.as_ref(), &office_head)) =>
        {
            (
                RefusalCode::TombstonesDamaged,
                lost_witnesses_said(&trust_path),
                "".into(),
                TrustWaysOut::LostWitness.next_step(),
            )
        }
        // A trust file heal does not keep: the ways out heal and every reader of the trust file
        // name over the same state.
        (_, copy_usable) => {
            // What the trust file is, as heal says it: only an anchor that parses can fail to verify
            // the office. A file a newer version wrote was refused above.
            let trust_said = match (
                &trust_judged,
                trust.as_ref().is_ok_and(|bytes| older_trust_bytes(bytes)),
            ) {
                (TrustJudged::Unverified(_), _) => "does not verify the office pallet",
                (_, true) => {
                    "was written by an older version of Forklift, which this version does not read"
                }
                _ => "does not read as an anchor",
            };
            let why = match (trust.is_err(), copy_usable) {
                (true, true) => format!(
                    "The trust file (\"{}\") is not a file or a link to one, but its copy (\"{}\") verifies the office pallet.",
                    trust_path, copy_path
                ),
                (false, true) => format!(
                    "The trust file (\"{}\") {}, but its copy (\"{}\") verifies the office pallet.",
                    trust_path, trust_said, copy_path
                ),
                (true, false) => format!(
                    "The trust file (\"{}\") is not a file or a link to one, and no copy beside it verifies the office pallet.",
                    trust_path
                ),
                (false, false) => format!(
                    "The trust file (\"{}\") {}, and no copy beside it verifies the office pallet.",
                    trust_path, trust_said
                ),
            };
            let ways_out = heal_trust_verdict();
            (RefusalCode::TrustDamaged, why, ways_out.ways_out(), ways_out.next_step())
        }
    };

    let message = match ways_out.is_empty() {
        true => format!("{} {}", why, not_served),
        false => format!("{} {} {}", why, not_served, ways_out),
    };

    Err(CoreError::refusal(code, message, next_step).into())
}

/// Which of the trust file and its copy heal wrote.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustFileWritten {
    /// The trust file, from its copy.
    Trust,
    /// The copy, from the trust file.
    Copy,
}

/// What heal wrote to the trust file or its copy, from the other.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TrustRestored {
    /// Which file was written.
    pub written: TrustFileWritten,
    /// The file written.
    pub path: std::path::PathBuf,
    /// The file whose bytes were written there.
    pub from: std::path::PathBuf,
}

impl TrustRestored {
    /// The sentence a person is told.
    pub fn sentence(&self) -> String {
        match self.written {
            TrustFileWritten::Trust => format!(
                "The trust file \"{}\" was missing or did not hold the anchor, and is restored from its copy \"{}\".",
                self.path.to_string_lossy(),
                self.from.to_string_lossy()
            ),
            TrustFileWritten::Copy => format!(
                "The trust file's copy \"{}\" was missing or out of step, and is rewritten from the trust file \"{}\".",
                self.path.to_string_lossy(),
                self.from.to_string_lossy()
            ),
        }
    }
}

/// What [`repair_trust`] did, and what it noted without writing.
#[derive(Debug, Default)]
pub struct TrustRepair {
    /// The file it wrote, if any.
    pub restored: Option<TrustRestored>,
    /// What it found and left, said for the person.
    pub notes: Vec<String>,
}

/// heal's repair of the trust file and its copy, each from the other. Run before anything reads
/// the anchor, whether or not a taint stands, since a lost trust file stops every such reader and
/// its copy can put it back. Everything is read under the ref lock, so the write never brings back
/// an anchor an install is replacing.
///
/// A file is usable when it parses at a version this Forklift reads and its anchor verifies the
/// office head. On a served root (its first serve begun or finished), an anchor that adopts the
/// office head and names the genesis it succeeds (a server's re-genesis, which leaves the office
/// where it stands) is usable too, and
/// so is any anchor while the office is unborn (a server's bootstrap). Then:
/// - the trust file not usable and the copy usable: the trust file is written from the copy;
/// - on a client with the office unborn, the trust file missing or not parsing and the copy
///   parsing: the trust file is written from the copy, never the other way, since the copy is
///   written last and so is a finished install's;
/// - the trust file usable and the copy not: the copy is written from the trust file;
/// - on a served root, the trust file the re-genesis successor of the copy (a server's re-genesis
///   stopped before its copy write): the copy is written from the trust file, whether or not the
///   office chain reads.
///
/// Two files that differ otherwise, both usable (or, on a client with the office unborn, both
/// parsing), are refused: nothing here tells which to keep. So are two neither of which is usable
/// beside a born office, and a file a newer Forklift wrote, which is never used or written over.
/// Two equal files are left as they are, whatever they verify: there is nothing to restore either
/// from, and the readers after heal judge the anchor they hold. One that does not verify a born
/// office is noted, naming the tombstone repair where it is a server's re-genesis on a root whose
/// served witnesses were lost.
///
/// # Returns
/// * `Ok(TrustRepair)` - What was written, and notes for what was left: the ref lock, a file or
///   the store that could not be read (nothing is written then), an unborn
///   office beside an anchor on a client, and two equal files that do not
///   verify the office.
/// * `Err(String)`     - A [`RefusalCode::TrustDamaged`] refusal of two files heal cannot choose
///   between or restore from, or of a file it will not write over; a newer
///   version's refusal; or why a file could not be written. Each carries the
///   notes made before it.
pub fn repair_trust() -> Result<TrustRepair, String> {
    let mut repair = TrustRepair::default();
    match repair_trust_noting(&mut repair) {
        Ok(()) => Ok(repair),
        // What it noted before refusing goes along.
        Err(refused) => Err(repair.notes.iter().fold(refused, |refused, note| {
            crate::error::append_to_message(refused, &format!("Note: {}", note))
        })),
    }
}

/// [`repair_trust`], noting into `repair` as it goes.
fn repair_trust_noting(repair: &mut TrustRepair) -> Result<(), String> {
    // A ref lock that cannot be taken stops nothing here: the repairs after this one that need it
    // report it themselves.
    let lock = match crate::util::lock_utils::RefLock::acquire() {
        Ok(lock) => lock,
        Err(why) => {
            repair.notes.push(unchecked_trust_note(why));
            return Ok(());
        }
    };

    let files = match read_trust_files()? {
        TrustRead::Files(files) => files,
        TrustRead::Neither => return Ok(()),
        TrustRead::Unchecked(why) => {
            repair.notes.push(unchecked_trust_note(why));
            return Ok(());
        }
    };
    let Some(write) = plan_trust_repair(&files, &mut repair.notes).outcome? else {
        return Ok(());
    };

    let (trust_path, copy_path) =
        (forklift_root().join(FILE_NAME_TRUST), forklift_root().join(FILE_NAME_TRUST_COPY));
    match write {
        TrustFileWritten::Trust => {
            let Some(Ok(bytes)) = &files.copy else {
                unreachable!("only a copy that parses is written to the trust file");
            };
            file_utils::write_file_atomically(&DurablePath::trust(), bytes)?;
            repair.restored = Some(TrustRestored {
                written: TrustFileWritten::Trust,
                path: trust_path,
                from: copy_path,
            });
        }
        TrustFileWritten::Copy => {
            let Some(Ok(bytes)) = &files.trust else {
                unreachable!("only a trust file that parses is written to the copy");
            };
            write_trust_copy(&lock, bytes)?;
            repair.restored = Some(TrustRestored {
                written: TrustFileWritten::Copy,
                path: copy_path,
                from: trust_path,
            });
        }
    }

    Ok(())
}

/// The note of a trust file and copy heal could not check, for `why`, and so did not write.
fn unchecked_trust_note(why: String) -> String {
    format!(
        "The trust file and its copy were not checked, and nothing was written to them: {} Once that is fixed, \
        run \"forklift heal\" again.",
        crate::error::rendered_frames(&why).trim_end().trim_end_matches('.').to_string() + "."
    )
}

/// The trust file and its copy as heal judges them, with what they are judged against.
struct TrustFiles {
    /// The trust file ([`read_trust_entry`]).
    trust: Option<Result<Vec<u8>, String>>,
    /// Its copy ([`read_trust_entry`]).
    copy: Option<Result<Vec<u8>, String>>,
    /// The office pallet's head.
    office_head: Option<String>,
    /// Whether the root is served, or its first serve began.
    served: bool,
}

/// What heal's judgement of the trust file and its copy leaves a person to do: the one
/// classification every refusal of a trust file that is missing, damaged or does not verify the
/// office pallet renders ([`TrustWaysOut::ways_out`]), heal's own, the coded trust read's, the
/// first serve's and that of an office chain the anchor does not verify, so none of them names a
/// way out heal's judgement of the same state contradicts. [`plan_trust_repair`] returns it on
/// every path, and [`heal_trust_verdict`] reads it without the lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustWaysOut {
    /// Heal keeps the trust file: it verifies the office pallet (or serves it, on a `served` root),
    /// or it parses beside a client's unborn office, which the office's own refusal speaks to.
    /// A refusal over it anyway is of an office that does not verify against it, whose ways out
    /// are an anchor or an office that changed.
    Settled { served: bool },
    /// Heal writes the trust file back from its copy.
    Restores,
    /// Heal would restore the trust file from its copy, but does not write over what stands at
    /// the trust file's path, which is not a file.
    MoveAside,
    /// The two differ and both serve, so heal cannot tell which to keep.
    Differ,
    /// Neither serves, and one of them holds an anchor that parses and does not verify the born
    /// office: the anchor or the office changed, and nothing tells which, so no lower is named,
    /// which would trade that anchor for the remote's.
    Unverified { served: bool },
    /// Nothing that parses stands to verify anything: the anchor is lost.
    LostAnchor { served: bool },
    /// As [`TrustWaysOut::LostAnchor`], and the trust file or its copy, or both (`files`), stand
    /// as ones an older version of Forklift wrote, which this version does not read: the
    /// lost-anchor ways out, led by saying which.
    Older { served: bool, files: OlderFiles },
    /// A root never served by its witness files holds a server's re-genesis in a trust file and
    /// an equal copy ([`lost_served_witnesses`]): its served mark and tombstone list were lost,
    /// and their repair, which serves the anchor, is the way out.
    LostWitness,
    /// Heal could not judge them: a file, the office chain or the served state could not be read,
    /// or a newer version wrote one of them. Heal says what stopped it, and no way out is named.
    Unjudged,
}

impl TrustWaysOut {
    /// The next step a refusal names: heal where heal restores the trust file, and the tombstone
    /// repair where the served witnesses were lost.
    pub(crate) fn next_step(self) -> String {
        match self {
            TrustWaysOut::Restores => "forklift heal".to_string(),
            TrustWaysOut::LostWitness => crate::util::tombstone_utils::repair_command(),
            _ => String::new(),
        }
    }

    /// The ways out a refusal of the trust file names, after what it says.
    pub(crate) fn ways_out(self) -> std::borrow::Cow<'static, str> {
        match self {
            TrustWaysOut::Restores => {
                "The copy beside it holds an anchor heal can restore the trust file from.".into()
            }
            TrustWaysOut::MoveAside => MOVE_TRUST_ASIDE.into(),
            TrustWaysOut::Differ => DIFFER_WAYS_OUT.into(),
            TrustWaysOut::Settled { served } | TrustWaysOut::Unverified { served } => {
                unverified_office_ways_out(served).into()
            }
            TrustWaysOut::LostAnchor { served } | TrustWaysOut::Older { served, .. } => {
                let lost = lost_anchor_ways_out(served);
                match self {
                    TrustWaysOut::Older { files, .. } => {
                        format!("{} {} {}", files.said(), OLDER_TRUST_WAYS_OUT, lost).into()
                    }
                    _ => lost.into(),
                }
            }
            TrustWaysOut::LostWitness => lost_witness_ways_out().into(),
            TrustWaysOut::Unjudged => UNJUDGED_WAYS_OUT.into(),
        }
    }

    /// What a refusal of a trust file that does not parse says of its copy, before the ways out.
    fn copy_said(self) -> &'static str {
        match self {
            TrustWaysOut::Unverified { .. } => {
                " Its copy holds an anchor that does not verify the office pallet."
            }
            _ => "",
        }
    }
}

/// Which of the trust file and its copy an older version of Forklift wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OlderFiles {
    Trust,
    Copy,
    Both,
}

impl OlderFiles {
    /// Which of the two an older version wrote, `trust` and `copy` saying whether it wrote each,
    /// if it wrote either.
    fn of(trust: bool, copy: bool) -> Option<OlderFiles> {
        match (trust, copy) {
            (true, true) => Some(OlderFiles::Both),
            (true, false) => Some(OlderFiles::Trust),
            (false, true) => Some(OlderFiles::Copy),
            (false, false) => None,
        }
    }

    /// The start of a sentence saying an older version wrote them.
    fn said(self) -> &'static str {
        match self {
            OlderFiles::Trust => "The trust file was",
            OlderFiles::Copy => "The trust file's copy was",
            OlderFiles::Both => "The trust file and its copy were",
        }
    }
}

/// Whether `bytes`, standing as the trust file or its copy, are a file an older version of
/// Forklift wrote: its version entry names an older version.
fn older_trust_bytes(bytes: &[u8]) -> bool {
    matches!(
        std::str::from_utf8(bytes).map(parse_trust_anchor_classified),
        Ok(Err(TrustDecodeError::Older(_)))
    )
}

/// What leads the lost-anchor ways out where the trust file or its copy is one an older version
/// wrote, after [`OlderFiles::said`]. It speaks of a backup of the trust file alone: the upgrade
/// chain carries no step that migrates the trust file, so a whole warehouse put back from a backup
/// and run through "forklift upgrade" keeps the trust file it had. Revise this once the chain
/// carries such a step, since a whole-warehouse backup then helps.
const OLDER_TRUST_WAYS_OUT: &str = "written by an older version of Forklift. This version neither reads nor \
    upgrades such a file, and heal leaves it as it stands, so a backup of the trust file helps only if this \
    version of Forklift reads it.";

/// The way out of a copy heal would restore the trust file from, but for what stands at the trust
/// file's path, which is not a file and which heal does not write over.
const MOVE_TRUST_ASIDE: &str = "Move what stands at the trust file's path aside, then run \"forklift heal\", \
    which restores the trust file from its copy.";

/// The way out of a trust file heal would write its copy from, but for what stands at the copy's
/// path, which is not a file and which heal does not write over.
const MOVE_COPY_ASIDE: &str = "Move the copy aside, then run \"forklift heal\", which writes it again from the \
    trust file.";

/// The way out of two files that both serve and differ.
const DIFFER_WAYS_OUT: &str =
    "Move aside whichever of the two you do not trust, then run \"forklift heal\".";

/// The way out of a served root whose served mark and tombstone list were lost
/// ([`TrustWaysOut::LostWitness`]): their repair, named as it runs on this root, marks the root
/// served again, and a served root's anchor serves by its re-genesis.
fn lost_witness_ways_out() -> String {
    format!(
        "Repair the served mark and tombstone list with \"{}\", which writes them again, then run \"forklift heal\" again.",
        crate::util::tombstone_utils::repair_command()
    )
}

/// What is said of a trust file at `trust_path`, and an equal copy, holding a server's re-genesis
/// on a root that carries neither served witness ([`TrustWaysOut::LostWitness`]).
fn lost_witnesses_said(trust_path: &str) -> String {
    format!(
        "The trust file (\"{}\") and its copy hold a re-genesis that adopts the office pallet as it stands, which \
        a served warehouse's server installs, but this warehouse carries neither a served mark nor a tombstone \
        list: they were lost.",
        trust_path
    )
}

/// The way out of a trust file and copy heal could not judge: it says why when it runs.
const UNJUDGED_WAYS_OUT: &str = "Heal says what kept it from judging the trust file and its copy: settle \
    that, then run \"forklift heal\" again.";

/// What [`read_trust_files`] read.
enum TrustRead {
    /// Both files, or one, and what they are judged against.
    Files(TrustFiles),
    /// Neither file stands: never enrolled, or both lost, which the coded read refuses.
    Neither,
    /// Something could not be read, for this reason.
    Unchecked(String),
}

/// Read the trust file, its copy, the office head and the served state, for
/// [`plan_trust_repair`].
///
/// # Returns
/// * `Ok(TrustRead)` - What was read.
/// * `Err(String)`   - A newer version's refusal of a file it wrote.
fn read_trust_files() -> Result<TrustRead, String> {
    let (trust, copy) =
        match (read_trust_entry(FILE_NAME_TRUST), read_trust_entry(FILE_NAME_TRUST_COPY)) {
            (Ok(trust), Ok(copy)) => (trust, copy),
            (Err(why), _) | (_, Err(why)) => return Ok(TrustRead::Unchecked(why)),
        };
    let unchanged = "Nothing was changed.";

    // What a newer version wrote is that version's to judge.
    if let Some(Ok(bytes)) = &trust {
        if let Some(refusal) = newer_refusal_in(bytes) {
            return Err(format!(
                "{} It stands at \"{}\". {}",
                refusal,
                forklift_root().join(FILE_NAME_TRUST).to_string_lossy(),
                unchanged
            ));
        }
    }
    if let Some(Ok(bytes)) = &copy {
        if let Some(refusal) = newer_refusal_in(bytes) {
            return Err(format!(
                "{} {}",
                newer_copy_refusal(&refusal, &forklift_root().join(FILE_NAME_TRUST_COPY)),
                unchanged
            ));
        }
    }

    if trust.is_none() && copy.is_none() {
        return Ok(TrustRead::Neither);
    }

    let office_head = match pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME) {
        Ok(head) => head,
        Err(why) => return Ok(TrustRead::Unchecked(why)),
    };
    let served = match crate::util::tombstone_utils::served_state() {
        Ok(state) => state != crate::util::tombstone_utils::ServedState::Never,
        Err(why) => return Ok(TrustRead::Unchecked(why)),
    };

    Ok(TrustRead::Files(TrustFiles { trust, copy, office_head, served }))
}

/// [`plan_trust_repair`]'s judgement: the ways out it leaves, and what heal does.
struct TrustPlan {
    /// The ways out, which every refusal of the trust file renders.
    ways_out: TrustWaysOut,
    /// `Ok(Some(_))`: the file heal writes, and can, since what stands there may be written over.
    /// `Ok(None)`: nothing to write (the files agree, nothing can be restored, or the office chain
    /// could not be read, which is noted). `Err`: [`repair_trust`]'s refusals.
    outcome: Result<Option<TrustFileWritten>, String>,
}

/// Which of the trust file and its copy heal writes from the other, as [`repair_trust`] judges
/// `files`, and the ways out that judgement leaves; it writes nothing itself. Notes go into
/// `notes`.
fn plan_trust_repair(files: &TrustFiles, notes: &mut Vec<String>) -> TrustPlan {
    use TrustWaysOut::{
        Differ, LostAnchor, LostWitness, MoveAside, Older, Restores, Settled, Unjudged, Unverified,
    };

    let TrustFiles { trust, copy, office_head, served } = files;
    let served = *served;
    let trust_path = forklift_root().join(FILE_NAME_TRUST);
    let copy_path = forklift_root().join(FILE_NAME_TRUST_COPY);
    let unchanged = "Nothing was changed.";
    let client_unborn = !served && office_head.is_none();
    let plan = |ways_out: TrustWaysOut, outcome: Result<Option<TrustFileWritten>, String>| {
        TrustPlan { ways_out, outcome }
    };

    let parsed = |file: &Option<Result<Vec<u8>, String>>| match file {
        Some(Ok(bytes)) => std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| parse_trust_anchor_classified(text).ok()),
        _ => None,
    };
    let (trust_anchor, copy_anchor) = (parsed(trust), parsed(copy));
    let parses = trust_anchor.is_some() || copy_anchor.is_some();
    let older = |file: &Option<Result<Vec<u8>, String>>| matches!(file, Some(Ok(bytes)) if older_trust_bytes(bytes));
    let (trust_older, copy_older) = (older(trust), older(copy));
    // Where nothing that parses stands: an older version's file is said to be one.
    let lost = |served: bool| match OlderFiles::of(trust_older, copy_older) {
        Some(files) => Older { served, files },
        None => LostAnchor { served },
    };

    // Only beside an anchor that parses, or one heal restores below, does the office note's next
    // step hold. With none, nothing here can restore the anchor.
    match client_unborn && parses {
        true => notes.push(unborn_office_note()),
        false if client_unborn => notes.push(format!(
            "The trust file (\"{}\") {}, and its copy (\"{}\") {}, and the office pallet is unborn, so heal has \
            nothing to restore the anchor from. {}",
            trust_path.to_string_lossy(), entry_said(trust, &trust_anchor, trust_older),
            copy_path.to_string_lossy(), entry_said(copy, &copy_anchor, copy_older), lost(false).ways_out()
        )),
        false => {}
    }

    // Whether `file`, parsed as `anchor`, is usable. A chain the store cannot read, or one a newer
    // version may have signed, says nothing of either file, so nothing is written over it.
    let usable = |file: &Option<Result<Vec<u8>, String>>,
                  anchor: &Option<TrustAnchor>|
     -> Result<bool, String> {
        let (Some(file), Some(anchor)) = (file, anchor) else {
            return Ok(false);
        };
        anchor_serves(file, anchor, office_head.as_deref(), served)
            .map_err(ChainUnjudged::into_message)
    };

    if matches!((trust, copy), (Some(Ok(trust)), Some(Ok(copy))) if trust == copy) {
        if trust_anchor.is_none() {
            let ways_out = lost(served);
            return match client_unborn {
                // The note above says what stands.
                true => plan(ways_out, Ok(None)),
                false => plan(
                    ways_out,
                    Err(neither_usable_refusal(
                        &trust_path,
                        entry_said(trust, &trust_anchor, trust_older),
                        &copy_path,
                        "is the same",
                        ways_out,
                    )),
                ),
            };
        }
        if client_unborn {
            return plan(Settled { served }, Ok(None));
        }
        // Nothing to restore either from. An anchor that does not serve is said, so a run that
        // writes nothing does not read as one that found nothing; the readers after heal refuse it.
        return match usable(trust, &trust_anchor) {
            Ok(true) => plan(Settled { served }, Ok(None)),
            // The first serve judges the same state by the same predicate.
            Ok(false)
                if !served
                    && matches!((trust, office_head), (Some(Ok(bytes)), Some(head)) if lost_served_witnesses(bytes, copy.as_ref(), head)) =>
            {
                notes.push(format!(
                    "{} {}",
                    lost_witnesses_said(&trust_path.to_string_lossy()),
                    LostWitness.ways_out()
                ));
                plan(LostWitness, Ok(None))
            }
            Ok(false) => {
                notes.push(format!(
                    "The trust file (\"{}\") and its copy hold the same anchor, but it does not verify the office \
                    pallet, so heal has nothing to restore it from. {}",
                    trust_path.to_string_lossy(), Unverified { served }.ways_out()
                ));
                plan(Unverified { served }, Ok(None))
            }
            Err(why) => {
                notes.push(unchecked_trust_note(why));
                plan(Unjudged, Ok(None))
            }
        };
    }

    let differ = || -> String {
        CoreError::refusal(
        RefusalCode::TrustDamaged,
        format!(
            "The trust file (\"{}\") and its copy (\"{}\") differ, and both {}, so heal cannot tell which \
            to keep. {} Move aside whichever of the two you do not trust, then run \"forklift heal\" again.",
            trust_path.to_string_lossy(), copy_path.to_string_lossy(),
            match office_head.is_none() {
                true => "read as an anchor",
                false => "verify the office pallet",
            },
            unchanged
        ),
        String::new(),
    ).into()
    };

    // Whether the trust file is a server's re-genesis of the anchor in the copy, over the office as
    // it stands: an install that stopped before its copy write left them so.
    let successor = match (&trust_anchor, &copy_anchor, office_head) {
        (Some(trust), Some(copy), Some(head)) => {
            served
                && trust.prior_genesis.as_deref() == Some(copy.genesis.as_str())
                && trust.adopts.as_deref() == Some(head.as_str())
        }
        _ => false,
    };

    let write = match client_unborn {
        true => match (&trust_anchor, &copy_anchor) {
            (Some(_), Some(_)) => return plan(Differ, Err(differ())),
            (None, Some(_)) => TrustFileWritten::Trust,
            // A trust file that parses and nothing to restore it from: the office's refusal speaks.
            (Some(_), None) => return plan(Settled { served }, Ok(None)),
            // Nothing that parses to restore the trust file from: the note says what stands.
            (None, None) => return plan(lost(served), Ok(None)),
        },
        // The trust file serves by adopting the head, and the copy is the one its install left:
        // whatever the office chain says of the copy, it is written, so the chain is not read.
        false if successor => TrustFileWritten::Copy,
        false => {
            let judged = usable(trust, &trust_anchor)
                .and_then(|trust_usable| Ok((trust_usable, usable(copy, &copy_anchor)?)));
            let (trust_usable, copy_usable) = match judged {
                Ok(judged) => judged,
                Err(why) => {
                    notes.push(unchecked_trust_note(why));
                    return plan(Unjudged, Ok(None));
                }
            };

            match (trust_usable, copy_usable) {
                (true, true) => return plan(Differ, Err(differ())),
                (false, true) => TrustFileWritten::Trust,
                (true, false) => TrustFileWritten::Copy,
                // Neither serves. One that parses then does not verify the born office.
                (false, false) => {
                    let ways_out = match parses {
                        true => Unverified { served },
                        false => lost(served),
                    };
                    return plan(
                        ways_out,
                        Err(neither_usable_refusal(
                            &trust_path,
                            entry_said(trust, &trust_anchor, trust_older),
                            &copy_path,
                            entry_said(copy, &copy_anchor, copy_older),
                            ways_out,
                        )),
                    );
                }
            }
        }
    };

    // What stands where heal writes must be one it may write over.
    match write {
        TrustFileWritten::Trust => match trust {
            Some(Err(_)) => plan(MoveAside, Err(CoreError::refusal(
                RefusalCode::TrustDamaged,
                format!(
                    "The trust file (\"{}\") is not a file or a link to one, so heal does not write its copy \
                    (\"{}\") over it. {} {}",
                    trust_path.to_string_lossy(), copy_path.to_string_lossy(), unchanged, MOVE_TRUST_ASIDE
                ),
                String::new(),
            ).into())),
            _ => plan(Restores, Ok(Some(write))),
        },
        // The trust file serves: what stops the copy's write is the copy's.
        TrustFileWritten::Copy => plan(Settled { served }, refuse_unwritable_copy_in(match copy {
            None => Ok(None),
            Some(Ok(copy)) => Ok(Some(copy.clone())),
            Some(Err(path)) => Err(TrustFileError::NotAFile(path.clone())),
        }).map(|()| Some(write))),
    }
}

/// What `forklift heal` would leave a person to do with the trust file and its copy as they stand
/// now: [`plan_trust_repair`]'s judgement, read without the ref lock and writing nothing. With
/// neither file standing, the anchor is lost, and the ways out are those of the root as far as its
/// served state reads ([`served_or_unknown`]).
pub(crate) fn heal_trust_verdict() -> TrustWaysOut {
    match read_trust_files() {
        Ok(TrustRead::Files(files)) => plan_trust_repair(&files, &mut Vec::new()).ways_out,
        Ok(TrustRead::Neither) => TrustWaysOut::LostAnchor { served: served_or_unknown() },
        Ok(TrustRead::Unchecked(_)) | Err(_) => TrustWaysOut::Unjudged,
    }
}

/// The refusal of an office chain that does not verify against the trust file's anchor, `refused`
/// saying why, by what heal would leave to do ([`heal_trust_verdict`]): [`RefusalCode::TrustDamaged`]
/// naming `forklift heal` when heal writes the trust file back from a copy that does verify it,
/// `closing` saying what the refused command left as it was; [`RefusalCode::TombstonesDamaged`]
/// naming the tombstone repair, the first serve's code and step, when the served witnesses were
/// lost beside a server's re-genesis ([`TrustWaysOut::LostWitness`]), with `unrestorable`, since
/// heal restores nothing there for `closing` to follow. When heal could not judge the files,
/// `unrestorable` alone: what stopped heal is said when heal runs, and no way out is named over a
/// state not judged. Otherwise `unrestorable` with the ways out heal's judgement leaves.
pub(crate) fn unverified_trust_refusal(refused: &str, closing: &str, unrestorable: &str) -> String {
    match heal_trust_verdict() {
        TrustWaysOut::Restores => CoreError::refusal(
            RefusalCode::TrustDamaged,
            format!(
                "The warehouse's trust file (\"{}\") does not verify the office pallet, but its copy does: {} \
                {} The trust file can be restored from its copy.",
                forklift_root().join(FILE_NAME_TRUST).to_string_lossy(),
                refused.trim_end(), closing
            ),
            "forklift heal",
        ).into(),
        TrustWaysOut::LostWitness => CoreError::refusal(
            RefusalCode::TombstonesDamaged,
            // Not `closing`: that says what follows a restore heal makes, and heal restores nothing here.
            format!("{} {}", lost_witnesses_said(&forklift_root().join(FILE_NAME_TRUST).to_string_lossy()), unrestorable.trim_end()),
            TrustWaysOut::LostWitness.next_step(),
        ).into(),
        TrustWaysOut::Unjudged => unrestorable.to_string(),
        ways_out => format!("{} {}", unrestorable.trim_end(), ways_out.ways_out()),
    }
}

/// The ways out of an anchor that does not verify the office pallet with no copy heal can restore
/// from, on a `served` root or a client's: either the anchor or the office changed, and nothing
/// tells which, so only what restores both holds. Lowering from a remote is never named: over an
/// intact anchor and a forged office it would trade a verified anchor for the remote's.
fn unverified_office_ways_out(served: bool) -> &'static str {
    match served {
        true => SERVED_UNVERIFIED_OFFICE_WAYS_OUT,
        false => UNVERIFIED_OFFICE_WAYS_OUT,
    }
}

/// The ways out of an office that does not verify against the anchor, on a client's root.
const UNVERIFIED_OFFICE_WAYS_OUT: &str = "Nothing here tells whether the anchor or the office pallet \
    changed. Restore this warehouse from a backup if you have one, or clone it again (\"forklift clone\") \
    from a remote you trust. With neither, run \"forklift prepare\" in another folder, which starts \
    without this warehouse's history, and enroll there.";

/// The ways out of an office that does not verify against the anchor, on a served root.
const SERVED_UNVERIFIED_OFFICE_WAYS_OUT: &str = "Nothing here tells whether the anchor or the office \
    pallet changed. Restore this warehouse from a backup if you have one. With none, trust cannot be \
    re-established here, since a served warehouse's trust changes only through its server: run \
    \"forklift prepare\" in another folder, which starts without this warehouse's history, enroll \
    there, and serve that.";

/// The step that repairs the trust state, empty when no single one does, and the ways out.
pub(crate) type TrustRemedy = (String, std::borrow::Cow<'static, str>);

/// The next step and the ways out a refusal of the trust file names, as heal would answer the
/// same state ([`heal_trust_verdict`]).
pub(crate) fn trust_remedy() -> TrustRemedy {
    let ways_out = heal_trust_verdict();
    (ways_out.next_step(), ways_out.ways_out())
}

/// Whether this root is served, or its first serve began, or its served state cannot be read: a
/// refusal that cannot tell names none of the ways out a served root refuses.
fn served_or_unknown() -> bool {
    crate::util::tombstone_utils::served_state()
        != Ok(crate::util::tombstone_utils::ServedState::Never)
}

/// What stands of the trust file or its copy, `file`, parsed as `anchor` (`older`: one an older
/// version wrote), that no anchor can be restored from it.
fn entry_said(
    file: &Option<Result<Vec<u8>, String>>,
    anchor: &Option<TrustAnchor>,
    older: bool,
) -> &'static str {
    match (file, anchor) {
        (None, _) => "is missing",
        (Some(Err(_)), _) => "is not a file or a link to one",
        (Some(Ok(_)), None) if older => "was written by an older version of Forklift",
        (Some(Ok(_)), None) => "does not read as an anchor",
        (Some(Ok(_)), Some(_)) => "does not verify the office pallet",
    }
}

/// The trust file or its copy, `name`, as heal and the first serve judge it: `None` when nothing
/// stands there, `Some(Err(path))` when what stands is not a file or a link to one.
fn read_trust_entry(name: &str) -> Result<Option<Result<Vec<u8>, String>>, String> {
    match read_trust_file(name) {
        Ok(bytes) => Ok(bytes.map(Ok)),
        Err(TrustFileError::NotAFile(path)) => Ok(Some(Err(path))),
        Err(TrustFileError::Unreadable(why)) => Err(why),
    }
}

/// The refusal of a trust file and a copy neither of which heal can restore the anchor from,
/// saying of each why (`trust_said`, `copy_said`), with the ways out heal's judgement leaves.
fn neither_usable_refusal(
    trust_path: &std::path::Path,
    trust_said: &str,
    copy_path: &std::path::Path,
    copy_said: &str,
    ways_out: TrustWaysOut,
) -> String {
    CoreError::refusal(
        RefusalCode::TrustDamaged,
        format!(
            "The trust file (\"{}\") {}, and its copy (\"{}\") {}, so heal has nothing to restore the anchor \
            from. Nothing was changed. {}",
            trust_path.to_string_lossy(), trust_said, copy_path.to_string_lossy(), copy_said, ways_out.ways_out()
        ),
        String::new(),
    ).into()
}

/// The ways out of a lost anchor that hold on a `served` root, or on a client's: a served root's
/// trust moves only through its server, so no lower can bring it back.
fn lost_anchor_ways_out(served: bool) -> &'static str {
    match served {
        true => SERVED_LOST_ANCHOR_WAYS_OUT,
        false => LOST_ANCHOR_WAYS_OUT,
    }
}

/// The ways out of a lost anchor on a served root.
const SERVED_LOST_ANCHOR_WAYS_OUT: &str = "Restore the trust file or its copy from a backup if you have one, \
    then run \"forklift heal\" again. With none, trust cannot be re-established here, since a served \
    warehouse's trust changes only through its server: run \"forklift prepare\" in another folder, which \
    starts without this warehouse's history, enroll there, and serve that.";

/// What heal tells of a client whose office pallet is unborn beside a trust file: the state an
/// enrollment or a first lower stopped between its writes leaves, and the one a lost office ref
/// leaves, which nothing here tells apart.
fn unborn_office_note() -> String {
    format!(
        "The office pallet is unborn beside a trust file, so nothing signed here can be checked until it stands. {}",
        unborn_office_remedy(unchecked_remote()).1
    )
}

/// The refusal of a client whose office pallet is unborn beside the trust file that holds its
/// anchor: what every reader that checks the office against the anchor says, and enroll too. It
/// does not say why the office is missing, since a lost ref and an enrollment or a first lower
/// stopped between its writes look alike. `closing` says what the refused command left as it was.
pub fn office_unborn_refusal(closing: &str) -> String {
    office_unborn_refusal_over(closing, unchecked_remote())
}

/// The way out [`office_unborn_refusal`] names for an office pallet unborn beside the trust
/// file's anchor, as a command or as sentences: what a refusal that waits on the office names. A
/// served state that does not read is said, with its own step: which remedy applies turns on it.
pub fn office_unborn_step() -> String {
    let served = match crate::util::tombstone_utils::served_state() {
        Ok(state) => state != crate::util::tombstone_utils::ServedState::Never,
        Err(unreadable) => {
            let (said, step) = match crate::error::deframe(&unreadable) {
                Some((_, human, step)) => (human.into_owned(), step.to_string()),
                None => (unreadable.clone(), String::new()),
            };
            return format!(
                "Whether this warehouse is served could not be read, and the way back for its unborn office pallet turns on it: {} {}",
                said.trim(),
                match step.is_empty() {
                    true => "Settle that, then run \"forklift heal\" again.".to_string(),
                    false => format!("Run \"{}\", then run \"forklift heal\" again.", step),
                }
            );
        }
    };
    if served {
        return format!(
            "On a served warehouse that is the state before the enrolling client lifts the office pallet; if it was lifted here \
            before, restore its ref (\"{}\") from a backup.",
            pallet_utils::get_pallet_ref_path(
                pallet_utils::PalletNamespace::Meta,
                OFFICE_PALLET_NAME
            )
            .to_string_lossy()
        );
    }
    match unborn_office_remedy(unchecked_remote()) {
        (step, _) if !step.is_empty() => step,
        (_, ways_out) => ways_out,
    }
}

/// What is known, without asking it, of a remote a lower could take the office pallet from:
/// `None` when one is configured, which may or may not hold it; `Some(false)` when none is.
fn unchecked_remote() -> Option<bool> {
    match crate::util::remote_utils::RemoteClient::is_configured() {
        true => None,
        false => Some(false),
    }
}

/// [`office_unborn_refusal`], `lowerable` saying whether a remote is known to hold this
/// warehouse's office pallet (`Some`), or one is configured that was not asked (`None`). Only a
/// remote known to hold it is named as the next step. A served root's office is unborn while the
/// first enrollment has lifted the anchor and not yet the office, and also when its ref was lost,
/// which nothing here tells apart, so there it is refused uncoded, saying both. A served state that
/// does not read is refused as itself: which of the two remedies applies turns on it.
pub fn office_unborn_refusal_over(closing: &str, lowerable: Option<bool>) -> String {
    let served = match crate::util::tombstone_utils::served_state() {
        Ok(state) => state != crate::util::tombstone_utils::ServedState::Never,
        Err(unreadable) => {
            return crate::error::append_to_message(
                unreadable,
                &format!(
                    "The office pallet is also unborn beside the trust file, and which remedy that takes turns on \
            whether this warehouse is served. {}",
                    closing
                ),
            );
        }
    };
    if served {
        return format!(
            "The trust file holds this warehouse's anchor, but the office pallet is unborn, so nothing signed here \
            can be checked. {} On a served warehouse that is the state before the enrolling client lifts the office \
            pallet. If it was lifted here before, its ref (\"{}\") was lost: restore it from a backup.",
            closing,
            pallet_utils::get_pallet_ref_path(
                pallet_utils::PalletNamespace::Meta,
                OFFICE_PALLET_NAME
            )
            .to_string_lossy()
        );
    }
    let (next_step, ways_out) = match unborn_office_remedy(lowerable) {
        // The step names lower on a line of its own; the message says only what it does.
        (step, _) if !step.is_empty() =>
            (step, "Lowering takes the office pallet from the remote, and verifies it against the trust file.".to_string()),
        remedy => remedy,
    };
    CoreError::refusal(
        RefusalCode::RefDamaged,
        format!(
            "The trust file (\"{}\") holds this warehouse's anchor, but the office pallet is unborn: its ref \
            (\"{}\") is missing, so nothing signed here can be checked. {} {}",
            forklift_root().join(FILE_NAME_TRUST).to_string_lossy(),
            pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::Meta, OFFICE_PALLET_NAME).to_string_lossy(),
            closing, ways_out
        ),
        next_step,
    ).into()
}

/// The next step and the ways out of a client's unborn office beside a trust file: `forklift
/// lower` takes the office from a remote known to hold it (`lowerable`, as for
/// [`office_unborn_refusal_over`]), verified against the trust file; a configured remote not asked
/// is named only as a way out; without one, the office ref is restored or written by hand.
fn unborn_office_remedy(lowerable: Option<bool>) -> (String, String) {
    let by_hand = format!(
        "restore its ref (\"{}\") from a backup, or write the office pallet's head parcel hash into it by hand; \
        an older head than the last re-admits any key revoked since. If an enrollment stopped before it wrote \
        the office pallet, there is no ref to restore: where no remote holds this anchor, move the trust file \
        (\"{}\") and its copy (\"{}\") aside and run \"forklift office enroll\" again.",
        pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::Meta, OFFICE_PALLET_NAME)
            .to_string_lossy(),
        forklift_root().join(FILE_NAME_TRUST).to_string_lossy(),
        forklift_root().join(FILE_NAME_TRUST_COPY).to_string_lossy()
    );
    match lowerable {
        Some(true) => (
            "forklift lower".to_string(),
            "\"forklift lower\" takes the office pallet from the remote, and verifies it against the trust file.".to_string(),
        ),
        None => (
            String::new(),
            format!(
                "If the configured remote holds this warehouse's office pallet, \"forklift lower\" takes it and \
                verifies it against the trust file. Otherwise {}",
                by_hand
            ),
        ),
        Some(false) => (String::new(), format!("With no remote that holds it to take it from, {}", by_hand)),
    }
}

/// Why an install that moves the office is refused on a served root ([`install_trust`]).
const SERVED_TRUST_REFUSAL: &str = "This warehouse is served, or its first serve began, so its trust changes \
    only through its server: an install here would move the office pallet its clients take from the server. \
    The trust file and the office pallet were left as they were. \
    Run it in a clone of the warehouse instead, and lift any change it makes to the server.";

/// Write a trust anchor where none is held, for a test that needs a signed warehouse without an
/// office ceremony.
#[cfg(test)]
pub(crate) fn write_trust_anchor(anchor: &TrustAnchor) -> Result<(), String> {
    let _ref_lock = crate::util::lock_utils::RefLock::acquire()?;
    let path = DurablePath::trust();

    if path.as_path().exists() {
        return Err(
            "Trust is already established for this warehouse; it cannot be re-established."
                .to_string(),
        );
    }

    file_utils::write_file_atomically(&path, encode_trust_anchor(anchor).as_bytes())
}

/// Serialize an anchor as the trust file holds it.
pub fn encode_trust_anchor(anchor: &TrustAnchor) -> String {
    let mut doc = DocumentMut::new();
    doc["version"] = value(TRUST_VERSION);
    doc["genesis"] = value(anchor.genesis.as_str());
    doc["enabled_at"] = value(anchor.enabled_at);

    let mut boundary = toml_edit::Array::new();

    for hash in &anchor.boundary {
        boundary.push(hash.as_str());
    }

    doc["boundary"] = value(boundary);

    if let Some(prior_genesis) = &anchor.prior_genesis {
        doc["prior_genesis"] = value(prior_genesis.as_str());
    }

    if let Some(adopts) = &anchor.adopts {
        doc["adopts"] = value(adopts.as_str());
    }

    if !anchor.replaced.is_empty() {
        let mut replaced = toml_edit::Array::new();

        for earlier in &anchor.replaced {
            replaced.push(toml_edit::Array::from_iter([
                earlier.genesis.as_str(),
                earlier.adopted.as_str(),
            ]));
        }

        doc["replaced"] = value(replaced);
    }

    doc.to_string()
}

/// Read the full office state from the office pallet's head. An unborn office pallet
/// yields an empty state.
///
/// # Returns
/// * `Ok(OfficeState)` - The state.
/// * `Err(String)`     - If an object or record could not be read.
pub fn read_office_state() -> Result<OfficeState, String> {
    Ok(read_office_state_and_head()?.0)
}

/// Read the full office state and the office head it was read from, for a caller that stacks a
/// changed state: the head is the base its office parcel must extend (see
/// [`stack_office_parcel`]). An unborn office pallet yields an empty state and no head.
///
/// # Returns
/// * `Ok((OfficeState, Option<String>))` - The state, and the head it was read from.
/// * `Err(String)`                       - If an object or record could not be read.
pub fn read_office_state_and_head() -> Result<(OfficeState, Option<String>), String> {
    let Some(head) = pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)? else {
        return Ok((OfficeState { users: Vec::new(), keys: Vec::new() }, None));
    };

    Ok((read_office_state_of(&head)?, Some(head)))
}

/// Read the office state as recorded by a specific office parcel.
///
/// # Arguments
/// * `office_parcel_hash` - The hash of the office parcel.
///
/// # Returns
/// * `Ok(OfficeState)` - The state.
/// * `Err(String)`     - If an object or record could not be read.
pub fn read_office_state_of(office_parcel_hash: &str) -> Result<OfficeState, String> {
    read_office_state_of_faulted(office_parcel_hash).map_err(String::from)
}

/// [`read_office_state_of`], telling records that are not an office's from a read it could not
/// make.
fn read_office_state_of_faulted(office_parcel_hash: &str) -> Result<OfficeState, OfficeShapeError> {
    use OfficeShapeError::NotOffice;

    let tree_hash = load_office_parcel(office_parcel_hash)?.tree_hash;

    let mut users: Vec<UserRecord> = Vec::new();
    let mut keys: Vec<KeyRecord> = Vec::new();

    let Some(tracked) = resolve_subtree_faulted(
        office_parcel_hash,
        &tree_hash,
        &[TREE_NAME_FORKLIFT, TREE_NAME_TRACKED],
    )?
    else {
        return Ok(OfficeState { users, keys });
    };

    // A `users` or `keys` file instead of a folder would otherwise read as an office with no
    // such records.
    if let Some((name, _)) = tracked
        .get_files()
        .find(|(name, _)| name.as_str() == TREE_NAME_USERS || name.as_str() == TREE_NAME_KEYS)
    {
        return Err(NotOffice(file_in_place_of_folder(
            office_parcel_hash,
            &[TREE_NAME_FORKLIFT, TREE_NAME_TRACKED, name.as_str()],
        )));
    }

    for (name, item) in tracked.get_subtrees() {
        let subtree = load_office_tree(&item.hash)?;

        if name == TREE_NAME_USERS || name == TREE_NAME_KEYS {
            if let Some((nested, _)) = subtree.get_subtrees().next() {
                return Err(NotOffice(format!(
                    "The office parcel {} holds a folder {}/{}, but {}/ holds only record files. \
                    Forklift never writes a folder there, so this office may have been tampered with.",
                    office_parcel_hash, name, nested, name
                )));
            }
        }

        // A record that cannot be loaded or does not parse is named by parcel and file, as a
        // misfiled one is; one the store could not give keeps what its read said.
        let unreadable =
            |file_name: &str,
             hash: &str,
             (error, fault): (String, crate::util::file_utils::ReadFault)| {
                let unread = |why: &str| {
                    format!(
                        "The office parcel {} holds a record {}/{} that cannot be read: {}",
                        office_parcel_hash, name, file_name, why
                    )
                };

                OfficeShapeError::Unread(
                    crate::util::audit_utils::WalkFailure::of_read(
                        unread(&format!("object {} is missing or unreadable.", hash)),
                        unread(&error),
                        fault,
                    ),
                    fault,
                )
            };
        // A record the store verified that does not parse is one this build cannot read, never
        // damage.
        let unparseable = |file_name: &str, error: String| {
            OfficeShapeError::Unparsed(format!(
                "The office parcel {} holds a record {}/{} that this Forklift cannot parse: {}",
                office_parcel_hash, name, file_name, error
            ))
        };

        match name.as_str() {
            TREE_NAME_USERS => {
                for (file_name, file) in subtree.get_files() {
                    let toml = load_record_faulted(&file.hash)
                        .map_err(|e| unreadable(file_name, &file.hash, e))?;
                    let user = parse_user_record(&toml).map_err(|e| unparseable(file_name, e))?;
                    verify_record_file_name(
                        office_parcel_hash,
                        TREE_NAME_USERS,
                        file_name,
                        &user_record_file_name(&user),
                        &format!("user {}", user.identifier),
                    )
                    .map_err(NotOffice)?;
                    users.push(user);
                }
            }
            TREE_NAME_KEYS => {
                for (file_name, file) in subtree.get_files() {
                    let toml = load_record_faulted(&file.hash)
                        .map_err(|e| unreadable(file_name, &file.hash, e))?;
                    let key = parse_key_record(&toml).map_err(|e| unparseable(file_name, e))?;
                    verify_record_file_name(
                        office_parcel_hash,
                        TREE_NAME_KEYS,
                        file_name,
                        &key_record_file_name(&key),
                        &format!("key {}", key.key_id),
                    )
                    .map_err(NotOffice)?;
                    keys.push(key);
                }
            }
            _ => {}
        }
    }

    users.sort_by(|a, b| a.identifier.cmp(&b.identifier));
    keys.sort_by_key(|a| a.issued_at);

    Ok(OfficeState { users, keys })
}

/// Stack a new office parcel recording the given state, sign it, and advance the office
/// pallet head.
///
/// # Arguments
/// * `state`          - The full office state to record.
/// * `actor`          - The operator performing the change.
/// * `description`    - The parcel description (the audit line).
/// * `signing_key_id` - The key to sign with (its private half must be local).
/// * `base`           - The office head `state` was read from (`None`: the office is unborn). It
///   is the new parcel's parent, and the office ref moves only while it still
///   holds it.
/// * `preconditions`  - What the change's decision consumed besides the office: the anchor it
///   was judged under, and the boundary it records.
///
/// # Returns
/// * `Ok(String)`          - The hash of the new office parcel.
/// * `Err(RefUpdateError)` - `Failed` if an object could not be built, stored or signed, or the
///   office ref write's refusal or failure.
pub fn stack_office_parcel(
    state: &OfficeState,
    actor: &Operator,
    description: String,
    signing_key_id: &str,
    base: Option<&str>,
    preconditions: &RefPreconditions,
) -> Result<String, RefUpdateError> {
    let parents: Vec<String> = base.map(str::to_string).into_iter().collect();
    let hash = build_and_sign_office_parcel(state, actor, description, signing_key_id, parents)?;

    pallet_utils::update_meta_pallet_head(OFFICE_PALLET_NAME, base, &hash, preconditions)?;

    Ok(hash)
}

/// Build, store and sign an office parcel — everything [`stack_office_parcel`] does except
/// advancing the office ref. For a caller that moves the ref itself: a trust install (enroll's
/// genesis, a re-genesis's parentless one), which moves it together with the anchor, or a test
/// exercising `post_ref_update`'s own handling of a lift.
///
/// # Returns
/// * `Ok(String)`  - The hash of the new (unlinked) office parcel.
/// * `Err(String)` - If an object could not be built, stored or signed.
pub fn build_and_sign_office_parcel(
    state: &OfficeState,
    actor: &Operator,
    description: String,
    signing_key_id: &str,
    parents: Vec<String>,
) -> Result<String, String> {
    // Refuse, before anything is stored or signed, a state no reader would accept: a key
    // whose id is not its public key's, or two records for one subject (which would also
    // collapse into one file here, silently dropping the other).
    let mut user_records: Vec<(String, String)> = Vec::new();
    let mut user_files: HashSet<String> = HashSet::new();

    for user in &state.users {
        let file_name = user_record_file_name(user);

        if !user_files.insert(file_name.clone()) {
            return Err(format!(
                "The office state holds two records for user {}.",
                user.identifier
            ));
        }

        user_records.push((file_name, user_record_to_toml(user)));
    }

    let mut key_records: Vec<(String, String)> = Vec::new();
    let mut key_files: HashSet<String> = HashSet::new();

    for key in &state.keys {
        let actual_id = key_id_of(&key.public_key)?;

        if key.key_id != actual_id {
            return Err(format!(
                "The office state holds key {} with a public key whose id is {}.",
                key.key_id, actual_id
            ));
        }

        let file_name = key_record_file_name(key);

        if !key_files.insert(file_name.clone()) {
            return Err(format!("The office state holds two records for key {}.", key.key_id));
        }

        key_records.push((file_name, key_record_to_toml(key)));
    }

    let mut users_tree =
        TreeItem::new(TREE_NAME_USERS.to_string(), String::new(), DirEntryType::Tree);

    for (file_name, toml) in user_records {
        users_tree.add_child(TreeItem::new(file_name, store_record(&toml)?, DirEntryType::Normal));
    }

    let mut keys_tree =
        TreeItem::new(TREE_NAME_KEYS.to_string(), String::new(), DirEntryType::Tree);

    for (file_name, toml) in key_records {
        keys_tree.add_child(TreeItem::new(file_name, store_record(&toml)?, DirEntryType::Normal));
    }

    store_subtree(&mut users_tree)?;
    store_subtree(&mut keys_tree)?;

    let mut tracked_tree =
        TreeItem::new(TREE_NAME_TRACKED.to_string(), String::new(), DirEntryType::Tree);
    tracked_tree.add_child(users_tree);
    tracked_tree.add_child(keys_tree);
    store_subtree(&mut tracked_tree)?;

    let mut forklift_tree =
        TreeItem::new(TREE_NAME_FORKLIFT.to_string(), String::new(), DirEntryType::Tree);
    forklift_tree.add_child(tracked_tree);
    store_subtree(&mut forklift_tree)?;

    let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
    root_tree.add_child(forklift_tree);
    let mut root_object = LooseObjectBuilder::build_tree(&root_tree);
    root_object.store()?;

    let timestamp = Utc::now();

    let parcel = Parcel {
        tree_hash: root_object.hash.clone(),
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
        description: Some(description),
    };

    let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
    parcel_object.store()?;

    let signature = sign_utils::sign_parcel_hash(signing_key_id, &parcel_object.hash)?;
    sign_utils::store_parcel_signature(&parcel_object.hash, &signature)?;

    Ok(parcel_object.hash)
}

/// Build and store one subtree's object, recording the hash on the tree item (so it can
/// be added to its parent afterwards).
fn store_subtree(tree: &mut TreeItem) -> Result<(), String> {
    let mut object = LooseObjectBuilder::build_tree(tree);
    tree.hash = object.hash.clone();
    object.store()?;

    Ok(())
}

/// Store one TOML record as a blob.
fn store_record(toml: &str) -> Result<String, String> {
    let blob = Blob { content: toml.as_bytes().to_vec() };
    let mut object = LooseObjectBuilder::build_blob(&blob);
    object.store()?;

    Ok(object.hash)
}

/// Load one record blob as a string. The error says what it tells of the record: a blob that is
/// not UTF-8, which the store verified, is one this build cannot read,
/// [`ReadFault::Newer`](crate::util::file_utils::ReadFault::Newer).
fn load_record_faulted(hash: &str) -> Result<String, (String, crate::util::file_utils::ReadFault)> {
    String::from_utf8(object_utils::load_blob_faulted(hash)?.content).map_err(|_| {
        (
            format!(
                "The metadata record {} is not valid UTF-8, so this Forklift cannot read it.",
                hash
            ),
            crate::util::file_utils::ReadFault::Newer,
        )
    })
}

/// [`load_record_faulted`]'s bytes-in-hand sibling — parses a record blob's content as a string from an
/// already-in-hand classified read's bytes, rather than triggering a second, independent read of
/// the same hash. See [`object_utils::parse_local_tree_bytes`]'s own doc comment for why
/// [`load_object_classified`] needs this shape.
fn parse_record_bytes(hash: &str, bytes: &[u8]) -> Result<String, String> {
    String::from_utf8(object_utils::parse_local_blob_bytes(hash, bytes)?.content)
        .map_err(|_| format!("The metadata record {} is not valid UTF-8.", hash))
}

/// Resolve a chain of subtree names from a root tree.
///
/// # Returns
/// * `Ok(Some(TreeItem))`    - The resolved (loaded) subtree.
/// * `Ok(None)`              - If a component does not exist.
/// * `Err(OfficeShapeError)` - If a tree object could not be loaded, or a component is a file.
fn resolve_subtree_faulted(
    office_parcel_hash: &str,
    root_tree_hash: &str,
    path: &[&str],
) -> Result<Option<TreeItem>, OfficeShapeError> {
    let mut current = load_office_tree(root_tree_hash)?;

    for (depth, component) in path.iter().enumerate() {
        if current.get_files().any(|(name, _)| name == component) {
            return Err(OfficeShapeError::NotOffice(file_in_place_of_folder(
                office_parcel_hash,
                &path[..=depth],
            )));
        }

        let subtree_hash = current
            .get_subtrees()
            .find(|(name, _)| name == component)
            .map(|(_, item)| item.hash.clone());

        match subtree_hash {
            Some(hash) => current = load_office_tree(&hash)?,
            None => return Ok(None),
        }
    }

    Ok(Some(current))
}

/// Serialize a user record in its one spelling (`toml_spelling`), fields in this fixed order.
/// [`parse_user_record`] refuses any other spelling, because the record is signed through its
/// office parcel and a second spelling would carry the same grant.
fn user_record_to_toml(user: &UserRecord) -> String {
    let mut out = String::new();

    toml_spelling::write_string_line(&mut out, "identifier", &user.identifier);
    toml_spelling::write_integer_line(&mut out, "enrolled_at", user.enrolled_at);
    toml_spelling::write_string_line(&mut out, "role", user.role.as_str());
    toml_spelling::write_string_line(&mut out, "identity_root", &user.identity_root);

    // Human is the default; only automated identities carry the class (and a supervisor).
    if user.class != IdentityClass::Human {
        toml_spelling::write_string_line(&mut out, "class", user.class.as_str());
    }

    if let Some(supervisor) = &user.supervisor {
        toml_spelling::write_string_line(&mut out, "supervisor", supervisor);
    }

    if !user.pallets.is_empty() {
        toml_spelling::write_strings_line(
            &mut out,
            "pallets",
            user.pallets.iter().map(String::as_str),
        );
    }

    out
}

/// Parse a user record, whose fields come in the order [`user_record_to_toml`] writes them.
fn parse_user_record(toml: &str) -> Result<UserRecord, String> {
    let mut fields = RecordReader::new(toml, "user");

    let user = UserRecord {
        identifier: fields.string("identifier")?,
        enrolled_at: fields.integer("enrolled_at")?,
        role: Role::parse(&fields.string("role")?)?,
        identity_root: fields.string("identity_root")?,

        // Absent means a human and no supervisor. A value that is there but is no string is an error:
        // read as absent it would hide that the identity is automated, or who answers for it.
        class: fields
            .optional_string("class")?
            .map_or(Ok(IdentityClass::Human), |class| IdentityClass::parse(&class))?,
        supervisor: fields.optional_string("supervisor")?,

        // Absent means a writer may write every pallet (`may_write_pallet`), so a damaged list must
        // never read as absent.
        pallets: fields.optional_strings("pallets")?,
    };

    fields.finish(&user_record_to_toml(&user))?;
    Ok(user)
}

/// Serialize a key record in its one spelling (`toml_spelling`), fields in this fixed order.
/// [`parse_key_record`] refuses any other spelling, for the reason [`user_record_to_toml`] gives.
fn key_record_to_toml(key: &KeyRecord) -> String {
    let mut out = String::new();

    toml_spelling::write_string_line(&mut out, "operator", &key.operator);
    toml_spelling::write_string_line(&mut out, "public_key", &key.public_key);
    toml_spelling::write_integer_line(&mut out, "issued_at", key.issued_at);

    if let Some(retired_at) = key.retired_at {
        toml_spelling::write_integer_line(&mut out, "retired_at", retired_at);
    }

    if let Some(reason) = key.revocation_reason {
        toml_spelling::write_string_line(&mut out, "revocation_reason", reason.as_str());
    }

    if !key.distrust_boundary.is_empty() {
        toml_spelling::write_strings_line(
            &mut out,
            "distrust_boundary",
            key.distrust_boundary.iter().map(String::as_str),
        );
    }

    toml_spelling::write_string_line(&mut out, "authorized_by", &key.authorized_by);
    toml_spelling::write_string_line(&mut out, "endorsement", &key.endorsement);
    toml_spelling::write_string_line(&mut out, "proof_of_possession", &key.proof_of_possession);

    out
}

/// Parse a key record, whose fields come in the order [`key_record_to_toml`] writes them.
fn parse_key_record(toml: &str) -> Result<KeyRecord, String> {
    let mut fields = RecordReader::new(toml, "key");

    let operator = fields.string("operator")?;
    let public_key = fields.string("public_key")?;

    let key = KeyRecord {
        key_id: key_id_of(&public_key)?,
        operator,
        public_key,
        issued_at: fields.integer("issued_at")?,

        // Absent means the key is active, with no reason and no boundary. A value that is there but
        // is damaged is an error: read as absent it would make a revoked key look active, its reason
        // missing, or its boundary shorter than the one that was signed.
        retired_at: fields.optional_integer("retired_at")?,
        revocation_reason: fields
            .optional_string("revocation_reason")?
            .map(|reason| RevocationReason::parse(&reason))
            .transpose()?,
        distrust_boundary: fields.optional_strings("distrust_boundary")?,

        authorized_by: fields.string("authorized_by")?,
        endorsement: fields.string("endorsement")?,
        proof_of_possession: fields.string("proof_of_possession")?,
    };

    fields.finish(&key_record_to_toml(&key))?;
    Ok(key)
}

/// Reads the fields of a user or key record, one per line in the order they are written.
///
/// A record may come from anyone's remote, and a general TOML parser builds several hundred times
/// the memory of some texts it accepts, so none reads one. What is built here is bounded by the
/// length of the text.
struct RecordReader<'a> {
    text: &'a str,
    reader: cell_value::Reader<'a>,

    /// `user` or `key`.
    kind: &'static str,
}

impl<'a> RecordReader<'a> {
    fn new(text: &'a str, kind: &'static str) -> RecordReader<'a> {
        RecordReader { text, reader: cell_value::Reader::new(text), kind }
    }

    /// Step over `field = ` if the next line starts with it.
    fn at(&mut self, field: &str) -> bool {
        self.reader.eat(&format!("{} = ", field))
    }

    /// The refusal of a record whose next line is not `field`, which every record has there.
    fn missing(&mut self, field: &str) -> String {
        self.stated_key_id().unwrap_or_else(|| {
            format!(
                "A {} record has no \"{}\" entry where Forklift writes it. {}",
                self.kind,
                field,
                not_one_spelling(self.kind)
            )
        })
    }

    /// The refusal of a key record whose next line states a `key_id`. The id is derived, never stored
    /// (see `key_id_of`), so a stated one may name another key. It is refused by name, since records
    /// once had it.
    fn stated_key_id(&mut self) -> Option<String> {
        (self.kind == "key" && self.at("key_id")).then(|| "A key record has a \"key_id\" entry. Key \
            records no longer store their id, which is derived from the public key, so this record was \
            not written by this version of forklift.".to_string())
    }

    fn not_a(&self, field: &str, expected: &str) -> String {
        format!(
            "A {} record's \"{}\" entry is present but is not {}, spelled the way Forklift writes one.",
            self.kind, field, expected
        )
    }

    fn end_line(&mut self) -> Result<(), String> {
        self.reader.expect("\n").map_err(|_| not_one_spelling(self.kind))
    }

    fn optional_string(&mut self, field: &str) -> Result<Option<String>, String> {
        if !self.at(field) {
            return Ok(None);
        }

        let text = self.reader.string().map_err(|_| self.not_a(field, "a string"))?;
        self.end_line()?;
        Ok(Some(text))
    }

    fn string(&mut self, field: &str) -> Result<String, String> {
        self.optional_string(field)?.ok_or_else(|| self.missing(field))
    }

    fn optional_integer(&mut self, field: &str) -> Result<Option<i64>, String> {
        if !self.at(field) {
            return Ok(None);
        }

        let number = self.reader.integer().map_err(|_| self.not_a(field, "an integer"))?;
        self.end_line()?;
        Ok(Some(number))
    }

    fn integer(&mut self, field: &str) -> Result<i64, String> {
        self.optional_integer(field)?.ok_or_else(|| self.missing(field))
    }

    /// A list of strings, empty when the record does not have it.
    fn optional_strings(&mut self, field: &str) -> Result<Vec<String>, String> {
        if !self.at(field) {
            return Ok(Vec::new());
        }

        self.reader.expect("[").map_err(|_| self.not_a(field, "a list"))?;

        // Room for every entry at once: a list that grows holds up to three times its entries while
        // it moves, and an entry takes six times its shortest text.
        let mut texts = Vec::with_capacity(self.reader.count_in_line("\", \"") + 1);

        while !self.reader.eat("]") {
            if !texts.is_empty() {
                self.reader.expect(", ").map_err(|_| not_one_spelling(self.kind))?;
            }

            texts.push(self.reader.string().map_err(|_| format!(
                "A {} record's \"{}\" entry is not a list of strings, spelled the way Forklift writes \
                one, from index {} on.", self.kind, field, texts.len()
            ))?);
        }

        self.end_line()?;
        Ok(texts)
    }

    /// Check that the record is exactly `written`, what the writer writes for the fields read. This
    /// refuses what follows the last field and the few spellings the reader takes that the writer
    /// does not use, such as a needless escape or an empty list.
    fn finish(mut self, written: &str) -> Result<(), String> {
        if self.text != written {
            return Err(self.stated_key_id().unwrap_or_else(|| not_one_spelling(self.kind)));
        }

        Ok(())
    }
}

/// The refusal of a record that is not spelled the way Forklift writes it, whether or not it is
/// TOML. An unknown field is one such spelling, since the writer emits none.
fn not_one_spelling(kind: &str) -> String {
    format!(
        "A {} record is not in the one spelling Forklift writes (its fields in their fixed \
        order, its strings and numbers in their plain form, no other field and nothing else on any \
        line). A signed record has exactly one spelling, so any other is refused.",
        kind
    )
}

/// The id of a hex-encoded public key. A key record does not store its id: every lookup
/// ([`OfficeState::find_key`], a signature sidecar's key id) goes by id, while the
/// endorsement and proof-of-possession sign only the public key, so a stored id could name
/// one key over another's key material (FORK-74).
fn key_id_of(public_key_hex: &str) -> Result<String, String> {
    let key_bytes = sign_utils::from_hex(public_key_hex).ok_or_else(|| {
        let shown: String = public_key_hex.chars().take(80).collect();
        let more = if shown.len() < public_key_hex.len() { "…" } else { "" };
        format!("The public key {:?}{} is not lower-case hex.", shown, more)
    })?;

    Ok(sign_utils::key_id_for_public_key(&key_bytes))
}

/// The file a key record is filed under in the office tree: `<key_id>.toml`.
fn key_record_file_name(key: &KeyRecord) -> String {
    format!("{}{}", key.key_id, RECORD_SUFFIX)
}

/// The file a user record is filed under in the office tree: `<blake3(identifier)>.toml`.
fn user_record_file_name(user: &UserRecord) -> String {
    format!("{}{}", blake3::hash(user.identifier.as_bytes()).to_hex(), RECORD_SUFFIX)
}

/// Check that a record sits in the file its own subject names. Tree entry names are unique,
/// so this is also what makes two records for one subject impossible: every reader resolves a
/// subject to its first match, and a second record would be unreachable to some checks and
/// decisive for others (FORK-74).
///
/// # Arguments
/// * `office_parcel_hash` - The office parcel being read, for the message.
/// * `tree_name`          - The record subtree (`users`, `keys`), for the message.
/// * `file_name`          - The file the record was read from.
/// * `expected`           - The file its subject names.
/// * `subject`            - The subject, described for the message ("key <id>").
fn verify_record_file_name(
    office_parcel_hash: &str,
    tree_name: &str,
    file_name: &str,
    expected: &str,
    subject: &str,
) -> Result<(), String> {
    if file_name == expected {
        return Ok(());
    }

    Err(format!(
        "The office parcel {} files the record for {} as {}/{}, but that record belongs in \
        {}/{}. Forklift never writes a record under another name, so this office may have been \
        tampered with.",
        office_parcel_hash, subject, tree_name, file_name, tree_name, expected
    ))
}

/// Read a required string field from a TOML document, strictly: an absent key errors naming
/// the record kind and field ("has no ... entry"), and so does a *present* key that is not a
/// string — but with its own wording ("is present but is not a string"), so a hand-edited
/// `genesis = 7` is never reported as missing. Same two-arm shape as [`read_integer`], for a
/// field this record kind always writes.
fn read_string(doc: &DocumentMut, field: &str, record_kind: &str) -> Result<String, String> {
    let Some(item) = doc.get(field) else {
        return Err(format!("{} has no \"{}\" entry.", record_kind_prefix(record_kind), field));
    };

    item.as_str().map(|s| s.to_string()).ok_or_else(|| {
        format!(
            "{}'s \"{}\" entry is present but is not a string.",
            record_kind_prefix(record_kind),
            field
        )
    })
}

/// Record kinds that exist exactly once per warehouse, so `"a {kind}"` would misleadingly
/// suggest there could be more than one — these take the definite article instead. Every
/// other record kind recurs many times (`"a user record"`, `"a key record"`, ...). Explicit
/// list, not a single hardcoded comparison (PR #122 round 5 F6): a future unique-per-
/// warehouse kind must be added here, or it silently falls through to the indefinite article
/// below.
const UNIQUE_RECORD_KINDS: [&str; 1] = ["trust file"];

/// Record kinds whose first *letter* is a vowel but whose first *sound* is not — a leading
/// "y" glide, as in "user" ("yoo-zer") — so English picks "a", not the "an" a spelling-only
/// check below would otherwise pick. The reverse (a consonant letter with a vowel sound, e.g.
/// "hour") does not occur among today's record kinds; add it here if it ever does.
const CONSONANT_SOUNDING_RECORD_KINDS: [&str; 1] = ["user record"];

/// The record-kind noun phrase for a message like `"{} has no ... entry."`, with its article.
/// Capitalized: every caller uses this at the start of a sentence.
///
/// The indefinite article is picked from the record kind's first letter (PR #122 round 5 F6):
/// hardcoding "A" for everything is correct only by coincidence for today's seven kinds — a
/// future vowel-initial kind (e.g. "office record") would silently read "A office record".
fn record_kind_prefix(record_kind: &str) -> String {
    if UNIQUE_RECORD_KINDS.contains(&record_kind) {
        return format!("The {}", record_kind);
    }

    let starts_with_vowel_sound = record_kind.starts_with(|c: char| "aeiouAEIOU".contains(c))
        && !CONSONANT_SOUNDING_RECORD_KINDS.contains(&record_kind);

    let article = if starts_with_vowel_sound { "An" } else { "A" };
    format!("{} {}", article, record_kind)
}

/// Read a required integer field from a TOML document, strictly: an absent key errors
/// naming the record kind and field ("has no ... entry"), and so does a *present* key
/// that is not an integer — but with its own wording ("is present but is not an
/// integer"), so a hand-edited, quoted `tagged_at = "1700000000"` is never reported as
/// missing. For a field this record kind always writes.
pub(crate) fn read_integer(
    doc: &DocumentMut,
    field: &str,
    record_kind: &str,
) -> Result<i64, String> {
    let Some(item) = doc.get(field) else {
        return Err(format!("{} has no \"{}\" entry.", record_kind_prefix(record_kind), field));
    };

    item.as_integer().ok_or_else(|| {
        format!(
            "{}'s \"{}\" entry is present but is not an integer.",
            record_kind_prefix(record_kind),
            field
        )
    })
}

/// Read an optional string field, strictly: an absent key is `None` — a defined, expected
/// shape for a field the writer genuinely omits — but a *present* key must be a string, or
/// this errors naming the record kind and field. Never conflates "absent" with "present but
/// the wrong type" the way `doc.get(field).and_then(|item| item.as_str())` collapsing both
/// cases to `None` would (FORK-81 follow-up: the same lenience `pallets` had).
fn read_optional_string(
    doc: &DocumentMut,
    field: &str,
    record_kind: &str,
) -> Result<Option<String>, String> {
    let Some(item) = doc.get(field) else {
        return Ok(None);
    };

    item.as_str().map(|s| Some(s.to_string())).ok_or_else(|| {
        format!(
            "{}'s \"{}\" entry is present but is not a string.",
            record_kind_prefix(record_kind),
            field
        )
    })
}

/// Read a required array-of-hashes field, strictly: the key must be present and every entry must
/// be a string, or this errors naming the record kind, the field and (for a bad entry) its index
/// — never silently drops an entry the way a `filter_map` would. For a field the writer always
/// serializes (even when empty), a missing key is corruption, not an old/lenient shape.
fn read_required_string_array(
    doc: &DocumentMut,
    field: &str,
    record_kind: &str,
) -> Result<Vec<String>, String> {
    // Two arms, like every other reader here: collapsing them would report `boundary = 7` as
    // "has no boundary array entry" while the key is plainly there, sending the reader to add a
    // field that already exists. This was the last single-arm reader in the file.
    let Some(item) = doc.get(field) else {
        return Err(format!(
            "{} has no \"{}\" array entry.",
            record_kind_prefix(record_kind),
            field
        ));
    };

    let array = item.as_array().ok_or_else(|| {
        format!(
            "{}'s \"{}\" entry is present but is not an array.",
            record_kind_prefix(record_kind),
            field
        )
    })?;

    strict_string_array(array, field, record_kind)
}

/// Shared body: every entry of `array` must be a string, or this errors naming the record kind,
/// the field and the offending entry's index — the strict counterpart of a `filter_map` that
/// would otherwise silently drop a non-string entry (under-counting whatever this array roots).
fn strict_string_array(
    array: &toml_edit::Array,
    field: &str,
    record_kind: &str,
) -> Result<Vec<String>, String> {
    array
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            entry.as_str().map(|s| s.to_string()).ok_or_else(|| {
                format!(
                    "{} has a non-string entry in \"{}\" at index {}.",
                    record_kind_prefix(record_kind),
                    field,
                    index
                )
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Run before [`read_trust_anchor_in`] reads the trust file again, once a witness stood.
        pub(crate) static BEFORE_TRUST_REREAD: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };

        /// Run between [`install_trust`]'s anchor write and its office write.
        pub(crate) static BETWEEN_TRUST_WRITES: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };

        /// Run before [`install_trust`]'s copy write, its last.
        pub(crate) static BEFORE_TRUST_COPY_WRITE: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };

        /// Fail [`install_trust`]'s office write once.
        pub(crate) static OFFICE_WRITE_FAULT: Cell<OfficeWriteFault> = const { Cell::new(OfficeWriteFault::None) };
    }

    /// How [`OFFICE_WRITE_FAULT`] fails the office write.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum OfficeWriteFault {
        None,

        /// Fail without writing.
        Refuse,

        /// Write, then report failure.
        AfterLanding,
    }

    /// How [`odd_office_parcel`] departs from the shape Forklift writes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum OddOfficeShape {
        EmptyRoot,
        FileBesideMetadata,
        FolderBesideMetadata,
        FileBesideTracked,
        FolderUnderTracked,
        NoKeysFolder,
        StrayFileUnderUsers,
    }

    impl OddOfficeShape {
        pub(crate) const ALL: [OddOfficeShape; 7] = [
            OddOfficeShape::EmptyRoot,
            OddOfficeShape::FileBesideMetadata,
            OddOfficeShape::FolderBesideMetadata,
            OddOfficeShape::FileBesideTracked,
            OddOfficeShape::FolderUnderTracked,
            OddOfficeShape::NoKeysFolder,
            OddOfficeShape::StrayFileUnderUsers,
        ];
    }

    /// A parcel on `head` holding `head`'s records in an office tree of `shape`, properly signed
    /// by `signing_key_id`, so that only its shape can refuse it.
    pub(crate) fn odd_office_parcel(
        shape: OddOfficeShape,
        head: &str,
        actor: &Operator,
        signing_key_id: &str,
    ) -> String {
        use OddOfficeShape::*;

        let store_tree = |tree: &TreeItem| {
            let mut object = LooseObjectBuilder::build_tree(tree);
            object.store().unwrap();
            object.hash
        };
        let folder = |tree: &TreeItem, name: &str| {
            tree.get_subtrees()
                .find(|(held, _)| held.as_str() == name)
                .map(|(_, item)| item.hash.clone())
                .unwrap()
        };
        let named = |name: &str, hash: &str| {
            TreeItem::new(name.to_string(), hash.to_string(), DirEntryType::Tree)
        };
        let file = |name: &str, hash: &str| {
            TreeItem::new(name.to_string(), hash.to_string(), DirEntryType::Normal)
        };

        let root =
            object_utils::load_tree(&object_utils::load_parcel(head).unwrap().tree_hash).unwrap();
        let metadata = object_utils::load_tree(&folder(&root, TREE_NAME_FORKLIFT)).unwrap();
        let tracked = object_utils::load_tree(&folder(&metadata, TREE_NAME_TRACKED)).unwrap();
        let keys = folder(&tracked, TREE_NAME_KEYS);
        let stray = store_record("stray = true\n").unwrap();

        let mut users = object_utils::load_tree(&folder(&tracked, TREE_NAME_USERS)).unwrap();
        if shape == StrayFileUnderUsers {
            users.add_child(file("stray", &stray));
        }
        let users = store_tree(&users);

        let mut new_tracked = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        new_tracked.add_child(named(TREE_NAME_USERS, &users));
        if shape != NoKeysFolder {
            new_tracked.add_child(named(TREE_NAME_KEYS, &keys));
        }
        if shape == FolderUnderTracked {
            new_tracked.add_child(named("extra", &users));
        }

        let mut new_metadata = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        new_metadata.add_child(named(TREE_NAME_TRACKED, &store_tree(&new_tracked)));
        if shape == FileBesideTracked {
            new_metadata.add_child(file("stray", &stray));
        }

        let mut new_root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        if shape != EmptyRoot {
            new_root.add_child(named(TREE_NAME_FORKLIFT, &store_tree(&new_metadata)));
        }
        if shape == FileBesideMetadata {
            new_root.add_child(file("stray", &stray));
        }
        if shape == FolderBesideMetadata {
            new_root.add_child(named("src", &users));
        }

        let timestamp = Utc::now();
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: store_tree(&new_root),
            parents: vec![head.to_string()],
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
            description: Some(format!("{:?}", shape)),
        });
        parcel.store().unwrap();

        let signature = sign_utils::sign_parcel_hash(signing_key_id, &parcel.hash).unwrap();
        sign_utils::store_parcel_signature(&parcel.hash, &signature).unwrap();

        parcel.hash
    }

    fn user(class: IdentityClass, supervisor: Option<&str>) -> UserRecord {
        UserRecord {
            identifier: "op@x".to_string(),
            enrolled_at: 7,
            role: Role::Writer,
            pallets: Vec::new(),
            identity_root: "root".to_string(),
            class,
            supervisor: supervisor.map(str::to_string),
        }
    }

    #[test]
    fn identity_class_and_supervisor_round_trip() {
        let agent = user(IdentityClass::Agent, Some("alice"));
        let parsed = parse_user_record(&user_record_to_toml(&agent)).unwrap();
        assert_eq!(parsed.class, IdentityClass::Agent);
        assert_eq!(parsed.supervisor.as_deref(), Some("alice"));

        // A human record carries no class/supervisor keys (historical shape), and
        // parses back to Human with no supervisor.
        let human = user(IdentityClass::Human, None);
        let toml = user_record_to_toml(&human);
        assert!(!toml.contains("class"));
        assert!(!toml.contains("supervisor"));
        let parsed = parse_user_record(&toml).unwrap();
        assert_eq!(parsed.class, IdentityClass::Human);
        assert!(parsed.supervisor.is_none());
    }

    #[test]
    fn a_record_without_a_class_defaults_to_human() {
        // Any record predating the class field (or a hand-written one) is a human.
        let toml =
            "identifier = \"op@x\"\nenrolled_at = 1\nrole = \"admin\"\nidentity_root = \"r\"\n";
        let parsed = parse_user_record(toml).unwrap();
        assert_eq!(parsed.class, IdentityClass::Human);
    }

    /// `verify_self_service_change` (in `audit_utils`) protects user records by
    /// comparing whole `UserRecord` values instead of a hand-picked field projection
    /// (FORK-76: the projection it replaced named five of seven fields and silently let
    /// `class` and `supervisor` drift). That guard is only as strong as this derive: if
    /// every field here did not genuinely participate in `==`, a whole-record compare
    /// would be no safer than the projection it replaced.
    ///
    /// Two separate guarantees are in play, and they come from different places:
    ///
    /// - Automatic, no maintenance required: because `#[derive(PartialEq)]` compares
    ///   structurally (there is no way to derive it over only some fields), a field
    ///   added to `UserRecord` tomorrow is swept into `==` — and therefore into
    ///   `verify_self_service_change` — without anyone touching this test.
    /// - What THIS test actually covers: the seven fields that exist today, changed one
    ///   at a time against `base`, proving none of them is silently excluded from `==`.
    ///   A field added in the future is NOT automatically exercised here — nothing
    ///   forces a matching variant to be added below, because there is no Rust
    ///   construct that enforces "one variant per field".
    ///
    /// The one compile-time tripwire that does exist is the exhaustive `base` literal
    /// itself: a new field fails the build there (E0063, missing field) until someone
    /// fills it in. That failure is the cue to add a matching variant above — it does
    /// not add the variant for you.
    #[test]
    fn user_record_equality_distinguishes_every_current_field() {
        // Exhaustive on purpose (no `..Default::default()`): adding a field to
        // `UserRecord` fails the build right here (E0063) rather than silently. When
        // that happens, add a corresponding variant below — the compile error only
        // forces this literal to stay exhaustive, not the variant list.
        let base = UserRecord {
            identifier: "op@x".to_string(),
            enrolled_at: 7,
            role: Role::Writer,
            pallets: vec!["main".to_string()],
            identity_root: "root".to_string(),
            class: IdentityClass::Human,
            supervisor: None,
        };

        assert_eq!(base, base.clone(), "a record must equal an identical copy of itself");

        let variants: Vec<UserRecord> = vec![
            UserRecord { identifier: "op@y".to_string(), ..base.clone() },
            UserRecord { enrolled_at: 8, ..base.clone() },
            UserRecord { role: Role::Admin, ..base.clone() },
            UserRecord { pallets: vec!["other".to_string()], ..base.clone() },
            UserRecord { identity_root: "root2".to_string(), ..base.clone() },
            UserRecord { class: IdentityClass::Agent, ..base.clone() },
            UserRecord { supervisor: Some("alice".to_string()), ..base.clone() },
        ];

        for (index, variant) in variants.iter().enumerate() {
            assert_ne!(
                &base, variant,
                "field at index {} does not affect UserRecord equality",
                index
            );
        }
    }

    /// Finding 5 (round 1, PR #120): `read_trust_anchor` used to parse `boundary` with
    /// The last single-arm reader in this file: `boundary = 7` used to report "has no
    /// \"boundary\" array entry" while the key was plainly present, sending the reader to add a
    /// field that already exists — the exact misdirection `read_string`'s own doc comment cites as
    /// the reason its arms were split. This pins the present-but-wrong-type arm; the absent arm is
    /// pinned by the parse of a trust file written without the key.
    #[test]
    fn a_present_but_non_array_boundary_is_distinguished_from_an_absent_one() {
        let doc: DocumentMut = "boundary = 7\n".parse().unwrap();

        let error = match read_required_string_array(&doc, "boundary", "trust file") {
            Err(error) => error,
            Ok(value) => {
                panic!("a present, non-array boundary must error, not read as {:?}", value)
            }
        };

        assert!(
            error.contains("present but is not an array"),
            "the error must say the key is present and wrongly typed, not that it is missing: {}",
            error
        );
        assert!(error.contains("boundary"), "the error must name the field: {}", error);

        // The absent arm still reports absence, and still says so in the old words.
        let empty: DocumentMut = "".parse().unwrap();
        let absent = read_required_string_array(&empty, "boundary", "trust file").unwrap_err();

        assert!(
            absent.contains("has no"),
            "an absent required array must still report absence: {}",
            absent
        );
    }

    /// After putting the trust file back returned an error, the message names what the trust
    /// file holds, read back: the error may come after the put-back landed. Revert: word every
    /// case as "the trust anchor is the new one" → the first two rows red.
    #[test]
    fn a_failed_trust_put_back_is_worded_by_what_the_trust_file_holds() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-office-utils-put-back-message-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);
        let path = forklift_root().join(FILE_NAME_TRUST);
        let error = RefUpdateError::Failed("forward failure.".to_string());

        let previous: &[u8] = b"the previous anchor";
        let new: &[u8] = b"the new anchor";
        let other: &[u8] = b"an anchor nobody wrote";

        // (previous, what the trust file holds, the words the message must carry)
        type Case<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, &'a str);
        let cases: [Case; 4] = [
            (
                Some(previous),
                Some(previous),
                "The previous trust anchor was put back, but it may not be on disk durably yet (sync failed)",
            ),
            (
                None,
                None,
                "The trust file this install created was removed again, but the removal may not be on disk durably yet (sync failed)",
            ),
            (Some(previous), Some(new), "the trust anchor is the new one while the office is not"),
            (Some(previous), Some(other), "holds neither the previous anchor nor the new one"),
        ];

        for (previous, holds, words) in cases {
            match holds {
                Some(bytes) => std::fs::write(&path, bytes).unwrap(),
                None => {
                    let _ = file_utils::remove_file(&path);
                }
            }

            let message = put_back_failed_message(&error, "sync failed", previous, new);

            assert!(message.starts_with("forward failure."), "{}", message);
            assert!(message.contains(words), "{:?} holding {:?}: {}", previous, holds, message);
        }

        let _ = file_utils::remove_dir_all(&dir);
    }

    /// `filter_map(|e| e.as_str())`, silently dropping a non-string entry instead of erroring —
    /// under-counting roots on a damaged trust file and letting `gc` collect a pinned head, the
    /// opposite of what `collect_trust_pin_roots`'s own doc comment claims. `boundary` is a
    /// required, always-serialized field (`encode_trust_anchor` writes it even when empty),
    /// so a malformed entry must fail loudly rather than be quietly dropped.
    #[test]
    fn a_non_string_boundary_entry_in_the_trust_file_errors_naming_it() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-office-utils-malformed-boundary-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);

        let path = forklift_root().join(FILE_NAME_TRUST);
        std::fs::write(
            &path,
            "version = 2\n\
             genesis = \"genesis-hash\"\n\
             enabled_at = 1\n\
             boundary = [\"a-real-hash\", 7]\n",
        )
        .unwrap();

        let error = match read_trust_anchor() {
            Err(e) => e,
            Ok(_) => panic!("a non-string boundary entry must error, not be silently dropped"),
        };
        assert!(error.contains("\"boundary\""), "the error must name the field: {}", error);
        assert!(error.contains("index 1"), "the error must name the offending index: {}", error);

        file_utils::remove_dir_all(&dir).ok();
    }

    /// The `distrust_boundary` twin of the test above — same lenience, same fix. Unlike
    /// `boundary`, this field is legitimately *absent* for every active (never-revoked) key
    /// (`key_record_to_toml` omits it), so only a present-but-malformed entry must error — see
    /// the sibling test below for the missing-key case staying valid.
    #[test]
    fn a_non_string_distrust_boundary_entry_in_a_key_record_errors_naming_it() {
        let toml = "operator = \"op@x\"\n\
            public_key = \"ab\"\n\
            issued_at = 1\n\
            distrust_boundary = [\"a-real-hash\", 42]\n\
            authorized_by = \"k1\"\n\
            endorsement = \"ee\"\n\
            proof_of_possession = \"pp\"\n";

        let error = match parse_key_record(toml) {
            Err(e) => e,
            Ok(_) => {
                panic!("a non-string distrust_boundary entry must error, not be silently dropped")
            }
        };
        assert!(
            error.contains("\"distrust_boundary\""),
            "the error must name the field: {}",
            error
        );
        assert!(error.contains("index 1"), "the error must name the offending index: {}", error);
    }

    /// The other half of `distrust_boundary`'s strictness: unlike `boundary` (always written),
    /// `key_record_to_toml` omits `distrust_boundary` entirely for an active key — the ordinary,
    /// overwhelmingly common shape — so a record with no such key must still parse, as an empty
    /// boundary, never as an error. Guards against over-correcting the lenience fix above into
    /// breaking every active key's record.
    #[test]
    fn a_key_record_with_no_distrust_boundary_key_parses_as_empty() {
        let toml = "operator = \"op@x\"\n\
            public_key = \"ab\"\n\
            issued_at = 1\n\
            authorized_by = \"k1\"\n\
            endorsement = \"ee\"\n\
            proof_of_possession = \"pp\"\n";

        let parsed = parse_key_record(toml)
            .expect("a record with no distrust_boundary key must still parse");
        assert!(parsed.distrust_boundary.is_empty());
    }

    /// A minimal, otherwise-valid user record TOML string with the given `pallets` clause (or
    /// none, if `pallets_clause` is empty) spliced in — the shared fixture for the tests below.
    fn user_record_toml(pallets_clause: &str) -> String {
        format!(
            "identifier = \"op@x\"\n\
             enrolled_at = 1\n\
             role = \"writer\"\n\
             identity_root = \"r\"\n\
             {}",
            pallets_clause
        )
    }

    /// FORK-81 follow-up (the finding this commit fixes): `may_write_pallet` reads an empty
    /// `pallets` list as "may write ANY pallet" for a `Writer` — the previous parse
    /// (`.and_then(as_array).unwrap_or_default()`) silently turned a `pallets` value that is
    /// present but not an array into that same empty list, fail-OPEN on an authorization check.
    /// A present non-array value must error instead.
    #[test]
    fn a_present_non_array_pallets_entry_in_a_user_record_errors_naming_it() {
        let toml = user_record_toml("pallets = \"main\"\n");

        let error = match parse_user_record(&toml) {
            Err(e) => e,
            Ok(_) => panic!("a non-array pallets value must error, not silently become empty"),
        };
        assert!(error.contains("\"pallets\""), "the error must name the field: {}", error);
    }

    /// The other half of the same fail-open hazard: the previous parse's `filter_map(|e| e.
    /// as_str())` silently dropped a non-string entry rather than erroring, which would have
    /// narrowed (not widened) `pallets` — still a silent misread of what was actually granted,
    /// and inconsistent with every other strict array field in this file.
    #[test]
    fn a_non_string_pallets_entry_in_a_user_record_errors_naming_it() {
        let toml = user_record_toml("pallets = [\"main\", 7]\n");

        let error = match parse_user_record(&toml) {
            Err(e) => e,
            Ok(_) => panic!("a non-string pallets entry must error, not be silently dropped"),
        };
        assert!(error.contains("\"pallets\""), "the error must name the field: {}", error);
        assert!(error.contains("index 1"), "the error must name the offending index: {}", error);
    }

    /// The absent-key case must stay exactly as lenient as before: `user_record_to_toml` omits
    /// `pallets` entirely for an unrestricted writer, so a record with no such key must still
    /// parse as an empty list — and `may_write_pallet` must still read that empty list as
    /// "may write any pallet" (the behaviour the strictness fix above must NOT change).
    #[test]
    fn a_user_record_with_no_pallets_key_parses_as_empty_and_stays_unrestricted() {
        let toml = user_record_toml("");

        let parsed =
            parse_user_record(&toml).expect("a record with no pallets key must still parse");
        assert!(parsed.pallets.is_empty());
        assert!(
            parsed.may_write_pallet("some-arbitrary-pallet"),
            "an empty pallets list must still mean unrestricted write"
        );
    }

    /// `class` gets the same absent-vs-malformed split as `pallets`: absent legitimately
    /// defaults to `Human` (covered by `a_record_without_a_class_defaults_to_human` above), but
    /// a present non-string value must error rather than silently collapse to that same default
    /// — `IdentityClass` gates admission rules and audit/query classification, so misreading a
    /// damaged automated identity as human would hide the provenance distinction it exists for.
    #[test]
    fn a_present_non_string_class_in_a_user_record_errors_naming_it() {
        let toml = "identifier = \"op@x\"\nenrolled_at = 1\nrole = \"writer\"\nidentity_root = \"r\"\nclass = 7\n";

        let error = match parse_user_record(toml) {
            Err(e) => e,
            Ok(_) => panic!("a non-string class value must error, not silently default to human"),
        };
        assert!(error.contains("\"class\""), "the error must name the field: {}", error);
    }

    /// `supervisor`'s malformed-vs-absent split: absent legitimately means "no supervisor"
    /// (every human, and any unsupervised bot/service), but a present non-string value must
    /// error rather than silently read as unsupervised — losing the one accountability field an
    /// automated identity's record carries.
    #[test]
    fn a_present_non_string_supervisor_in_a_user_record_errors_naming_it() {
        let toml = "identifier = \"op@x\"\nenrolled_at = 1\nrole = \"writer\"\nidentity_root = \"r\"\nsupervisor = 7\n";

        let error = match parse_user_record(toml) {
            Err(e) => e,
            Ok(_) => panic!("a non-string supervisor value must error, not silently become none"),
        };
        assert!(error.contains("\"supervisor\""), "the error must name the field: {}", error);
    }

    /// `revocation_reason`'s malformed-vs-absent split, key-record side: absent legitimately
    /// means "not revoked" (the common, active-key shape), but a present non-string value must
    /// error rather than fall through the same `None` arm — `verify_key_permanence`
    /// (audit_utils) treats a revoked key with no reason as invalid, so silently losing a
    /// present-but-damaged reason would turn a legitimate revocation into a spurious rejection.
    #[test]
    fn a_present_non_string_revocation_reason_in_a_key_record_errors_naming_it() {
        let toml = "operator = \"op@x\"\n\
            public_key = \"ab\"\n\
            issued_at = 1\n\
            revocation_reason = 7\n\
            authorized_by = \"k1\"\n\
            endorsement = \"ee\"\n\
            proof_of_possession = \"pp\"\n";

        let error = match parse_key_record(toml) {
            Err(e) => e,
            Ok(_) => {
                panic!("a non-string revocation_reason value must error, not silently become none")
            }
        };
        assert!(
            error.contains("\"revocation_reason\""),
            "the error must name the field: {}",
            error
        );
    }

    /// `retired_at`'s malformed-vs-absent split: absent legitimately means "active" (the common
    /// shape; `key_record_to_toml` omits it), but a present non-integer value must error rather
    /// than silently read as active.
    #[test]
    fn a_present_non_integer_retired_at_in_a_key_record_errors_naming_it() {
        let toml = "operator = \"op@x\"\n\
            public_key = \"ab\"\n\
            issued_at = 1\n\
            retired_at = \"soon\"\n\
            authorized_by = \"k1\"\n\
            endorsement = \"ee\"\n\
            proof_of_possession = \"pp\"\n";

        let error = match parse_key_record(toml) {
            Err(e) => e,
            Ok(_) => {
                panic!("a non-integer retired_at value must error, not silently become active")
            }
        };
        assert!(error.contains("\"retired_at\""), "the error must name the field: {}", error);
    }

    /// `prior_genesis`/`adopts` get the same split as `pallets`, trust-file side: absent
    /// legitimately means "original enrollment, no re-genesis" (the common shape), but a
    /// present non-string value must error rather than silently collapse to that same `None` —
    /// `collect_trust_pin_roots` treats a missing `adopts` as "nothing to pin", so a damaged
    /// present value must not be misread as the ordinary absent case.
    #[test]
    fn a_present_non_string_adopts_in_the_trust_file_errors_naming_it() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-office-utils-malformed-adopts-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);

        let path = forklift_root().join(FILE_NAME_TRUST);
        std::fs::write(
            &path,
            "version = 2\n\
             genesis = \"genesis-hash\"\n\
             enabled_at = 1\n\
             boundary = []\n\
             adopts = 7\n",
        )
        .unwrap();

        let error = match read_trust_anchor() {
            Err(e) => e,
            Ok(_) => panic!("a non-string adopts value must error, not silently become none"),
        };
        assert!(error.contains("\"adopts\""), "the error must name the field: {}", error);

        file_utils::remove_dir_all(&dir).ok();
    }

    /// PR #122 round 4 finding F2: `read_string` still said "has no ... entry" for BOTH an
    /// absent key and a present, wrong-typed one — the exact conflation `read_integer` was
    /// given a two-arm shape to fix — so a hand-edited `genesis = 7` reported "has no
    /// \"genesis\" entry" while the key is plainly there, misdirecting the fix. It must
    /// distinguish the two the same way `read_integer` does.
    #[test]
    fn read_string_reports_an_absent_key_as_missing() {
        let doc: DocumentMut = "other = \"x\"\n".parse().unwrap();

        let error = match read_string(&doc, "genesis", "trust file") {
            Err(e) => e,
            Ok(v) => panic!("an absent key must error, not read as {:?}", v),
        };
        assert!(error.contains("has no"), "must report absence, not type: {}", error);
        assert!(error.contains("\"genesis\""), "the error must name the field: {}", error);
    }

    #[test]
    fn read_string_reports_a_present_non_string_as_wrongly_typed_not_missing() {
        let doc: DocumentMut = "genesis = 7\n".parse().unwrap();

        let error = match read_string(&doc, "genesis", "trust file") {
            Err(e) => e,
            Ok(v) => panic!("a present, non-string value must error, not read as {:?}", v),
        };
        assert!(
            !error.contains("has no"),
            "a present-but-wrong-type value must not be reported as absent: {}",
            error
        );
        assert!(error.contains("is present but is not a string"), "unexpected error: {}", error);
        assert!(error.contains("\"genesis\""), "the error must name the field: {}", error);
    }

    /// `read_integer` used to say "has no ... entry" for BOTH an absent key and a present,
    /// wrong-typed one — so a hand-edited, quoted `tagged_at = "1700000000"` was reported as
    /// missing, misdirecting the fix. It must distinguish the two.
    #[test]
    fn read_integer_reports_an_absent_key_as_missing() {
        let doc: DocumentMut = "other = 1\n".parse().unwrap();

        let error = match read_integer(&doc, "tagged_at", "tag record") {
            Err(e) => e,
            Ok(v) => panic!("an absent key must error, not read as {:?}", v),
        };
        assert!(error.contains("has no"), "must report absence, not type: {}", error);
        assert!(error.contains("\"tagged_at\""), "the error must name the field: {}", error);
    }

    #[test]
    fn read_integer_reports_a_present_non_integer_as_wrongly_typed_not_missing() {
        let doc: DocumentMut = "tagged_at = \"1700000000\"\n".parse().unwrap();

        let error = match read_integer(&doc, "tagged_at", "tag record") {
            Err(e) => e,
            Ok(v) => panic!("a present, non-integer value must error, not read as {:?}", v),
        };
        assert!(
            !error.contains("has no"),
            "a present-but-wrong-type value must not be reported as absent: {}",
            error
        );
        assert!(error.contains("is present but is not an integer"), "unexpected error: {}", error);
        assert!(error.contains("\"tagged_at\""), "the error must name the field: {}", error);
    }

    /// The trust file reads only at its own version: what the encoder writes reads back, and the
    /// same file with no version, an earlier or a later one is refused before any other entry is read.
    #[test]
    fn the_trust_file_reads_only_at_its_own_version() {
        let anchor = TrustAnchor {
            genesis: "genesis-hash".to_string(),
            enabled_at: 1,
            boundary: vec!["a-head".to_string()],
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        };
        let encoded = encode_trust_anchor(&anchor);
        assert!(encoded.starts_with("version = 2\n"), "{}", encoded);
        assert!(!encoded.contains("replaced"), "an empty list is not written: {}", encoded);
        assert!(parse_trust_anchor(&encoded).unwrap() == anchor);

        let unversioned = encoded.replacen("version = 2\n", "", 1);
        let error = parse_trust_anchor(&unversioned)
            .expect_err("an unversioned trust file must be refused");
        assert!(error.contains("no version entry"), "{}", error);

        for other in [1, 3] {
            let content = encoded.replacen("version = 2\n", &format!("version = {}\n", other), 1);
            let error = parse_trust_anchor(&content)
                .expect_err("a trust file at another version must be refused");
            assert!(error.contains(&format!("version {}", other)), "{}", error);
        }
    }

    /// The anchors replaced before the direct predecessor read back as written, and a list of another
    /// shape is refused: its heads are gc roots. A re-genesis extends the list by the predecessor it
    /// replaces, unless that one adopted nothing.
    #[test]
    fn the_trust_file_holds_the_anchors_replaced_earlier() {
        let replaced = |genesis: &str, adopted: &str| ReplacedAnchor {
            genesis: genesis.to_string(),
            adopted: adopted.to_string(),
        };
        let anchor = TrustAnchor {
            genesis: "d".to_string(),
            enabled_at: 1,
            boundary: Vec::new(),
            prior_genesis: Some("c".to_string()),
            adopts: Some("head-c".to_string()),
            replaced: vec![replaced("a", "head-a"), replaced("b", "head-b")],
        };
        let encoded = encode_trust_anchor(&anchor);
        let list = r#"replaced = [["a", "head-a"], ["b", "head-b"]]"#;
        assert!(encoded.contains(list), "{}", encoded);
        assert!(parse_trust_anchor(&encoded).unwrap() == anchor);

        for (malformed, says) in [
            ("replaced = 7", "\"replaced\" entry is present but is not an array"),
            (r#"replaced = ["a", "head-a"]"#, "\"replaced\" entry at index 0"),
            (r#"replaced = [["a", "head-a"], ["b"]]"#, "\"replaced\" entry at index 1"),
            (r#"replaced = [["a", "head-a", "more"]]"#, "\"replaced\" entry at index 0"),
            (r#"replaced = [["a", 7]]"#, "\"replaced\" entry at index 0"),
        ] {
            let error =
                parse_trust_anchor(&encoded.replacen(list, malformed, 1)).expect_err(malformed);
            assert!(error.contains(says), "{}: {}", malformed, error);
        }

        assert!(
            anchor.replaced_before()
                == [replaced("a", "head-a"), replaced("b", "head-b"), replaced("c", "head-c")]
        );
        assert!(
            TrustAnchor { adopts: None, ..anchor.clone() }.replaced_before() == anchor.replaced
        );
    }

    /// A warehouse root for the accessor tests: `office` gives @office a head, `copy` plants the
    /// trust file's copy, and `trust` writes the trust file.
    fn trust_read_root(
        name: &str,
        trust: Option<&str>,
        office: bool,
        copy: bool,
    ) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "forklift-trust-read-{}-{}",
            name,
            std::process::id()
        ));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = crate::globals::StorageRootScope::enter(&dir);

        if let Some(trust) = trust {
            std::fs::write(forklift_root().join(FILE_NAME_TRUST), trust).unwrap();
        }

        if office {
            let path = pallet_utils::get_pallet_ref_path(
                pallet_utils::PalletNamespace::Meta,
                OFFICE_PALLET_NAME,
            );
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, format!("{}\n", "ab".repeat(32))).unwrap();
        }

        if copy {
            std::fs::write(forklift_root().join(FILE_NAME_TRUST_COPY), "planted").unwrap();
        }

        dir
    }

    const TRUST_FILE: &str =
        "version = 2\ngenesis = \"genesis-hash\"\nenabled_at = 1\nboundary = []\n";

    /// A missing trust file is "never enrolled" only with no witness that trust was established:
    /// a born office or a standing copy refuses it as lost, under both reads where they apply,
    /// and with neither it reads as no anchor. A copy that holds no anchor gives heal nothing to
    /// restore, so the refusal names no next step; the ways out it names leave out lower once the
    /// root is served, where lower is refused.
    // Reverts: drop the @office read, or the copy read, in `read_trust_anchor_in` → the witnessed
    // row reads `None`; `trust_remedy` passes `false` for served → the served pass names lower;
    // `served_or_unknown` reads an unreadable state as a client's → the unreadable pass names lower.
    #[test]
    fn a_missing_trust_file_with_a_witness_refuses_and_without_one_reads_as_none() {
        // (name, office born, copy stands, checked refuses, adopt refuses)
        let rows = [
            ("neither", false, false, false, false),
            ("office", true, false, true, false),
            ("copy", false, true, true, true),
            ("both", true, true, true, true),
        ];

        for (name, office, copy, checked_refuses, adopt_refuses) in rows {
            let dir = trust_read_root(name, None, office, copy);
            let _scope = crate::globals::StorageRootScope::enter(&dir);

            for (mode, refuses) in
                [(TrustReadMode::Checked, checked_refuses), (TrustReadMode::Adopt, adopt_refuses)]
            {
                match read_trust_anchor_in(mode) {
                    Ok(None) => assert!(
                        !refuses,
                        "{}, {:?}: a lost anchor read as never enrolled",
                        name, mode
                    ),
                    Ok(Some(_)) => panic!("{}, {:?}: no trust file was written", name, mode),
                    Err(e) => {
                        assert!(refuses, "{}, {:?}: refused with no witness: {}", name, mode, e);
                        assert!(
                            crate::error::frames_code(&e, RefusalCode::TrustDamaged),
                            "{}, {:?}: {}",
                            name,
                            mode,
                            e
                        );
                        let (_, message, next_step) = crate::error::deframe(&e).unwrap();
                        assert_eq!(
                            next_step, "",
                            "{}, {:?}: heal has no anchor to restore: {}",
                            name, mode, e
                        );
                        assert!(
                            message.contains("\"forklift lower\" takes the anchor"),
                            "{}, {:?}: {}",
                            name,
                            mode,
                            e
                        );
                    }
                }
            }
            if checked_refuses {
                // The mark alone, first with no list beside it, which reads as damage, then with
                // one: serving reads the trust, which refuses here.
                let lock = crate::util::lock_utils::RefLock::acquire().unwrap();
                crate::util::tombstone_utils::write_mark(&lock).unwrap();
                assert!(crate::util::tombstone_utils::served_state().is_err(), "{}", name);
                let e = read_trust_anchor_in(TrustReadMode::Checked).expect_err(name);
                assert!(
                    !e.contains("forklift lower"),
                    "{}: an unreadable served state never names lower: {}",
                    name,
                    e
                );
                crate::util::tombstone_utils::write_tombstones(&lock, &Default::default()).unwrap();
                drop(lock);
                assert!(crate::util::tombstone_utils::is_served().unwrap());
                let e = read_trust_anchor_in(TrustReadMode::Checked).expect_err(name);
                assert!(
                    e.contains("a served warehouse's trust changes only through its server"),
                    "{}: {}",
                    name,
                    e
                );
                assert!(
                    !e.contains("forklift lower"),
                    "{}: a served root is never told to lower: {}",
                    name,
                    e
                );
            }

            drop(_scope);
            file_utils::remove_dir_all(&dir).ok();
        }
    }

    /// An office refusal heal restores nothing for keeps the caller's words and names the ways out
    /// of the root it is on, a client's or a served one's, and never lower. One heal could not judge
    /// is the caller's words alone. The client and served rows reach a trust file heal keeps
    /// through an unborn office; the product of what can stand at the two paths is
    /// audit_utils' `every_refusal_of_the_trust_names_what_heal_leaves`.
    // Revert: classify the unborn office's kept trust file as `Settled { served: false }` on a
    // served root → the served row names a clone. Revert: render `Unjudged` with ways out in
    // `unverified_trust_refusal` → the unjudged row names more than the caller's words.
    #[test]
    fn an_unverified_trust_refusal_names_the_ways_out_of_what_heal_judged() {
        let chain = "The office chain does not reach the genesis parcel g.";
        let unrestorable =
            "Refused: the office chain does not reach the genesis parcel g. Nothing was changed.\n";

        // (row, office born, copy planted, served)
        for (row, office, copy, served) in [
            ("client", false, false, false),
            ("served", false, false, true),
            ("unjudged", true, true, false),
        ] {
            let dir = trust_read_root(row, Some(TRUST_FILE), office, copy);
            let _scope = crate::globals::StorageRootScope::enter(&dir);
            if served {
                let lock = crate::util::lock_utils::RefLock::acquire().unwrap();
                crate::util::tombstone_utils::write_mark(&lock).unwrap();
                crate::util::tombstone_utils::write_tombstones(&lock, &Default::default()).unwrap();
                drop(lock);
                assert!(crate::util::tombstone_utils::is_served().unwrap(), "{}", row);
            }

            let refused = unverified_trust_refusal(chain, "Closing.", unrestorable);
            assert!(
                !refused.contains("forklift heal") && !refused.contains("Closing."),
                "{}: {}",
                row,
                refused
            );
            assert!(!refused.contains("forklift lower"), "{}: never lower: {}", row, refused);
            match row {
                "client" => {
                    assert!(refused.starts_with(
                        "Refused: the office chain does not reach the genesis parcel g. Nothing was changed. Nothing here \
                        tells whether the anchor or the office pallet changed. Restore this warehouse from a backup"
                    ), "{}: {}", row, refused);
                    assert!(
                        refused.contains(
                            "or clone it again (\"forklift clone\") from a remote you trust."
                        ),
                        "{}: {}",
                        row,
                        refused
                    );
                }
                "served" => {
                    assert!(
                        refused
                            .contains("a served warehouse's trust changes only through its server"),
                        "{}: {}",
                        row,
                        refused
                    );
                    assert!(!refused.contains("forklift clone"), "{}: {}", row, refused);
                }
                _ => assert_eq!(refused, unrestorable, "{}", row),
            }

            drop(_scope);
            file_utils::remove_dir_all(&dir).ok();
        }
    }

    /// The ways out of a trust refusal over a lost anchor or one that does not verify are written by
    /// one renderer, `TrustWaysOut::ways_out`: the three builders it calls, the four texts two of
    /// them choose between, and the sentence that leads the lost-anchor ways out over a file an older
    /// version wrote, are named nowhere else in this file. Builders and texts are private,
    /// so this file is their whole domain. What it does not pin: a site that copies their wording,
    /// or one that renders a `TrustWaysOut` it built itself; `TrustWaysOut` is named outside this
    /// file only in audit_utils' tests, and its values are built by `plan_trust_repair` and
    /// `heal_trust_verdict`, and `LostWitness` also by `refuse_unsettled_trust` and
    /// `unverified_trust_refusal`, for its code and step.
    // Revert: call `lost_anchor_ways_out(false)` in another refusal → the count is red. Revert: name
    // `OLDER_TRUST_WAYS_OUT` in another refusal → the count is red.
    #[test]
    fn the_trust_ways_out_are_rendered_in_one_place() {
        // A Windows checkout may carry CRLF line endings.
        let source = include_str!("office_utils.rs").replace("\r\n", "\n");
        let tests = source.find("\npub(crate) mod tests {").expect("the tests module");
        let code = &source[..tests];
        // Whole identifiers only: neither preceded nor followed by an identifier's character.
        let named = |name: &str| {
            code.match_indices(name)
                .filter(|(at, _)| {
                    let ident =
                        |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
                    !ident(code[..*at].chars().next_back())
                        && !ident(code[at + name.len()..].chars().next())
                })
                .count()
        };
        // Each: its definition and the one use.
        for name in [
            "lost_anchor_ways_out",
            "unverified_office_ways_out",
            "lost_witness_ways_out",
            "LOST_ANCHOR_WAYS_OUT",
            "SERVED_LOST_ANCHOR_WAYS_OUT",
            "UNVERIFIED_OFFICE_WAYS_OUT",
            "SERVED_UNVERIFIED_OFFICE_WAYS_OUT",
            "OLDER_TRUST_WAYS_OUT",
        ] {
            assert_eq!(named(name), 2, "{} named outside the renderer", name);
        }
        let renderer = &code[code.find("pub(crate) fn ways_out(self)").expect("the renderer")..];
        let renderer = &renderer[..renderer.find("\n    }\n").expect("the renderer's end")];
        assert!(
            renderer.contains("lost_anchor_ways_out(served)")
                && renderer.contains("unverified_office_ways_out(served)")
                && renderer.contains("lost_witness_ways_out()")
                && renderer.contains("OLDER_TRUST_WAYS_OUT"),
            "{}",
            renderer
        );
    }

    /// An unborn office beside the trust file is a lost ref on a client, named `ref_damaged`: lower
    /// is the next step only from a remote known to hold the office, a configured remote not asked
    /// is a way out, and with none the hand fix. On a served root it is the window before the
    /// enrolling client lifts the office or a lost ref, refused uncoded, saying both.
    // Revert: drop the served check in `office_unborn_refusal_over` → the served row is coded → red.
    // Revert: name lower as the step for `None` → that row's step is lower → red.
    // Revert: read an unreadable served state as a client → the unreadable rows are ref_damaged → red.
    #[test]
    fn an_unborn_office_is_ref_damaged_on_a_client_and_not_on_a_served_root() {
        let dir = trust_read_root("unborn-office", Some(TRUST_FILE), false, false);
        let _scope = crate::globals::StorageRootScope::enter(&dir);

        // (what is known of a remote, the step named, a phrase the message holds)
        for (lowerable, step, phrase) in [
            (Some(true), "forklift lower", "Lowering takes the office pallet from the remote"),
            (None, "", "If the configured remote holds this warehouse's office pallet"),
            (Some(false), "", "With no remote that holds it to take it from"),
        ] {
            let client = office_unborn_refusal_over("Nothing was changed.", lowerable);
            assert!(
                crate::error::frames_code(&client, RefusalCode::RefDamaged),
                "{:?}: {}",
                lowerable,
                client
            );
            let (_, message, next_step) = crate::error::deframe(&client).unwrap();
            assert_eq!(next_step, step, "{:?}: {}", lowerable, client);
            assert!(message.contains(phrase), "{:?}: {}", lowerable, client);
            assert_eq!(
                message.contains("by hand"),
                lowerable != Some(true),
                "{:?}: {}",
                lowerable,
                client
            );
            assert_eq!(
                message.contains("run \"forklift office enroll\" again"),
                lowerable != Some(true),
                "{:?}: {}",
                lowerable,
                client
            );
        }

        // A served mark with no tombstone list beside it does not read: it is refused as itself,
        // never guessed to be a client or a served root.
        let lock = crate::util::lock_utils::RefLock::acquire().unwrap();
        crate::util::tombstone_utils::write_mark(&lock).unwrap();
        for lowerable in [Some(true), None, Some(false)] {
            let unreadable = office_unborn_refusal_over("Nothing was changed.", lowerable);
            assert!(
                crate::error::frames_code(&unreadable, RefusalCode::TombstonesDamaged),
                "{:?}: {}",
                lowerable,
                unreadable
            );
            assert!(
                !unreadable.contains("forklift lower") && !unreadable.contains("by hand"),
                "{:?}: {}",
                lowerable,
                unreadable
            );
            assert!(
                unreadable.contains("office pallet is also unborn")
                    && unreadable.contains("Nothing was changed."),
                "{:?}: {}",
                lowerable,
                unreadable
            );
        }

        crate::util::tombstone_utils::write_tombstones(&lock, &Default::default()).unwrap();
        drop(lock);
        for lowerable in [Some(true), None, Some(false)] {
            let served = office_unborn_refusal_over("Nothing was changed.", lowerable);
            assert!(
                crate::error::frames_in(&served).next().is_none(),
                "{:?}: {}",
                lowerable,
                served
            );
            assert!(
                served.contains("Nothing was changed.")
                    && served.contains("was lost: restore it from a backup"),
                "{:?}: {}",
                lowerable,
                served
            );
            assert!(
                !served.contains("by hand") && !served.contains("forklift lower"),
                "{:?}: {}",
                lowerable,
                served
            );
        }

        drop(_scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// A trust file that does not parse, or a folder or a dangling link in its place, is damage,
    /// whatever stands beside it. One an older version wrote is refused under the same code, said to
    /// be that version's and not damaged; one a newer version wrote is not damage, and is refused
    /// uncoded.
    // Revert: map `TrustDecodeError::Damaged` to the plain message → no code on the garbled file.
    // Revert: drop the older-version check → the older file's refusal does not name its version.
    // Revert: frame `TrustDecodeError::Older` as `Damaged` is framed → the older row says "is damaged".
    #[test]
    fn a_garbled_trust_file_is_trust_damaged_and_a_newer_one_is_not() {
        for (name, content, damaged) in [
            ("garbled", "version = 2\ngenesis = \"g", true),
            ("unversioned", "genesis = \"g\"\nenabled_at = 1\nboundary = []\n", true),
            ("newer", "version = 3\ngenesis = \"g\"\n", false),
            ("older", "version = 1\ngenesis = \"g\"\n", true),
            // Its content is replaced by a folder below, or by a link whose target is gone.
            ("folder", "", true),
            #[cfg(unix)]
            ("dangling-link", "", true),
        ] {
            let dir = trust_read_root(name, Some(content), false, false);
            let _scope = crate::globals::StorageRootScope::enter(&dir);
            let trust = dir.join(".forklift").join(FILE_NAME_TRUST);
            if name == "folder" {
                file_utils::remove_file(&trust).unwrap();
                std::fs::create_dir(&trust).unwrap();
            }
            #[cfg(unix)]
            if name == "dangling-link" {
                file_utils::remove_file(&trust).unwrap();
                std::os::unix::fs::symlink(dir.join("gone"), &trust).unwrap();
            }

            for mode in [TrustReadMode::Checked, TrustReadMode::Adopt] {
                let error = read_trust_anchor_in(mode).expect_err(name);
                assert_eq!(
                    crate::error::frames_code(&error, RefusalCode::TrustDamaged),
                    damaged,
                    "{}: {}",
                    name,
                    error
                );
                assert_eq!(
                    error.contains("The trust file has version 1. So the warehouse's trust file"),
                    name == "older",
                    "{}: {}",
                    name,
                    error
                );
                assert_eq!(error.contains("was written by an older version of Forklift, which this version does not read"),
                    name == "older", "{}: {}", name, error);
                if matches!(name, "garbled" | "unversioned" | "older") {
                    assert_eq!(
                        error.contains("does not read as an anchor"),
                        name != "older",
                        "{}: {}",
                        name,
                        error
                    );
                }
            }

            drop(_scope);
            file_utils::remove_dir_all(&dir).ok();
        }

        // The positive for the links: one that reaches a trust file reads it.
        #[cfg(unix)]
        {
            let dir = trust_read_root("link-to-file", Some(TRUST_FILE), true, false);
            let _scope = crate::globals::StorageRootScope::enter(&dir);
            let trust = dir.join(".forklift").join(FILE_NAME_TRUST);
            std::fs::write(dir.join("real-trust"), TRUST_FILE).unwrap();
            file_utils::remove_file(&trust).unwrap();
            std::os::unix::fs::symlink(dir.join("real-trust"), &trust).unwrap();

            let read = read_trust_anchor_in(TrustReadMode::Checked)
                .map(|read| read.map(|(anchor, _)| anchor.genesis));
            assert_eq!(read, Ok(Some("genesis-hash".to_string())));

            drop(_scope);
            file_utils::remove_dir_all(&dir).ok();
        }
    }

    /// An install writes the trust file before its witnesses, so a witness seen after the file
    /// read absent can be an install that landed in between: the accessor reads the file again
    /// before calling the anchor lost, on either witness.
    // Revert: re-read only on the @office witness → the copy row refuses trust_damaged.
    #[test]
    fn a_trust_file_written_between_the_reads_is_returned_not_refused() {
        for (name, office, copy) in [("reread-office", true, false), ("reread-copy", false, true)] {
            let dir = trust_read_root(name, None, office, copy);
            let _scope = crate::globals::StorageRootScope::enter(&dir);

            let path = forklift_root().join(FILE_NAME_TRUST);
            BEFORE_TRUST_REREAD.with(|seam| {
                seam.set(Some(Box::new(move || std::fs::write(path, TRUST_FILE).unwrap())))
            });

            let read = read_trust_anchor_in(TrustReadMode::Checked);
            assert_eq!(
                read.map(|read| read.map(|(anchor, _)| anchor.genesis)),
                Ok(Some("genesis-hash".to_string())),
                "{}",
                name
            );

            drop(_scope);
            file_utils::remove_dir_all(&dir).ok();
        }
    }

    /// Finding F7 (round 3): the trust file's `genesis`/`enabled_at` used to be hand-rolled
    /// required reads with the same `and_then(...).ok_or(...)` shape the four retired sites
    /// used, directly under a comment insisting the parse must be strict. They now route
    /// through the shared `read_string`/`read_integer`, and the error text still names the
    /// trust file (not a generic "record").
    #[test]
    fn a_present_non_integer_enabled_at_in_the_trust_file_errors_naming_it() {
        use crate::globals::StorageRootScope;

        let dir = std::env::temp_dir()
            .join(format!("forklift-office-utils-malformed-enabled-at-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&dir);

        let path = forklift_root().join(FILE_NAME_TRUST);
        std::fs::write(
            &path,
            "version = 2\n\
             genesis = \"genesis-hash\"\n\
             enabled_at = \"soon\"\n\
             boundary = []\n",
        )
        .unwrap();

        let error = match read_trust_anchor() {
            Err(e) => e,
            Ok(_) => {
                panic!("a non-integer enabled_at value must error, not silently drop the record")
            }
        };
        assert!(error.contains("trust file"), "the error must name the record kind: {}", error);
        assert!(error.contains("\"enabled_at\""), "the error must name the field: {}", error);

        file_utils::remove_dir_all(&dir).ok();
    }

    /// PR #122 round 4 finding F5: routing `genesis`/`enabled_at` through the shared reader
    /// changed `The trust file has no "genesis" entry.` to `A trust file has no ...` — two
    /// lines below the surviving, hardcoded `The trust file is not valid TOML`. There is
    /// exactly one trust file per warehouse, so it takes the definite article like every other
    /// message about it; a record kind that recurs across a warehouse (a user record, a key
    /// record, ...) keeps the indefinite one.
    #[test]
    fn trust_file_errors_take_the_definite_article_other_record_kinds_the_indefinite() {
        let doc: DocumentMut = "other = \"x\"\n".parse().unwrap();

        let trust_file_error = read_string(&doc, "genesis", "trust file").unwrap_err();
        assert!(
            trust_file_error.starts_with("The trust file has no"),
            "the trust file is unique per warehouse and must take \"The\": {}",
            trust_file_error
        );

        let user_record_error = read_string(&doc, "identifier", "user record").unwrap_err();
        assert!(
            user_record_error.starts_with("A user record has no"),
            "a user record recurs across a warehouse and must keep \"A\": {}",
            user_record_error
        );

        let key_record_error = read_string(&doc, "public_key", "key record").unwrap_err();
        assert!(
            key_record_error.starts_with("A key record has no"),
            "a key record recurs across a warehouse and must keep \"A\": {}",
            key_record_error
        );
    }

    /// PR #122 round 5 finding F6: hardcoding "A" for everything but the literal "trust
    /// file" was correct only by coincidence for today's seven record kinds. A future
    /// vowel-initial kind must take "An", and a future unique-per-warehouse kind must be
    /// added to the explicit list rather than falling through to the indefinite article.
    #[test]
    fn record_kind_prefix_picks_the_article_from_the_first_letter_and_an_explicit_uniqueness_list()
    {
        assert_eq!(record_kind_prefix("office record"), "An office record");
        assert_eq!(record_kind_prefix("audit entry"), "An audit entry");

        // "user record" starts with a vowel *letter* but a consonant *sound* ("yoo-zer") —
        // English picks the article by sound, so a bare first-letter check would get this
        // wrong; it must stay "A", not flip to "An".
        assert_eq!(record_kind_prefix("user record"), "A user record");

        // The explicit uniqueness list decides the definite article, not the first letter.
        assert_eq!(record_kind_prefix("trust file"), "The trust file");

        // Ordinary consonant-initial kinds are unaffected.
        assert_eq!(record_kind_prefix("user record"), "A user record");
        assert_eq!(record_kind_prefix("tag record"), "A tag record");
        assert_eq!(record_kind_prefix("key record"), "A key record");
        assert_eq!(record_kind_prefix("manifest entry"), "A manifest entry");
        assert_eq!(record_kind_prefix("delivery entry"), "A delivery entry");
    }

    // -------------------------------------------------------------------------------
    // Key ids derived from public keys; records filed under their subjects (FORK-74)
    // -------------------------------------------------------------------------------

    /// A structurally valid key record for `public_key`, with whatever extra lines `extra`
    /// adds (a stale `key_id` field, a distrust boundary).
    fn key_record_for(public_key: &str, extra: &str) -> String {
        format!(
            "operator = \"op@x\"\npublic_key = \"{}\"\nissued_at = 1\n{}\
             authorized_by = \"k1\"\nendorsement = \"ee\"\nproof_of_possession = \"pp\"\n",
            public_key, extra
        )
    }

    /// A public key (hex) and the id it hashes to.
    fn bound_key(byte: u8) -> (String, String) {
        let bytes = [byte; 32];
        (sign_utils::to_hex(&bytes), sign_utils::key_id_for_public_key(&bytes))
    }

    /// A key record's id is the hash of its public key, never read from the record, so no
    /// record can put one key's material under another key's id.
    #[test]
    fn a_key_records_id_is_derived_from_its_public_key() {
        let (public_key, own_id) = bound_key(7);

        let parsed = parse_key_record(&key_record_for(&public_key, "")).unwrap();
        assert_eq!(parsed.key_id, own_id);
    }

    /// A record that still states a `key_id` (the shape every record had before ids were
    /// derived) is refused naming the entry, whether the id it states is its own or another's:
    /// a claim the reader no longer reads is never dropped silently.
    #[test]
    fn a_key_record_that_states_a_key_id_is_refused_naming_the_entry() {
        let (public_key, own_id) = bound_key(7);
        let (_, other_id) = bound_key(9);

        for stated in [own_id, other_id] {
            let entry = format!("key_id = \"{}\"\n", stated);
            let record = key_record_for(&public_key, "");

            for stating in [
                key_record_for(&public_key, &entry),
                format!("{entry}{record}"),
                format!("{record}{entry}"),
            ] {
                let error = match parse_key_record(&stating) {
                    Err(e) => e,
                    Ok(_) => panic!("a key record stating key_id {} must not parse", stated),
                };
                assert!(
                    error.contains("has a \"key_id\" entry"),
                    "the error must name the entry: {}",
                    error
                );
            }
        }
    }

    /// A public key that is not hex has no id, so its record does not parse.
    #[test]
    fn a_key_record_whose_public_key_is_not_hex_errors_naming_it() {
        let error = match parse_key_record(&key_record_for("not-hex", "")) {
            Err(e) => e,
            Ok(_) => panic!("a key record with a non-hex public key must not parse"),
        };
        assert!(error.contains("\"not-hex\""), "the error must quote the public key: {}", error);

        let long = "z".repeat(500);
        let error = parse_key_record(&key_record_for(&long, "")).err().unwrap();
        assert!(error.len() < 200 && error.contains('…'), "a long value is cut short: {}", error);
    }

    /// `key_record_to_toml` writes no `key_id`, and what it writes parses back to the same key.
    #[test]
    fn an_emitted_key_record_stores_no_id_and_round_trips() {
        let (public_key, key_id) = bound_key(7);
        let record = KeyRecord {
            key_id: key_id.clone(),
            operator: "op@x".to_string(),
            public_key: public_key.clone(),
            issued_at: 1,
            retired_at: None,
            revocation_reason: None,
            distrust_boundary: Vec::new(),
            authorized_by: key_id.clone(),
            endorsement: "ee".to_string(),
            proof_of_possession: "pp".to_string(),
        };

        let toml = key_record_to_toml(&record);
        assert!(
            !toml.parse::<DocumentMut>().unwrap().contains_key("key_id"),
            "no key_id is stored: {}",
            toml
        );

        let parsed = parse_key_record(&toml).unwrap();
        assert_eq!(parsed.key_id, key_id);
        assert_eq!(parsed.public_key, public_key);
    }

    /// Records as `(file name, record)` pairs.
    pub(crate) type RecordEntries = Vec<(String, String)>;

    /// Each user and key record of `state`, as a `(file name, record)` pair filed under the
    /// id or identifier the record holds in memory — unchecked, unlike
    /// [`build_and_sign_office_parcel`], so a test can file a record where no writer would.
    pub(crate) fn naive_record_entries(state: &OfficeState) -> (RecordEntries, RecordEntries) {
        let users = state
            .users
            .iter()
            .map(|user| (user_record_file_name(user), user_record_to_toml(user)))
            .collect();
        let keys = state
            .keys
            .iter()
            .map(|key| (key_record_file_name(key), key_record_to_toml(key)))
            .collect();

        (users, keys)
    }

    /// Store an office parcel whose `users` and `keys` trees hold exactly the given
    /// `(file name, record)` pairs, sign it with `signer` if given, make it the office head,
    /// and return its hash. File names are free here, unlike in
    /// [`build_and_sign_office_parcel`], which is what lets a test misfile a record.
    pub(crate) fn plant_office(
        users: &[(String, String)],
        keys: &[(String, String)],
        parents: Vec<String>,
        signer: Option<&str>,
    ) -> String {
        let mut users_tree =
            TreeItem::new(TREE_NAME_USERS.to_string(), String::new(), DirEntryType::Tree);
        for (name, toml) in users {
            users_tree.add_child(TreeItem::new(
                name.to_string(),
                store_record(toml).unwrap(),
                DirEntryType::Normal,
            ));
        }

        let mut keys_tree =
            TreeItem::new(TREE_NAME_KEYS.to_string(), String::new(), DirEntryType::Tree);
        for (name, toml) in keys {
            keys_tree.add_child(TreeItem::new(
                name.to_string(),
                store_record(toml).unwrap(),
                DirEntryType::Normal,
            ));
        }

        store_subtree(&mut users_tree).unwrap();
        store_subtree(&mut keys_tree).unwrap();

        let mut tracked_tree =
            TreeItem::new(TREE_NAME_TRACKED.to_string(), String::new(), DirEntryType::Tree);
        tracked_tree.add_child(users_tree);
        tracked_tree.add_child(keys_tree);

        plant_tracked(tracked_tree, parents, signer)
    }

    /// Plant an office parcel over a hand-built `tracked` tree, for shapes no writer produces.
    fn plant_tracked(
        mut tracked_tree: TreeItem,
        parents: Vec<String>,
        signer: Option<&str>,
    ) -> String {
        store_subtree(&mut tracked_tree).unwrap();

        let mut forklift_tree =
            TreeItem::new(TREE_NAME_FORKLIFT.to_string(), String::new(), DirEntryType::Tree);
        forklift_tree.add_child(tracked_tree);
        store_subtree(&mut forklift_tree).unwrap();

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(forklift_tree);
        plant_root(root_tree, parents, signer)
    }

    /// Plant an office parcel over a hand-built root tree whose subtrees are already stored.
    fn plant_root(root_tree: TreeItem, parents: Vec<String>, signer: Option<&str>) -> String {
        let mut root_object = LooseObjectBuilder::build_tree(&root_tree);
        root_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: root_object.hash,
            parents,
            actions: Vec::new(),
            description: Some("planted office".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();

        if let Some(signer) = signer {
            let signature = sign_utils::sign_parcel_hash(signer, &parcel_object.hash).unwrap();
            sign_utils::store_parcel_signature(&parcel_object.hash, &signature).unwrap();
        }

        let head = pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).unwrap();
        pallet_utils::update_meta_pallet_head(
            OFFICE_PALLET_NAME,
            head.as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        parcel_object.hash
    }

    fn enter_scratch_warehouse(
        name: &str,
    ) -> (crate::globals::StorageRootScope, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "forklift-office-utils-{}-{}",
            name,
            std::process::id()
        ));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::prepare_warehouse(
            crate::util::warehouse_utils::PrepareMode::Full,
        )
        .unwrap();
        (scope, dir)
    }

    fn entry(name: &str, toml: String) -> (String, String) {
        (name.to_string(), toml)
    }

    /// A key record filed under any name but its own id is refused, naming the parcel, the
    /// file and the file it belongs in. This is also what refuses two records for one key —
    /// tree entry names are unique, so the second must sit under a name not its own — which
    /// matters because a second record for a known key is never re-endorsed, and `find_key`
    /// returns whichever sorts first: such a shadow could present a revoked key as active.
    #[test]
    fn a_key_record_filed_under_another_name_is_refused() {
        let (scope, dir) = enter_scratch_warehouse("misfiled-key");
        let (public_key, key_id) = bound_key(7);
        let (_, other_id) = bound_key(9);
        let own_file = format!("{}.toml", key_id);

        for misfiled in [format!("{}.toml", other_id), "a.toml".to_string()] {
            for keys in [
                vec![entry(&misfiled, key_record_for(&public_key, ""))],
                vec![
                    entry(&own_file, key_record_for(&public_key, "")),
                    entry(&misfiled, key_record_for(&public_key, "")),
                ],
            ] {
                let planted = plant_office(&[], &keys, Vec::new(), None);

                let error = match read_office_state_of(&planted) {
                    Err(e) => e,
                    Ok(_) => panic!("a key record filed as {} must not read", misfiled),
                };
                assert!(error.contains(&planted), "the error must name the parcel: {}", error);
                assert!(
                    error.contains(&format!("keys/{}", misfiled)),
                    "the error must name the file: {}",
                    error
                );
                assert!(
                    error.contains(&format!("keys/{}", own_file)),
                    "the error must name the file the record belongs in: {}",
                    error
                );
            }
        }

        // The domain was non-empty: the same record under its own name reads.
        let planted = plant_office(
            &[],
            &[entry(&own_file, key_record_for(&public_key, ""))],
            Vec::new(),
            None,
        );
        assert_eq!(read_office_state_of(&planted).unwrap().keys[0].key_id, key_id);

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// The same for user records: filed under any name but the hash of the identifier, refused.
    #[test]
    fn a_user_record_filed_under_another_name_is_refused() {
        let (scope, dir) = enter_scratch_warehouse("misfiled-user");
        let record = user(IdentityClass::Human, None);
        let own_file = user_record_file_name(&record);

        let planted = plant_office(
            &[
                entry(&own_file, user_record_to_toml(&record)),
                entry("u2.toml", user_record_to_toml(&record)),
            ],
            &[],
            Vec::new(),
            None,
        );
        let error = match read_office_state_of(&planted) {
            Err(e) => e,
            Ok(_) => panic!("a user record filed as u2.toml must not read"),
        };
        assert!(
            error.contains("users/u2.toml") && error.contains(&format!("users/{}", own_file)),
            "the error must name the file and the file it belongs in: {}",
            error
        );
        assert!(error.contains("op@x"), "the error must name the user: {}", error);

        let planted =
            plant_office(&[entry(&own_file, user_record_to_toml(&record))], &[], Vec::new(), None);
        assert_eq!(read_office_state_of(&planted).unwrap().users.len(), 1);

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// The trust-pin reader, which only gathers pins that keep history alive, keeps a misfiled
    /// record's pins instead of refusing the office: the union of every record's pins is the
    /// safe side for collecting roots.
    #[test]
    fn the_trust_pin_reader_keeps_a_misfiled_records_pins() {
        let (scope, dir) = enter_scratch_warehouse("misfiled-pins");
        let (public_key, _) = bound_key(7);

        plant_office(
            &[],
            &[
                entry("a.toml", key_record_for(&public_key, "distrust_boundary = [\"pin-a\"]\n")),
                entry("b.toml", key_record_for(&public_key, "distrust_boundary = [\"pin-b\"]\n")),
            ],
            Vec::new(),
            None,
        );

        let keys =
            read_trust_pin_keys().ok().expect("the trust-pin reader does not judge file names");
        let pins: Vec<&str> =
            keys.iter().flat_map(|key| key.distrust_boundary.iter().map(String::as_str)).collect();
        assert!(
            pins.contains(&"pin-a") && pins.contains(&"pin-b"),
            "both records' pins are kept: {:?}",
            pins
        );

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// The writer refuses, before signing, a state no reader would accept: a key whose id is
    /// not its public key's, and two records for one key or one user (which would otherwise
    /// collapse into one file, silently dropping one).
    #[test]
    fn the_office_writer_refuses_a_state_no_reader_would_accept() {
        let (scope, dir) = enter_scratch_warehouse("writer-refuses");
        let actor = crate::model::operator::Operator { identifier: "op@x".to_string() };
        let (public_key, key_id) = bound_key(7);
        let (_, other_id) = bound_key(9);
        let key = parse_key_record(&key_record_for(&public_key, "")).unwrap();

        fn files_under(path: &std::path::Path) -> usize {
            std::fs::read_dir(path)
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    if path.is_dir() { files_under(&path) } else { 1 }
                })
                .sum()
        }
        let stored = || files_under(&dir);
        let before = stored();

        let mut rebound = key.clone();
        rebound.key_id = other_id.clone();
        let error = build_and_sign_office_parcel(
            &OfficeState { users: Vec::new(), keys: vec![rebound] },
            &actor,
            "x".to_string(),
            &key_id,
            Vec::new(),
        )
        .expect_err("a key whose id is not its public key's must not be written");
        assert!(
            error.contains(&other_id) && error.contains(&key_id),
            "the error must name both ids: {}",
            error
        );

        let error = build_and_sign_office_parcel(
            &OfficeState { users: Vec::new(), keys: vec![key.clone(), key.clone()] },
            &actor,
            "x".to_string(),
            &key_id,
            Vec::new(),
        )
        .expect_err("two records for one key must not be written");
        assert!(error.contains("two records") && error.contains(&key_id), "{}", error);

        let user = user(IdentityClass::Human, None);
        let error = build_and_sign_office_parcel(
            &OfficeState { users: vec![user.clone(), user], keys: vec![key.clone()] },
            &actor,
            "x".to_string(),
            &key_id,
            Vec::new(),
        )
        .expect_err("two records for one user must not be written");
        assert!(error.contains("two records") && error.contains("op@x"), "{}", error);

        // Each state was refused before any record was stored, not only before signing.
        assert_eq!(stored(), before, "a refused state must leave nothing in the store");

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// A folder inside `keys/` or `users/` is refused naming it, rather than skipped: a record
    /// nested there would otherwise silently vanish from the office, which on the client path
    /// amounts to removing a key.
    #[test]
    fn a_folder_nested_in_a_record_tree_is_refused() {
        let (scope, dir) = enter_scratch_warehouse("nested-folder");
        let (public_key, key_id) = bound_key(7);
        let own_file = format!("{}.toml", key_id);

        for tree_name in [TREE_NAME_KEYS, TREE_NAME_USERS] {
            let mut nested = TreeItem::new("deeper".to_string(), String::new(), DirEntryType::Tree);
            nested.add_child(TreeItem::new(
                own_file.clone(),
                store_record(&key_record_for(&public_key, "")).unwrap(),
                DirEntryType::Normal,
            ));
            store_subtree(&mut nested).unwrap();

            let mut tracked =
                TreeItem::new(TREE_NAME_TRACKED.to_string(), String::new(), DirEntryType::Tree);
            for name in [TREE_NAME_KEYS, TREE_NAME_USERS] {
                let mut records =
                    TreeItem::new(name.to_string(), String::new(), DirEntryType::Tree);
                if name == tree_name {
                    records.add_child(nested.clone());
                }
                store_subtree(&mut records).unwrap();
                tracked.add_child(records);
            }
            store_subtree(&mut tracked).unwrap();

            let mut forklift =
                TreeItem::new(TREE_NAME_FORKLIFT.to_string(), String::new(), DirEntryType::Tree);
            forklift.add_child(tracked);
            store_subtree(&mut forklift).unwrap();
            let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
            root.add_child(forklift);
            let mut root_object = LooseObjectBuilder::build_tree(&root);
            root_object.store().unwrap();
            let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
                tree_hash: root_object.hash,
                parents: Vec::new(),
                actions: Vec::new(),
                description: None,
            });
            parcel.store().unwrap();

            let error = match read_office_state_of(&parcel.hash) {
                Err(e) => e,
                Ok(_) => panic!("a folder nested in {}/ must not read", tree_name),
            };
            assert!(
                error.contains(&format!("{}/deeper", tree_name)),
                "the error must name the folder: {}",
                error
            );
        }

        // The domain was non-empty: the same record directly in keys/ reads.
        let planted = plant_office(
            &[],
            &[entry(&own_file, key_record_for(&public_key, ""))],
            Vec::new(),
            None,
        );
        assert_eq!(read_office_state_of(&planted).unwrap().keys.len(), 1);

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// A record that does not parse is named by its parcel and file, to a client too: no read failed.
    ///
    /// Revert: answer it from `adopted_office_chain` as a failed read → the client is told less than
    /// a local caller → red.
    #[test]
    fn an_unreadable_record_is_named_by_parcel_and_file() {
        let (scope, dir) = enter_scratch_warehouse("unreadable-record");

        let planted =
            plant_office(&[], &[entry("x.toml", "not = [toml".to_string())], Vec::new(), None);
        let error =
            read_office_state_of(&planted).err().expect("an unparseable record must not read");
        assert!(
            error.contains(&planted)
                && error.contains("keys/x.toml")
                && error.contains("cannot parse"),
            "the error must name the parcel and the file: {}",
            error
        );
        let refused = adopted_office_chain(&planted).expect_err("not a chain a client can read");
        assert_eq!(refused.for_client(), error);

        // A record the store does not give is named the same way, with its object, and the client is
        // told nothing of the read. Revert: tell it the read's own error → a path → red.
        let absent = "7".repeat(64);
        let mut tracked =
            TreeItem::new(TREE_NAME_TRACKED.to_string(), String::new(), DirEntryType::Tree);
        for (folder, record) in [(TREE_NAME_USERS, None), (TREE_NAME_KEYS, Some(&absent))] {
            let mut tree = TreeItem::new(folder.to_string(), String::new(), DirEntryType::Tree);
            if let Some(hash) = record {
                tree.add_child(TreeItem::new(
                    "x.toml".to_string(),
                    hash.clone(),
                    DirEntryType::Normal,
                ));
            }
            store_subtree(&mut tree).unwrap();
            tracked.add_child(tree);
        }
        let planted = plant_tracked(tracked, Vec::new(), None);
        let refused = adopted_office_chain(&planted).expect_err("its record is absent");
        assert_eq!(
            refused.for_client(),
            format!(
                "The office parcel {} holds a record keys/x.toml that cannot be read: object {} is \
                missing or unreadable.",
                planted, absent
            )
        );
        assert!(refused.text().contains(&absent[2..]) && refused.for_log().is_some());

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// A `.forklift`, `tracked`, `keys` or `users` entry stored as a file rather than a folder is
    /// refused, rather than read as an office with no such records — on the client path that
    /// would remove every key. The trust-pin reader refuses a file on its way to `keys` too, since
    /// it would otherwise drop every pin.
    #[test]
    fn a_record_tree_stored_as_a_file_is_refused() {
        let (scope, dir) = enter_scratch_warehouse("record-tree-file");
        let (public_key, key_id) = bound_key(7);
        let record = key_record_for(&public_key, "distrust_boundary = [\"pin-a\"]\n");

        let shapes: [&[&str]; 4] = [
            &[TREE_NAME_FORKLIFT],
            &[TREE_NAME_FORKLIFT, TREE_NAME_TRACKED],
            &[TREE_NAME_FORKLIFT, TREE_NAME_TRACKED, TREE_NAME_KEYS],
            &[TREE_NAME_FORKLIFT, TREE_NAME_TRACKED, TREE_NAME_USERS],
        ];
        for path in shapes {
            // A file at the end of `path`, inside folders for every component before it.
            let (file_name, folders) = path.split_last().unwrap();
            let mut item = TreeItem::new(
                file_name.to_string(),
                store_record(&record).unwrap(),
                DirEntryType::Normal,
            );
            let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
            for folder in folders.iter().rev() {
                let mut tree = TreeItem::new(folder.to_string(), String::new(), DirEntryType::Tree);
                tree.add_child(item);
                store_subtree(&mut tree).unwrap();
                item = tree;
            }
            root.add_child(item);
            let planted = plant_root(root, Vec::new(), None);
            let shown = format!("a file {},", path.join("/"));

            let error = match read_office_state_of(&planted) {
                Err(e) => e,
                Ok(_) => panic!("a file {} must not read", path.join("/")),
            };
            assert!(
                error.contains(&planted) && error.contains(&shown),
                "the error must name the parcel and the file: {}",
                error
            );

            let pins = read_trust_pin_keys();
            if *file_name != TREE_NAME_USERS {
                let error =
                    pins.err().expect("the trust-pin reader must refuse a file on the way to keys");
                assert!(
                    error.kind == OfficeReadErrorKind::MalformedOffice
                        && error.message.contains(&shown),
                    "the trust-pin reader must name the file: {:?}",
                    error.message
                );
            } else {
                assert!(
                    pins.map_err(|e| e.message).unwrap().is_empty(),
                    "a users file holds no pins"
                );
            }
        }

        // The domain was non-empty: the same record in a keys folder reads, pins included.
        plant_office(&[], &[entry(&format!("{}.toml", key_id), record)], Vec::new(), None);
        assert_eq!(read_trust_pin_keys().map_err(|e| e.message).unwrap().len(), 1);

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// The trust-pin reader keeps the pins of a record nested in a folder under `keys/`, which
    /// the verifying reader refuses: the union of every record's pins is the safe side.
    #[test]
    fn the_trust_pin_reader_keeps_a_nested_records_pins() {
        let (scope, dir) = enter_scratch_warehouse("nested-pins");
        let (public_key, key_id) = bound_key(7);

        let mut nested = TreeItem::new("deeper".to_string(), String::new(), DirEntryType::Tree);
        nested.add_child(TreeItem::new(
            format!("{}.toml", key_id),
            store_record(&key_record_for(&public_key, "distrust_boundary = [\"pin-nested\"]\n"))
                .unwrap(),
            DirEntryType::Normal,
        ));
        store_subtree(&mut nested).unwrap();
        let mut keys = TreeItem::new(TREE_NAME_KEYS.to_string(), String::new(), DirEntryType::Tree);
        keys.add_child(nested);
        store_subtree(&mut keys).unwrap();
        let mut tracked =
            TreeItem::new(TREE_NAME_TRACKED.to_string(), String::new(), DirEntryType::Tree);
        tracked.add_child(keys);
        plant_tracked(tracked, Vec::new(), None);

        let keys = read_trust_pin_keys().map_err(|e| e.message).unwrap();
        let pins: Vec<&str> =
            keys.iter().flat_map(|key| key.distrust_boundary.iter().map(String::as_str)).collect();
        assert_eq!(pins, vec!["pin-nested"], "the nested record's pins are kept");

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// A malformed office tree is worded with the roll-back remedy when heal tolerates it, and
    /// refuses gc, which reads fail-closed: neither heal nor a record fix can change a signed tree.
    #[test]
    fn a_malformed_office_words_the_roll_back_remedy() {
        let (scope, dir) = enter_scratch_warehouse("malformed-remedy");
        write_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root.add_child(TreeItem::new(
            TREE_NAME_FORKLIFT.to_string(),
            store_record("x = 1").unwrap(),
            DirEntryType::Normal,
        ));
        plant_root(root, Vec::new(), None);

        let note = collect_trust_pin_roots(TrustPinReadPolicy::Tolerate)
            .unwrap()
            .degraded
            .expect("a malformed office must be recorded as degraded");
        assert!(
            note.contains("well formed") && note.contains("a file .forklift,"),
            "the note must name the file and word the roll-back remedy: {}",
            note
        );
        assert!(
            collect_trust_pin_roots(TrustPinReadPolicy::FailClosed).is_err(),
            "gc must refuse a malformed office"
        );

        drop(scope);
        file_utils::remove_dir_all(&dir).ok();
    }

    /// Hex has one spelling too. An upper-cased public key decodes to the same key, and an
    /// upper-cased signature to the same signature, so accepting either would give a key record a
    /// second spelling that verifies. Revert: let `from_hex` accept upper-case → the record parses.
    #[test]
    fn a_key_record_in_upper_case_hex_is_refused() {
        let (public_key, _) = bound_key(0xab);
        assert!(parse_key_record(&key_record_for(&public_key, "")).is_ok());

        let error = parse_key_record(&key_record_for(&public_key.to_uppercase(), ""))
            .err()
            .expect("an upper-case public key is a second spelling of the same key");
        assert!(error.contains("not lower-case hex"), "{}", error);
    }

    /// Any bytes the user- and key-record parsers accept are exactly what their writers produce
    /// for the record they parsed to. Both records are signed through their office parcel, so a
    /// second spelling would be a second byte string carrying one grant or one key's meaning.
    ///
    /// Each fixture is re-spelled by a rewrite that keeps its data (checked independently with
    /// `toml_data`), or damaged at random. Revert: drop the re-encode comparison from either
    /// parser → a respelling parses and the property fails.
    #[test]
    fn every_accepted_office_record_is_in_its_canonical_form() {
        use crate::util::fuzz_bytes::{RESPELLINGS, Rng, mutate, respell_toml, toml_data};

        const TEXTS: [&str; 6] = ["op@x", "", "quote \" back \\", "two\nlines", "ünï", "'single'"];
        const NUMBERS: [i64; 5] = [0, 7, -3, 1_782_205_234, i64::MIN];
        let mut rng = Rng::new(0x0FF1_CE01);
        let mut respelled: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        let text = |rng: &mut Rng| TEXTS[rng.below(TEXTS.len())].to_string();

        for iteration in 0..4000 {
            let user_side = iteration % 2 == 0;
            let fixture = if user_side {
                user_record_to_toml(&UserRecord {
                    identifier: text(&mut rng),
                    enrolled_at: NUMBERS[rng.below(NUMBERS.len())],
                    role: [Role::Admin, Role::Writer, Role::Reader][rng.below(3)],
                    pallets: (0..rng.below(3)).map(|_| text(&mut rng)).collect(),
                    identity_root: text(&mut rng),
                    class: [
                        IdentityClass::Human,
                        IdentityClass::Agent,
                        IdentityClass::Bot,
                        IdentityClass::Service,
                    ][rng.below(4)],
                    supervisor: (rng.below(2) == 0).then(|| text(&mut rng)),
                })
            } else {
                let public_key = sign_utils::to_hex(&[rng.below(256) as u8; 32]);
                key_record_to_toml(&KeyRecord {
                    key_id: key_id_of(&public_key).unwrap(),
                    operator: text(&mut rng),
                    public_key,
                    issued_at: NUMBERS[rng.below(NUMBERS.len())],
                    retired_at: (rng.below(2) == 0).then(|| NUMBERS[rng.below(NUMBERS.len())]),
                    revocation_reason: [
                        None,
                        Some(RevocationReason::Retirement),
                        Some(RevocationReason::Compromise),
                    ][rng.below(3)],
                    distrust_boundary: (0..rng.below(3)).map(|_| text(&mut rng)).collect(),
                    authorized_by: text(&mut rng),
                    endorsement: text(&mut rng),
                    proof_of_possession: text(&mut rng),
                })
            };
            let reencode = |toml: &str| {
                if user_side {
                    parse_user_record(toml).map(|user| user_record_to_toml(&user))
                } else {
                    parse_key_record(toml).map(|key| key_record_to_toml(&key))
                }
            };
            assert_eq!(
                reencode(&fixture).as_deref(),
                Ok(fixture.as_str()),
                "a written record does not round-trip"
            );

            let candidate = if rng.below(4) == 0 {
                let mut bytes = fixture.clone().into_bytes();
                mutate(&mut bytes, &mut rng);
                let Ok(candidate) = String::from_utf8(bytes) else { continue };
                candidate
            } else {
                let (kind, rewritten) = respell_toml(&fixture, &mut rng);
                if rewritten != fixture
                    && toml_data(&rewritten).is_some()
                    && toml_data(&rewritten) == toml_data(&fixture)
                {
                    *respelled.entry(kind).or_default() += 1;
                }
                rewritten
            };

            let (_, peak) = crate::util::peak_alloc::measure(|| {
                if user_side {
                    parse_user_record(&candidate).map(|_| ())
                } else {
                    parse_key_record(&candidate).map(|_| ())
                }
            });
            // These records are short, so what one costs is mostly the fixed part.
            crate::util::peak_alloc::assert_within(
                "an office record parser",
                &format!("iteration {}", iteration),
                candidate.len(),
                peak,
                12,
                4096,
            );
            if let Ok(rebuilt) = reencode(&candidate) {
                assert!(
                    rebuilt == candidate,
                    "a second spelling of an office record was accepted\n  in : {:?}\n  out: {:?}",
                    candidate,
                    rebuilt
                );
            }
        }

        // The property is only as strong as the second spellings it was offered. A record has
        // no table header, so the two rewrites that act on one have nothing to apply to.
        for kind in
            RESPELLINGS.iter().filter(|kind| !["dotted keys", "inline table"].contains(kind))
        {
            assert!(
                respelled.get(kind).copied().unwrap_or(0) >= 20,
                "too few {} respellings: {:?}",
                kind,
                respelled
            );
        }
    }

    /// A record without a field every record has is refused by that field's name, and so is one that
    /// has the field in another place.
    #[test]
    fn an_office_record_without_a_required_field_is_refused_naming_it() {
        let (public_key, _) = bound_key(7);
        let user =
            "identifier = \"op@x\"\nenrolled_at = 1\nrole = \"writer\"\nidentity_root = \"r\"\n"
                .to_string();
        let user_fields: &[&str] = &["identifier", "enrolled_at", "role", "identity_root"];
        let key_fields: &[&str] = &[
            "operator",
            "public_key",
            "issued_at",
            "authorized_by",
            "endorsement",
            "proof_of_possession",
        ];

        for (kind, record, fields) in
            [("user", user, user_fields), ("key", key_record_for(&public_key, ""), key_fields)]
        {
            let refusal = |text: &str| match kind {
                "user" => parse_user_record(text).err(),
                _ => parse_key_record(text).err(),
            };
            assert_eq!(refusal(&record), None, "the {} record itself must parse", kind);

            for field in fields {
                let (named, others): (Vec<&str>, Vec<&str>) = record
                    .split_inclusive('\n')
                    .partition(|line| line.starts_with(&format!("{} = ", field)));
                assert_eq!(named.len(), 1);

                let without = others.concat();
                let error = refusal(&without)
                    .unwrap_or_else(|| panic!("a {} record without {} parsed", kind, field));
                assert!(
                    error.contains(&format!("A {} record has no \"{}\" entry", kind, field)),
                    "{}",
                    error
                );

                let moved = format!("{}{}", without, named[0]);
                assert_eq!(
                    moved == record,
                    refusal(&moved).is_none(),
                    "{} moved to the end of a {} record",
                    field,
                    kind
                );
            }
        }
    }

    /// A record may come from anyone's remote under the object ceiling alone, so the memory it takes
    /// has to stay a small multiple of its text, whether it is accepted or refused. The costly
    /// records are lists of the shortest strings, with lengths just past a doubling, and what a
    /// general TOML parser reads at several hundred times its size.
    ///
    /// Revert: let the list of strings grow as it is read, or parse the record with `toml_edit` first,
    /// and a shape goes over.
    #[test]
    fn a_costly_office_record_stays_within_its_bound() {
        use crate::util::peak_alloc;

        const FACTOR: usize = 12;
        const ROOM: usize = 1024 * 1024;
        let filled = |unit: &str| unit.repeat(ROOM / unit.len());
        let list = |element: &str| format!("[{}{}]", filled(&format!("{}, ", element)), element);
        let (public_key, _) = bound_key(7);
        let user = |pallets: &str| user_record_toml(&format!("pallets = {}\n", pallets));
        let key = |boundary: &str| {
            key_record_for(&public_key, &format!("distrust_boundary = {}\n", boundary))
        };
        let measured = |shape: &str,
                        text: &str,
                        parse: &dyn Fn(&str) -> bool,
                        accepted: bool,
                        factor: usize| {
            let (parsed, peak) = peak_alloc::measure(|| parse(text));
            assert_eq!(parsed, accepted, "{}", shape);
            println!(
                "{}: {:.1} times its {} bytes",
                shape,
                peak as f64 / text.len() as f64,
                text.len()
            );
            peak_alloc::assert_within(
                "an office record parser",
                shape,
                text.len(),
                peak,
                factor,
                4096,
            );
        };
        let parse_user = |text: &str| parse_user_record(text).is_ok();
        let parse_key = |text: &str| parse_key_record(text).is_ok();

        for (shape, value) in [
            ("empty strings", list("\"\"")),
            ("one-letter strings", list("\"a\"")),
            ("nine-letter strings", list("\"aaaaaaaaa\"")),
            ("separators inside a string", format!("[\"{}\"]", filled("\\\", \\\""))),
            ("one string of escapes", format!("[\"{}\"]", filled("\\n"))),
        ] {
            measured(&format!("pallets, {}", shape), &user(&value), &parse_user, true, FACTOR);
            measured(
                &format!("distrust_boundary, {}", shape),
                &key(&value),
                &parse_key,
                true,
                FACTOR,
            );
        }

        let dotted = filled(&format!("{{ {}a = 0 }}, ", "a.".repeat(69)));
        for (shape, value) in [
            ("dotted keys", format!("[{}0]", dotted)),
            ("nested arrays", format!("[{}0]", filled("[0], "))),
            ("a table", format!("{{ {}a = 0 }}", filled("a.a = 0, "))),
        ] {
            measured(&format!("pallets, {}", shape), &user(&value), &parse_user, false, 0);
            measured(&format!("distrust_boundary, {}", shape), &key(&value), &parse_key, false, 0);
        }

        // Refused only at its end, a record costs what an accepted one does.
        measured("a last byte missing", user(&list("\"\"")).trim_end(), &parse_user, false, FACTOR);
    }
}
