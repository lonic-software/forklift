use crate::output::{self, CommandOutput};
use chrono::Utc;
use forklift_core::error::{self, CoreError, RefusalCode, sanitize};
use forklift_core::model::operator::Operator;
use forklift_core::util::office_utils::OFFICE_PALLET_NAME;
use forklift_core::util::office_utils::{
    IdentityClass, OfficeState, RevocationReason, Role, TrustAnchor, UserRecord,
};
use forklift_core::util::pallet_utils::{
    AnchorPrecondition, BoundaryScope, PalletsPrecondition, RefPreconditions,
};
use forklift_core::util::remote_utils::{self, RemoteClient};
use forklift_core::util::{config_utils, office_utils, pallet_utils, sign_utils, trust_utils};
use serde::Serialize;

// The office command — the warehouse office manages the personnel records: users and
// keys as tracked metadata on the "@office" meta pallet. One public
// function per subcommand; the CLI surface itself is defined in `cli.rs`.

/// Enroll the configured operator and establish trust: the genesis office parcel
/// introduces the first user and key, self-signed by that key (the TOFU anchor).
///
/// When a remote is configured, its pallet heads join the trust boundary: the remote
/// may be ahead of this warehouse, and unsigned history it already has must stay
/// tolerated once the anchor reaches it — otherwise the pallet could never be lifted
/// again (trust is a one-way door and history is immutable). That holds for the meta
/// pallets but the office, local and remote alike: metadata recorded before enrolling is
/// vouched for by the enrolling operator.
pub async fn enroll(offline: bool, passphrase: bool) -> Result<(), String> {
    let operator = config_utils::get_operator()?;

    if office_utils::read_trust_anchor()?.is_some() {
        // An anchor beside an unborn office is an enrollment stopped between its writes, or a lost
        // office ref: neither is mended by enrolling again.
        if pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)?.is_none() {
            return Err(office_utils::office_unborn_refusal("Nothing was changed."));
        }
        return Err("Trust is already established for this warehouse. Ask an enrolled operator \
            to admit you: generate a keypair with \"forklift profile keygen\" and hand them the \
            public key."
            .to_string());
    }

    // Everything reachable from the current pallet heads is the pre-trust history:
    // audit will allow it to be unsigned, and require signatures on everything else. The meta
    // pallets' heads join it too, so metadata recorded before enrolling stays admissible.
    let mut boundary: Vec<String> = Vec::new();

    for pallet in pallet_utils::list_pallets()? {
        if let Some(head) = pallet_utils::get_pallet_head(&pallet)? {
            boundary.push(head);
        }
    }

    for name in pallet_utils::list_meta_pallets()?.iter().filter(|name| *name != OFFICE_PALLET_NAME)
    {
        if let Some(head) = pallet_utils::get_meta_pallet_head(name)? {
            if !boundary.contains(&head) {
                boundary.push(head);
            }
        }
    }

    #[cfg(test)]
    tests::AFTER_BOUNDARY_READ.with(|seam| seam.take().map(|seam| seam()));

    let has_remote = config_utils::get_effective_value(config_utils::KEY_REMOTE_URL)?.is_some();

    if has_remote && !offline {
        let client = RemoteClient::for_warehouse()?;

        let info = client.fetch_info().await.map_err(|e| boundary_handshake_failed(
            e,
            "Enroll includes the remote's pallet heads in the trust boundary.",
            " only if the remote is gone for good: unsigned history that only the remote has would \
            fall outside the boundary, and lifting to it would be refused"
        ))?;

        if info.trust.is_some() {
            return Err(
                "The remote already has trust established. \"forklift lower\" to adopt its \
                office, then ask an enrolled operator to admit you."
                    .to_string(),
            );
        }

        // Live heads only: a pallet the remote deleted (its tombstone's head) stays outside, since
        // a deletion is how a compromised key's work is taken down, and a restore of it must not
        // pass the audit for having been vouched for here.
        for head in info.pallets.values() {
            if !boundary.contains(head) {
                boundary.push(head.clone());
            }
        }
    }

    let now = Utc::now().timestamp();
    let (key_id, public_key) = generate_operator_key(&operator.identifier, passphrase)?;

    // The genesis key is the operator's identity root: self-endorsed (the
    // trust-on-first-use anchor of the identity), with a proof-of-possession like
    // every other key. The record carries only the opaque operator id — no display
    // data goes on-chain.
    let pop = office_utils::sign_key_pop(&key_id, &public_key, &operator.identifier)?;
    let root_key =
        office_utils::endorse_key(&public_key, &operator.identifier, &key_id, &pop, now)?;

    let state = OfficeState {
        users: vec![UserRecord {
            identifier: operator.identifier.clone(),
            enrolled_at: now,
            // The genesis operator administers the office they created.
            role: Role::Admin,
            pallets: Vec::new(),
            identity_root: key_id.clone(),
            // Enroll is a person establishing trust for their warehouse.
            class: IdentityClass::Human,
            supervisor: None,
        }],
        keys: vec![root_key],
    };

    let description = format!("Enrolled operator \"{}\" (genesis).", operator.identifier);
    let genesis = office_utils::build_and_sign_office_parcel(
        &state,
        &operator,
        description,
        &key_id,
        Vec::new(),
    )?;

    // The anchor and the genesis land together, and only while no other bay moved a pallet — a
    // meta pallet included — since the boundary was read: a parcel stacked meanwhile would stand
    // outside it, unsigned.
    office_utils::install_trust(&office_utils::TrustInstall {
        anchor: &TrustAnchor {
            genesis: genesis.clone(),
            enabled_at: now,
            boundary: boundary.clone(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        },
        replaces: None,
        office: None,
        new_office: Some(&genesis),
        served: None,
        pallets: PalletsPrecondition::WithinBoundary {
            boundary,
            scope: BoundaryScope::AllButOffice,
        },
        mode: office_utils::TrustReadMode::Checked,
    })?;

    output::message(format!(
        "Enrolled \"{}\" and established trust.\n\
        Genesis parcel:    {}\n\
        Identity root key: {}\n\n\
        From now on every parcel stacked in this warehouse must be signed. This cannot \
        be undone (a lockout is handled by re-genesis, \"forklift office regenesis\").",
        operator.identifier, genesis, key_id
    ));

    Ok(())
}

/// Admit another user: record them, their role, and their identity-root key — verified
/// by proof-of-possession and endorsed by the admitting admin's key (the scope of a
/// key-authorization equals the scope of the authorizer's authority, §8.6). The record
/// carries only the opaque operator id — no display data goes on-chain.
#[allow(clippy::too_many_arguments)]
pub fn admit(
    operator_id: &str,
    public_key: &str,
    pop: &str,
    role: &str,
    pallets: Vec<String>,
    class: IdentityClass,
    supervisor: Option<String>,
) -> Result<(), String> {
    let actor = config_utils::get_operator()?;
    let SigningActor { mut state, office_head, signing_key_id, actor_id, anchor_bytes } =
        require_signing_actor(&actor)?;
    require_admin(&state, &actor_id)?;

    let role = Role::parse(role)?;

    // An agent must be bound to a supervising human (§7.1); a supervisor, when given,
    // must be an enrolled human (automation cannot supervise automation).
    if class == IdentityClass::Agent && supervisor.is_none() {
        return Err(
            "An agent must have a supervising human: pass --supervisor <operator>.".to_string()
        );
    }

    if let Some(supervisor) = &supervisor {
        match state.find_user(supervisor) {
            None => {
                return Err(format!(
                    "The supervisor \"{}\" is not enrolled in this office.",
                    supervisor
                ));
            }
            Some(user) if user.class != IdentityClass::Human => {
                return Err(format!(
                    "The supervisor \"{}\" is a {}, not a human; only a human can supervise.",
                    supervisor,
                    user.class.as_str()
                ));
            }
            Some(_) => {}
        }
    }

    // Typed input: either case is accepted here, and the record stores the one spelling.
    let public_key = public_key.to_lowercase();
    let key_bytes = sign_utils::from_hex(&public_key)
        .map_err(|_| "The public key is not valid hex.".to_string())?;

    if key_bytes.len() != 32 {
        return Err("The public key must be 32 bytes (64 hex characters).".to_string());
    }

    if state.find_user(operator_id).is_some() {
        return Err(format!("\"{}\" is already enrolled.", operator_id));
    }

    let key_id = sign_utils::key_id_for_public_key(&key_bytes);

    if state.find_key(&key_id).is_some() {
        return Err(format!("The key {} is already tracked.", key_id));
    }

    for pallet in &pallets {
        pallet_utils::validate_pallet_name(pallet)?;
    }

    let now = Utc::now().timestamp();

    // This key becomes the identity root the office pins; the admin's endorsement
    // authorizes it here, the proof-of-possession proves the operator holds it.
    let key = office_utils::endorse_key(
        &public_key,
        operator_id,
        &signing_key_id,
        &pop.to_lowercase(),
        now,
    )?;

    state.users.push(UserRecord {
        identifier: operator_id.to_string(),
        enrolled_at: now,
        role,
        pallets,
        identity_root: key_id.clone(),
        class,
        supervisor: supervisor.clone(),
    });
    state.keys.push(key);

    let marked = describe_class(class, supervisor.as_deref());

    let description = format!(
        "Admitted operator \"{}\" as {}{} (identity root {}), by \"{}\".",
        operator_id,
        role.as_str(),
        marked,
        key_id,
        actor_id
    );
    let parcel = office_utils::stack_office_parcel(
        &state,
        &actor,
        description,
        &signing_key_id,
        office_head.as_deref(),
        &office_change_preconditions(&anchor_bytes, PalletsPrecondition::NotConsumed),
    )?;

    output::message(format!(
        "Admitted \"{}\" as {}{} with identity root {} (office parcel {}).",
        operator_id,
        role.as_str(),
        marked,
        key_id,
        parcel
    ));

    Ok(())
}

/// A human-readable suffix describing an automated identity's class and supervisor
/// (empty for a plain human), e.g. " (agent, supervised by alice)".
fn describe_class(class: IdentityClass, supervisor: Option<&str>) -> String {
    if class == IdentityClass::Human {
        return String::new();
    }

    match supervisor {
        Some(supervisor) => format!(" ({}, supervised by {})", class.as_str(), supervisor),
        None => format!(" ({})", class.as_str()),
    }
}

/// Link another device's key to the configured operator's own identity: a sigchain
/// endorsement (§8.5) — the new key is valid because an already-trusted key of the
/// same identity signs for it. Self-service; the office parcel is signed by the
/// endorsing key.
pub fn link(public_key: &str, pop: &str) -> Result<(), String> {
    let actor = config_utils::get_operator()?;
    let SigningActor { mut state, office_head, signing_key_id, actor_id, anchor_bytes } =
        require_signing_actor(&actor)?;

    // Typed input: either case is accepted here, and the record stores the one spelling.
    let public_key = public_key.to_lowercase();
    let key_bytes = sign_utils::from_hex(&public_key)
        .map_err(|_| "The public key is not valid hex.".to_string())?;

    if key_bytes.len() != 32 {
        return Err("The public key must be 32 bytes (64 hex characters).".to_string());
    }

    let key_id = sign_utils::key_id_for_public_key(&key_bytes);

    if state.find_key(&key_id).is_some() {
        return Err(format!("The key {} is already tracked.", key_id));
    }

    let now = Utc::now().timestamp();

    // The proof-of-possession binds the new key to the operator id, so it only
    // verifies when the other device is configured with the same operator id
    // (or the same profile).
    let key = office_utils::endorse_key(
        &public_key,
        &actor_id,
        &signing_key_id,
        &pop.to_lowercase(),
        now,
    )?;

    state.keys.push(key);

    let description =
        format!("Linked key {} to \"{}\" (endorsed by key {}).", key_id, actor_id, signing_key_id);
    let parcel = office_utils::stack_office_parcel(
        &state,
        &actor,
        description,
        &signing_key_id,
        office_head.as_deref(),
        &office_change_preconditions(&anchor_bytes, PalletsPrecondition::NotConsumed),
    )?;

    output::message(format!("Linked key {} to your identity (office parcel {}).", key_id, parcel));

    Ok(())
}

/// Authorize a new key for an already-enrolled operator — the admin-side recovery of
/// §8.6 (an operator who lost every device cannot `link`; an admin's endorsement is
/// scoped to exactly this office, and the proof-of-possession still co-signs, so no
/// one can be attributed a key they do not hold).
pub fn authorize(operator_id: &str, public_key: &str, pop: &str) -> Result<(), String> {
    let actor = config_utils::get_operator()?;
    let SigningActor { mut state, office_head, signing_key_id, actor_id, anchor_bytes } =
        require_signing_actor(&actor)?;

    if operator_id == actor_id {
        return Err(
            "That is your own identity; link your own devices with \"forklift office link\" — \
            it endorses the key with your existing key instead of an admin's."
                .to_string(),
        );
    }

    require_admin(&state, &actor_id)?;

    if state.find_user(operator_id).is_none() {
        return Err(format!(
            "\"{}\" is not enrolled; use \"forklift office admit\" for new operators.",
            operator_id
        ));
    }

    // Typed input: either case is accepted here, and the record stores the one spelling.
    let public_key = public_key.to_lowercase();
    let key_bytes = sign_utils::from_hex(&public_key)
        .map_err(|_| "The public key is not valid hex.".to_string())?;

    if key_bytes.len() != 32 {
        return Err("The public key must be 32 bytes (64 hex characters).".to_string());
    }

    let key_id = sign_utils::key_id_for_public_key(&key_bytes);

    if state.find_key(&key_id).is_some() {
        return Err(format!("The key {} is already tracked.", key_id));
    }

    let now = Utc::now().timestamp();

    // Cross-identity endorsement: valid because the authorizer is an admin here (the
    // audit enforces the same scope rule on every copy, the remote included).
    let key = office_utils::endorse_key(
        &public_key,
        operator_id,
        &signing_key_id,
        &pop.to_lowercase(),
        now,
    )?;

    state.keys.push(key);

    let description =
        format!("Authorized key {} for \"{}\", by admin \"{}\".", key_id, operator_id, actor_id);
    let parcel = office_utils::stack_office_parcel(
        &state,
        &actor,
        description,
        &signing_key_id,
        office_head.as_deref(),
        &office_change_preconditions(&anchor_bytes, PalletsPrecondition::NotConsumed),
    )?;

    output::message(format!(
        "Authorized key {} for \"{}\" (office parcel {}).",
        key_id, operator_id, parcel
    ));

    Ok(())
}

/// Change a user's role (and a writer's pallet grants). An admin privilege, with
/// lockout protection: the office must always retain at least one admin.
pub fn role(identifier: &str, role: &str, pallets: Vec<String>) -> Result<(), String> {
    let actor = config_utils::get_operator()?;
    let SigningActor { mut state, office_head, signing_key_id, actor_id, anchor_bytes } =
        require_signing_actor(&actor)?;
    require_admin(&state, &actor_id)?;

    let role = Role::parse(role)?;

    for pallet in &pallets {
        pallet_utils::validate_pallet_name(pallet)?;
    }

    if state.find_user(identifier).is_none() {
        return Err(format!("\"{}\" is not enrolled.", identifier));
    }

    let remaining_admins = state
        .users
        .iter()
        .filter(|user| user.role == Role::Admin && user.identifier != identifier)
        .count();

    if role != Role::Admin && remaining_admins == 0 {
        return Err("This would leave the office without an admin; no one could manage users \
            or keys anymore. Promote another admin first."
            .to_string());
    }

    for user in state.users.iter_mut() {
        if user.identifier == identifier {
            user.role = role;
            user.pallets = pallets.clone();
        }
    }

    let description = format!(
        "Changed the role of \"{}\" to {}, by \"{}\".",
        identifier,
        role.as_str(),
        actor_id
    );
    let parcel = office_utils::stack_office_parcel(
        &state,
        &actor,
        description,
        &signing_key_id,
        office_head.as_deref(),
        &office_change_preconditions(&anchor_bytes, PalletsPrecondition::NotConsumed),
    )?;

    output::message(format!(
        "\"{}\" is now a(n) {} (office parcel {}).",
        identifier,
        role.as_str(),
        parcel
    ));

    Ok(())
}

/// Rotate the configured operator's keys: issue a fresh one and retire the old active
/// ones. The office parcel is signed with the *old* key — that is what proves the
/// rotation was authorized by the previous key's owner. Each retirement carries a
/// distrust boundary (the pallet heads vouched for right now, the remote's included),
/// so the old keys cannot silently sign anything new.
pub async fn rotate(offline: bool, passphrase: bool) -> Result<(), String> {
    let actor = config_utils::get_operator()?;
    let SigningActor { mut state, office_head, signing_key_id: old_key_id, actor_id, anchor_bytes } =
        require_signing_actor(&actor)?;

    let boundary = revocation_boundary(offline).await?;

    let now = Utc::now().timestamp();
    let (new_key_id, public_key) = generate_operator_key(&actor_id, passphrase)?;

    // The sigchain endorsement: the old key authorizes the new one (both halves are
    // on this machine), and the new key proves possession of itself.
    let pop = office_utils::sign_key_pop(&new_key_id, &public_key, &actor_id)?;
    let new_key = office_utils::endorse_key(&public_key, &actor_id, &old_key_id, &pop, now)?;

    for key in state.keys.iter_mut() {
        if key.operator == actor_id && key.is_active() {
            key.retired_at = Some(now);
            key.revocation_reason = Some(RevocationReason::Retirement);
            key.distrust_boundary = boundary.clone();
        }
    }

    state.keys.push(new_key);

    let description =
        format!("Rotated the keys of \"{}\": {} replaces {}.", actor_id, new_key_id, old_key_id);
    // Written only while every user pallet head is still one the boundary vouches for: a parcel
    // the retired key signed in another bay meanwhile would stand outside it.
    let parcel = office_utils::stack_office_parcel(
        &state,
        &actor,
        description,
        &old_key_id,
        office_head.as_deref(),
        &office_change_preconditions(
            &anchor_bytes,
            PalletsPrecondition::WithinBoundary { boundary, scope: BoundaryScope::UserPallets },
        ),
    )?;

    output::message(format!(
        "Rotated keys (office parcel {}).\nNew key id: {}",
        parcel, new_key_id
    ));

    Ok(())
}

/// Retire a key (a decommissioned machine, or — with --compromised — one that may be
/// in someone else's hands). The revocation records a reason and a distrust boundary:
/// the pallet heads vouched for right now (the remote's included). Signatures by the
/// key outside that ancestry fail every future audit — exact ancestry, never time, so
/// a shifted clock changes nothing.
pub async fn retire(key_id: &str, compromised: bool, offline: bool) -> Result<(), String> {
    let actor = config_utils::get_operator()?;
    let SigningActor { mut state, office_head, signing_key_id, actor_id, anchor_bytes } =
        require_signing_actor(&actor)?;

    let Some(target) = state.find_key(key_id) else {
        return Err(format!("No key {} is tracked.", key_id));
    };

    if !target.is_active() {
        return Err(format!("The key {} is already retired.", key_id));
    }

    let is_own = target.operator == actor_id;

    // Key management is self-service; touching someone else's key is an admin move.
    if !is_own {
        require_admin(&state, &actor_id)?;
    }

    let own_active_count = state.active_keys_of(&actor_id).len();

    if is_own && own_active_count == 1 {
        return Err("This is your only active key; retiring it would lock you out. Use \
            \"forklift office rotate\" instead."
            .to_string());
    }

    let target_operator = target.operator.clone();
    let boundary = revocation_boundary(offline).await?;
    let now = Utc::now().timestamp();

    let reason =
        if compromised { RevocationReason::Compromise } else { RevocationReason::Retirement };

    for key in state.keys.iter_mut() {
        if key.key_id == key_id {
            key.retired_at = Some(now);
            key.revocation_reason = Some(reason);
            key.distrust_boundary = boundary.clone();
        }
    }

    // Never sign a retirement with the key being retired (it may be compromised).
    let signing_key_id = if signing_key_id == key_id {
        state.signing_key_of(&actor_id).map(|key| key.key_id.clone()).ok_or(
            "No other active key of yours is present on this machine to sign with.".to_string(),
        )?
    } else {
        signing_key_id
    };

    let description = format!(
        "Revoked key {} of \"{}\" ({}), by \"{}\".",
        key_id,
        target_operator,
        reason.as_str(),
        actor_id
    );
    // Written only while every user pallet head is still one the boundary vouches for (see rotate).
    let parcel = office_utils::stack_office_parcel(
        &state,
        &actor,
        description,
        &signing_key_id,
        office_head.as_deref(),
        &office_change_preconditions(
            &anchor_bytes,
            PalletsPrecondition::WithinBoundary { boundary, scope: BoundaryScope::UserPallets },
        ),
    )?;

    let mut report =
        format!("Revoked key {} ({}; office parcel {}).", key_id, reason.as_str(), parcel);

    if compromised {
        report.push_str(
            "\nAnything this key signed beyond the current pallet heads will fail audit \
            from now on; review what sits inside the boundary too — the compromise may \
            predate this revocation.",
        );
    }

    output::message(report);

    Ok(())
}

/// Why a boundary that takes in the remote's heads could not be made: the handshake's own failure,
/// with its code and next step, then what to do about the boundary. That part does not depend on
/// the failure, since nothing in one tells reliably whether the remote still serves the warehouse:
/// a wrong token reads like a gateway's refusal. When `--offline`, which leaves the remote's heads
/// out, is right depends on the command: enrolling is a one-way door, while a revocation may be
/// more urgent than the remote's return.
///
/// # Arguments
/// * `why`          - The failure of the handshake.
/// * `needed`       - Why the command asks the remote.
/// * `offline_when` - When to pass `--offline` to this command, or what it costs, as the clause that
///                    ends the sentence naming it.
fn boundary_handshake_failed(why: String, needed: &str, offline_when: &str) -> String {
    let advice = format!(
        "{} Run this again once this failure is resolved, or pass --offline{}.",
        needed, offline_when
    );

    match CoreError::from(why) {
        refusal @ CoreError::Refusal { .. } => error::append_to_message(refusal.into(), &advice),
        CoreError::Other(message) => format!("{}\n{}", message, advice),
    }
}

/// The distrust boundary of a revocation: every pallet head vouched for at this
/// moment. When a remote is configured its heads join the boundary (like enroll's
/// trust boundary): work the revoked key legitimately lifted must not fall outside.
async fn revocation_boundary(offline: bool) -> Result<Vec<String>, String> {
    let mut boundary: Vec<String> = Vec::new();

    for pallet in pallet_utils::list_pallets()? {
        if let Some(head) = pallet_utils::get_pallet_head(&pallet)? {
            boundary.push(head);
        }
    }

    #[cfg(test)]
    tests::AFTER_BOUNDARY_READ.with(|seam| seam.take().map(|seam| seam()));

    let has_remote = config_utils::get_effective_value(config_utils::KEY_REMOTE_URL)?.is_some();

    if has_remote && !offline {
        let client = RemoteClient::for_warehouse()?;

        let info = client.fetch_info().await.map_err(|e| boundary_handshake_failed(
            e,
            "A revocation's distrust boundary must vouch for work already on the remote.",
            ", knowing that parcels signed by the revoked key that only the remote has would fall \
            outside the boundary and fail audit"
        ))?;

        for head in info.pallets.values() {
            if !boundary.contains(head) {
                boundary.push(head.clone());
            }
        }
    }

    Ok(boundary)
}

/// List the users and their keys.
pub async fn list() -> Result<(), String> {
    let state = office_utils::read_office_state()?;

    if state.users.is_empty() {
        output::emit(&OfficeListing { enrolled: false, users: Vec::new() });

        return Ok(());
    }

    // Display names resolved through the configured remote (server-mediated, §8.12) —
    // best-effort; the pseudonymous identifiers stand alone otherwise.
    let names = remote_utils::resolve_office_display_names().await;

    let users = state
        .users
        .iter()
        .map(|user| {
            let keys = state
                .keys
                .iter()
                .filter(|key| key.operator == user.identifier)
                .map(|key| OfficeKey {
                    key_id: key.key_id.clone(),
                    retired: key.retired_at.is_some(),
                    on_this_machine: key.retired_at.is_none()
                        && sign_utils::has_private_key(&key.key_id),
                    protected: sign_utils::is_key_encrypted(&key.key_id),
                    identity_root: user.identity_root == key.key_id,
                })
                .collect();

            OfficeUser {
                identifier: user.identifier.clone(),
                name: names.get(&user.identifier).cloned(),
                role: user.role.as_str().to_string(),
                class: user.class.as_str().to_string(),
                supervisor: user.supervisor.clone(),
                pallets: user.pallets.clone(),
                keys,
            }
        })
        .collect();

    output::emit(&OfficeListing { enrolled: true, users });

    Ok(())
}

/// The office roster: users, their roles/grants, and their keys.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct OfficeListing {
    /// Whether trust is established (anyone is enrolled).
    enrolled: bool,

    #[serde(skip_serializing_if = "Vec::is_empty")]
    users: Vec<OfficeUser>,
}

/// One enrolled operator.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct OfficeUser {
    identifier: String,

    /// The resolved display name, when a resolution hook supplied one.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    role: String,

    /// The identity class: human / agent / bot / service.
    class: String,

    /// The supervising human, for an automated identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    supervisor: Option<String>,

    /// The pallets a writer is restricted to (empty = all pallets).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pallets: Vec<String>,

    keys: Vec<OfficeKey>,
}

/// One key of an operator.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct OfficeKey {
    key_id: String,
    retired: bool,

    /// Whether the private half is present on this machine (an active key you can sign with).
    on_this_machine: bool,

    /// Whether the local private key is passphrase-protected (encrypted at rest).
    protected: bool,

    /// Whether this is the operator's pinned identity root.
    identity_root: bool,
}

impl CommandOutput for OfficeListing {
    fn render_human(&self) {
        if !self.enrolled {
            println!(
                "No one is enrolled. Establish trust with \"forklift office enroll\" (this makes \
                signing mandatory and cannot be undone)."
            );

            return;
        }

        for user in &self.users {
            let grants = if user.role == "writer" && !user.pallets.is_empty() {
                format!(" of {}", user.pallets.join(", "))
            } else {
                String::new()
            };

            let display = match &user.name {
                Some(name) => format!("{} ({})", user.identifier, name),
                None => user.identifier.clone(),
            };

            // Automated identities carry a class (and, for agents, a supervisor).
            let class = if user.class == "human" {
                String::new()
            } else {
                match &user.supervisor {
                    Some(supervisor) => format!(" [{}, supervised by {}]", user.class, supervisor),
                    None => format!(" [{}]", user.class),
                }
            };

            // Every value on these lines is read out of `@office`, which syncs in from a remote,
            // so each whole line is sanitized for the terminal (never for `--json`).
            println!("{}", sanitize(&format!("{} — {}{}{}", display, user.role, grants, class)));

            for key in &user.keys {
                let status = if key.retired {
                    "retired"
                } else if key.on_this_machine {
                    "active, on this machine"
                } else {
                    "active"
                };

                let protected =
                    if key.on_this_machine && key.protected { ", protected" } else { "" };
                let root = if key.identity_root { ", identity root" } else { "" };

                println!("  key {} ({}{}{})", sanitize(&key.key_id), status, protected, root);
            }
        }
    }
}

/// Re-genesis (§8.7): the recovery primitive for a fully locked chain. Creates a new
/// self-endorsed trust root for the configured operator, pins the old office head as
/// attested history, and replaces the trust anchor. It does not create trust from
/// nothing — the authority is whoever controls this warehouse's files (standalone) or
/// the server operator (remote; the static token gates the reset there, or nothing does on a
/// head that asks for no token). LOUD by
/// design: every other holder of the old anchor must consciously re-accept.
pub fn regenesis(confirm: bool) -> Result<(), String> {
    let operator = config_utils::get_operator()?;

    let Some((old_anchor, old_anchor_bytes)) = office_utils::read_trust_anchor_with_bytes()? else {
        return Err("Trust is not established for this warehouse; there is nothing to reset. \
            Use \"forklift office enroll\"."
            .to_string());
    };

    let Some(old_office_head) = pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)? else {
        return Err(office_utils::office_unborn_refusal("Nothing was changed."));
    };

    // A working admin has every self-service and admin tool available; a trust reset
    // is strictly for the chain nobody can extend anymore. Judged at the head the reset adopts,
    // which the install below conditions on.
    let state = office_utils::read_office_state_of(&old_office_head)?;

    if let Some(user) = state.find_user(&operator.identifier) {
        if user.role == Role::Admin && state.signing_key_of(&operator.identifier).is_some() {
            return Err("You are an admin with a usable key: manage the office with \"rotate\", \
                \"link\", \"admit\" and \"retire\". A re-genesis is the recovery for a \
                chain nobody can extend, and it forces every holder of the current \
                anchor to re-accept trust."
                .to_string());
        }
    }

    if !confirm {
        // The preview is for a person; under --json the refusal's details carry it.
        crate::human!("Re-genesis would RESET this warehouse's trust:");
        crate::human!("  current genesis:  {}", old_anchor.genesis);
        crate::human!("  office head:      {} (pinned as attested history)", old_office_head);
        crate::human!();
        crate::human!(
            "A new trust root is created for operator \"{}\". Prior history stays",
            operator.identifier
        );
        crate::human!("readable but degrades from verified to attested; all enrolled operators");
        crate::human!("and keys are gone from the new office; every clone of this warehouse will");
        crate::human!("refuse to sync until its holder consciously re-accepts the new anchor.");

        return Err(CoreError::refusal_with_details(
            RefusalCode::ConfirmationRequired,
            "Re-genesis resets this warehouse's trust; nothing was changed.",
            "Check what it would reset, then run \"forklift office regenesis --confirm\" to reset it.",
            serde_json::json!({
                "genesis": old_anchor.genesis,
                "office_head": old_office_head,
                "operator": operator.identifier,
            }),
        ).into());
    }

    // The new boundary: everything that exists right now — across both namespaces, so
    // the old office chain included — becomes the attested history of the new anchor.
    let mut boundary: Vec<String> = Vec::new();

    for (_, head) in pallet_utils::all_pallet_refs()? {
        boundary.push(head);
    }

    #[cfg(test)]
    tests::AFTER_BOUNDARY_READ.with(|seam| seam.take().map(|seam| seam()));

    let now = Utc::now().timestamp();
    let (key_id, public_key) = sign_utils::generate_keypair(&operator.identifier)?;
    let pop = office_utils::sign_key_pop(&key_id, &public_key, &operator.identifier)?;
    let root_key =
        office_utils::endorse_key(&public_key, &operator.identifier, &key_id, &pop, now)?;

    let new_state = OfficeState {
        users: vec![UserRecord {
            identifier: operator.identifier.clone(),
            enrolled_at: now,
            role: Role::Admin,
            pallets: Vec::new(),
            identity_root: key_id.clone(),
            // Re-genesis re-roots the chain in the recovering person.
            class: IdentityClass::Human,
            supervisor: None,
        }],
        keys: vec![root_key],
    };

    let description = format!(
        "Re-genesis: new trust root for operator \"{}\" (adopts office head {}).",
        operator.identifier, old_office_head
    );
    // A parentless genesis: the new chain must not descend from the old one, which the anchor's
    // `adopts` pins instead of extending.
    let genesis = office_utils::build_and_sign_office_parcel(
        &new_state,
        &operator,
        description,
        &key_id,
        Vec::new(),
    )?;

    // The new anchor and the new office land together, and only while the old ones and every
    // pallet head the boundary vouches for still stand: no other bay ever sees the new anchor
    // beside the old office, and a refusal leaves both as they were.
    office_utils::install_trust(&office_utils::TrustInstall {
        anchor: &TrustAnchor {
            genesis: genesis.clone(),
            enabled_at: now,
            boundary: boundary.clone(),
            prior_genesis: Some(old_anchor.genesis.clone()),
            adopts: Some(old_office_head.clone()),
            replaced: old_anchor.replaced_before(),
        },
        replaces: Some(&old_anchor_bytes),
        office: Some(&old_office_head),
        new_office: Some(&genesis),
        served: None,
        pallets: PalletsPrecondition::WithinBoundary {
            boundary,
            scope: BoundaryScope::AllButOffice,
        },
        mode: office_utils::TrustReadMode::Checked,
    })?;

    output::message(format!(
        "TRUST RESET — re-genesis complete.\n\
        New genesis parcel: {}\n\
        Identity root key:  {}\n\
        Prior genesis:      {} (chain of custody, recorded in the anchor)\n\
        Adopted history:    {} (frozen, attested by the new anchor)\n\n\
        Every clone must consciously re-accept the new anchor with \
        \"forklift office accept-regenesis --confirm {}\". A remote accepts the reset only from the server \
        operator's static token, or when it asks for no token.",
        genesis, key_id, old_anchor.genesis, old_office_head, genesis
    ));

    Ok(())
}

/// Consciously accept a remote's re-genesis: the deliberate counterpart of the
/// refusal every sync raises after a trust reset (the SSH host-key-change moment).
///
/// Without `confirm`, describes the reset and refuses with `trust_changed`, whose details carry
/// the new genesis. With it, accepts only if `confirm` is still the remote's genesis — the
/// acceptance is bound to the value that was shown, not to whatever the remote holds now. An
/// office head the new anchor does not adopt is dropped only when `drop_office` names it.
///
/// # Arguments
/// * `confirm`     - The new genesis being accepted, or `None` to only describe the reset.
/// * `drop_office` - The local office head to drop, which the new anchor does not adopt.
pub async fn accept_regenesis(
    confirm: Option<String>,
    drop_office: Option<String>,
) -> Result<(), String> {
    // Checked here rather than by the parser, so that every flag still parses on its own.
    if confirm.is_none() && drop_office.is_some() {
        return Err(
            "--drop-office takes effect only with --confirm <genesis>. Nothing was accepted."
                .to_string(),
        );
    }

    let client = RemoteClient::for_warehouse()?;

    let Some(confirmed) = confirm else {
        let remote_utils::RegenesisState::Pending { local, remote: remote_trust, .. } =
            remote_utils::pending_regenesis(&client).await?
        else {
            output::message(
                "The remote's trust anchor matches this warehouse's; nothing to accept.",
            );

            return Ok(());
        };
        let remote_trust = &remote_trust;
        let names_prior = remote_trust.prior_genesis.as_deref() == Some(local.genesis.as_str());
        // A remote at an anchor a reset held here replaced is behind, not changed, as the refusal below
        // says too.
        let behind = !names_prior && local.as_reset_of(&remote_trust.genesis).is_some();

        crate::human!(
            "The remote's trust anchor {}:",
            if behind { "is BEHIND this warehouse's" } else { "CHANGED" }
        );
        crate::human!("  your pinned genesis: {}", local.genesis);
        crate::human!("  remote genesis:      {}", remote_trust.genesis);
        crate::human!(
            "  names as its prior:  {}",
            remote_trust.prior_genesis.as_deref().unwrap_or("(none)")
        );
        crate::human!(
            "  adopts office head:  {}",
            remote_trust.adopts.as_deref().unwrap_or("(none)")
        );
        crate::human!();
        if names_prior {
            crate::human!(
                "Accepting means trusting whoever performed the reset as the new root of"
            );
            crate::human!(
                "this warehouse. Verify that out-of-band (ask the operators you know), then"
            );
            crate::human!("re-run with --confirm and the remote genesis above.");
            crate::human!();
        }

        // The refusal's own next step says whether there is anything to confirm: a re-genesis
        // names the value, an unrelated anchor has no override.
        return Err(trust_utils::anchor_changed(
            client.url(),
            &local,
            remote_trust,
            "Nothing was accepted.",
        )
        .into());
    };

    // Said whenever the consent went unused, so that a stale belief about the office shows.
    let not_dropped = "No office head was dropped by this run.";

    let acceptance =
        match remote_utils::accept_regenesis(&client, &confirmed, drop_office.as_deref()).await? {
            remote_utils::RegenesisAnswer::Accepted(acceptance) => acceptance,
            remote_utils::RegenesisAnswer::InSync(copy) => {
                return in_sync_answer(copy, drop_office.is_some(), not_dropped);
            }
        };

    let (accepted, mut message) = acceptance_said(
        acceptance.installed,
        &acceptance.replaced.genesis,
        &acceptance.adopted.genesis,
    );

    match (&acceptance.dropped_office_head, &drop_office) {
        (Some(dropped), _) => message = format!("{}\nDropped office head: {}", message, dropped),
        (None, Some(_)) => message = format!("{}\n{}", message, not_dropped),
        (None, None) => {}
    }

    if let Some(closure) = client.batch_lane_closure() {
        message = format!("{}\n{}", message, output::batch_lane_line(closure));
    }

    output::emit(&RegenesisAcceptance {
        accepted,
        dropped_office_head: acceptance.dropped_office_head.clone(),
        message,
    });
    output::warn_pallets_unvouched(&acceptance.unvouched);

    Ok(())
}

/// Whether an acceptance's own install (`installed`) accepted the re-genesis from `old` to `new`,
/// and what it says: when another run installed it first, also what was done with the trust file's
/// copy.
fn acceptance_said(
    installed: office_utils::TrustInstalled,
    old: &str,
    new: &str,
) -> (bool, String) {
    let (accepted, opening, copy) = match installed {
        office_utils::TrustInstalled::Written => (true, "Accepted the re-genesis.", None),
        office_utils::TrustInstalled::AlreadyInPlace(copy) => (
            false,
            "The re-genesis was already accepted: another run installed it first, and this one moved neither the trust anchor nor the office.",
            copy_line(copy),
        ),
    };
    let mut message = format!(
        "{}\n\
        Old genesis: {}\n\
        New genesis: {}\n\
        The prior history is retained as attested; \"forklift lower\" to continue.",
        opening, old, new
    );
    if let Some(copy) = copy {
        message = format!("{}\n{}", message, copy);
    }

    (accepted, message)
}

/// What `office accept-regenesis --confirm` says when the confirmed re-genesis is already accepted:
/// nothing to accept, plus what was done with the trust file's copy (`copy`), and, when
/// `--drop-office` was given (`drop_office`), that it went unused (`not_dropped`).
fn in_sync_answer(
    copy: office_utils::TrustCopyLevel,
    drop_office: bool,
    not_dropped: &str,
) -> Result<(), String> {
    let mut message =
        "The remote's trust anchor matches this warehouse's; nothing to accept.".to_string();
    if let Some(copy) = copy_line(copy) {
        message = format!("{}\n{}", message, copy);
    }
    if drop_office {
        message = format!("{}\n{}", message, not_dropped);
    }
    output::emit(&RegenesisAcceptance { accepted: false, dropped_office_head: None, message });

    Ok(())
}

/// What an acceptance that found the re-genesis already in place says of the trust file's copy:
/// nothing when it already matched.
fn copy_line(copy: office_utils::TrustCopyLevel) -> Option<String> {
    match copy {
        office_utils::TrustCopyLevel::Unchanged => None,
        office_utils::TrustCopyLevel::Written => Some(
            "The trust file's copy did not match the trust file (an acceptance that stopped before writing it \
            leaves it so) and was written from it.".to_string()
        ),
        office_utils::TrustCopyLevel::LeftForHeal => Some(
            "The trust file's copy does not match the trust file in a way this command settles, and it was not \
            written; run \"forklift heal\" to see what stands.".to_string()
        ),
        office_utils::TrustCopyLevel::Unread(why) => Some(format!(
            "The trust file's copy was not checked or written: {}. Once that is fixed, run \"forklift heal\" to \
            check it.",
            forklift_core::error::rendered_frames(&why).trim_end().trim_end_matches('.')
        )),
    }
}

/// What `office accept-regenesis --confirm` did.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct RegenesisAcceptance {
    /// Whether this run accepted the re-genesis (false: it was already accepted, by an earlier
    /// run or a concurrent one, and this run moved neither the trust anchor nor the office; it
    /// writes only the trust file's copy, when an earlier run left it behind).
    accepted: bool,

    /// The office head this run dropped: an office change made here that the remote's office
    /// history does not reach. Null when it dropped none, `--drop-office` given or not.
    dropped_office_head: Option<String>,

    /// The report, as a person reads it.
    message: String,
}

impl CommandOutput for RegenesisAcceptance {
    fn render_human(&self) {
        println!("{}", self.message);
    }
}

/// Generate a keypair for an operator, protecting it with a passphrase when asked
/// (the human-vs-agent boundary — a protected key cannot be used non-interactively).
/// The passphrase is prompted and confirmed by the head (`passphrase::prompt_new`).
///
/// # Arguments
/// * `owner`      - The operator id the key belongs to.
/// * `passphrase` - Whether to protect the key with a passphrase.
///
/// # Returns
/// * `Ok((String, String))` - The key id and public key (hex).
/// * `Err(String)`          - If the passphrase could not be read, or the key stored.
pub(crate) fn generate_operator_key(
    owner: &str,
    passphrase: bool,
) -> Result<(String, String), String> {
    if passphrase {
        let passphrase = crate::passphrase::prompt_new()?;
        sign_utils::generate_keypair_encrypted(owner, &passphrase)
    } else {
        sign_utils::generate_keypair(owner)
    }
}

/// An operator who can sign office changes, and what that was decided from.
pub(crate) struct SigningActor {
    /// The current office state.
    pub(crate) state: OfficeState,

    /// The office head it was read from: the base of the actor's next office parcel.
    pub(crate) office_head: Option<String>,

    /// The actor's signing key id.
    pub(crate) signing_key_id: String,

    /// The actor's operator id.
    pub(crate) actor_id: String,

    /// The trust file's bytes the change is judged under: its office parcel is written only
    /// while they stand.
    pub(crate) anchor_bytes: Vec<u8>,
}

/// The preconditions of an office parcel judged under the trust file's `anchor_bytes`: the
/// anchor still those bytes, and the boundary it records, if any.
fn office_change_preconditions(
    anchor_bytes: &[u8],
    pallets: PalletsPrecondition,
) -> RefPreconditions {
    RefPreconditions {
        anchor: AnchorPrecondition::Bytes(anchor_bytes.to_vec()),
        pallets,
        ..RefPreconditions::NONE
    }
}

/// Require that the configured operator is enrolled and can sign right now: trust is
/// established and one of their active keys is present on this machine.
///
/// # Returns
/// * `Ok(SigningActor)` - The actor, the office state and head, the key, and the anchor bytes.
/// * `Err(String)`      - If trust is missing, or the operator cannot sign.
pub(crate) fn require_signing_actor(actor: &Operator) -> Result<SigningActor, String> {
    let Some((_, anchor_bytes)) = office_utils::read_trust_anchor_with_bytes()? else {
        return Err(
            "Trust is not established for this warehouse yet; use \"forklift office enroll\" first.".to_string()
        );
    };

    let (state, office_head) = office_utils::read_office_state_and_head()?;
    let (actor_id, signing_key_id) = signing_key_in(&state, actor)?;

    Ok(SigningActor { state, office_head, signing_key_id, actor_id, anchor_bytes })
}

/// The operator's identifier in `state` and their active key present on this machine.
pub(crate) fn signing_key_in(
    state: &OfficeState,
    actor: &Operator,
) -> Result<(String, String), String> {
    let Some(actor_id) = state.find_user(&actor.identifier).map(|user| user.identifier.clone())
    else {
        return Err(format!(
            "\"{}\" is not enrolled; ask an enrolled operator to admit you.",
            actor.identifier
        ));
    };

    let signing_key_id = state
        .signing_key_of(&actor_id)
        .map(|key| key.key_id.clone())
        .ok_or(format!("No active key of \"{}\" is present on this machine.", actor_id))?;

    Ok((actor_id, signing_key_id))
}

/// Require that the operator is an office admin (admissions, roles, others' keys).
/// The remote enforces the same rule on every office lift, so this is the early,
/// friendly version of a refusal that would otherwise arrive at lift time.
fn require_admin(state: &OfficeState, actor_id: &str) -> Result<(), String> {
    let is_admin = state.find_user(actor_id).map(|user| user.role == Role::Admin).unwrap_or(false);

    if is_admin {
        Ok(())
    } else {
        Err(format!(
            "\"{}\" is not an office admin; only admins manage users, roles and \
            others' keys.",
            actor_id
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_support::{self, Warehouse};
    use std::cell::Cell;
    use std::sync::{Mutex, MutexGuard};

    thread_local! {
        /// Run after a trust write's boundary is read from the local pallet heads, before the
        /// write that records it.
        pub(crate) static AFTER_BOUNDARY_READ: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
    }

    /// An acceptance another run beat to the install says what it did with the trust file's copy; one
    /// that installed it itself says nothing of the copy.
    // Revert: drop the copy's line from `acceptance_said` → the written and left rows end early.
    #[test]
    fn an_acceptance_another_run_beat_says_what_it_did_with_the_copy() {
        use office_utils::{TrustCopyLevel, TrustInstalled};
        let next = "The prior history is retained as attested; \"forklift lower\" to continue.";

        for (installed, accepted, opening, ending) in [
            (TrustInstalled::Written, true, "Accepted the re-genesis.", next),
            (
                TrustInstalled::AlreadyInPlace(TrustCopyLevel::Unchanged),
                false,
                "The re-genesis was already accepted",
                next,
            ),
            (
                TrustInstalled::AlreadyInPlace(TrustCopyLevel::Written),
                false,
                "The re-genesis was already accepted",
                "and was written from it.",
            ),
            (
                TrustInstalled::AlreadyInPlace(TrustCopyLevel::LeftForHeal),
                false,
                "The re-genesis was already accepted",
                "run \"forklift heal\" to see what stands.",
            ),
            (
                TrustInstalled::AlreadyInPlace(TrustCopyLevel::Unread(
                    "Why it did not read.".to_string(),
                )),
                false,
                "The re-genesis was already accepted",
                "not checked or written: Why it did not read. Once that is fixed, run \"forklift heal\" to check it.",
            ),
        ] {
            let (said_accepted, message) = acceptance_said(installed.clone(), "old", "new");

            assert_eq!(said_accepted, accepted, "{:?}", installed);
            assert!(
                message.starts_with(opening) && message.ends_with(ending),
                "{:?}: {}",
                installed,
                message
            );
            assert!(
                message.contains("Old genesis: old\nNew genesis: new\n"),
                "{:?}: {}",
                installed,
                message
            );
        }
    }

    /// `FORKLIFT_KEYS_DIR` is process-wide: a test that signs holds this for its duration.
    static KEYS_DIR: Mutex<()> = Mutex::new(());

    /// A warehouse with an operator, a pallet "main" at a parcel, and a private-key folder of its
    /// own.
    struct Office {
        _warehouse: Warehouse,
        main: String,
        _keys: MutexGuard<'static, ()>,
    }

    impl Office {
        fn new(name: &str) -> Office {
            let keys = KEYS_DIR.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let warehouse = Warehouse::storage_only(name);
            std::env::set_var("FORKLIFT_KEYS_DIR", warehouse.root.join("keys"));
            test_support::configure_operator();

            let main = test_support::store_parcel(&test_support::store_tree("a.txt", b"a\n"), &[]);
            pallet_utils::update_pallet_head("main", None, &main, &RefPreconditions::NONE).unwrap();

            Office { _warehouse: warehouse, main, _keys: keys }
        }

        /// Arm the boundary seam to stack on "main" the way another bay would.
        fn stack_after_boundary_read(&self) -> String {
            let elsewhere = test_support::store_parcel(
                &test_support::store_tree("a.txt", b"b\n"),
                &[&self.main],
            );
            let (from, to) = (self.main.clone(), elsewhere.clone());

            AFTER_BOUNDARY_READ.with(|seam| {
                seam.set(Some(Box::new(move || {
                    pallet_utils::update_pallet_head(
                        "main",
                        Some(&from),
                        &to,
                        &RefPreconditions::NONE,
                    )
                    .unwrap();
                })))
            });

            elsewhere
        }

        fn enroll(&self) -> Result<(), String> {
            test_support::block_on(enroll(true, false))
        }
    }

    impl Drop for Office {
        fn drop(&mut self) {
            AFTER_BOUNDARY_READ.with(|seam| seam.set(None));
            std::env::remove_var("FORKLIFT_KEYS_DIR");
        }
    }

    // Revert: enroll installs with `PalletsPrecondition::NotConsumed` → the anchor is written over
    // a boundary that no longer vouches for "main".
    #[test]
    fn an_enroll_whose_boundary_moved_writes_nothing_and_a_rerun_succeeds() {
        let office = Office::new("office-enroll-moved");
        let elsewhere = office.stack_after_boundary_read();

        let error = office
            .enroll()
            .expect_err("a pallet moved after the boundary read must refuse the enroll");

        assert_eq!(office_utils::read_trust_anchor().unwrap(), None, "no anchor may be written");
        assert_eq!(
            pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).unwrap(),
            None,
            "the office must stay unborn"
        );
        assert!(error.contains("moved pallet \"main\""), "{}", error);

        office.enroll().expect("a re-run reads the moved head into its boundary");
        let anchor =
            office_utils::read_trust_anchor().unwrap().expect("the re-run establishes trust");
        assert_eq!(anchor.boundary, vec![elsewhere]);
    }

    // Revert: enroll installs under `BoundaryScope::UserPallets` → the anchor is written while
    // "@tags" holds a head it does not vouch for.
    #[test]
    fn an_enroll_whose_metadata_moved_writes_nothing() {
        let office = Office::new("office-enroll-meta-moved");
        let tags = test_support::store_parcel(&test_support::store_tree("t", b"t\n"), &[]);
        AFTER_BOUNDARY_READ.with(|seam| {
            seam.set(Some(Box::new(move || {
                pallet_utils::update_meta_pallet_head("tags", None, &tags, &RefPreconditions::NONE)
                    .unwrap();
            })))
        });

        let error = office
            .enroll()
            .expect_err("a meta pallet moved after the boundary read must refuse the enroll");

        assert_eq!(office_utils::read_trust_anchor().unwrap(), None, "no anchor may be written");
        assert!(error.contains("moved pallet \"@tags\""), "{}", error);
    }

    // Revert: rotate passes `PalletsPrecondition::NotConsumed` → the office moves past a boundary
    // that does not vouch for the new head of "main".
    #[test]
    fn a_rotate_whose_boundary_moved_writes_nothing() {
        let office = Office::new("office-rotate-moved");
        office.enroll().unwrap();
        let before = pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).unwrap();
        office.stack_after_boundary_read();

        let error = test_support::block_on(rotate(true, false))
            .expect_err("a pallet moved after the boundary read must refuse the rotation");

        assert_eq!(
            pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).unwrap(),
            before,
            "the office must not move"
        );
        assert!(error.contains("moved pallet \"main\""), "{}", error);
    }

    // Revert: regenesis installs with `PalletsPrecondition::NotConsumed` → the reset lands over a
    // boundary that does not vouch for the new head of "main".
    #[test]
    fn a_regenesis_whose_boundary_moved_writes_nothing_and_a_rerun_succeeds() {
        let office = Office::new("office-regenesis-moved");
        office.enroll().unwrap();
        let anchor_before = office_utils::read_trust_anchor_with_bytes().unwrap().unwrap().1;
        let office_before = pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).unwrap();

        // A recovering operator: not the admin whose usable key would refuse a re-genesis.
        config_utils::set_value(
            config_utils::KEY_OPERATOR_IDENTIFIER,
            "recoverer",
            forklift_core::enums::config_scope::ConfigScope::Warehouse,
        )
        .unwrap();
        office.stack_after_boundary_read();

        let error = regenesis(true)
            .expect_err("a pallet moved after the boundary read must refuse the re-genesis");

        assert_eq!(
            office_utils::read_trust_anchor_with_bytes().unwrap().map(|(_, bytes)| bytes),
            Some(anchor_before),
            "the old anchor must stand"
        );
        assert_eq!(
            pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).unwrap(),
            office_before,
            "the old office must stand"
        );
        assert!(error.contains("moved pallet \"main\""), "{}", error);

        regenesis(true).expect("a re-run reads the moved head into its boundary");
        assert_ne!(pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).unwrap(), office_before);
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![
        crate::docgen::OutputSchema::of::<OfficeListing>(),
        crate::docgen::OutputSchema::of::<RegenesisAcceptance>(),
    ]
}
