//! The trust seal: the item an install of a trust anchor sets to hold every ref update off while it
//! lists the pallet heads, so no head moves between its listing and its anchor write.
//!
//! A ref update reads the seal before its audit and conditions its commit on the bytes it read, as
//! it does the chunk fence. A live seal refuses it with a `503` carrying `Retry-After`; one past its
//! lease is broken with a write of `Lifted`, so a crashed installer holds nothing for long. Safety
//! rests on the byte conditions alone: every write of the item carries a fresh token and is
//! conditioned on the bytes it replaces, so an installer whose seal was broken finds its anchor
//! write refused. The clocks decide only who waits.

use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use super::chunks::ROUND_RETRY_AFTER_SECONDS;
use super::redaction::epoch_seconds;
use super::Head;
use crate::error::{HeadError, HeadResult};
use crate::format::fenced;
use crate::reissue::request_token;
use crate::store::{ItemKey, ItemWrite, ObjectStore, RedactionWrite, RefStore};

/// The version of the seal item this build writes and reads.
const SEAL_VERSION: u64 = 1;

/// The longest lease a seal may carry, in seconds. With the refusal's `Retry-After` it stays under
/// how long a client keeps retrying such a refusal, so a client held off by a crashed installer's
/// seal meets it expired, breaks it and commits within the one command.
#[cfg_attr(not(test), expect(dead_code, reason = "read by the install that seals, which this build does not have yet"))]
pub const TRUST_SEAL_LEASE_SECONDS: u64 = 60;

/// The `Retry-After` of a ref update refused by a seal, in seconds.
pub const TRUST_SEAL_RETRY_AFTER_SECONDS: u32 = ROUND_RETRY_AFTER_SECONDS;

/// What the seal says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SealState {
    /// An install holds every ref update off until `sealed_until`.
    Sealed,
    /// No install holds anything.
    Lifted,
}

/// The seal item's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    /// [`SEAL_VERSION`].
    version: u64,

    state: SealState,

    /// Fresh on every write, so no state of the item repeats an earlier one's bytes.
    token: String,

    /// Until when a `Sealed` seal holds, in seconds since the Unix epoch; absent when `Lifted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed_until: Option<u64>,
}

/// What a ref update reads in the seal item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    /// No item, or a lifted seal: the update goes on.
    Open,
    /// A seal whose lease has not ended at `now`.
    Live,
    /// A seal whose lease ended at or before `now`.
    Expired,
}

/// What `stored`, the seal item's bytes, says at `now` (seconds since the Unix epoch).
///
/// # Returns
/// * `Err(String)` - It is of a version or shape this build does not read: never read as lifted.
fn read(stored: Option<&str>, now: u64) -> Result<Read, String> {
    let Some(stored) = stored else {
        return Ok(Read::Open);
    };

    let found = serde_json::from_str::<serde_json::Value>(stored)
        .ok()
        .and_then(|value| value.get("version").and_then(serde_json::Value::as_u64));

    if found != Some(SEAL_VERSION) {
        return Err(format!(
            "The trust-seal item is of a version this build does not read ({}), so no pallet head can \
            move. Update the deployment to a build that reads it.",
            found.map_or("none".to_string(), |found| found.to_string())
        ));
    }

    let seal: Seal =
        serde_json::from_str(stored).map_err(|error| format!("The trust-seal item cannot be read: {}", error))?;

    match (seal.state, seal.sealed_until) {
        (SealState::Lifted, None) => Ok(Read::Open),
        (SealState::Sealed, Some(until)) if until > now => Ok(Read::Live),
        (SealState::Sealed, Some(_)) => Ok(Read::Expired),
        (state, until) => Err(format!(
            "The trust-seal item cannot be read: a {:?} seal {} a lease end.",
            state,
            if until.is_some() { "carries" } else { "lacks" }
        )),
    }
}

/// A lifted seal's bytes, under a fresh token.
fn lifted() -> Result<String, String> {
    lifted_under(&request_token())
}

/// A lifted seal's bytes, under `token`.
fn lifted_under(token: &str) -> Result<String, String> {
    let seal = Seal { version: SEAL_VERSION, state: SealState::Lifted, token: token.to_string(), sealed_until: None };

    serde_json::to_string(&seal).map_err(|error| format!("encoding the trust seal failed: {}", error))
}

/// A lifted seal's state under `token`, exactly as this build writes one: what the AWS format
/// fixture freezes.
pub fn fixture_item(token: &str) -> Result<String, String> {
    lifted_under(token)
}

/// Whether the seal item reads lifted now: no item, or a lifted seal. A sealed one is `false`, live
/// or past its lease, although a ref update breaks one past its lease and goes on.
///
/// # Returns
/// * `Err(String)` - The item could not be read, or is of a version or shape this build does not
///                   read.
pub fn reads_lifted<R: RefStore + ?Sized>(refs: &R) -> Result<bool, String> {
    let stored = refs.get_item(ItemKey::TrustSeal)?;

    Ok(read(stored.as_deref(), epoch_seconds(SystemTime::now()))? == Read::Open)
}

/// The `503` a ref update answers while a seal holds it off.
fn sealed() -> HeadError {
    HeadError::retry_after(
        "A trust anchor is being installed in this warehouse, and no pallet head moves until that is \
        done. Try again shortly.",
        TRUST_SEAL_RETRY_AFTER_SECONDS,
    )
}

impl<O: ObjectStore, R: RefStore> Head<O, R> {
    /// The seal bytes a ref update's commit is conditioned on, read before its closure audit;
    /// `None` when there is no seal item. A live seal is answered with a `503`. One past its lease
    /// is broken once, and the update goes on conditioned on the lifted bytes that left.
    pub(super) fn trust_seal_for_update(&self) -> HeadResult<Option<String>> {
        let stored = self.refs.get_item(ItemKey::TrustSeal).map_err(HeadError::internal)?;
        let now = epoch_seconds(SystemTime::now());

        let Some(sealed_bytes) = stored else {
            return Ok(None);
        };

        match read(Some(&sealed_bytes), now).map_err(HeadError::internal)? {
            Read::Open => return Ok(Some(sealed_bytes)),
            Read::Live => return Err(sealed()),
            Read::Expired => {}
        }

        let lifted = lifted().map_err(HeadError::internal)?;
        let write = [ItemWrite { key: ItemKey::TrustSeal, state: &lifted, expected: Some(&sealed_bytes) }];
        let outcome = fenced(
            &self.refs,
            |fence| self.refs.put_items(&write, fence).map_err(HeadError::internal),
            |outcome| *outcome == RedactionWrite::FormatMoved,
        )?;

        match outcome {
            RedactionWrite::Written => Ok(Some(lifted)),
            // Another update broke it first, or an install sealed again: read it once more.
            RedactionWrite::Moved => {
                let stored = self.refs.get_item(ItemKey::TrustSeal).map_err(HeadError::internal)?;

                match read(stored.as_deref(), now).map_err(HeadError::internal)? {
                    Read::Open => Ok(stored),
                    Read::Live | Read::Expired => Err(sealed()),
                }
            }
            // The break may or may not have landed; the client's retry reads the seal again. The
            // `Retry-After` holds although this request may have written: its only write is the
            // seal's lift, which the retry would make itself, and no pallet has moved.
            RedactionWrite::Transient(_) => Err(sealed()),
            RedactionWrite::FormatMoved => unreachable!("`fenced` answers a moved format itself"),
        }
    }

    /// The `503` a ref update answers when the seal moved after its read.
    pub(super) fn trust_seal_moved(&self) -> HeadError {
        sealed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client held off by a crashed installer's seal meets it expired within its patience: a lease
    /// plus one wait between tries stays under how long it retries.
    #[test]
    fn a_lease_and_a_wait_fit_the_clients_patience() {
        let patience = forklift_core::util::remote_utils::UNAVAILABLE_PATIENCE.as_secs();

        assert!(TRUST_SEAL_LEASE_SECONDS + u64::from(TRUST_SEAL_RETRY_AFTER_SECONDS) < patience);
    }

    #[test]
    fn a_seal_reads_by_its_lease_and_a_lifted_one_is_open() {
        let sealed = |until: u64| format!(r#"{{"version":1,"state":"sealed","token":"t","sealed_until":{}}}"#, until);

        assert_eq!(read(None, 100), Ok(Read::Open));
        assert_eq!(read(Some(r#"{"version":1,"state":"lifted","token":"t"}"#), 100), Ok(Read::Open));
        assert_eq!(read(Some(&sealed(101)), 100), Ok(Read::Live));
        assert_eq!(read(Some(&sealed(100)), 100), Ok(Read::Expired));
    }

    /// A seal this build cannot read is refused, never read as lifted.
    #[test]
    fn an_unreadable_seal_is_refused() {
        for stored in [
            r#"{"version":2,"state":"lifted","token":"t"}"#,
            r#"{"state":"lifted","token":"t"}"#,
            r#"{"version":1,"state":"opened","token":"t"}"#,
            r#"{"version":1,"state":"sealed","token":"t"}"#,
            r#"{"version":1,"state":"lifted","token":"t","sealed_until":5}"#,
            r#"{"version":1,"state":"lifted","token":"t","extra":true}"#,
        ] {
            assert!(read(Some(stored), 100).is_err(), "{stored}");
        }
    }

    /// Only no item or a lifted seal reads lifted; a sealed one does not, live or past its lease.
    ///
    /// Revert: read every seal that is not live as lifted → red on the expired one.
    #[test]
    fn only_a_missing_or_lifted_seal_reads_lifted() {
        let store = |state: Option<String>| {
            let mut items = vec![("format".to_string(), "state".to_string(), crate::format::AWS_FORMAT.to_string())];
            items.extend(state.map(|state| ("trust-seal".to_string(), "state".to_string(), state)));
            crate::memory::MemoryRefStore::from_items(&items).unwrap()
        };
        let sealed = |until: u64| format!(r#"{{"version":1,"state":"sealed","token":"t","sealed_until":{}}}"#, until);

        assert!(reads_lifted(&store(None)).unwrap());
        assert!(reads_lifted(&store(Some(fixture_item("t").unwrap()))).unwrap());
        assert!(!reads_lifted(&store(Some(sealed(1)))).unwrap());
        assert!(!reads_lifted(&store(Some(sealed(u64::MAX)))).unwrap());
        assert!(reads_lifted(&store(Some(r#"{"version":2,"state":"lifted","token":"t"}"#.to_string()))).is_err());
    }

    #[test]
    fn each_lifted_seal_carries_a_fresh_token() {
        assert_ne!(lifted().unwrap(), lifted().unwrap());
    }
}
