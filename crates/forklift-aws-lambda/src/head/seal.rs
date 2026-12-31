//! The trust seal: the item an install of a trust anchor sets to hold every ref update off while it
//! lists the pallet heads, so no head moves between its listing and its anchor write.
//!
//! A ref update reads the seal before its audit and conditions its commit on the bytes it read, as
//! it does the chunk fence. A live seal refuses it with a `503` carrying `Retry-After`; one past its
//! lease is broken with a write of `Lifted`, so a crashed installer holds nothing for long, and so is
//! one whose lease ends further ahead than a lease plus a skew allowance, so an installing instance
//! whose clock runs fast holds nothing for longer than that either. Safety
//! rests on the byte conditions alone: every write of the item carries a fresh token and is
//! conditioned on the bytes it replaces, so an installer whose seal was broken finds its anchor
//! write refused. The clocks decide only who waits.

use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use super::Head;
use super::chunks::ROUND_RETRY_AFTER_SECONDS;
use super::redaction::epoch_seconds;
use crate::error::{HeadError, HeadResult};
use crate::format::{AWS_FORMAT, fenced};
use crate::reissue::request_token;
use crate::store::{ItemKey, ItemWrite, ObjectStore, RedactionWrite, RefStore};

/// The version of the seal item this build writes and reads.
const SEAL_VERSION: u64 = 1;

// An install that seals is sound only where every binary serving the warehouse honours the seal:
// one built before the seal reader would commit a ref update straight through it. Format 4 is the
// first that only such binaries serve, and the format gate keeps every older binary off a
// warehouse upgraded to it. So this build refuses to compile the seal's writer below that format.
const _: () = assert!(
    AWS_FORMAT >= 4,
    "the trust seal's writer needs a format that only seal-reading builds serve"
);

/// The longest lease a seal may carry, in seconds. With [`SEAL_CLOCK_SKEW_SECONDS`] and the
/// refusal's `Retry-After` it stays under how long a client keeps retrying such a refusal, so a
/// client held off by a crashed installer's seal meets it expired, breaks it and commits within the
/// one command.
pub const TRUST_SEAL_LEASE_SECONDS: u64 = 60;

/// How far the clock of the instance reading a seal may run behind the clock of the instance that
/// wrote it, in seconds. A seal whose lease ends more than [`TRUST_SEAL_LEASE_SECONDS`] plus this past
/// `now` was written by a clock running further ahead, or by a bug, and is broken as an expired one
/// is, so no seal holds ref updates off for longer than the lease plus this. While a reader runs
/// further behind than this, it breaks every honest seal it meets, so installs answer `503` for as
/// long as the skew lasts; soundness rests on the byte conditions, not the clocks.
pub const SEAL_CLOCK_SKEW_SECONDS: u64 = 20;

/// What an install keeps of its invocation for lifting its seal: one attempt of the lift's
/// transaction (`TRANSACTION_ATTEMPT_TIMEOUT`, one second) and the gate read its format fence
/// makes. Every step after the seal runs against the deadline shortened by this much.
pub const SEAL_LIFT_RESERVE: Duration = Duration::from_secs(2);

/// What an install needs left of its invocation before it seals: the seal's own write, the listing
/// and the reads after it, one attempt at the anchor write with time to answer, and
/// [`SEAL_LIFT_RESERVE`]. With less, it answers `503` and writes nothing.
pub const SEAL_INSTALL_RESERVE: Duration = Duration::from_secs(6);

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
    /// A seal whose lease ends further past `now` than any honest install writes one: more than
    /// [`TRUST_SEAL_LEASE_SECONDS`] plus [`SEAL_CLOCK_SKEW_SECONDS`]. Broken as an expired seal is.
    FarAhead {
        /// Its lease end, in seconds since the Unix epoch.
        until: u64,
    },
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

    let seal: Seal = serde_json::from_str(stored)
        .map_err(|error| format!("The trust-seal item cannot be read: {}", error))?;

    match (seal.state, seal.sealed_until) {
        (SealState::Lifted, None) => Ok(Read::Open),
        (SealState::Sealed, Some(until))
            if until > now.saturating_add(TRUST_SEAL_LEASE_SECONDS + SEAL_CLOCK_SKEW_SECONDS) =>
        {
            Ok(Read::FarAhead { until })
        }
        (SealState::Sealed, Some(until)) if until > now => Ok(Read::Live),
        (SealState::Sealed, Some(_)) => Ok(Read::Expired),
        (state, until) => Err(format!(
            "The trust-seal item cannot be read: a {:?} seal {} a lease end.",
            state,
            if until.is_some() { "carries" } else { "lacks" }
        )),
    }
}

/// Log that `who` breaks a seal whose lease end, `until`, lies implausibly far past `now`.
fn log_far_ahead(who: &str, until: u64, now: u64) {
    eprintln!(
        "trust: {} breaks a trust seal whose lease ends at {}, {} s past this server's clock ({}), more \
        than any install writes; the installer's clock runs ahead or a seal was written wrongly",
        who,
        until,
        until - now,
        now
    );
}

/// A lifted seal's bytes, under a fresh token.
fn lifted() -> Result<String, String> {
    lifted_under(&request_token())
}

/// A lifted seal's bytes, under `token`.
fn lifted_under(token: &str) -> Result<String, String> {
    let seal = Seal {
        version: SEAL_VERSION,
        state: SealState::Lifted,
        token: token.to_string(),
        sealed_until: None,
    };

    serde_json::to_string(&seal)
        .map_err(|error| format!("encoding the trust seal failed: {}", error))
}

/// A sealed seal's bytes, under `token`, holding until `until` (seconds since the Unix epoch).
fn sealed_under(token: &str, until: u64) -> Result<String, String> {
    let seal = Seal {
        version: SEAL_VERSION,
        state: SealState::Sealed,
        token: token.to_string(),
        sealed_until: Some(until),
    };

    serde_json::to_string(&seal)
        .map_err(|error| format!("encoding the trust seal failed: {}", error))
}

/// A sealed seal's state under `token`, holding until `until`, exactly as an install writes one:
/// what a test plants before it calls an anchor writer of the store.
pub fn sealed_item(token: &str, until: u64) -> Result<String, String> {
    sealed_under(token, until)
}

/// A lifted seal's state under `token`, exactly as this build writes one: what the AWS format
/// fixture freezes.
pub fn fixture_item(token: &str) -> Result<String, String> {
    lifted_under(token)
}

/// Whether the seal item reads lifted now: no item, or a lifted seal. A sealed one is `false`, live,
/// past its lease or with a lease ending implausibly far ahead, although a ref update breaks either
/// of the last two and goes on.
///
/// # Returns
/// * `Err(String)` - The item could not be read, or is of a version or shape this build does not
///                   read.
pub fn reads_lifted<R: RefStore + ?Sized>(refs: &R) -> Result<bool, String> {
    let stored = refs.get_item(ItemKey::TrustSeal)?;

    Ok(read(stored.as_deref(), epoch_seconds(SystemTime::now()))? == Read::Open)
}

/// The `503` an install answers when the seal it needs moved under it: another install sealed, or
/// a ref update or another install broke its seal after the lease ended.
fn install_contended() -> HeadError {
    HeadError::retry_after(
        "The trust anchor was not installed: another install or a pallet update changed this \
        warehouse's trust seal while this install needed it. Try again shortly.",
        TRUST_SEAL_RETRY_AFTER_SECONDS,
    )
}

/// The `503` an install answers when too little of its invocation is left to finish safely.
fn install_out_of_time() -> HeadError {
    HeadError::retry_after(
        "The trust anchor was not installed: too little of this request's time was left to install \
        it. Try again.",
        TRUST_SEAL_RETRY_AFTER_SECONDS,
    )
}

/// The `503` an install answers when another install's seal is live.
fn install_sealed() -> HeadError {
    HeadError::retry_after(
        "The trust anchor was not installed: another install of a trust anchor is in progress in \
        this warehouse. Try again shortly.",
        TRUST_SEAL_RETRY_AFTER_SECONDS,
    )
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
            Read::FarAhead { until } => log_far_ahead("a ref update", until, now),
        }

        let lifted = lifted().map_err(HeadError::internal)?;
        let write =
            [ItemWrite { key: ItemKey::TrustSeal, state: &lifted, expected: Some(&sealed_bytes) }];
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
                    Read::Live | Read::Expired | Read::FarAhead { .. } => Err(sealed()),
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

    /// Seal the warehouse for an install, so no pallet head moves while it lists the heads and
    /// writes its anchor: the seal item becomes `Sealed` under a fresh token for one lease, on
    /// condition that it still holds the bytes read here. Returns the sealed bytes, once they are
    /// known to have landed. A live seal is answered as a ref update is; a seal that moved, or a
    /// write of unknown fate that did not land, with [`install_contended`].
    ///
    /// Before it writes, the install must have [`SEAL_INSTALL_RESERVE`] of its invocation left.
    pub(super) fn seal_for_install(&self) -> HeadResult<String> {
        if self.deadline.is_some_and(|deadline| SystemTime::now() + SEAL_INSTALL_RESERVE > deadline)
        {
            return Err(install_out_of_time());
        }

        let stored = self.refs.get_item(ItemKey::TrustSeal).map_err(HeadError::internal)?;
        let now = epoch_seconds(SystemTime::now());

        match read(stored.as_deref(), now).map_err(HeadError::internal)? {
            Read::Live => return Err(install_sealed()),
            Read::Open | Read::Expired => {}
            Read::FarAhead { until } => log_far_ahead("an install", until, now),
        }

        let sealed_bytes = sealed_under(&request_token(), now + TRUST_SEAL_LEASE_SECONDS)
            .map_err(HeadError::internal)?;
        let write = [ItemWrite {
            key: ItemKey::TrustSeal,
            state: &sealed_bytes,
            expected: stored.as_deref(),
        }];
        let outcome = fenced(
            &self.refs,
            |fence| self.refs.put_items(&write, fence).map_err(HeadError::internal),
            |outcome| *outcome == RedactionWrite::FormatMoved,
        );

        match outcome {
            Ok(RedactionWrite::Written) => Ok(sealed_bytes),
            Ok(RedactionWrite::Moved) => Err(install_contended()),
            // It may or may not have landed: the item says which. An attempt that lands after
            // this read holds updates off for at most its lease, and no anchor rides on it.
            Ok(RedactionWrite::Transient(_)) => match self.refs.get_item(ItemKey::TrustSeal) {
                Ok(Some(found)) if found == sealed_bytes => Ok(sealed_bytes),
                // The write may still be in flight. Lifting is conditioned on its bytes, so this
                // clears it if it has landed since and changes nothing otherwise.
                Ok(_) => {
                    self.lift_install_seal(&sealed_bytes, SealWrite::MayBeInFlight);
                    Err(install_contended())
                }
                Err(error) => {
                    self.lift_install_seal(&sealed_bytes, SealWrite::MayBeInFlight);
                    Err(HeadError::internal(error))
                }
            },
            Ok(RedactionWrite::FormatMoved) => {
                unreachable!("`fenced` answers a moved format itself")
            }
            // A fault may follow a write that landed: lift it in case.
            Err(error) => {
                self.lift_install_seal(&sealed_bytes, SealWrite::MayBeInFlight);
                Err(error)
            }
        }
    }

    /// Lift an install's seal, on a best-effort basis: the seal item becomes `Lifted` under a fresh
    /// token, on condition that it still holds `sealed_bytes`. A lift that fails, or finds the seal
    /// moved, changes nothing, and that seal ends with its lease.
    pub(super) fn lift_install_seal(&self, sealed_bytes: &str, seal_write: SealWrite) {
        let Ok(lifted) = lifted() else {
            return;
        };
        let write =
            [ItemWrite { key: ItemKey::TrustSeal, state: &lifted, expected: Some(sealed_bytes) }];

        let outcome = fenced(
            &self.refs,
            |fence| self.refs.put_items(&write, fence).map_err(HeadError::internal),
            |outcome| *outcome == RedactionWrite::FormatMoved,
        );

        // `Moved` means the item did not hold this install's seal when the lift was judged: a ref
        // update broke it, another install sealed over it, an anchor write that landed lifted it,
        // or the seal write had not landed. Only the last can still change, if that write is in
        // flight and lands after the lift.
        match outcome {
            Ok(RedactionWrite::Written) => {}
            Ok(RedactionWrite::Moved) => {
                if seal_write == SealWrite::MayBeInFlight {
                    eprintln!(
                        "trust: an install's seal write of unknown fate may still land and hold ref updates until its lease ends"
                    );
                }
            }
            Ok(other) => eprintln!(
                "trust: an install's seal may not have been lifted ({:?}); it would hold ref updates until its lease ends",
                other
            ),
            Err(error) => eprintln!(
                "trust: an install's seal may not have been lifted: {}; it would hold ref updates until its lease ends",
                error.message
            ),
        }
    }

    /// The `503` an install answers when the seal it holds moved before its anchor write.
    pub(super) fn install_seal_moved(&self) -> HeadError {
        install_contended()
    }

    /// The `503` an install answers when too little time is left for the anchor write.
    pub(super) fn install_out_of_time(&self) -> HeadError {
        install_out_of_time()
    }
}

/// A lifted seal's bytes under a fresh token, for an anchor write to lift its install's seal with.
pub(super) fn lifted_for_install() -> HeadResult<String> {
    lifted().map_err(HeadError::internal)
}

/// Whether the install's own seal write may still be in flight when its seal is lifted.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SealWrite {
    /// The write was answered: written, or refused.
    Settled,
    /// The write's fate is unknown, and it may land after the lift.
    MayBeInFlight,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client held off by a crashed installer's seal meets it expired within its patience: the
    /// longest a seal reads live (a lease plus the skew allowance) and one wait between tries stay
    /// under how long it retries.
    #[test]
    fn a_lease_and_a_wait_fit_the_clients_patience() {
        let patience = forklift_core::util::remote_utils::UNAVAILABLE_PATIENCE.as_secs();

        assert!(
            TRUST_SEAL_LEASE_SECONDS
                + SEAL_CLOCK_SKEW_SECONDS
                + u64::from(TRUST_SEAL_RETRY_AFTER_SECONDS)
                < patience
        );
    }

    #[test]
    fn a_seal_reads_by_its_lease_and_a_lifted_one_is_open() {
        let sealed = |until: u64| {
            format!(r#"{{"version":1,"state":"sealed","token":"t","sealed_until":{}}}"#, until)
        };

        assert_eq!(read(None, 100), Ok(Read::Open));
        assert_eq!(
            read(Some(r#"{"version":1,"state":"lifted","token":"t"}"#), 100),
            Ok(Read::Open)
        );
        assert_eq!(read(Some(&sealed(101)), 100), Ok(Read::Live));
        assert_eq!(read(Some(&sealed(100)), 100), Ok(Read::Expired));

        // A lease may end up to a lease plus the skew allowance (60 + 20 s) past now, and no further.
        assert_eq!(read(Some(&sealed(180)), 100), Ok(Read::Live));
        assert_eq!(read(Some(&sealed(181)), 100), Ok(Read::FarAhead { until: 181 }));
        assert_eq!(read(Some(&sealed(u64::MAX)), 100), Ok(Read::FarAhead { until: u64::MAX }));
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
            let mut items = vec![(
                "format".to_string(),
                "state".to_string(),
                crate::format::AWS_FORMAT.to_string(),
            )];
            items.extend(state.map(|state| ("trust-seal".to_string(), "state".to_string(), state)));
            crate::memory::MemoryRefStore::from_items(&items).unwrap()
        };
        let sealed = |until: u64| {
            format!(r#"{{"version":1,"state":"sealed","token":"t","sealed_until":{}}}"#, until)
        };

        assert!(reads_lifted(&store(None)).unwrap());
        assert!(reads_lifted(&store(Some(fixture_item("t").unwrap()))).unwrap());
        assert!(!reads_lifted(&store(Some(sealed(1)))).unwrap());
        assert!(!reads_lifted(&store(Some(sealed(u64::MAX)))).unwrap());
        assert!(
            reads_lifted(&store(Some(r#"{"version":2,"state":"lifted","token":"t"}"#.to_string())))
                .is_err()
        );
    }

    /// The sealed seal an install writes, byte for byte. The format fixture freezes only the lifted
    /// form, so this is what pins the sealed one: a change to it is a format change.
    #[test]
    fn a_sealed_seal_is_written_in_its_one_shape() {
        assert_eq!(
            sealed_under("11f7ed00-0000-4000-8000-000000000001", 1_780_000_060).unwrap(),
            r#"{"version":1,"state":"sealed","token":"11f7ed00-0000-4000-8000-000000000001","sealed_until":1780000060}"#
        );
        assert_eq!(sealed_item("t", 5).unwrap(), sealed_under("t", 5).unwrap());
        assert_eq!(read(Some(&sealed_under("t", 101).unwrap()), 100), Ok(Read::Live));
    }

    #[test]
    fn each_lifted_seal_carries_a_fresh_token() {
        assert_ne!(lifted().unwrap(), lifted().unwrap());
    }
}
