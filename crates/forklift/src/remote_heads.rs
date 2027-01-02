use crate::output;
use forklift_core::error;
use forklift_core::util::held_heads;
use forklift_core::util::office_utils::TrustReadMode;
use forklift_core::util::progress_utils::Progress;
use forklift_core::util::remote_keeps::RemoteHeld;
use forklift_core::util::remote_utils::{self, RemoteClient};
use std::collections::HashSet;

/// The configured remote after its handshake, for a command that frees what its history reaches.
/// Its heads are only its word for that history, so nothing is freed before
/// [`RemoteHistory::confirm`].
pub(crate) struct RemoteHistory {
    client: RemoteClient,

    /// The heads whose history the remote holds (see [`held_by_remote`]).
    pub heads: Vec<String>,

    /// The content the remote withholds, redacted or has not decided, from that handshake
    /// ([`WarehouseInfo::unserved`]): it may not serve it although its heads name it, so a copy here
    /// is never freed on the remote's account.
    ///
    /// [`WarehouseInfo::unserved`]: forklift_core::model::remote::WarehouseInfo::unserved
    withheld: HashSet<String>,
}

impl RemoteHistory {
    /// Ask the remote which of `candidates` it can serve whole, each read back for the answer: a
    /// damaged remote lists the heads of history it can no longer serve, and holds copies it can no
    /// longer read. Call it with no hold on the store, since the remote reads for as long as the
    /// candidates are large.
    ///
    /// The handshake is then repeated, and what it lists as not served is withheld too: the remote
    /// may delete content it withheld or redacted while it was being asked. Nothing covers a copy
    /// the remote loses after its answer in any other way.
    ///
    /// # Returns
    /// * `Err(String)` - If the remote does not answer; the message ends with `note`.
    pub async fn confirm(
        self,
        candidates: Vec<String>,
        note: &str,
        progress: &Progress,
    ) -> Result<RemoteHeld, String> {
        progress.status("Asking the remote which objects it can still read");
        let confirmed = self
            .client
            .intact_objects(&candidates, progress)
            .await
            .map_err(|e| error::append_to_message(e, note))?;
        let info = self
            .client
            .fetch_info_resending()
            .await
            .map_err(|e| error::append_to_message(e, note))?;
        let mut withheld = self.withheld;
        withheld.extend(info.unserved());

        Ok(RemoteHeld { heads: self.heads, withheld, confirmed })
    }
}

/// The heads whose history the configured remote holds, for a command that frees what that history
/// reaches (`scope prune`, `store evict`), and the content it does not serve: its pallet heads, and
/// for each pallet deleted there the head its tombstone keeps, from a handshake whose trust is
/// judged as a lower would judge it but adopts nothing, and the earlier heads of the held-heads
/// record that the remote confirms its pallets still reach. The caller frees only what these heads
/// reach and the remote then confirms it can serve, so it never runs without them: an unreachable
/// or untrusted remote refuses before anything changes.
///
/// A handshake with no withheld or redacted list is read as listing nothing, as for an origin move:
/// what the head does not report is something this cannot see.
///
/// A recorded head counts only when the remote answers that it holds it, so the record never frees
/// more than the current heads alone unless the remote affirms it; when the confirmation cannot be
/// had, the caller frees what the current heads alone allow, and this warns which pallet went
/// unanswered.
///
/// # Arguments
/// * `note` - Appended to every refusal: why the command asks, and that nothing was changed.
///
/// # Returns
/// * `Ok(RemoteHistory)` - The head of every pallet the remote holds or keeps a tombstone of, and the
///   confirmed recorded heads, beside the hashes its handshake lists withheld or redacted.
/// * `Err(String)`     - If no remote is configured, a partial warehouse's remote is not its
///   origin, it cannot be reached, its trust state is refused, or the held-heads record does not
///   parse; the message ends with `note`.
pub(crate) async fn held_by_remote(note: &str) -> Result<RemoteHistory, String> {
    let client =
        RemoteClient::for_warehouse().map_err(|e| error::append_to_message(e.into(), note))?;
    let info = client.fetch_info().await.map_err(|e| error::append_to_message(e, note))?;
    remote_utils::check_remote_trust(&client, &info, None, TrustReadMode::Checked)
        .map_err(|e| error::append_to_message(e, note))?;

    // A deleted pallet's tombstone keeps its history on the remote as a live ref would.
    let held = info.held_pallet_heads();
    let confirmation = held_heads::confirmed_heads(&client, &held)
        .await
        .map_err(|e| error::append_to_message(e, note))?;
    for (pallet, why) in &confirmation.unanswered {
        output::warn_holds_unanswered(pallet, why);
    }

    let withheld = info.unserved();
    let heads = held.into_values().chain(confirmation.heads).collect();

    Ok(RemoteHistory { client, heads, withheld })
}
