//! Sealing a warehouse as an install does, for a test that calls one of the store's anchor writers
//! itself: each anchor write lifts the seal it was handed, on condition that the seal item still
//! holds that seal's bytes.

use std::time::{SystemTime, UNIX_EPOCH};

use forklift_aws_lambda::format::gate;
use forklift_aws_lambda::head::{
    TRUST_SEAL_LEASE_SECONDS, trust_seal_fixture_item, trust_seal_sealed_item,
};
use forklift_aws_lambda::reissue::request_token;
use forklift_aws_lambda::store::{ItemKey, ItemWrite, RedactionWrite, RefStore, SealLift};

/// A seal planted in the store, and the lifted bytes an anchor write replaces it with.
pub struct PlantedSeal {
    pub sealed: String,
    pub lifted: String,
}

impl PlantedSeal {
    /// The lift an anchor write makes of this seal.
    pub fn lift(&self) -> SealLift<'_> {
        SealLift { sealed: &self.sealed, lifted: &self.lifted }
    }
}

/// Seal `refs` for one lease under a fresh token, over whatever its seal item holds, through the
/// store's own write path. The lift writes a lifted seal under `lifted_token`.
pub fn plant_seal(refs: &(impl RefStore + ?Sized), lifted_token: &str) -> PlantedSeal {
    let stored = refs.get_item(ItemKey::TrustSeal).expect("read the trust seal");
    let now =
        SystemTime::now().duration_since(UNIX_EPOCH).expect("a clock after the epoch").as_secs();
    let sealed = trust_seal_sealed_item(&request_token(), now + TRUST_SEAL_LEASE_SECONDS)
        .expect("encode a seal");
    let fence = gate(refs).expect("the warehouse is served");

    let written = refs
        .put_items(
            &[ItemWrite { key: ItemKey::TrustSeal, state: &sealed, expected: stored.as_deref() }],
            &fence,
        )
        .expect("plant the trust seal");
    assert_eq!(written, RedactionWrite::Written);

    PlantedSeal {
        sealed,
        lifted: trust_seal_fixture_item(lifted_token).expect("encode a lifted seal"),
    }
}
