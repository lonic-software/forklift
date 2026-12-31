//! The warehouse the AWS item fixtures freeze, written through either store: `aws_format.rs` freezes
//! and checks it on [`MemoryRefStore`](forklift_aws_lambda::memory::MemoryRefStore), and
//! `aws_integration.rs` checks that `DynamoRefStore` writes the same items. One body, so the fixture
//! holds what DynamoDB stores, not only what the fake does.

use std::path::PathBuf;

use forklift_aws_lambda::format::{AWS_FORMAT, gate};
use forklift_aws_lambda::head::redaction_record;
use forklift_aws_lambda::reissue::request_token;
use forklift_aws_lambda::store::{
    CasOutcome, ExpectedHead, ItemKey, ItemWrite, OfficePrecondition, RedactionWrite,
    RedactionsPrecondition, RefStore, TrustOutcome,
};
use forklift_aws_lambda::withheld::{self, WithheldItem};

#[path = "seals.rs"]
pub mod seals;
use forklift_core::model::remote::TrustAnchorDto;
use forklift_core::util::office_utils::OFFICE_PALLET_NAME;
use forklift_core::util::pallet_utils::PalletNamespace;

pub fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn items_path(format: u32) -> PathBuf {
    fixtures_root().join(format!("aws-format-{}", format)).join("items")
}

/// The current AWS format's frozen items.
pub fn frozen_items() -> Vec<(String, String, String)> {
    read_items(&items_path(AWS_FORMAT))
}

/// The items a fixture file lists, one per line: sort key, attribute and value, tab-separated.
pub fn read_items(path: &PathBuf) -> Vec<(String, String, String)> {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("no AWS fixture at {}: {}", path.display(), e))
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.splitn(3, '\t');
            let mut field = || {
                fields
                    .next()
                    .unwrap_or_else(|| panic!("an item line has three fields: {}", line))
                    .to_string()
            };
            (field(), field(), field())
        })
        .collect()
}

pub fn hash(digit: char) -> String {
    digit.to_string().repeat(64)
}

/// The token of the lifted trust seal the fixture warehouse holds, so its bytes are fixed: the anchor
/// write lifts its install's seal to it.
pub const SEAL_TOKEN: &str = "11f7ed00-0000-4000-8000-000000000000";

/// The withheld items the fixture warehouse holds, by hash: one settled as a blob the store lacked
/// and whose deletion is done, one settled as a recipe, held by a deletion, and one settled as
/// naming no file's content. Together they write every field of the record.
pub fn withheld_items() -> Vec<(String, WithheldItem)> {
    let statement = "Withheld at the request of its rights holder.";
    let item =
        |withheld_at| WithheldItem { settled: true, ..WithheldItem::new(statement, withheld_at) };

    vec![
        (
            hash('c'),
            WithheldItem {
                absent: true,
                kept: true,
                swept: true,
                deleted: true,
                ..item(1_780_000_002)
            },
        ),
        (
            hash('d'),
            WithheldItem {
                recipe: true,
                swept: true,
                chunks: Some(hash('e')),
                recipe_deleted: true,
                lease_until: Some(1_780_000_300),
                ..item(1_780_000_003)
            },
        ),
        (hash('f'), WithheldItem { never_applies: true, ..item(1_780_000_004) }),
    ]
}

/// Write a warehouse holding the format, a live pallet, a deleted one, the office pallet, the
/// trust anchor, planted under a seal its write lifts to fixed bytes ([`SEAL_TOKEN`]), an applied redaction's item,
/// which records a holder, the chunk deletion's ledger and fence, and the [`withheld_items`] with their witnesses. Each
/// goes through the store's own write paths, each with its own request token as a Lambda's are
/// (DynamoDB refuses a token reused for a different transaction).
pub fn populate(refs: &impl RefStore) {
    let fence = || gate(refs).expect("the fixture warehouse is served");
    let set = |namespace, name, new: &str| {
        let outcome = refs
            .compare_and_set_head(
                namespace,
                name,
                ExpectedHead::Unborn,
                new,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                &fence(),
                &request_token(),
            )
            .unwrap();
        assert!(matches!(outcome, CasOutcome::Committed), "{:?}", outcome);
    };

    set(PalletNamespace::User, "main", &hash('1'));
    set(PalletNamespace::User, "gone", &hash('2'));
    set(PalletNamespace::Meta, OFFICE_PALLET_NAME, &hash('3'));

    let deleted = refs
        .delete_head(
            PalletNamespace::User,
            "gone",
            &hash('2'),
            OfficePrecondition::NotConsumed,
            None,
            &fence(),
            &request_token(),
        )
        .unwrap();
    assert!(matches!(deleted, CasOutcome::Committed), "{:?}", deleted);

    let anchor = TrustAnchorDto {
        genesis: hash('4'),
        enabled_at: 1_780_000_000,
        boundary: vec![hash('5')],
        prior_genesis: Some(hash('6')),
        adopts: Some(hash('7')),
    };
    let seal = seals::plant_seal(refs, SEAL_TOKEN);
    let trust = refs
        .put_trust_if_absent(&anchor.to_anchor(), seal.lift(), &fence(), &request_token())
        .unwrap();
    assert!(matches!(trust, TrustOutcome::Established), "{:?}", trust);

    let record = redaction_record(true, &[("gone".to_string(), hash('2'))], Some(1_780_000_001));
    let written = refs.put_redaction(&hash('8'), &record, None, &fence()).unwrap();
    assert!(matches!(written, RedactionWrite::Written), "{:?}", written);

    let (ledger, chunk_fence) =
        forklift_aws_lambda::head::chunk_fixture_items([&hash('9'), &hash('a'), &hash('b')])
            .unwrap();
    let writes = [
        ItemWrite { key: ItemKey::ChunkLedger, state: &ledger, expected: None },
        ItemWrite { key: ItemKey::ChunkFence, state: &chunk_fence, expected: None },
    ];
    let written = refs.put_items(&writes, &fence()).unwrap();
    assert!(matches!(written, RedactionWrite::Written), "{:?}", written);

    for (hash, item) in withheld_items() {
        let state = withheld::encode(&item);
        let writes = [
            ItemWrite { key: ItemKey::Withheld(&hash), state: &state, expected: None },
            ItemWrite {
                key: ItemKey::WithheldWitness(&hash),
                state: &withheld::encode_witness(),
                expected: None,
            },
        ];
        let written = refs.put_items(&writes, &fence()).unwrap();
        assert!(matches!(written, RedactionWrite::Written), "{:?}", written);
    }
}
