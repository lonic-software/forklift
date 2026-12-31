//! Every `--keep` flag a command prints with a value filled in is built in one place.
//!
//! A `lower` that is held or refused prints the command that drops what holds it. Run as printed,
//! that command must repeat the run's other resolutions, or it brings back the conflicts they
//! settled. `meta_tree::drop_keeps` is the one constructor that does so. This test finds every
//! production line that formats a `--keep` flag and fails when one appears outside the listed
//! functions, so a new drop site goes through the constructor instead of spelling its own flags.

use crate::source_scan::{differences, production_sites, workspace_root};

/// Every production function that formats a `--keep` flag, and why it may.
const SITES: &[(&str, &str, &str)] = &[
    ("crates/forklift-core/src/util/meta_tree.rs", "drop_keeps", "the constructor"),
    // A template with "<path>" in it, never a command of one run.
    ("crates/forklift/src/commands/lift.rs", "drop_hint", "a template"),
    // An example naming one of the conflicts, to be repeated "for each named path".
    ("crates/forklift/src/commands/lower.rs", "meta_conflict_refusal", "an example"),
    // The user's own --keep value, respelled with the "@" it lacked.
    ("crates/forklift/src/commands/lower.rs", "parse_keeps", "the user's value"),
    // The user's own --keep value, quoted in each of its five refusals.
    ("crates/forklift/src/commands/lower.rs", "parse_keeps", "the user's value, quoted"),
    ("crates/forklift/src/commands/lower.rs", "parse_keeps", "the user's value, quoted"),
    ("crates/forklift/src/commands/lower.rs", "parse_keeps", "the user's value, quoted"),
    ("crates/forklift/src/commands/lower.rs", "parse_keeps", "the user's value, quoted"),
    ("crates/forklift/src/commands/lower.rs", "parse_keeps", "the user's value, quoted"),
];

/// How many `--keep` flags a line formats: a `--keep ` followed by a word that holds a
/// placeholder (`{}`, `{name}`, `{:?}`), or by a string continued on the next line (`\`), which is
/// counted unread. A quoted value in a refusal (`\"--keep {}\"`) counts too, since nothing on the
/// line tells it from a printed flag whose whole value arrives through the placeholder: its
/// function is listed instead.
fn formatted_keeps(line: &str) -> usize {
    line.match_indices("--keep ")
        .filter(|(at, flag)| {
            let word = line[at + flag.len()..].split_whitespace().next().unwrap_or_default();
            word.contains('{') || word == "\\"
        })
        .count()
}

fn found_sites() -> Vec<(String, String)> {
    let crates: Vec<String> = std::fs::read_dir(workspace_root().join("crates"))
        .unwrap()
        .map(|entry| format!("crates/{}/src", entry.unwrap().file_name().to_string_lossy()))
        .filter(|dir| workspace_root().join(dir).is_dir())
        .collect();
    let dirs: Vec<&str> = crates.iter().map(String::as_str).collect();

    production_sites(&dirs, formatted_keeps)
}

/// The scan counts a formatted flag, quoted or not, and not a flag with nothing filled in.
#[test]
fn the_scan_finds_a_formatted_keep_flag() {
    assert_eq!(formatted_keeps(r#"format!("--keep @{}:{}=theirs", a, b)"#), 1);
    assert_eq!(
        formatted_keeps(r#"format!("lower --keep @haul:{}=theirs --keep {}=ours", a, b)"#),
        2
    );
    assert_eq!(formatted_keeps(r#"format!("\"--keep {}\" is not of the form", spec)"#), 1);
    assert_eq!(formatted_keeps(r#"format!("with \"--keep {} --confirm\"", spec)"#), 1);
    assert_eq!(formatted_keeps(r#""forklift lower --keep @kv:a=theirs --confirm""#), 0);
    assert_eq!(
        formatted_keeps(r#"format!("lower --keep @haul:{path}=theirs --keep @{name}:{:?}=ours")"#),
        2
    );
    assert_eq!(formatted_keeps(r#""forklift lower --keep \"#), 1);
    // A flag whose side arrives through its argument.
    assert_eq!(formatted_keeps(r#"format!("lower --keep {} --confirm", spec)"#), 1);
    assert_eq!(formatted_keeps(r#"format!("--keep {}", spec)"#), 1);
}

/// The production functions that format a `--keep` flag are exactly the listed ones. Revert:
/// format a drop's flag in any other production function, and this fails naming it.
#[test]
fn every_printed_keep_flag_is_built_by_the_constructor() {
    let expected: Vec<(&str, &str)> =
        SITES.iter().map(|(file, function, _)| (*file, *function)).collect();
    let (unlisted, gone) = differences(&found_sites(), &expected);

    assert!(
        unlisted.is_empty() && gone.is_empty(),
        "The functions that format a --keep flag changed. A printed drop goes through \
        meta_tree::drop_keeps, which repeats the run's other resolutions.\nFound but not listed: \
        {:?}\nListed but not found: {:?}",
        unlisted,
        gone
    );
}
