//! `CLAUDE.md` gives every code rule as one line, because Claude Code loads that file into each
//! session, and `docs/guide/code-rules.md` holds the full text. This test keeps the two lists the
//! same; it says nothing about whether the code follows them.

#[allow(dead_code)] // The half of the module that launches binaries is not used here.
use crate::common;

use common::repository_root;

/// The rules a page lists, as `P1. Title`, in page order: every line that starts with `open` and
/// goes on with a rule number, read up to `close`.
fn rules(page: &str, open: &str, close: &str) -> Vec<String> {
    page.lines()
        .filter_map(|line| line.strip_prefix(open))
        .filter(|rule| {
            let digits = rule.trim_start_matches(['P', 'S']);
            digits.len() + 1 == rule.len() && digits.starts_with(|c: char| c.is_ascii_digit())
        })
        .map(|rule| rule.split(close).next().unwrap().trim_end().to_string())
        .collect()
}

#[test]
fn claude_md_and_the_guide_list_the_same_rules() {
    let read = |path: &str| std::fs::read_to_string(repository_root().join(path)).unwrap();
    let guide = rules(&read("docs/guide/code-rules.md"), "### ", "\n");
    let summary = rules(&read("CLAUDE.md"), "- **", ".**");

    let numbers: Vec<&str> = guide.iter().map(|rule| rule.split('.').next().unwrap()).collect();
    let expected: Vec<String> =
        (1..=8).map(|n| format!("P{}", n)).chain((1..=14).map(|n| format!("S{}", n))).collect();
    assert_eq!(
        numbers, expected,
        "the guide's rules are not numbered P1 to P8 and S1 to S14 in order"
    );
    assert_eq!(summary, guide, "CLAUDE.md (left) and docs/guide/code-rules.md (right) differ");
}
