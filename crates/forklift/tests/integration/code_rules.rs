//! `CLAUDE.md` gives every code rule as one line, because Claude Code loads that file into each
//! session, and `docs/guide/code-rules.md` holds the full text. One test keeps the two lists the
//! same; it says nothing about whether the code follows them. The other covers the one rule that
//! `bin/comment-report` enforces, the limit on the length of a comment.

use crate::common;

use common::repository_root;

/// The rules a page lists, as `P1. Title`, in page order: every line that starts with `open` and
/// goes on with a rule number, read up to `close`.
fn rules(page: &str, open: &str, close: &str) -> Vec<String> {
    page.lines()
        .filter_map(|line| line.strip_prefix(open))
        .filter(|rule| {
            let digits = rule.trim_start_matches(['D', 'P', 'S']);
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
    let expected: Vec<String> = [('D', 5), ('P', 8), ('S', 15)]
        .into_iter()
        .flat_map(|(letter, count)| (1..=count).map(move |n| format!("{}{}", letter, n)))
        .collect();
    assert_eq!(
        numbers, expected,
        "the guide's rules are not numbered D1 to D5, P1 to P8 and S1 to S15 in order"
    );
    assert_eq!(summary, guide, "CLAUDE.md (left) and docs/guide/code-rules.md (right) differ");
}

/// Unix only: the script is bash, and CI runs it on Linux.
#[cfg(unix)]
#[test]
fn the_comment_limit_fails_only_what_a_change_makes_too_long() {
    use std::ops::Range;
    use std::process::{Command, Output};

    let area = std::env::temp_dir().join(format!("forklift-comment-limit-{}", std::process::id()));
    let _ = forklift_core::util::file_utils::remove_dir_all(&area);
    std::fs::create_dir_all(area.join("bin")).unwrap();
    std::fs::copy(repository_root().join("bin/comment-report"), area.join("bin/comment-report"))
        .unwrap();

    // Without this machine's git settings, which may sign commits or run hooks.
    let run = |program: &str, args: &[&str]| -> Output {
        Command::new(program)
            .args(args)
            .current_dir(&area)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .unwrap()
    };
    let git = |args: &[&str]| {
        let identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
        let output = run("git", &[&identity, args].concat());
        assert!(output.status.success(), "git {:?}: {:?}", args, output);
    };
    // A comment of the `kept` old lines and `new` new ones above a function.
    let commit = |kept: Range<usize>, new: usize| {
        let old = kept.map(|n| format!("/// old {}\n", n));
        let text: String = old.chain((0..new).map(|n| format!("/// new {}\n", n))).collect();
        std::fs::write(area.join("a.rs"), text + "fn a() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "--allow-empty", "-m", "x"]);
    };
    git(&["init", "-q"]);

    // Lines before, lines kept, new lines, whether it passes.
    let cases = [
        (0, 0..0, 20, true),
        (0, 0..0, 21, false),
        (15, 0..15, 5, true),
        (15, 0..15, 14, false),
        (25, 0..24, 1, true),
        (25, 0..0, 25, false),
        (22, 0..20, 2, true),
        (22, 3..22, 2, true),
        (30, 0..20, 5, true),
    ];
    for (before, kept, new, passes) in cases {
        commit(0..before, 0);
        commit(kept.clone(), new);
        let output = run("bash", &["bin/comment-report", "--check", "HEAD^"]);
        assert_eq!(
            output.status.code(),
            Some(if passes { 0 } else { 1 }),
            "{} lines, then {:?} of them and {} new: {:?}",
            before,
            kept,
            new,
            output
        );
    }

    forklift_core::util::file_utils::remove_dir_all(&area).unwrap();
}
