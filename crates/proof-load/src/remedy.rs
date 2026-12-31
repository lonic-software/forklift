//! Remedies a refusal names, extracted per subject in exactly three forms: a command of the
//! subject's own program (`forklift …`, or `git …` for a git subject), quoted or standing as a whole
//! text (a next_step that is nothing but the command); for forklift, a command of its server's
//! program (`forklift-server …`), the remote's operator's step, in the same two ways; and a
//! `remove "<path>"` instruction. Anything else is recorded as unextractable; the harness never
//! guesses at a remedy.
//!
//! A server command reaches a client with its warehouse as the `<warehouse>` placeholder, since a
//! server names none of its own directories over the wire. Extraction keeps the placeholder, and the
//! harness binds it ([`bind_operator`]) only where it serves that warehouse itself, so it holds the
//! referent as the remote's operator does.
//!
//! The text comes from a client's JSON error (its message and next_step), for a restarted server
//! from its stderr and its 503 bodies, and for git, which writes no JSON, from its stderr, one
//! line per text with any `hint: ` prefix taken off ([`texts`]).

use std::path::{Path, PathBuf};

use crate::scenario::Tool;
use crate::tool::Outcome;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Remedy {
    /// A command of the subject's own program, its arguments split on whitespace, without the
    /// leading program name.
    Command { arguments: Vec<String> },
    /// A command of the subject's server program, the remote's operator's step, its arguments split
    /// on whitespace without the leading program name, any `<warehouse>` still in place.
    Operator { arguments: Vec<String> },
    /// Remove one file.
    Remove { path: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Extracted {
    pub remedies: Vec<Remedy>,
    /// Quoted commands that could not be run as written, e.g. ones carrying a `<placeholder>`.
    pub unextractable: Vec<String>,
}

/// Every quoted span of `text`, in double quotes or backticks.
fn quoted(text: &str) -> Vec<(usize, &str)> {
    let mut spans = Vec::new();
    for quote in ['"', '`'] {
        let mut rest = text;
        let mut offset = 0;
        while let Some(open) = rest.find(quote) {
            let after = &rest[open + 1..];
            let Some(close) = after.find(quote) else { break };
            spans.push((offset + open, &after[..close]));
            let consumed = open + 1 + close + 1;
            offset += consumed;
            rest = &rest[consumed..];
        }
    }
    spans.sort();
    spans
}

/// The texts `outcome`'s remedies are extracted from, for a run of `tool`: forklift's JSON error,
/// message and next_step; git's stderr, one line per text, a `hint: ` prefix taken off, so a hint
/// line that is nothing but a command stands as a whole text.
pub fn texts(tool: Tool, outcome: &Outcome) -> Vec<String> {
    match tool {
        Tool::Forklift => outcome.remedy_texts().into_iter().map(str::to_string).collect(),
        Tool::Git | Tool::GitTuned => String::from_utf8_lossy(&outcome.stderr)
            .lines()
            .map(|line| line.strip_prefix("hint:").unwrap_or(line).trim().to_string())
            .filter(|line| !line.is_empty())
            .collect(),
    }
}

/// The program name a command of `tool` starts with, followed by its space.
fn program(tool: Tool) -> &'static str {
    match tool {
        Tool::Forklift => "forklift ",
        Tool::Git | Tool::GitTuned => "git ",
    }
}

/// The program name the subject's server's commands start with, followed by its space: only
/// forklift has one.
fn server_program(tool: Tool) -> Option<&'static str> {
    match tool {
        Tool::Forklift => Some("forklift-server "),
        Tool::Git | Tool::GitTuned => None,
    }
}

/// The placeholder a server command names its warehouse by when a client relays it.
pub const WAREHOUSE: &str = "<warehouse>";

/// Extracts the remedies `texts` name for a run of `tool`, in the order they appear: only commands
/// of the subject's own program and its server's, so a git command a forklift refusal mentions is
/// never run, nor the reverse.
pub fn extract(tool: Tool, texts: &[&str]) -> Extracted {
    let program = program(tool);
    let server = server_program(tool);
    let mut extracted = Extracted { remedies: Vec::new(), unextractable: Vec::new() };

    // `span` as a command of `program`, or of the server's when `operator`: a placeholder makes it
    // unextractable, except a server command's `<warehouse>` as the value of its `--root`.
    let command = |span: &str, operator: bool, extracted: &mut Extracted| {
        let prefix = if operator { server.unwrap_or_default() } else { program };
        let arguments: Vec<String> =
            span.trim_start_matches(prefix).split_whitespace().map(str::to_string).collect();
        let templated = arguments.iter().enumerate().any(|(at, argument)| {
            (argument.contains('<') || argument.contains('{'))
                && !(operator && argument == WAREHOUSE && at > 0 && arguments[at - 1] == "--root")
        });
        // `serve` is the server itself, which the operator's remedy stops and starts again around
        // its command: never a step of it.
        if arguments.is_empty()
            || templated
            || (operator && arguments.iter().any(|argument| argument == "serve"))
        {
            extracted.unextractable.push(span.to_string());
        } else if operator {
            extracted.remedies.push(Remedy::Operator { arguments });
        } else {
            extracted.remedies.push(Remedy::Command { arguments });
        }
    };
    let kind = |span: &str| {
        if span.starts_with(program) {
            Some(false)
        } else {
            server.filter(|server| span.starts_with(server)).map(|_| true)
        }
    };

    for text in texts {
        // A whole text that is one command, as a next_step often is: its field delimits it the way
        // quotes delimit one inside prose.
        let whole = text.trim();
        if let Some(operator) = kind(whole).filter(|_| !whole.contains(['"', '`'])) {
            command(whole, operator, &mut extracted);
            continue;
        }
        for (start, span) in quoted(text) {
            if let Some(operator) = kind(span) {
                command(span, operator, &mut extracted);
            } else if text[..start].to_ascii_lowercase().trim_end().ends_with("remove")
                && !span.is_empty()
            {
                extracted.remedies.push(Remedy::Remove { path: PathBuf::from(span) });
            }
        }
    }

    extracted.remedies.dedup();
    extracted
}

/// An operator remedy's arguments with its warehouse bound to `root`, the warehouse the harness
/// serves: each `<warehouse>`, which extraction admits only as the value of `--root`. None when it
/// names no warehouse at all, since a server command with no root would act on whatever the
/// harness's own folder holds. None too where the harness cannot stop a server as its operator
/// does ([`crate::tool::Served::stop`], Unix only): the step is then not run, never run over a
/// server killed hard.
pub fn bind_operator(arguments: &[String], root: &Path) -> Option<Vec<String>> {
    bind_operator_when(arguments, root, cfg!(unix))
}

/// [`bind_operator`] with whether a server can be stopped gracefully given, so both arms are tested
/// on every platform.
fn bind_operator_when(arguments: &[String], root: &Path, stoppable: bool) -> Option<Vec<String>> {
    (stoppable && arguments.iter().any(|argument| argument == WAREHOUSE)).then(|| {
        arguments
            .iter()
            .map(
                |argument| {
                    if argument == WAREHOUSE {
                        root.display().to_string()
                    } else {
                        argument.clone()
                    }
                },
            )
            .collect()
    })
}

/// The path the harness may remove for a remove remedy, if any: only one inside one of the run's
/// own roots (the scratch root, and a work tree moved off it), each judged as [`removable_under`].
pub fn removable(path: &Path, run_roots: &[&Path]) -> Option<PathBuf> {
    run_roots.iter().find_map(|root| removable_under(path, root))
}

/// Carries out a remove remedy, the same in every lane: the path judged as [`removable`], and
/// removed when it is a file there. Returns the step as it is recorded in outside knowledge, saying
/// why when it was not carried out, and whether a file was removed.
pub fn remove(path: &Path, run_roots: &[&Path]) -> (String, bool) {
    let Some(judged) = removable(path, run_roots) else {
        return (format!("remove {} (outside the run root; not run)", path.display()), false);
    };
    match std::fs::symlink_metadata(&judged) {
        Err(_) => (format!("remove {} (nothing there; not run)", path.display()), false),
        Ok(metadata) if metadata.is_dir() => (
            format!("remove {} (a folder, and a remedy removes one file; not run)", path.display()),
            false,
        ),
        Ok(_) => {
            #[allow(clippy::disallowed_methods)]
            // a removal a refusal named, judged inside the run's roots; no retry is wanted
            let removed = std::fs::remove_file(&judged);
            match removed {
                Ok(()) => (format!("remove {}", path.display()), true),
                Err(error) => (format!("remove {} (failed: {})", path.display(), error), false),
            }
        }
    }
}

/// The path the harness may remove under one run root, if any: only one inside it, judged at
/// path-component boundaries, so a root of `/s` covers `/s/wh` but not `/srv/wh`.
/// A tool may print the path resolved (`/private/var/…` for `/var/…` on macOS, `\\?\C:\…` on
/// Windows), so a path that is not under the root as given is judged again with both resolved,
/// and then the resolved path is the one returned: what is removed is exactly what was judged,
/// never a link outside the root that resolves into it.
pub fn removable_under(path: &Path, run_root: &Path) -> Option<PathBuf> {
    let under = |path: &Path, root: &Path| {
        path.is_absolute()
            && path.starts_with(root)
            && path != root
            && !path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
    };
    if under(path, run_root) {
        return Some(path.to_path_buf());
    }
    // A path already gone is resolved through its folder, so a resolved spelling of it is still
    // judged inside the root it is in, and then found to be gone.
    let resolved = std::fs::canonicalize(path)
        .ok()
        .or_else(|| Some(std::fs::canonicalize(path.parent()?).ok()?.join(path.file_name()?)))?;
    let root = std::fs::canonicalize(run_root).ok()?;
    under(&resolved, &root).then_some(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client's own two forms, as Forklift writes them, extracted in order.
    ///
    /// Revert: drop the backtick quote → the second command is lost; drop the `remove` form → the
    /// lock path is lost.
    #[test]
    fn both_forms_are_extracted() {
        let message = "the store is locked by process 42, which is no longer running, remove \"/s/wh/.forklift/store.lock\" and try again.";
        let next_step = "Run \"forklift heal\", then `forklift store compact --all`.";
        assert_eq!(
            extract(Tool::Forklift, &[message, next_step]).remedies,
            vec![
                Remedy::Remove { path: PathBuf::from("/s/wh/.forklift/store.lock") },
                Remedy::Command { arguments: vec!["heal".to_string()] },
                Remedy::Command {
                    arguments: vec![
                        "store".to_string(),
                        "compact".to_string(),
                        "--all".to_string()
                    ]
                },
            ]
        );
    }

    /// Revert: run a templated command as written → `load -- <path>` would be executed.
    #[test]
    fn a_templated_command_is_unextractable_not_guessed() {
        let extracted = extract(
            Tool::Forklift,
            &["Run \"forklift load -- <path>\" for each folder, or ask an admin."],
        );
        assert!(extracted.remedies.is_empty());
        assert_eq!(extracted.unextractable, vec!["forklift load -- <path>"]);
    }

    /// A next_step that is nothing but a command is that command; a prose sentence that merely
    /// starts with the word is not, and neither is an unquoted command inside a sentence.
    ///
    /// Revert: drop the whole-text form → `forklift shift main`, the remedy for a bay behind its
    /// pallet, is never run.
    #[test]
    fn a_next_step_that_is_a_command_is_extracted() {
        assert_eq!(
            extract(
                Tool::Forklift,
                &["This bay is behind pallet \"main\".", "forklift shift main"]
            )
            .remedies,
            vec![Remedy::Command { arguments: vec!["shift".to_string(), "main".to_string()] }]
        );
        assert!(extract(Tool::Forklift, &["Run forklift heal, when done."]).remedies.is_empty());
        assert_eq!(
            extract(Tool::Forklift, &["forklift shift <pallet>"]).unextractable,
            vec!["forklift shift <pallet>"]
        );
    }

    /// Git's remedies come from its stderr, one line per text with a `hint: ` prefix taken off;
    /// each subject runs only commands of its own program, so a git command a forklift message
    /// mentions is never run, nor the reverse.
    ///
    /// Revert: keep the `hint:` prefix → the whole-line command is lost; extract `forklift` for
    /// git → the forklift command in a git hint would be run as git.
    #[test]
    fn each_subject_extracts_only_its_own_commands() {
        let stderr = b"error: cannot lock ref 'refs/heads/main'\nhint: git gc --prune=now\nhint:\nhint: or run `forklift heal`\n".to_vec();
        let outcome =
            Outcome { arguments: vec![], exit: Some(1), stdout: vec![], stderr, failure: None };
        let texts = super::texts(Tool::Git, &outcome);
        assert_eq!(
            texts,
            [
                "error: cannot lock ref 'refs/heads/main'",
                "git gc --prune=now",
                "or run `forklift heal`"
            ]
        );
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        assert_eq!(
            extract(Tool::Git, &texts).remedies,
            vec![Remedy::Command { arguments: vec!["gc".to_string(), "--prune=now".to_string()] }]
        );
        assert_eq!(
            extract(Tool::Forklift, &texts).remedies,
            vec![Remedy::Command { arguments: vec!["heal".to_string()] }]
        );
        assert_eq!(
            extract(Tool::GitTuned, &["git checkout -- <path>"]).unextractable,
            vec!["git checkout -- <path>"]
        );
        // Forklift's remedies are its failure document's alone, never its stderr.
        let stray = Outcome { stderr: b"forklift heal".to_vec(), ..outcome };
        assert!(super::texts(Tool::Forklift, &stray).is_empty());
    }

    /// The client's relay of a server's 503 names the operator's repair with its warehouse as a
    /// placeholder: extracted as an operator remedy with the placeholder kept, the only one that
    /// survives extraction. Any other placeholder, or `<warehouse>` anywhere but as `--root`'s
    /// value, is unextractable; a git subject never extracts a server command.
    ///
    /// Revert: admit any placeholder in an operator command → `withhold add … <hash>` would be run;
    /// drop the `--root` position check → `<warehouse>` as a positional argument would be bound;
    /// admit `serve` → the server would be run as a command that never exits.
    #[test]
    fn an_operator_remedy_keeps_only_its_warehouse_placeholder() {
        let relayed = "Ask the remote's operator to repair it where the warehouse is served from (\"forklift-server tombstone repair --root <warehouse>\"); nothing here can.";
        let extracted = extract(Tool::Forklift, &[relayed]);
        assert_eq!(
            extracted.remedies,
            vec![Remedy::Operator {
                arguments: vec![
                    "tombstone".into(),
                    "repair".into(),
                    "--root".into(),
                    "<warehouse>".into()
                ]
            }]
        );
        assert!(extracted.unextractable.is_empty());
        assert_eq!(
            extract(Tool::Forklift, &["forklift-server withhold repair --root <warehouse>"])
                .remedies,
            vec![Remedy::Operator {
                arguments: vec![
                    "withhold".into(),
                    "repair".into(),
                    "--root".into(),
                    "<warehouse>".into()
                ]
            }]
        );
        for templated in [
            "forklift-server withhold add --root <warehouse> <hash> --statement <statement>",
            "forklift-server tombstone repair <warehouse>",
            "forklift-server tombstone repair --root <root>",
            "forklift-server serve --root <warehouse>",
            "forklift-server --root <warehouse> serve",
        ] {
            let extracted = extract(Tool::Forklift, &[templated]);
            assert!(extracted.remedies.is_empty(), "{}", templated);
            assert_eq!(extracted.unextractable, vec![templated]);
        }
        assert!(extract(Tool::Git, &[relayed]).remedies.is_empty());
        assert!(
            extract(Tool::GitTuned, &["forklift-server tombstone repair --root <warehouse>"])
                .remedies
                .is_empty()
        );
    }

    /// Revert: bind a remedy with no placeholder → a server command over no named warehouse would
    /// run; ignore whether the server can be stopped → off Unix the step would fail the lane.
    #[test]
    fn an_operator_remedy_binds_only_its_warehouse() {
        let arguments: Vec<String> =
            ["tombstone", "repair", "--root", WAREHOUSE].map(String::from).to_vec();
        assert_eq!(
            bind_operator_when(&arguments, Path::new("/s/0001-lane/host"), true),
            Some(["tombstone", "repair", "--root", "/s/0001-lane/host"].map(String::from).to_vec())
        );
        assert_eq!(
            bind_operator_when(
                &["tombstone".to_string(), "repair".to_string()],
                Path::new("/s/host"),
                true
            ),
            None
        );
        assert_eq!(
            bind_operator_when(&arguments, Path::new("/s/host"), false),
            None,
            "a server that cannot be asked to stop is not operated on"
        );
        assert_eq!(
            bind_operator(&arguments, Path::new("/s/host")),
            bind_operator_when(&arguments, Path::new("/s/host"), cfg!(unix)),
            "only Unix can ask a server to stop"
        );
    }

    /// A quoted path that no `remove` precedes is not a remedy.
    #[test]
    fn a_quoted_path_alone_is_not_a_remedy() {
        assert!(
            extract(Tool::Forklift, &["could not read \"/s/wh/.forklift/trust\": damaged"])
                .remedies
                .is_empty()
        );
    }

    /// Revert: compare as strings → `/srv/wh` passes under `/s`; allow `..` → an escape passes.
    #[cfg(unix)]
    #[test]
    fn only_paths_under_the_run_root_are_removable_under() {
        let root = Path::new("/s");
        assert_eq!(
            removable_under(Path::new("/s/wh/.forklift/store.lock"), root),
            Some(PathBuf::from("/s/wh/.forklift/store.lock"))
        );
        assert_eq!(removable_under(Path::new("/srv/wh/.forklift/store.lock"), root), None);
        assert_eq!(removable_under(Path::new("/s/../home/user/file"), root), None);
        assert_eq!(removable_under(Path::new("/s"), root), None);
        assert_eq!(removable_under(Path::new("wh/.forklift/store.lock"), root), None);
    }

    /// A run with its work tree moved off the scratch root may remove under either root, and
    /// nowhere else: not beside the moved work tree, not the moved folder itself.
    ///
    /// Revert: judge against the scratch root only → a lock in the moved work tree is refused, so a
    /// named working remedy grades as none; admit the moved folder's parent → a sibling passes.
    #[cfg(unix)]
    #[test]
    fn a_moved_work_tree_is_a_second_run_root() {
        let roots = [Path::new("/s"), Path::new("/fold/0001-x-work")];
        assert_eq!(
            removable(Path::new("/s/host/.forklift/serve.lock"), &roots),
            Some(PathBuf::from("/s/host/.forklift/serve.lock"))
        );
        assert_eq!(
            removable(Path::new("/fold/0001-x-work/.forklift/store.lock"), &roots),
            Some(PathBuf::from("/fold/0001-x-work/.forklift/store.lock"))
        );
        assert_eq!(removable(Path::new("/fold/0002-y-work/.forklift/store.lock"), &roots), None);
        assert_eq!(removable(Path::new("/fold/0001-x-work"), &roots), None);
        assert_eq!(removable(Path::new("/fold"), &roots), None);
        assert_eq!(removable(Path::new("/s/x"), &roots[..1]), Some(PathBuf::from("/s/x")));
        assert_eq!(removable(Path::new("/fold/0001-x-work/x"), &roots[..1]), None);
    }

    /// A path the tool printed resolved, through a link in the root as given, is still under it;
    /// one resolving outside the root is not; and a link outside the root that resolves into it is
    /// judged, and removed, as where it resolves, never as itself.
    ///
    /// Revert: compare only as given → the resolved path is refused, so a named working remedy
    /// grades as none; return the path as given → the outside link is what gets removed.
    #[cfg(unix)]
    #[test]
    fn a_resolved_path_under_the_root_is_removable_under() {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let base = std::env::temp_dir().join(format!(
            "proof-load-remedy-{}-{}",
            std::process::id(),
            nanos
        ));
        let real = base.join("real");
        std::fs::create_dir_all(real.join("wh")).unwrap();
        std::fs::write(real.join("wh/store.lock"), b"").unwrap();
        std::fs::write(base.join("elsewhere"), b"").unwrap();
        std::os::unix::fs::symlink(&real, base.join("link")).unwrap();
        let root = base.join("link");
        let printed = std::fs::canonicalize(real.join("wh/store.lock")).unwrap();
        assert_eq!(removable_under(&printed, &root), Some(printed.clone()));
        assert_eq!(
            removable_under(&std::fs::canonicalize(base.join("elsewhere")).unwrap(), &root),
            None
        );
        let outside = base.join("outside-link");
        std::os::unix::fs::symlink(real.join("wh/store.lock"), &outside).unwrap();
        assert_eq!(removable_under(&outside, &root), Some(printed));
    }

    /// A removal is carried out only on a file inside a run root, and every one is recorded, with
    /// why when it was not carried out.
    ///
    /// Revert: record only removals carried out → the folder, the missing file and the outside
    /// path leave no step.
    #[test]
    fn every_removal_is_recorded() {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!(
            "proof-load-remove-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(root.join("folder")).unwrap();
        std::fs::write(root.join("serve.lock"), "").unwrap();
        let roots = [root.as_path()];
        let (step, done) = remove(&root.join("serve.lock"), &roots);
        assert_eq!((step, done), (format!("remove {}", root.join("serve.lock").display()), true));
        assert!(!root.join("serve.lock").exists());
        for (path, why) in [
            (root.join("folder"), "a folder"),
            (root.join("serve.lock"), "nothing there"),
            (PathBuf::from("/elsewhere/lock"), "outside the run root"),
        ] {
            let (step, done) = remove(&path, &roots);
            assert!(
                !done
                    && step.starts_with(&format!("remove {} (", path.display()))
                    && step.contains(why),
                "{}",
                step
            );
        }
        assert!(root.join("folder").is_dir());
        // Gone, and printed resolved (/private/var/… for /var/… on macOS): still inside the root.
        let resolved = std::fs::canonicalize(&root).unwrap().join("gone.lock");
        let (step, done) = remove(&resolved, &roots);
        assert!(!done && step.contains("nothing there"), "{}", step);
        #[allow(clippy::disallowed_methods)] // the test's own temp folder
        let _ = std::fs::remove_dir_all(&root);
    }
}
