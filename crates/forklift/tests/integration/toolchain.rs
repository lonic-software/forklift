//! `rust-toolchain.toml` pins the Rust version every build uses. This holds the two places that
//! could name another one, the container image and the CI workflows, to it.

#[allow(dead_code)] // The half of the module that launches binaries is not used here.
use crate::common;

use common::repository_root;

fn read(path: &str) -> String {
    std::fs::read_to_string(repository_root().join(path)).unwrap()
}

#[test]
fn the_container_image_builds_with_the_pinned_rust() {
    let pin = read("rust-toolchain.toml");
    let channel = pin
        .lines()
        .find_map(|line| line.strip_prefix("channel = \"")?.strip_suffix('"'))
        .expect("the file names a channel");
    let image = format!("FROM rust:{}-bookworm AS build", channel);

    assert!(read("Dockerfile").lines().any(|line| line == image), "no line \"{}\"", image);
}

#[test]
fn no_workflow_picks_a_rust_version_of_its_own() {
    for entry in std::fs::read_dir(repository_root().join(".github/workflows")).unwrap() {
        let path = entry.unwrap().path();
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            let named_install = line
                .split_once("rustup toolchain install")
                .is_some_and(|(_, rest)| !rest.is_empty() && !rest.starts_with(" &&"));
            let picks = named_install
                || line.contains("rustup default")
                || line.contains("dtolnay/rust-toolchain");
            assert!(!picks, "{}: {}", path.display(), line.trim());
        }
    }
}
