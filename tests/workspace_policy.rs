//! Policy over the workspace members: only the crates that talk to the kernel may contain `unsafe`.

use std::fs;
use std::path::Path;

/// `overwire-ebpf` holds the BPF programs, and `overwire-common` the map key that userspace shares with them.
const UNSAFE_CODE_EXCEPTIONS: [&str; 2] = ["overwire-common", "overwire-ebpf"];

fn quoted_items(text: &str) -> Vec<&str> {
    text.split('"').skip(1).step_by(2).collect()
}

#[test]
fn every_member_outside_the_exceptions_forbids_unsafe_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let members = quoted_items(
        manifest
            .lines()
            .find(|line| line.starts_with("members = ["))
            .expect("the workspace lists its members"),
    );
    assert!(members.contains(&"."), "unexpected members: {members:?}");
    for exception in UNSAFE_CODE_EXCEPTIONS {
        assert!(members.contains(&exception), "stale exception {exception}");
    }
    for member in members {
        if UNSAFE_CODE_EXCEPTIONS.contains(&member) {
            continue;
        }
        let manifest = fs::read_to_string(root.join(member).join("Cargo.toml")).unwrap();
        assert!(
            manifest
                .lines()
                .any(|line| line == "unsafe_code = \"forbid\""),
            "{member} must forbid unsafe code"
        );
    }
}
