//! Builds the `overwire-ebpf` programs for `bpfel-unknown-none` when the `ebpf` feature is on.

use std::path::Path;

use anyhow::{anyhow, Context as _};
use aya_build::{Package, Toolchain};

fn main() -> anyhow::Result<()> {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return Ok(());
    }
    let metadata = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("cargo metadata")?;
    let ebpf = metadata
        .packages
        .iter()
        .find(|package| package.name.as_str() == "overwire-ebpf")
        .ok_or_else(|| anyhow!("overwire-ebpf is not a workspace member"))?;
    let root_dir = ebpf
        .manifest_path
        .parent()
        .ok_or_else(|| anyhow!("overwire-ebpf manifest has no parent directory"))?;
    let toolchain = pinned_toolchain(root_dir.as_std_path())?;
    aya_build::build_ebpf(
        [Package {
            name: ebpf.name.as_str(),
            root_dir: root_dir.as_str(),
            ..Default::default()
        }],
        Toolchain::Custom(&toolchain),
    )
}

/// Nightly named by `overwire-ebpf/rust-toolchain.toml`, which CI installs from the same file. The LLVM of `bpf-linker` must be at least that of the `rustc` it links for, so the nightly is a pinned date.
fn pinned_toolchain(root_dir: &Path) -> anyhow::Result<String> {
    let path = root_dir.join("rust-toolchain.toml");
    let text = std::fs::read_to_string(&path).with_context(|| path.display().to_string())?;
    text.lines()
        .find_map(|line| line.strip_prefix("channel = \"")?.strip_suffix('"'))
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("{} names no channel", path.display()))
}
