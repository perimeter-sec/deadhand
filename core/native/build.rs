// SPECTRE Cargo Build Script — Preserves compiled C tree-sitter grammar symbols in cdylib .dynsym
// SPDX-License-Identifier: MIT

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" && std::env::var("CARGO_FEATURE_TREESITTER").is_ok() {
        println!("cargo:rustc-cdylib-link-arg=-Wl,--export-dynamic-symbol=tree_sitter_*");
    }
}
