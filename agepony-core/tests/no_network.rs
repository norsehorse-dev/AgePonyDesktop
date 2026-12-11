#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The binary must make zero outbound connections. The cheapest way to keep
//! that true is to assert no networking crate is in the dependency tree at all,
//! so a transitive dependency cannot quietly add one.
//!
//! Skips cleanly if `cargo` is not on PATH.

use std::process::Command;

/// Crates that speak to a network, or pull in something that does.
const FORBIDDEN: &[&str] = &[
    "reqwest",
    "hyper",
    "ureq",
    "curl",
    "isahc",
    "surf",
    "attohttpc",
    "tonic",
    "native-tls",
    "rustls",
    "openssl",
    "tokio-tungstenite",
    "tungstenite",
    "quinn",
    "trust-dns-resolver",
    "hickory-resolver",
];

fn tree(package: &str) -> Option<String> {
    let out = Command::new(env!("CARGO"))
        .args([
            "tree",
            "-p",
            package,
            "--prefix",
            "none",
            "--no-dedupe",
            "-e",
            "normal",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn assert_clean(package: &str) {
    let Some(text) = tree(package) else {
        eprintln!("skipping {package}: could not run `cargo tree`");
        return;
    };

    let names: Vec<&str> = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();

    let found: Vec<&str> = FORBIDDEN
        .iter()
        .copied()
        .filter(|bad| names.iter().any(|n| n == bad))
        .collect();

    assert!(
        found.is_empty(),
        "{package} pulls in networking crates: {found:?}. \
         AgePony makes no outbound connections; find which dependency added these."
    );
}

#[test]
fn core_has_no_networking_crates() {
    assert_clean("agepony-core");
}

#[test]
fn desktop_has_no_networking_crates() {
    assert_clean("agepony-desktop");
}

/// The one place a socket is opened is `transfer.rs`, the local-network route
/// of a key transfer the user asks for. Nothing else in either crate may
/// reach for `std::net`; the screen that drives a transfer may name the
/// address types it hands to that module.
#[test]
fn only_the_transfer_module_opens_sockets() {
    const SOCKETS: &[&str] = &["TcpStream", "TcpListener", "UdpSocket", "ToSocketAddrs"];
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk(&root.join("src"), &mut files);
    walk(&root.join("../agepony-desktop/src"), &mut files);
    assert!(files.len() > 30, "the source tree was not found");
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        if file.ends_with("agepony-core/src/transfer.rs") {
            continue;
        }
        let is_screen = file.ends_with("agepony-desktop/src/panels/moving.rs");
        for word in SOCKETS {
            assert!(!text.contains(word), "{} uses {word}", file.display());
        }
        if !is_screen {
            assert!(
                !text.contains("std::net"),
                "{} uses std::net",
                file.display()
            );
        }
    }
}
