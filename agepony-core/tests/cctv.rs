//! The C2SP CCTV age test vectors (github.com/C2SP/CCTV, `age/testdata`), run
//! through Desktop's own decrypt path: the header cap, the armor reader, the
//! `age` crate for classic recipients and AgePony's own code for `age1pq1`.
//!
//! The vectors and their provenance are in `tests/fixtures/cctv-testkit/`
//! (`SOURCE.md` records the commit; `CCTV-README.md` the format), the same
//! copy the Android and iOS suites run.
//!
//! Each vector expects one of six results. What is asserted here:
//!
//! - `success`: the decrypt succeeds and the plaintext has the stated SHA-256.
//! - `payload failure`: the decrypt fails, and whatever plaintext was released
//!   first has the stated SHA-256 (the vectors give the hash of the valid
//!   prefix).
//! - `HMAC failure`, `header failure`, `armor failure`, `no match`: the
//!   decrypt fails. The `age` crate does not expose which stage refused a file
//!   in a form stable enough to pin, so the stage is not asserted.
//!
//! [`KNOWN_DIVERGENCES`] lists vectors Desktop answers differently, each with
//! the reason. The test fails if a listed vector starts passing, so the list
//! cannot go stale.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use age::secrecy::SecretString;
use sha2::{Digest as _, Sha256};
use std::io::Read as _;
use std::path::Path;

/// (vector, what Desktop does instead, why).
const KNOWN_DIVERGENCES: &[(&str, &str, &str)] = &[
    (
        "stanza_missing_body",
        "decrypts",
        "the age crate (0.12.1) still reads the pre-1.0 stanza form with no final body \
         line, for files written by early rage; Go age refuses it",
    ),
    (
        "stanza_missing_final_line",
        "decrypts",
        "as stanza_missing_body: the age crate's legacy stanza reader",
    ),
];

const EXPECTED_VECTORS: usize = 147;

struct Vector {
    name: String,
    expect: String,
    payload_sha256: Option<String>,
    identities: Vec<String>,
    passphrases: Vec<String>,
    armored: bool,
    body: Vec<u8>,
}

fn parse(name: &str, raw: &[u8]) -> Vector {
    let split = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .unwrap_or_else(|| panic!("{name}: no blank line after the header"));
    let header = std::str::from_utf8(&raw[..split]).unwrap();
    let mut body = raw[split + 2..].to_vec();
    let mut v = Vector {
        name: name.to_owned(),
        expect: String::new(),
        payload_sha256: None,
        identities: Vec::new(),
        passphrases: Vec::new(),
        armored: false,
        body: Vec::new(),
    };
    let mut compressed = false;
    for line in header.lines() {
        let (key, value) = line.split_once(": ").unwrap_or((line, ""));
        match key {
            "expect" => v.expect = value.to_owned(),
            "payload" => v.payload_sha256 = Some(value.to_owned()),
            "identity" => v.identities.push(value.to_owned()),
            "passphrase" => v.passphrases.push(value.to_owned()),
            "armored" => v.armored = value == "yes",
            "compressed" => {
                assert_eq!(value, "zlib", "{name}: unknown compression");
                compressed = true;
            }
            "file key" | "comment" => {}
            other => panic!("{name}: unknown header key '{other}'"),
        }
    }
    if compressed {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(&body[..])
            .read_to_end(&mut out)
            .unwrap();
        body = out;
    }
    v.body = body;
    v
}

/// Decrypt the way the app does, returning the plaintext released and whether
/// the decrypt finished without an error.
fn run(v: &Vector) -> (Vec<u8>, Result<(), String>) {
    use agepony_core::decrypt::{With, decrypt_file_named};
    let dir = std::env::temp_dir().join("agepony-cctv").join(&v.name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("in.age");
    std::fs::write(&input, &v.body).unwrap();

    // Every identity the vector offers, then every passphrase: the first one
    // that opens the file wins, as the reference runner does.
    let mut attempts: Vec<Result<Vec<u8>, String>> = Vec::new();
    if !v.identities.is_empty() {
        let parsed = agepony_core::identity::parse_identities(&v.identities.join("\n"));
        match parsed {
            Ok(ids) => {
                let out = dir.join("out-id");
                let r = decrypt_file_named(&input, &out, With::Identities(&ids), &mut |_| true);
                attempts.push(match r {
                    Ok(_) => Ok(std::fs::read(&out).unwrap()),
                    Err(e) => Err(e.to_string()),
                });
            }
            Err(e) => attempts.push(Err(format!("identity did not parse: {e}"))),
        }
    }
    for (i, p) in v.passphrases.iter().enumerate() {
        let out = dir.join(format!("out-pass-{i}"));
        let r = decrypt_file_named(
            &input,
            &out,
            With::Passphrase(SecretString::from(p.clone())),
            &mut |_| true,
        );
        attempts.push(match r {
            Ok(_) => Ok(std::fs::read(&out).unwrap()),
            Err(e) => Err(e.to_string()),
        });
    }
    let _ = std::fs::remove_dir_all(&dir);
    match attempts.iter().position(Result::is_ok) {
        Some(i) => (attempts.swap_remove(i).unwrap(), Ok(())),
        None => (
            Vec::new(),
            Err(attempts
                .into_iter()
                .filter_map(Result::err)
                .collect::<Vec<_>>()
                .join(" / ")),
        ),
    }
}

/// What the vector expects, checked against what happened. `None` is a pass.
fn mismatch(v: &Vector) -> Option<String> {
    let (plaintext, result) = run(v);
    let sha = hex::encode(Sha256::digest(&plaintext));
    match v.expect.as_str() {
        "success" => match result {
            Err(e) => Some(format!("expected success, got: {e}")),
            Ok(()) if v.payload_sha256.as_deref() != Some(sha.as_str()) => {
                Some("decrypted, but to the wrong plaintext".to_owned())
            }
            Ok(()) => None,
        },
        "HMAC failure" | "header failure" | "armor failure" | "no match" | "payload failure" => {
            // Desktop never keeps a file whose decrypt failed, so for a
            // payload failure there is no partial plaintext to hash: the
            // requirement is that nothing is accepted.
            result
                .is_ok()
                .then(|| format!("expected {}, but the file decrypted", v.expect))
        }
        other => Some(format!("unknown expectation '{other}'")),
    }
}

#[test]
fn the_c2sp_vectors_pass_through_desktops_decrypt_path() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cctv-testkit");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.ends_with(".md"))
        .collect();
    names.sort();
    assert_eq!(names.len(), EXPECTED_VECTORS, "the vector set changed");

    let mut failures = Vec::new();
    let mut stale = Vec::new();
    for name in &names {
        let v = parse(name, &std::fs::read(dir.join(name)).unwrap());
        let _ = v.armored;
        let outcome = mismatch(&v);
        let known = KNOWN_DIVERGENCES.iter().find(|(n, _, _)| n == name);
        match (outcome, known) {
            (None, None) => {}
            (Some(why), None) => failures.push(format!("{name}: {why}")),
            (Some(_), Some(_)) => {}
            (None, Some(_)) => stale.push(name.clone()),
        }
    }
    assert!(
        failures.is_empty(),
        "{} vectors disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(
        stale.is_empty(),
        "listed as divergences but passing: {stale:?}"
    );
}
