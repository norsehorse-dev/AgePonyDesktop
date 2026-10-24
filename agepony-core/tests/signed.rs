//! Encrypt-and-sign and decrypt-and-verify, end to end (3.0.0, P3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use age::secrecy::SecretString;
use agepony_core::decrypt::{
    SignatureCheck, SignedFormat, With, decrypt_bytes_checked, decrypt_file,
};
use agepony_core::{recipient, signed, signing};
use std::fs;
use std::path::PathBuf;

const ED_KEY: &str = include_str!("fixtures/sshsig_ed25519_key");
const RSA_KEY: &str = include_str!("fixtures/sshsig_rsa_key");

fn signer(key: &'static str) -> impl Fn(&[u8], &str) -> agepony_core::Result<String> {
    move |m, ns| signing::sign_detached(key, m, ns)
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join("agepony-signed-tests").join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn x25519() -> (Vec<Box<dyn age::Identity + Send + Sync>>, recipient::Parsed) {
    let id = age::x25519::Identity::generate();
    let r = recipient::parse(&id.to_public().to_string()).unwrap();
    (vec![Box::new(id)], r)
}

fn expect_valid(check: &SignatureCheck, format: &SignedFormat) {
    match check {
        SignatureCheck::Checked { verdict, format: f } => {
            assert!(verdict.valid, "{:?}", verdict.reason);
            assert_eq!(f, format);
        }
        other => panic!("expected a checked signature, got {other:?}"),
    }
}

#[test]
fn signed_text_round_trips_and_verifies_as_v2() {
    let (ids, r) = x25519();
    let sign = signer(ED_KEY);
    let ct = signed::encrypt_bytes(b"signed hello", std::slice::from_ref(&r), true, &sign).unwrap();
    let (pt, check) = decrypt_bytes_checked(&ct, With::Identities(&ids)).unwrap();
    assert_eq!(&pt[..], b"signed hello");
    expect_valid(&check, &SignedFormat::StanzaV2);
    if let SignatureCheck::Checked { verdict, .. } = check {
        assert_eq!(verdict.key_type, "ssh-ed25519");
    }
}

#[test]
fn plain_age_reads_a_signed_file_and_gets_the_original_bytes() {
    let id = age::x25519::Identity::generate();
    let r = recipient::parse(&id.to_public().to_string()).unwrap();
    let sign = signer(ED_KEY);
    let ct = signed::encrypt_bytes(b"no wrapper", std::slice::from_ref(&r), false, &sign).unwrap();
    // The age crate on its own: ignores the signature stanza.
    let d = age::Decryptor::new(&ct[..]).unwrap();
    let mut reader = d
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .unwrap();
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut out).unwrap();
    assert_eq!(out, b"no wrapper");
}

#[test]
fn signed_files_round_trip_binary_and_armored_with_rsa_too() {
    let dir = scratch("files");
    let (ids, r) = x25519();
    let plain = dir.join("big.bin");
    let data: Vec<u8> = (0..300_000_u32).map(|i| (i * 7 % 251) as u8).collect();
    fs::write(&plain, &data).unwrap();
    for (armor, key) in [(false, ED_KEY), (true, RSA_KEY)] {
        let sign = signer(key);
        let ct = dir.join(format!("big-{armor}.age"));
        signed::encrypt_file(
            &plain,
            &ct,
            std::slice::from_ref(&r),
            armor,
            &sign,
            &mut |_| true,
        )
        .unwrap();
        let out = dir.join(format!("out-{armor}.bin"));
        let check = decrypt_file(&ct, &out, With::Identities(&ids), &mut |_| true).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);
        expect_valid(&check, &SignedFormat::StanzaV2);
    }
}

#[test]
fn signed_passphrase_files_are_v2_bundles_and_unwrap_on_decrypt() {
    let dir = scratch("pass");
    let plain = dir.join("report.pdf");
    fs::write(&plain, b"%PDF pretend").unwrap();
    let ct = dir.join("report.pdf.age");
    let sign = signer(ED_KEY);
    signed::encrypt_file_passphrase(
        &plain,
        &ct,
        SecretString::from("hunter2 horse".to_owned()),
        "report.pdf",
        false,
        &sign,
        &mut |_| true,
    )
    .unwrap();
    let out = dir.join("decrypted.pdf");
    let check = decrypt_file(
        &ct,
        &out,
        With::Passphrase(SecretString::from("hunter2 horse".to_owned())),
        &mut |_| true,
    )
    .unwrap();
    assert_eq!(
        fs::read(&out).unwrap(),
        b"%PDF pretend",
        "the bundle was unwrapped"
    );
    expect_valid(
        &check,
        &SignedFormat::BundleV2 {
            name: "report.pdf".to_owned(),
        },
    );
    // No intermediate left beside it.
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains("partial"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn signed_passphrase_text_unwraps_too() {
    let sign = signer(ED_KEY);
    let ct = signed::encrypt_bytes_passphrase(
        b"pass text",
        SecretString::from("pw pw pw".to_owned()),
        "text",
        true,
        &sign,
    )
    .unwrap();
    let (pt, check) = decrypt_bytes_checked(
        &ct,
        With::Passphrase(SecretString::from("pw pw pw".to_owned())),
    )
    .unwrap();
    assert_eq!(&pt[..], b"pass text");
    expect_valid(
        &check,
        &SignedFormat::BundleV2 {
            name: "text".to_owned(),
        },
    );
}

#[test]
fn an_unsigned_file_is_unsigned() {
    let (ids, r) = x25519();
    let ct = agepony_core::encrypt::encrypt_bytes(
        b"plain",
        agepony_core::encrypt::To::Recipients(std::slice::from_ref(&r)),
        false,
    )
    .unwrap();
    let (_, check) = decrypt_bytes_checked(&ct, With::Identities(&ids)).unwrap();
    assert!(matches!(check, SignatureCheck::Unsigned));
}

#[test]
fn a_signature_over_the_wrong_message_is_refused_at_encrypt_time() {
    let (_, r) = x25519();
    let lying = |_: &[u8], ns: &str| signing::sign_detached(ED_KEY, b"something else", ns);
    let err = signed::encrypt_bytes(b"x", std::slice::from_ref(&r), false, &lying).unwrap_err();
    assert!(
        matches!(err, agepony_core::CoreError::SignedFile(_)),
        "{err:?}"
    );
}

/// A v1 stanza file, built the way AgePony 5.0.0 did (SSHSIG over the
/// plaintext, namespace "agepony"), still verifies and says it is v1.
#[test]
fn v1_stanza_files_still_verify() {
    use age::secrecy::ExposeSecret as _;
    let id = age::x25519::Identity::generate();
    let plaintext = b"made by 5.0.0";
    let fk = agepony_core::agev1::new_file_key().unwrap();
    let file_key = age_core::format::FileKey::new(Box::new(*fk));
    let (mut stanzas, _) = age::Recipient::wrap_file_key(&id.to_public(), &file_key).unwrap();
    let sig = signing::sign_detached(ED_KEY, plaintext, signing::NAMESPACE).unwrap();
    stanzas.push(signing::stanza::seal_v1(file_key.expose_secret(), &sig).unwrap());
    let mut file = agepony_core::agev1::header(&stanzas, file_key.expose_secret()).unwrap();
    let mut w =
        agepony_core::agev1::PayloadWriter::new(&mut file, file_key.expose_secret()).unwrap();
    std::io::Write::write_all(&mut w, plaintext).unwrap();
    w.finish().unwrap();

    let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(id)];
    let (pt, check) = decrypt_bytes_checked(&file, With::Identities(&ids)).unwrap();
    assert_eq!(&pt[..], plaintext);
    expect_valid(&check, &SignedFormat::StanzaV1);

    // And through the streaming file path, which verifies from digests.
    let dir = scratch("v1");
    let ct = dir.join("v1.age");
    fs::write(&ct, &file).unwrap();
    let check = decrypt_file(&ct, &dir.join("out"), With::Identities(&ids), &mut |_| true).unwrap();
    expect_valid(&check, &SignedFormat::StanzaV1);
}

/// A v2 signature only holds for the exact recipient set: the same signature
/// sealed into a file for a different recipient fails.
#[test]
fn a_v2_signature_does_not_survive_re_addressing() {
    use age::secrecy::ExposeSecret as _;
    let alice = age::x25519::Identity::generate();
    let mallory = age::x25519::Identity::generate();
    let r_alice = recipient::parse(&alice.to_public().to_string()).unwrap();
    let sign = signer(ED_KEY);
    let original =
        signed::encrypt_bytes(b"for alice", std::slice::from_ref(&r_alice), false, &sign).unwrap();
    let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(alice)];
    let (_, check) = decrypt_bytes_checked(&original, With::Identities(&ids)).unwrap();
    let SignatureCheck::Checked { .. } = check else {
        panic!()
    };

    // Alice re-wraps the plaintext to Mallory and carries the signature over.
    // To get the armored signature out, sign the same message ourselves the way
    // the original sender did (same key, same plaintext, Alice's recipients):
    // it is a valid signature, just over Alice's recipient set.
    let sha: [u8; 64] = {
        use sha2::Digest as _;
        sha2::Sha512::digest(b"for alice").into()
    };
    let fk = agepony_core::agev1::new_file_key().unwrap();
    let file_key = age_core::format::FileKey::new(Box::new(*fk));
    let (alice_stanzas, _) = r_alice.recipient.wrap_file_key(&file_key).unwrap();
    let m = signing::stanza::v2_message(&sha, &signing::stanza::recipients_digest(&alice_stanzas));
    let sig = signing::sign_detached(ED_KEY, &m, signing::stanza::NAMESPACE_V2).unwrap();

    let (mut stanzas, _) = age::Recipient::wrap_file_key(&mallory.to_public(), &file_key).unwrap();
    stanzas.push(signing::stanza::seal_v2(file_key.expose_secret(), &sig).unwrap());
    let mut file = agepony_core::agev1::header(&stanzas, file_key.expose_secret()).unwrap();
    let mut w =
        agepony_core::agev1::PayloadWriter::new(&mut file, file_key.expose_secret()).unwrap();
    std::io::Write::write_all(&mut w, b"for alice").unwrap();
    w.finish().unwrap();

    let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(mallory)];
    let (_, check) = decrypt_bytes_checked(&file, With::Identities(&ids)).unwrap();
    match check {
        SignatureCheck::Checked { verdict, format } => {
            assert_eq!(format, SignedFormat::StanzaV2);
            assert!(!verdict.valid, "re-addressed signature must fail");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn post_quantum_and_tag_recipients_can_be_signed_to() {
    let sign = signer(ED_KEY);
    let pq = agepony_core::pq::Identity::generate().unwrap();
    let r = recipient::parse(&pq.to_public().unwrap().to_string()).unwrap();
    let ct = signed::encrypt_bytes(b"pq", std::slice::from_ref(&r), false, &sign).unwrap();
    let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(pq)];
    let (pt, check) = decrypt_bytes_checked(&ct, With::Identities(&ids)).unwrap();
    assert_eq!(&pt[..], b"pq");
    expect_valid(&check, &SignedFormat::StanzaV2);

    // Mixing PQ and classical is refused, same as unsigned.
    let (_, x) = x25519();
    let err = signed::encrypt_bytes(b"x", &[r, x], false, &sign).unwrap_err();
    assert!(matches!(err, agepony_core::CoreError::MixedPostQuantum));
}

#[test]
fn an_oversized_header_is_refused_instead_of_parsed_forever() {
    let mut file = b"age-encryption.org/v1\n-> X25519 AAAA\n".to_vec();
    // 1 MiB of base64 body lines, no MAC line ever.
    let line = [b'A'; 64];
    while file.len() < 1024 * 1024 {
        file.extend_from_slice(&line);
        file.push(b'\n');
    }
    let (ids, _) = x25519();
    let start = std::time::Instant::now();
    let err = decrypt_bytes_checked(&file, With::Identities(&ids)).unwrap_err();
    assert!(start.elapsed().as_secs() < 30, "took {:?}", start.elapsed());
    assert!(err.to_string().contains("header"), "{err}");
}
