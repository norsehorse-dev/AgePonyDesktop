//! "Hide file name", end to end (3.0.0 RC3): both carriers, signed and
//! unsigned, and what plain age sees.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use age::secrecy::SecretString;
use agepony_core::decrypt::{
    HiddenName, SignatureCheck, SignedFormat, With, decrypt_bytes_checked, decrypt_file_named,
    restore_name,
};
use agepony_core::encrypt::{To, encrypt_bytes_to_file_hiding, encrypt_file, encrypt_file_hiding};
use agepony_core::{naming, recipient, signed, signing};
use std::fs;
use std::io::Read as _;
use std::path::PathBuf;

const ED_KEY: &str = include_str!("fixtures/sshsig_ed25519_key");

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join("agepony-hidden-tests").join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn x25519() -> (
    age::x25519::Identity,
    Vec<Box<dyn age::Identity + Send + Sync>>,
    recipient::Parsed,
) {
    let id = age::x25519::Identity::generate();
    let r = recipient::parse(&id.to_public().to_string()).unwrap();
    (id.clone(), vec![Box::new(id)], r)
}

fn pass(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 13 + 5) as u8).collect()
}

fn keep_going() -> impl FnMut(f32) -> bool {
    |_| true
}

#[test]
fn a_recipient_file_carries_its_name_in_the_header_and_gets_it_back() {
    let dir = scratch("recipient");
    let (plain_id, ids, r) = x25519();
    let data = payload(200_000);
    let input = dir.join("tax-return-2025.pdf");
    fs::write(&input, &data).unwrap();

    for armor in [false, true] {
        let outer = dir.join(naming::outer_name(None, None).unwrap());
        encrypt_file_hiding(
            &input,
            &outer,
            To::Recipients(std::slice::from_ref(&r)),
            armor,
            "tax-return-2025.pdf",
            &mut keep_going(),
        )
        .unwrap();

        // Nothing readable in the file says what it is called.
        let bytes = fs::read(&outer).unwrap();
        assert!(!bytes.windows(10).any(|w| w == b"tax-return"));

        // Plain age ignores the stanza and returns the bare file.
        let d = age::Decryptor::new_buffered(age::armor::ArmoredReader::new(&bytes[..])).unwrap();
        let mut plain = Vec::new();
        d.decrypt(std::iter::once(&plain_id as &dyn age::Identity))
            .unwrap()
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(plain, data);

        // AgePony reads the name and moves the file to it.
        let out = dir.join(format!("decrypted-{armor}"));
        let got =
            decrypt_file_named(&outer, &out, With::Identities(&ids), &mut keep_going()).unwrap();
        assert!(matches!(got.signature, SignatureCheck::Unsigned));
        assert_eq!(
            got.name,
            HiddenName::Found("tax-return-2025.pdf".to_owned())
        );
        assert_eq!(fs::read(&out).unwrap(), data);
        let HiddenName::Found(name) = got.name else {
            unreachable!()
        };
        let moved = restore_name(&out, &name);
        assert_eq!(fs::read(&moved).unwrap(), data);
        assert!(!out.exists());
        // The original is still in the folder, so the restored copy sidesteps it.
        let expect = if armor {
            "tax-return-2025 (3).pdf"
        } else {
            "tax-return-2025 (2).pdf"
        };
        assert_eq!(moved.file_name().unwrap().to_string_lossy(), expect);
    }
}

#[test]
fn a_passphrase_file_carries_its_name_in_a_named_bundle() {
    let dir = scratch("passphrase");
    let data = payload(70_001);
    let input = dir.join("notes.txt");
    fs::write(&input, &data).unwrap();

    for armor in [false, true] {
        let outer = dir.join(format!("outer-{armor}.age"));
        encrypt_file_hiding(
            &input,
            &outer,
            To::Passphrase(pass("correct horse")),
            armor,
            "notes.txt",
            &mut keep_going(),
        )
        .unwrap();

        // What `age -d` gives: an ordinary tar that tar tools unpack.
        let ct = fs::read(&outer).unwrap();
        let d = age::Decryptor::new_buffered(age::armor::ArmoredReader::new(&ct[..])).unwrap();
        let id = age::scrypt::Identity::new(pass("correct horse"));
        let mut tarball = Vec::new();
        d.decrypt(std::iter::once(&id as &dyn age::Identity))
            .unwrap()
            .read_to_end(&mut tarball)
            .unwrap();
        let entries = agepony_core::archive::tar::extract(&tarball).unwrap();
        assert_eq!(entries[0].name, ".agepony-name");
        assert_eq!(entries[1].name, "notes.txt");
        assert_eq!(entries[1].data, data);

        // AgePony unwraps it.
        let out = dir.join(format!("out-{armor}"));
        let got = decrypt_file_named(
            &outer,
            &out,
            With::Passphrase(pass("correct horse")),
            &mut keep_going(),
        )
        .unwrap();
        assert_eq!(got.name, HiddenName::Found("notes.txt".to_owned()));
        assert_eq!(fs::read(&out).unwrap(), data);
        // No temp files are left beside the output.
        let stray: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("agepony-partial"))
            .collect();
        assert!(stray.is_empty(), "{stray:?}");
    }
}

#[test]
fn a_signed_hidden_file_verifies_and_its_name_is_covered() {
    let dir = scratch("signed");
    let (_, ids, r) = x25519();
    let data = payload(5000);
    let input = dir.join("contract.docx");
    fs::write(&input, &data).unwrap();
    let outer = dir.join("a1b2c3.age");
    let sign = |m: &[u8], ns: &str| signing::sign_detached(ED_KEY, m, ns);
    signed::encrypt_file_named(
        &input,
        &outer,
        std::slice::from_ref(&r),
        false,
        &sign,
        Some("contract.docx"),
        &mut keep_going(),
    )
    .unwrap();

    let out = dir.join("out");
    let got = decrypt_file_named(&outer, &out, With::Identities(&ids), &mut keep_going()).unwrap();
    match &got.signature {
        SignatureCheck::Checked { verdict, format } => {
            assert!(verdict.valid, "{:?}", verdict.reason);
            assert_eq!(*format, SignedFormat::StanzaV2);
        }
        other => panic!("expected a valid signature, got {other:?}"),
    }
    assert_eq!(got.name, HiddenName::Found("contract.docx".to_owned()));
    assert_eq!(fs::read(&out).unwrap(), data);

    // The header holds the recipient stanza, the name stanza, then the
    // signature stanza, in that order.
    let head = fs::read(&outer).unwrap();
    let head = String::from_utf8_lossy(&head[..1500.min(head.len())]).into_owned();
    let name_at = head.find("-> agepony.com/name v1").unwrap();
    let sig_at = head.find("-> agepony.com/sig v2").unwrap();
    assert!(head.find("-> X25519").unwrap() < name_at && name_at < sig_at);
}

#[test]
fn a_signed_passphrase_file_gives_its_bundle_name() {
    let dir = scratch("signed-pass");
    let data = payload(3000);
    let input = dir.join("ledger.csv");
    fs::write(&input, &data).unwrap();
    let outer = dir.join("0f0f0f.age");
    let sign = |m: &[u8], ns: &str| signing::sign_detached(ED_KEY, m, ns);
    signed::encrypt_file_passphrase(
        &input,
        &outer,
        pass("pw pw pw"),
        "ledger.csv",
        false,
        &sign,
        &mut keep_going(),
    )
    .unwrap();
    let out = dir.join("out");
    let got = decrypt_file_named(
        &outer,
        &out,
        With::Passphrase(pass("pw pw pw")),
        &mut keep_going(),
    )
    .unwrap();
    assert!(got.signature.is_signed());
    assert_eq!(got.name, HiddenName::Found("ledger.csv".to_owned()));
    assert_eq!(fs::read(&out).unwrap(), data);
}

#[test]
fn an_ordinary_file_hides_no_name() {
    let dir = scratch("ordinary");
    let (_, ids, r) = x25519();
    let input = dir.join("a.txt");
    fs::write(&input, b"plain").unwrap();
    let ct = dir.join("a.txt.age");
    encrypt_file(
        &input,
        &ct,
        To::Recipients(std::slice::from_ref(&r)),
        false,
        &mut keep_going(),
    )
    .unwrap();
    let out = dir.join("out");
    let got = decrypt_file_named(&ct, &out, With::Identities(&ids), &mut keep_going()).unwrap();
    assert_eq!(got.name, HiddenName::None);
    assert!(matches!(got.signature, SignatureCheck::Unsigned));
}

/// A plaintext that opens with a block of zeros (a disk image) is an ordinary
/// file: not a signed bundle, not a named bundle, not damaged. The phones had
/// this wrong until 5.2.0.
#[test]
fn a_file_that_starts_with_zeros_decrypts_as_itself() {
    let dir = scratch("zeros");
    let (_, ids, r) = x25519();
    let mut data = vec![0_u8; 4096];
    data.extend_from_slice(b"partition table goes here");
    let input = dir.join("disk.img");
    fs::write(&input, &data).unwrap();

    let ct = dir.join("disk.img.age");
    encrypt_file(
        &input,
        &ct,
        To::Recipients(std::slice::from_ref(&r)),
        false,
        &mut keep_going(),
    )
    .unwrap();
    let out = dir.join("out.img");
    let got = decrypt_file_named(&ct, &out, With::Identities(&ids), &mut keep_going()).unwrap();
    assert_eq!(got.name, HiddenName::None);
    assert!(matches!(got.signature, SignatureCheck::Unsigned));
    assert_eq!(fs::read(&out).unwrap(), data);

    let ct = dir.join("disk-pass.age");
    encrypt_file(
        &input,
        &ct,
        To::Passphrase(pass("zero zero")),
        false,
        &mut keep_going(),
    )
    .unwrap();
    let out = dir.join("out-pass.img");
    let got = decrypt_file_named(
        &ct,
        &out,
        With::Passphrase(pass("zero zero")),
        &mut keep_going(),
    )
    .unwrap();
    assert_eq!(got.name, HiddenName::None);
    assert_eq!(fs::read(&out).unwrap(), data);

    let text =
        agepony_core::encrypt::encrypt_bytes(&data, To::Recipients(std::slice::from_ref(&r)), true)
            .unwrap();
    let (pt, check) = decrypt_bytes_checked(&text, With::Identities(&ids)).unwrap();
    assert_eq!(&pt[..], &data[..]);
    assert!(matches!(check, SignatureCheck::Unsigned));
}

#[test]
fn an_archive_held_in_memory_can_hide_its_name_too() {
    let dir = scratch("archive");
    let (_, ids, r) = x25519();
    let tarball = agepony_core::archive::tar::create(&[agepony_core::archive::tar::Entry {
        name: "one.txt".to_owned(),
        data: b"1".to_vec(),
    }])
    .unwrap();
    let outer = dir.join("box.age");
    encrypt_bytes_to_file_hiding(
        &tarball,
        &outer,
        To::Recipients(std::slice::from_ref(&r)),
        false,
        "holiday.tar",
        &mut keep_going(),
    )
    .unwrap();
    let out = dir.join("out");
    let got = decrypt_file_named(&outer, &out, With::Identities(&ids), &mut keep_going()).unwrap();
    assert_eq!(got.name, HiddenName::Found("holiday.tar".to_owned()));
    assert_eq!(fs::read(&out).unwrap(), tarball);
}

#[test]
fn a_name_from_inside_a_file_cannot_climb_out_of_the_folder() {
    let dir = scratch("traversal");
    let (_, ids, r) = x25519();
    let input = dir.join("x");
    fs::write(&input, b"x").unwrap();
    let outer = dir.join("x.age");
    // normalize() already keeps only the last component when sealing; this is
    // the reader's own guard, for a file some other tool wrote.
    encrypt_file_hiding(
        &input,
        &outer,
        To::Recipients(std::slice::from_ref(&r)),
        false,
        "../../../etc/cron.d/evil",
        &mut keep_going(),
    )
    .unwrap();
    let out = dir.join("out");
    let got = decrypt_file_named(&outer, &out, With::Identities(&ids), &mut keep_going()).unwrap();
    assert_eq!(got.name, HiddenName::Found("evil".to_owned()));
    let moved = restore_name(&out, "../../up/and/away");
    assert_eq!(moved, dir.join("away"));
}

#[test]
fn cancelling_leaves_nothing_behind() {
    let dir = scratch("cancel");
    let (_, _, r) = x25519();
    let input = dir.join("big.bin");
    fs::write(&input, payload(400_000)).unwrap();
    for (i, to) in [
        To::Recipients(std::slice::from_ref(&r)),
        To::Passphrase(pass("pw pw pw pw")),
    ]
    .into_iter()
    .enumerate()
    {
        let outer = dir.join(format!("c{i}.age"));
        let mut calls = 0;
        let err = encrypt_file_hiding(&input, &outer, to, false, "big.bin", &mut |_| {
            calls += 1;
            calls < 2
        })
        .unwrap_err();
        assert!(matches!(err, agepony_core::CoreError::Cancelled), "{err}");
        assert!(!outer.exists());
    }
    let names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["big.bin".to_owned()]);
}
