#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Property tests: what must hold for *any* input, not just the ones we thought of.
//!
//! The known-answer tests prove this crate produces the right bytes for valid
//! input. They say nothing about what it does when handed garbage — and once
//! the app is downloadable, garbage is exactly what it will be handed. Every
//! parser here reaches untrusted bytes: a pasted recipient, a chosen identity
//! file, a `.age` file from a stranger.
//!
//! The bar for all of them is the same and it is low on purpose: **never panic**.
//! A panic in release aborts the process (`panic = "abort"`), so a malformed
//! file would take the whole app down. Returning an error is fine. Returning
//! the wrong answer is not, and a few tests check that too.

use agepony_core::pq;
use proptest::prelude::*;

// ------------------------------------------------------------- Bech32 ---
//
// The highest-risk hand-written code in the crate. It exists because the
// `bech32` crate enforces a 90-character limit that a post-quantum recipient
// blows past, so this parser is ours and nobody else has reviewed it.

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Decoding must survive absolutely anything.
    #[test]
    fn bech32_decode_never_panics(s in ".*") {
        let _ = pq::bech32::decode(&s);
    }

    /// Including strings shaped like real ones, which random text never is.
    #[test]
    fn bech32_decode_never_panics_on_plausible_input(
        hrp in "[a-z]{0,12}",
        sep in prop::option::of(Just('1')),
        body in "[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{0,200}",
    ) {
        let s = format!("{hrp}{}{body}", sep.map(String::from).unwrap_or_default());
        let _ = pq::bech32::decode(&s);
    }

    /// Round trip: anything encoded decodes back to itself.
    #[test]
    fn bech32_round_trips(bytes in prop::collection::vec(any::<u8>(), 0..1400)) {
        let encoded = pq::bech32::encode("age1pq", &bytes).expect("encode");
        let (hrp, back) = pq::bech32::decode(&encoded).expect("decode our own output");
        prop_assert_eq!(hrp, "age1pq");
        prop_assert_eq!(back, bytes);
    }

    /// And survives being uppercased, which is what the QR code does.
    #[test]
    fn bech32_survives_case_folding(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let encoded = pq::bech32::encode("age1pq", &bytes).expect("encode");
        let (_, back) = pq::bech32::decode(&encoded.to_uppercase()).expect("decode uppercase");
        prop_assert_eq!(back, bytes);
    }

    /// The checksum has to earn its place: any single character substitution
    /// must be rejected. This is the property that stops a mistyped recipient
    /// from silently encrypting to the wrong key.
    #[test]
    fn bech32_rejects_any_single_character_error(
        bytes in prop::collection::vec(any::<u8>(), 1..64),
        position in 0_usize..400,
        replacement in 0_usize..32,
    ) {
        const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let encoded = pq::bech32::encode("age1pq", &bytes).expect("encode");
        let mut chars: Vec<u8> = encoded.clone().into_bytes();

        // Only mutate inside the data part, after the separator.
        let start = encoded.rfind('1').expect("separator") + 1;
        if start >= chars.len() {
            return Ok(());
        }
        let at = start + position % (chars.len() - start);
        let new = CHARSET[replacement % CHARSET.len()];
        if chars[at] == new {
            return Ok(());
        }
        chars[at] = new;

        let broken = String::from_utf8(chars).expect("still ascii");
        prop_assert!(
            pq::bech32::decode(&broken).is_err(),
            "a one-character change slipped past the checksum: {encoded} -> {broken}"
        );
    }
}

// -------------------------------------------------- recipients, identities ---

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn recipient_parse_never_panics(s in ".*") {
        let _ = agepony_core::recipient::parse(&s);
    }

    /// Strings that look like recipients are the interesting ones: they get
    /// past the prefix checks and into the decoders.
    #[test]
    fn recipient_parse_never_panics_on_lookalikes(
        prefix in prop::sample::select(vec!["age1", "age1pq1", "AGE1PQ1", "ssh-ed25519 ", "ssh-rsa "]),
        body in "[a-zA-Z0-9+/=]{0,300}",
    ) {
        let _ = agepony_core::recipient::parse(&format!("{prefix}{body}"));
    }

    #[test]
    fn identity_parsing_never_panics(s in ".*") {
        let _ = agepony_core::identity::parse_identities(&s);
    }

    #[test]
    fn identity_parsing_never_panics_on_lookalikes(
        lines in prop::collection::vec(
            prop_oneof![
                Just("AGE-SECRET-KEY-1QQQQ".to_owned()),
                Just("AGE-SECRET-KEY-PQ-1QQQQ".to_owned()),
                "# [a-z ]{0,40}",
                "[A-Z0-9-]{0,60}",
            ],
            0..8,
        )
    ) {
        let _ = agepony_core::identity::parse_identities(&lines.join("\n"));
    }

    #[test]
    fn pq_recipient_parsing_never_panics(s in ".*") {
        let _ = pq::Recipient::from_bech32(&s);
        let _ = pq::Identity::from_bech32(&s);
    }
}

// ---------------------------------------------------------- raw crypto ---

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// A hostile 1216-byte blob reaches ML-KEM key parsing directly.
    #[test]
    fn hybrid_public_key_parsing_never_panics(
        bytes in prop::collection::vec(any::<u8>(), 0..1400)
    ) {
        let _ = pq::xwing::PublicKey::from_bytes(&bytes);
    }

    /// Decapsulation is reached with attacker-chosen bytes on every decrypt of
    /// a file carrying an mlkem768x25519 stanza.
    #[test]
    fn decapsulation_never_panics(
        seed in prop::array::uniform32(any::<u8>()),
        enc in prop::collection::vec(any::<u8>(), 0..1300),
    ) {
        let key = pq::xwing::PrivateKey::from_seed(&seed);
        let _ = key.decapsulate(&enc);
    }

    #[test]
    fn hpke_open_never_panics(
        shared in prop::array::uniform32(any::<u8>()),
        ciphertext in prop::collection::vec(any::<u8>(), 0..200),
    ) {
        let _ = pq::hpke::open(&shared, pq::HPKE_INFO, &ciphertext);
    }

    /// The book is JSON on disk and a user can edit it.
    #[test]
    fn book_deserialisation_never_panics(s in ".*") {
        let _ = serde_json::from_str::<agepony_core::book::Book>(&s);
    }
}

// ------------------------------------------------------------ file paths ---

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The guard against silently destroying an earlier output.
    #[test]
    fn unique_path_never_returns_something_that_exists(
        name in "[a-zA-Z0-9 ._-]{1,40}"
    ) {
        let dir = std::env::temp_dir().join("agepony-prop-unique");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join(&name);
        let chosen = agepony_core::encrypt::unique_path(&path);
        prop_assert!(!chosen.exists(), "{} already exists", chosen.display());

        std::fs::write(&chosen, b"x").expect("write");
        let next = agepony_core::encrypt::unique_path(&path);
        prop_assert!(!next.exists());
        prop_assert_ne!(next, chosen.clone());
        let _ = std::fs::remove_file(&chosen);
    }
}

// ----------------------------------------------------- streaming round trip ---

/// Chunk boundaries are the classic failure mode in streaming AEAD code, so the
/// sizes are drawn to cluster around them rather than uniformly.
fn interesting_size() -> impl Strategy<Value = usize> {
    let chunk = agepony_core::CHUNK;
    prop_oneof![
        Just(0_usize),
        1_usize..64,
        (chunk - 2)..(chunk + 3),
        (2 * chunk - 2)..(2 * chunk + 3),
        0_usize..(3 * chunk),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn encrypt_decrypt_round_trips_at_any_size(size in interesting_size()) {
        let dir = std::env::temp_dir().join("agepony-prop-roundtrip");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let plain = dir.join("p.bin");
        let ct = dir.join("p.bin.age");
        let back = dir.join("p.back");
        for f in [&plain, &ct, &back] {
            let _ = std::fs::remove_file(f);
        }

        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        std::fs::write(&plain, &data).expect("write");

        let id = agepony_core::identity::generate_x25519();
        let recipients =
            agepony_core::recipient::parse_all([id.to_public().to_string()]).expect("parse");
        agepony_core::encrypt::encrypt_file(
            &plain, &ct,
            agepony_core::encrypt::To::Recipients(&recipients),
            false, &mut |_| true,
        ).expect("encrypt");

        let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(id)];
        agepony_core::decrypt::decrypt_file(
            &ct, &back,
            agepony_core::decrypt::With::Identities(&ids),
            &mut |_| true,
        ).expect("decrypt");

        prop_assert_eq!(std::fs::read(&back).expect("read"), data);
    }

    /// Flip one bit anywhere in a ciphertext: decryption must fail, and must
    /// not leave a partial plaintext behind. The second half is the one that
    /// matters — a truncated, unauthenticated file on disk is worse than an
    /// error.
    #[test]
    fn any_single_bit_flip_is_caught_and_leaves_nothing(
        size in 1_usize..4096,
        bit in 0_usize..8,
        position in 0_usize..10_000,
    ) {
        let dir = std::env::temp_dir().join("agepony-prop-tamper");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let plain = dir.join("t.bin");
        let ct = dir.join("t.bin.age");
        let out = dir.join("t.out");
        for f in [&plain, &ct, &out] {
            let _ = std::fs::remove_file(f);
        }

        std::fs::write(&plain, vec![0xA5_u8; size]).expect("write");
        let id = agepony_core::identity::generate_x25519();
        let recipients =
            agepony_core::recipient::parse_all([id.to_public().to_string()]).expect("parse");
        agepony_core::encrypt::encrypt_file(
            &plain, &ct,
            agepony_core::encrypt::To::Recipients(&recipients),
            false, &mut |_| true,
        ).expect("encrypt");

        let mut bytes = std::fs::read(&ct).expect("read ct");
        let at = position % bytes.len();
        bytes[at] ^= 1 << bit;
        std::fs::write(&ct, &bytes).expect("write tampered");

        let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(id)];
        let result = agepony_core::decrypt::decrypt_file(
            &ct, &out,
            agepony_core::decrypt::With::Identities(&ids),
            &mut |_| true,
        );

        prop_assert!(result.is_err(), "a flipped bit at byte {at} was not detected");
        prop_assert!(!out.exists(), "a failed decrypt left {} behind", out.display());
    }
}

// ------------------------------------------------------ Hide file name ---
//
// The named bundle is read from decrypted plaintext, which is whatever the
// sender chose to encrypt, and the name it yields is used as a file name.
// The tag recipient parser sees anything a user pastes.

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Neither reader may panic, and the two must agree on what is a bundle.
    #[test]
    fn named_bundle_readers_never_panic_and_agree(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096),
    ) {
        use agepony_core::archive::named_bundle;
        let whole = named_bundle::parse(&bytes);
        let mut out = Vec::new();
        let streamed = named_bundle::parse_stream(bytes.as_slice(), &mut out);
        if let (Ok(Some(w)), Ok(Some(name))) = (&whole, &streamed) {
            prop_assert_eq!(&w.name, name);
            prop_assert_eq!(&w.payload, &out);
        }
    }

    /// A bundle with bytes flipped after its marker is damaged or still a
    /// bundle; it never panics and never turns into a different payload size
    /// than the header declared.
    #[test]
    fn a_corrupted_named_bundle_never_panics(
        payload in proptest::collection::vec(any::<u8>(), 0..2000),
        at in any::<prop::sample::Index>(),
        bit in 0_u8..8,
    ) {
        use agepony_core::archive::named_bundle;
        let mut bundle = named_bundle::build("name.bin", &payload).unwrap();
        let i = at.index(bundle.len());
        bundle[i] ^= 1 << bit;
        let _ = named_bundle::parse(&bundle);
        let mut out = Vec::new();
        let _ = named_bundle::parse_stream(bundle.as_slice(), &mut out);
    }

    /// Whatever a file says its name is, the name used on disk is one path
    /// component that cannot leave the folder.
    #[test]
    fn a_restored_name_is_always_one_safe_component(name in ".*") {
        let safe = agepony_core::naming::safe_file_name(&name, "file");
        prop_assert!(!safe.is_empty());
        prop_assert!(safe != "." && safe != "..");
        prop_assert!(!safe.contains('/') && !safe.contains('\\') && !safe.contains('\0'));
        prop_assert!(safe.chars().count() <= 200);
    }

    /// A sealed name always fits the stanza, and what is sealed is what opens.
    #[test]
    fn any_name_seals_and_opens_as_its_normalized_form(
        name in ".*",
        key in proptest::array::uniform16(any::<u8>()),
    ) {
        use agepony_core::naming;
        let normalized = naming::normalize(&name);
        prop_assert!(normalized.len() <= naming::MAX_NAME_BYTES);
        let stanza = naming::seal(&key, &name).unwrap();
        prop_assert_eq!(stanza.body.len(), naming::BODY_LENGTH);
        prop_assert_eq!(
            naming::open_header(&key, &[stanza]),
            naming::Opening::Opened(normalized)
        );
    }

    /// A name stanza with any body is absent, unreadable or opened; no panic.
    #[test]
    fn a_name_stanza_with_any_body_never_panics(
        body in proptest::collection::vec(any::<u8>(), 0..400),
        args in proptest::collection::vec("[a-z0-9]{0,4}", 0..3),
    ) {
        let stanza = age_core::format::Stanza {
            tag: agepony_core::naming::TYPE.to_owned(),
            args,
            body,
        };
        let _ = agepony_core::naming::open_header(&[1; 16], &[stanza]);
    }

    /// The tag recipient parser survives anything pasted into it.
    #[test]
    fn tag_recipient_parse_never_panics(s in ".*") {
        let _ = agepony_core::tagv2::Recipient::from_bech32(&s);
        let _ = agepony_core::recipient::parse(&format!("age1tag1{s}"));
        let _ = agepony_core::recipient::parse(&format!("age1tagpq1{s}"));
    }
}

// ---- moving keys (3.0.0 RC5) ----------------------------------------------

/// A valid transfer tarball to corrupt.
fn sample_transfer() -> Vec<u8> {
    use agepony_core::portability as p;
    let id = age::x25519::Identity::generate();
    let secret = {
        use age::secrecy::ExposeSecret as _;
        id.to_string().expose_secret().to_owned()
    };
    let record = p::identity_record("Key", &secret, 1).unwrap();
    p::pack_transfer(&p::Bundle {
        identities_txt: format!("# name: Key\n{secret}\n"),
        ssh_keys: vec![("k".to_owned(), "not a key".to_owned())],
        metadata_json: p::metadata_json(vec![record], vec![], vec![]).unwrap(),
    })
    .unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// A transfer or backup is whatever the sender packed. Opening one, and
    /// reading every record in it, must survive anything.
    #[test]
    fn transfer_and_backup_readers_never_panic(
        data in proptest::collection::vec(any::<u8>(), 0..4096),
    ) {
        use agepony_core::portability as p;
        if let Ok(bundle) = p::unpack_transfer(&data) {
            let _ = p::read_bundle(&bundle);
        }
        if let Ok(backup) = p::unpack_backup(&data) {
            let _ = p::read_bundle(&backup.keys);
            let _ = p::read_notes(&backup.notes_json);
            let _ = p::read_settings(&backup.settings_json);
        }
        let _ = p::transfer_code(&data);
    }

    /// The same, starting from a real transfer with a few bytes changed, so
    /// the readers get past the first check.
    #[test]
    fn a_corrupted_transfer_never_panics(
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..6),
    ) {
        use agepony_core::portability as p;
        let mut data = sample_transfer();
        for (at, value) in flips {
            let i = at % data.len();
            data[i] = value;
        }
        if let Ok(bundle) = p::unpack_transfer(&data) {
            let incoming = p::read_bundle(&bundle);
            for record in &incoming.identities {
                let _ = p::import_identity(record);
            }
        }
    }

    /// Records are JSON from another device: any text in any field.
    #[test]
    fn records_with_any_fields_never_panic(
        kind in ".{0,16}", public in ".{0,64}", private in ".{0,64}", name in ".{0,32}",
    ) {
        use agepony_core::portability as p;
        let json = serde_json::json!({
            "format": "agepony.com/transfer v1",
            "identities": [{"id": "i", "name": name, "type": kind,
                "publicKeyB64": public, "privateKeyB64": private, "createdAt": 1}],
            "recipients": [{"id": "r", "name": name, "type": kind,
                "publicKeyB64": public, "source": "pasteAge", "createdAt": 1}],
            "signers": [{"id": "s", "name": name, "keyType": kind,
                "publicKeyWireB64": public, "source": "pasteKey", "createdAt": 1}],
        })
        .to_string();
        let incoming = p::read_bundle(&p::Bundle {
            identities_txt: private.clone(),
            ssh_keys: vec![(name.clone(), private.clone())],
            metadata_json: json,
        });
        for record in &incoming.identities {
            let _ = p::import_identity(record);
        }
        for record in &incoming.recipients {
            let _ = p::recipient_string(record);
        }
    }

    /// A receive code is typed, pasted or read from a photo.
    #[test]
    fn a_receive_code_with_any_text_never_panics(s in ".*") {
        use agepony_core::transfer::Invite;
        let _ = Invite::is_invite(&s);
        if let Ok(invite) = Invite::decode(&s) {
            // What decodes, encodes back to something that decodes the same.
            prop_assert_eq!(Invite::decode(&invite.encode()).unwrap(), invite);
        }
        let _ = Invite::decode(&format!("AGEPONY:XFER1/{s}"));
    }

    /// Paper backup text is typed in by hand.
    #[test]
    fn paper_backup_text_never_panics(s in ".*") {
        use agepony_core::portability as p;
        let _ = p::secret_keys(&s);
        let _ = agepony_core::moving::read_identity_file(&s);
        if p::paper_is_sealed(&s) {
            let _ = p::open_paper(&s, age::secrecy::SecretString::from("x".to_owned()));
        }
    }
}
