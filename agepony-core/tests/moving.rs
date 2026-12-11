//! A whole vault through a backup and through a key transfer (3.0.0 RC5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use age::secrecy::SecretString;
use agepony_core::book::Book;
use agepony_core::moving::{self, ItemState, Vault};
use agepony_core::notes::Notes;
use agepony_core::portability::{self as p, records};
use agepony_core::signing::signers::{SignerSource, Signers};
use agepony_core::signing::store::{SigningKind, SigningStore};
use agepony_core::store::{Kind, Store};
use std::path::{Path, PathBuf};

const ED_PUB: &str = include_str!("fixtures/sshsig_ed25519_key.pub");

fn pass(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

struct Home {
    dir: PathBuf,
    store: Store,
    signing: SigningStore,
    book: Book,
    signers: Signers,
    notes: Notes,
}

impl Home {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join("agepony-moving").join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self::open(&dir)
    }

    fn open(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            store: Store::open(dir).unwrap(),
            signing: SigningStore::open(dir).unwrap(),
            book: Book::load(&dir.join("recipients.json")).unwrap(),
            signers: Signers::load(&dir.join("signers.json")).unwrap(),
            notes: Notes::open(dir, Notes::plain_key(dir).unwrap()).unwrap(),
        }
    }

    fn vault(&mut self) -> Vault<'_> {
        Vault {
            store: &mut self.store,
            signing: &mut self.signing,
            book: &mut self.book,
            signers: &mut self.signers,
            notes: Some(&mut self.notes),
        }
    }
}

/// A vault with one of everything.
fn furnished(name: &str) -> Home {
    let mut h = Home::new(name);
    let classic = h.store.generate("Laptop", Kind::X25519, None).unwrap();
    h.book
        .upsert_own(&classic.id, &classic.label, &classic.recipient)
        .unwrap();
    h.store
        .generate("Quantum", Kind::PostQuantum, None)
        .unwrap();
    h.store
        .generate(
            "Locked away",
            Kind::X25519,
            Some(&pass("its own passphrase")),
        )
        .unwrap();
    h.signing
        .generate("Signing", SigningKind::Ed25519, None)
        .unwrap();
    h.signing
        .generate("PQ signing", SigningKind::MldsaEd25519, None)
        .unwrap();
    let friend = age::x25519::Identity::generate().to_public().to_string();
    h.book.add("Ann", &friend, None).unwrap();
    h.book.add("Bob's server", ED_PUB.trim(), None).unwrap();
    h.signers
        .add_from_public_line("Carol", ED_PUB.trim(), SignerSource::PasteKey)
        .unwrap();
    h.notes
        .create("Wi-Fi", "the password is hunter2", &pass("note passphrase"))
        .unwrap();
    h.notes
        .create("Recovery codes", "1234 5678", &pass("another passphrase"))
        .unwrap();
    h
}

#[test]
fn a_backup_carries_a_whole_vault_to_an_empty_one() {
    let mut a = furnished("backup-a");
    let settings = records::Settings {
        armor: Some(true),
        hide_file_name: Some(true),
        ..records::Settings::default()
    };

    // Without the protected key's passphrase it is named and left out.
    let (_, collected, _) = moving::collect_backup(&mut a.vault(), None, &settings).unwrap();
    assert_eq!(collected.locked, vec!["Locked away".to_owned()]);
    assert_eq!(collected.keys, 4);

    // With it, everything goes.
    let unlock = pass("its own passphrase");
    let (backup, collected, notes) =
        moving::collect_backup(&mut a.vault(), Some(&unlock), &settings).unwrap();
    assert!(collected.locked.is_empty());
    assert_eq!(
        (
            collected.keys,
            collected.recipients,
            collected.signers,
            notes
        ),
        (5, 3, 1, 2)
    );

    // What is inside is what the phones expect to find.
    let metadata: serde_json::Value = serde_json::from_str(&backup.keys.metadata_json).unwrap();
    assert_eq!(metadata["app"], "AgePony Desktop");
    let kinds: Vec<&str> = metadata["identities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["x25519", "mlkem768x25519", "x25519", "sshEd25519"]);
    assert_eq!(backup.keys.ssh_keys.len(), 2);
    assert!(backup.keys.identities_txt.contains("# name: Quantum\n"));
    assert_eq!(metadata["signers"][0]["source"], "pasteKey");
    assert_eq!(metadata["recipients"][0]["source"], "derivedFromIdentity");

    let sealed = p::seal_backup(&backup, pass("backup passphrase")).unwrap();
    drop(backup);

    // The other computer.
    let mut b = Home::new("backup-b");
    let opened = p::open_backup(&sealed, pass("backup passphrase")).unwrap();
    assert!(!opened.newer_format);
    let incoming = p::read_bundle(&opened.keys);
    let notes = p::read_notes(&opened.notes_json);
    assert_eq!(p::read_settings(&opened.settings_json), settings);

    let preview = moving::preview(&b.vault(), &incoming, &notes);
    assert_eq!(preview.keys.len(), 5);
    assert!(preview.keys.iter().all(|k| k.state == ItemState::New));
    assert_eq!(preview.new_count(), 5 + 3 + 1 + 2);

    let done = moving::merge(&mut b.vault(), &incoming, &notes, &|_, _| true).unwrap();
    assert_eq!(done.identities, 3);
    assert_eq!(done.signing_keys, 2);
    // "Laptop" came in as its identity's own book entry, so its recipient
    // record is already held by the time recipients are merged.
    assert_eq!(done.recipients, 2);
    assert_eq!(done.signers, 1);
    assert_eq!(done.notes, 2);
    assert!(done.left_out.is_empty(), "{:?}", done.left_out);

    // Same keys on both sides.
    let recipients = |h: &Home| {
        let mut v: Vec<String> = h
            .store
            .entries()
            .iter()
            .map(|e| e.recipient.clone())
            .collect();
        v.sort();
        v
    };
    assert_eq!(recipients(&a), recipients(&b));
    let prints = |h: &Home| {
        let mut v: Vec<String> = h
            .signing
            .entries()
            .iter()
            .map(|e| e.fingerprint.clone())
            .collect();
        v.sort();
        v
    };
    assert_eq!(prints(&a), prints(&b));
    // Each identity gets its own entry in the book, as a generated one does,
    // next to the two saved recipients.
    assert_eq!(b.book.entries.len(), 5);
    assert_eq!(b.signers.all()[0].name, "Carol");
    // The first key in became the active one; a later one never takes over.
    assert_eq!(b.store.active().unwrap().label, "Laptop");

    // The keys work: a file made for A's keys opens with B's.
    for label in ["Laptop", "Quantum", "Locked away"] {
        let from = a.store.entries().iter().find(|e| e.label == label).unwrap();
        let recipient = agepony_core::recipient::parse(&from.recipient).unwrap();
        let ct = agepony_core::encrypt::encrypt_bytes(
            b"for both computers",
            agepony_core::encrypt::To::Recipients(std::slice::from_ref(&recipient)),
            false,
        )
        .unwrap();
        let to = b.store.entries().iter().find(|e| e.label == label).unwrap();
        let ids = b.store.load(&to.id, None).unwrap();
        let pt = agepony_core::decrypt::decrypt_bytes(
            &ct,
            agepony_core::decrypt::With::Identities(&ids),
        )
        .unwrap();
        assert_eq!(pt.as_slice(), b"for both computers");
    }
    // A signature made on A verifies against B's copy of the key.
    for label in ["Signing", "PQ signing"] {
        let from = a
            .signing
            .entries()
            .iter()
            .find(|e| e.label == label)
            .unwrap()
            .clone();
        let sig = a.signing.sign(&from.id, b"hello", None).unwrap();
        let v =
            agepony_core::signing::verify_detached_any_namespace(sig.as_bytes(), b"hello").unwrap();
        assert!(v.valid);
        // A key the phones have no record for travels as a file in ssh/,
        // where its name is reduced to file-name characters; find it by
        // fingerprint.
        let on_b = b
            .signing
            .entries()
            .iter()
            .find(|e| e.fingerprint == from.fingerprint)
            .unwrap();
        assert_eq!(Some(v.signer_wire), on_b.public_wire(), "{label}");
    }
    // Notes open with their own passphrases, and survive a reopen.
    let b = Home::open(&b.dir);
    let wifi = b.notes.list("Wi-Fi")[0].id.clone();
    assert_eq!(
        b.notes
            .open_body(&wifi, &pass("note passphrase"))
            .unwrap()
            .as_str(),
        "the password is hunter2"
    );
    assert!(b.notes.open_body(&wifi, &pass("wrong")).is_err());
    let _ = std::fs::remove_dir_all(&a.dir);
}

#[test]
fn restoring_twice_adds_nothing_and_never_replaces() {
    let mut a = furnished("twice-a");
    let (backup, _, _) =
        moving::collect_backup(&mut a.vault(), None, &records::Settings::default()).unwrap();
    let incoming = p::read_bundle(&backup.keys);
    let notes = p::read_notes(&backup.notes_json);

    // Into the vault it came from: everything is already held.
    let preview = moving::preview(&a.vault(), &incoming, &notes);
    assert_eq!(preview.new_count(), 0);
    let before = (
        a.store.entries().len(),
        a.signing.entries().len(),
        a.book.entries.len(),
        a.signers.all().len(),
        a.notes.list("").len(),
    );
    let done = moving::merge(&mut a.vault(), &incoming, &notes, &|_, _| true).unwrap();
    assert_eq!(
        (
            done.identities,
            done.signing_keys,
            done.recipients,
            done.signers,
            done.notes
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(
        before,
        (
            a.store.entries().len(),
            a.signing.entries().len(),
            a.book.entries.len(),
            a.signers.all().len(),
            a.notes.list("").len(),
        )
    );

    // Into a vault that has other things under the same names: both are kept.
    let mut b = Home::new("twice-b");
    b.store.generate("Laptop", Kind::X25519, None).unwrap();
    let other = age::x25519::Identity::generate().to_public().to_string();
    b.book.add("Ann", &other, None).unwrap();
    let mine = b.store.active().unwrap().recipient.clone();
    let done = moving::merge(&mut b.vault(), &incoming, &notes, &|_, _| true).unwrap();
    assert_eq!(done.identities, 2);
    let labels: Vec<&str> = b.store.entries().iter().map(|e| e.label.as_str()).collect();
    assert!(
        labels.contains(&"Laptop") && labels.contains(&"Laptop (2)"),
        "{labels:?}"
    );
    assert!(
        b.book
            .entries
            .iter()
            .any(|e| e.name == "Ann" && e.recipient == other)
    );
    assert!(b.book.entries.iter().any(|e| e.name == "Ann (2)"));
    // The key that was active stays active.
    assert_eq!(b.store.active().unwrap().recipient, mine);
}

/// A key transfer as a phone sends it: hardware keys are listed and left
/// out, a forged record is refused, and signers come in only when ticked.
#[test]
fn a_transfer_from_a_phone_is_merged_with_care() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let id = age::x25519::Identity::generate();
    let secret = {
        use age::secrecy::ExposeSecret as _;
        id.to_string().expose_secret().to_owned()
    };
    let good = p::identity_record("Phone", &secret, 1).unwrap();
    let mut forged = p::identity_record("Forged", &secret, 1).unwrap();
    forged.public_key_b64 = b64.encode([7_u8; 32]);
    let yubikey = records::Identity {
        id: "y".to_owned(),
        name: "YubiKey 5C".to_owned(),
        kind: "yubikeyPiv".to_owned(),
        public_key_b64: b64.encode([2_u8; 33]),
        private_key_b64: b64.encode([1_u8; 40]),
        ssh_comment: None,
        keystore_alias: None,
        created_at: 1,
        pin_policy: Some("once".to_owned()),
    };
    let wire = ssh_key::PublicKey::from_openssh(ED_PUB.trim())
        .unwrap()
        .to_bytes()
        .unwrap();
    let signer = |name: &str, options: Option<&str>| records::Signer {
        id: "s".to_owned(),
        name: name.to_owned(),
        key_type: "ssh-ed25519".to_owned(),
        public_key_wire_b64: b64.encode(&wire),
        comment: None,
        source: "pasteKey".to_owned(),
        created_at: 1,
        options: options.map(str::to_owned),
    };
    let metadata = serde_json::to_string(&serde_json::json!({
        "format": "agepony.com/transfer v1",
        "app": "AgePony Android",
        "identities": [good, forged, yubikey],
        "recipients": [{"id":"r","name":"Security key","type":"fido2Hmac","publicKeyB64":"AAAA","source":"pasteAge","createdAt":1}],
        "signers": [signer("Dana Smith", Some("namespaces=\"file\""))],
    }))
    .unwrap();

    let receiver = agepony_core::identity::generate_pq().unwrap();
    let sealed = p::seal_transfer(
        &p::Bundle {
            identities_txt: String::new(),
            ssh_keys: vec![],
            metadata_json: metadata,
        },
        &receiver.to_public().unwrap().to_string(),
    )
    .unwrap();
    let incoming = p::read_bundle(&p::open_transfer(&sealed, &receiver).unwrap());

    let mut h = Home::new("transfer");
    let preview = moving::preview(&h.vault(), &incoming, &[]);
    let states: Vec<ItemState> = preview.keys.iter().map(|k| k.state).collect();
    assert_eq!(
        states,
        [ItemState::New, ItemState::Damaged, ItemState::Unsupported]
    );
    assert_eq!(preview.recipients[0].state, ItemState::Unsupported);
    assert_eq!(preview.signers[0].kind, "ssh-ed25519");
    assert!(preview.signers[0].restricted);

    // The signer is not ticked: it stays out.
    let done = moving::merge(&mut h.vault(), &incoming, &[], &|_, _| false).unwrap();
    assert_eq!((done.identities, done.signers), (1, 0));
    assert_eq!(done.left_out.len(), 3, "{:?}", done.left_out);
    assert!(h.signers.is_empty());

    // Ticked: it comes in with its restriction kept.
    let done = moving::merge(&mut h.vault(), &incoming, &[], &|_, _| true).unwrap();
    assert_eq!((done.identities, done.signers, done.held), (0, 1, 1));
    let stored = &h.signers.all()[0];
    assert_eq!(stored.name, "Dana Smith");
    assert_eq!(stored.options.as_deref(), Some("namespaces=\"file\""));
}

#[test]
fn a_paper_backup_restores_the_age_keys() {
    let mut a = furnished("paper-a");
    let unlock = pass("its own passphrase");
    let (text, count, locked) = moving::paper_text(&a.store, None);
    assert_eq!((count, locked), (2, vec!["Locked away".to_owned()]));
    assert!(!text.contains("# public key:"));
    let (text, count, locked) = moving::paper_text(&a.store, Some(&unlock));
    assert_eq!(count, 3);
    assert!(locked.is_empty());

    let sealed = p::seal_paper(&text, pass("paper passphrase")).unwrap();
    assert!(p::paper_is_sealed(&sealed));
    assert!(p::open_paper(&sealed, pass("wrong")).is_err());
    // Typed back in with the indentation and blank lines a person adds.
    let typed = format!("  \n{}\n\n", sealed.replace('\n', "\r\n"));
    let opened = p::open_paper(&typed, pass("paper passphrase")).unwrap();

    let mut b = Home::new("paper-b");
    let incoming = moving::read_identity_file(&opened);
    let preview = moving::preview(&b.vault(), &incoming, &[]);
    assert_eq!(preview.keys.len(), 3);
    let done = moving::merge(&mut b.vault(), &incoming, &[], &|_, _| true).unwrap();
    assert_eq!(done.identities, 3);
    let names: Vec<&str> = b.store.entries().iter().map(|e| e.label.as_str()).collect();
    assert_eq!(names, ["Locked away", "Quantum", "Laptop"]);
    let _ = a.vault();
}

#[test]
fn an_armored_transfer_has_the_same_code_and_opens() {
    let mut a = furnished("armor-a");
    let collected = moving::collect_parts(&a.vault(), None, false, false).unwrap();
    assert_eq!((collected.recipients, collected.signers), (0, 0));
    let receiver = agepony_core::identity::generate_pq().unwrap();
    let recipient = receiver.to_public().unwrap().to_string();
    // The receive code is upper case in the QR.
    let sealed = p::seal_transfer(&collected.bundle, &recipient.to_uppercase()).unwrap();
    let text = p::armor(&sealed).unwrap();
    assert_eq!(p::transfer_code(&sealed), p::transfer_code(text.as_bytes()));
    let incoming = p::read_bundle(&p::open_transfer(text.as_bytes(), &receiver).unwrap());
    assert_eq!(incoming.identities.len(), 3);
    assert!(incoming.recipients.is_empty() && incoming.signers.is_empty());
    // Someone else's receive session cannot open it.
    let other = agepony_core::identity::generate_pq().unwrap();
    assert!(p::open_transfer(&sealed, &other).is_err());
}
