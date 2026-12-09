//! Parsing age recipient strings.
//!
//! Classical `age1…` and SSH recipients are handled by the `age` crate. The
//! tag recipients (`age1tag1…`, `age1tagpq1…`) are AgePony's own, so they are
//! written as the age 1.4 stanzas (see [`crate::tagv2`]). Post-quantum `age1pq1…`
//! recipients are AgePony's own implementation (see [`crate::pq`]), and so are
//! `age1yubikey1…` piv-p256 recipients (see [`crate::piv`]).

use crate::error::{CoreError, Result};

/// Which flavour of recipient a string turned out to be.
///
/// This matters at the encrypt layer: age refuses to mix stanza label sets, so
/// a post-quantum recipient cannot share a file with a classical one. We check
/// this ourselves so the error is legible rather than an
/// `IncompatibleRecipients` from deep inside the crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `age1…` — X25519. Not quantum-safe.
    X25519,
    /// `age1pq1…` — MLKEM768-X25519 hybrid. Quantum-safe.
    PostQuantum,
    /// `ssh-ed25519 …` or `ssh-rsa …`. Not quantum-safe.
    Ssh,
    /// `age1tag1…` — P-256 tag recipient, used by hardware keys (phone secure
    /// hardware, age-plugin-tpm, newer age-plugin-yubikey). Not quantum-safe.
    Tag,
    /// `age1tagpq1…` — ML-KEM-768 + P-256 tag recipient. Quantum-safe.
    TagPq,
    /// `age1yubikey1…` — piv-p256, a key in a YubiKey PIV slot. Not quantum-safe.
    YubiKey,
}

impl Kind {
    /// Whether a file encrypted only to recipients of this kind is quantum-safe.
    #[must_use]
    pub fn is_post_quantum(self) -> bool {
        matches!(self, Kind::PostQuantum | Kind::TagPq)
    }

    /// Whether only a hardware key can decrypt for this recipient. Tag
    /// recipients usually are, but nothing in the string proves it.
    #[must_use]
    pub fn is_hardware(self) -> bool {
        matches!(self, Kind::Tag | Kind::TagPq | Kind::YubiKey)
    }

    /// The type in words, for picker rows and labels.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Kind::X25519 => "X25519",
            Kind::PostQuantum => "Post-quantum",
            Kind::Ssh => "SSH",
            Kind::Tag => "Hardware (P-256)",
            Kind::TagPq => "Hardware, post-quantum",
            Kind::YubiKey => "YubiKey (PIV)",
        }
    }
}

/// A parsed recipient, ready to hand to the encryptor.
pub struct Parsed {
    /// The recipient itself.
    pub recipient: Box<dyn age::Recipient + Send>,
    /// What kind it is.
    pub kind: Kind,
    /// The canonical string form, as typed.
    pub encoded: String,
}

impl std::fmt::Debug for Parsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Parsed")
            .field("kind", &self.kind)
            .field("encoded", &self.encoded)
            .finish_non_exhaustive()
    }
}

/// Parse a single recipient string.
///
/// # Errors
///
/// Returns [`CoreError::InvalidRecipient`] if the string is not a recipient
/// this build understands, or [`CoreError::WeakRsaRecipient`] for an `ssh-rsa`
/// key under 2048 bits (the limit age itself applies).
pub fn parse(s: &str) -> Result<Parsed> {
    let s = s.trim();

    // Bech32 is case-insensitive, and an all-uppercase recipient is not a
    // curiosity: uppercasing is what lets a post-quantum recipient reach QR
    // alphanumeric mode, which is two whole QR versions smaller than byte
    // mode. So the prefix tests below have to be case-insensitive, or the
    // string we put in our own QR code would not parse when scanned back.
    let lower = s.to_lowercase();

    if lower.starts_with(crate::pq::RECIPIENT_HRP_PREFIX) {
        let recipient = crate::pq::Recipient::from_bech32(s)?;
        return Ok(Parsed {
            recipient: Box::new(recipient),
            kind: Kind::PostQuantum,
            encoded: s.to_owned(),
        });
    }

    // The longer prefixes go first: every one of these also starts with "age1".
    if lower.starts_with("age1tagpq1") || lower.starts_with("age1tag1") {
        // AgePony's own tag recipient, not the age crate's: the pinned crate
        // writes the age 1.3 stanzas, and age 1.4 replaced them (tagv2.rs).
        let r = crate::tagv2::Recipient::from_bech32(s)
            .map_err(|_| CoreError::InvalidRecipient(s.to_owned()))?;
        let kind = if r.is_hybrid() {
            Kind::TagPq
        } else {
            Kind::Tag
        };
        return Ok(Parsed {
            recipient: Box::new(r),
            kind,
            encoded: s.to_owned(),
        });
    }

    if lower.starts_with(crate::piv::RECIPIENT_PREFIX) {
        let r = crate::piv::Recipient::from_bech32(s)?;
        return Ok(Parsed {
            recipient: Box::new(r),
            kind: Kind::YubiKey,
            encoded: s.to_owned(),
        });
    }

    if lower.starts_with("age1") {
        let r: age::x25519::Recipient = s
            .parse()
            .map_err(|_| CoreError::InvalidRecipient(s.to_owned()))?;
        return Ok(Parsed {
            recipient: Box::new(r),
            kind: Kind::X25519,
            encoded: s.to_owned(),
        });
    }

    // SSH recipients are not bech32 and are genuinely case-sensitive.
    if s.starts_with("ssh-") {
        let r: age::ssh::Recipient = s.parse().map_err(|e| match e {
            age::ssh::ParseRecipientKeyError::RsaModulusTooSmall => CoreError::WeakRsaRecipient,
            _ => CoreError::InvalidRecipient(s.to_owned()),
        })?;
        return Ok(Parsed {
            recipient: Box::new(r),
            kind: Kind::Ssh,
            encoded: s.to_owned(),
        });
    }

    Err(CoreError::InvalidRecipient(s.to_owned()))
}

/// Parse many recipients and reject a classical/post-quantum mix up front.
///
/// # Errors
///
/// [`CoreError::NoRecipients`] for an empty list, [`CoreError::MixedPostQuantum`]
/// for a mix, or whatever [`parse`] returns for a bad string.
pub fn parse_all<I, S>(strings: I) -> Result<Vec<Parsed>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let parsed: Vec<Parsed> = strings
        .into_iter()
        .map(|s| parse(s.as_ref()))
        .collect::<Result<_>>()?;

    if parsed.is_empty() {
        return Err(CoreError::NoRecipients);
    }

    let pq = parsed.iter().filter(|p| p.kind.is_post_quantum()).count();
    if pq != 0 && pq != parsed.len() {
        return Err(CoreError::MixedPostQuantum);
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_recipient_parses() {
        let id = age::x25519::Identity::generate();
        let p = parse(&id.to_public().to_string()).expect("valid recipient");
        assert_eq!(p.kind, Kind::X25519);
    }

    #[test]
    fn an_uppercase_recipient_parses_to_the_same_key() {
        // What a QR code round trip does.
        let id = age::x25519::Identity::generate();
        let encoded = id.to_public().to_string();
        let lower = parse(&encoded).expect("lowercase");
        let upper = parse(&encoded.to_uppercase()).expect("uppercase");
        assert_eq!(lower.kind, upper.kind);
        assert_eq!(lower.kind, Kind::X25519);
    }

    #[test]
    fn an_uppercase_post_quantum_recipient_parses() {
        let recipient = crate::pq::Identity::generate()
            .expect("generate")
            .to_public()
            .expect("public")
            .to_string();
        let parsed = parse(&recipient.to_uppercase()).expect("uppercase pq recipient");
        assert_eq!(parsed.kind, Kind::PostQuantum);
    }

    /// Recipient strings from the reference implementation's own key types,
    /// produced here by generating keys rather than pasted, so the test does
    /// not depend on a fixture's provenance.
    fn tag_recipient() -> String {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let sk = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let point = sk.public_key().to_encoded_point(true);
        crate::pq::bech32::encode("age1tag", point.as_bytes()).unwrap()
    }

    #[test]
    fn tag_recipients_parse_and_are_hardware() {
        let r = tag_recipient();
        let p = parse(&r).expect("age1tag1");
        assert_eq!(p.kind, Kind::Tag);
        assert!(p.kind.is_hardware());
        assert!(!p.kind.is_post_quantum());
        // Uppercase, as a QR code carries it.
        assert_eq!(parse(&r.to_uppercase()).expect("upper").kind, Kind::Tag);
    }

    #[test]
    fn a_tag_recipient_is_not_mistaken_for_x25519() {
        // Before 3.0.0 every age1… string went to the X25519 parser and this
        // was rejected as invalid.
        let r = tag_recipient();
        assert!(!matches!(parse(&r), Err(CoreError::InvalidRecipient(_))));
    }

    #[test]
    fn yubikey_recipients_parse() {
        let id = crate::piv::TestIdentity::generate();
        let s = id.recipient().to_bech32().unwrap();
        assert_eq!(parse(&s).expect("age1yubikey1").kind, Kind::YubiKey);
    }

    #[test]
    fn tagpq_counts_as_post_quantum_for_the_mix_rule() {
        assert!(Kind::TagPq.is_post_quantum());
        assert!(Kind::TagPq.is_hardware());
        // Classical tag + X25519 is fine (no labels either side).
        let x = age::x25519::Identity::generate().to_public().to_string();
        assert!(parse_all([tag_recipient(), x.clone()]).is_ok());
        // PQ + classical is refused up front.
        let pq = crate::pq::Identity::generate()
            .unwrap()
            .to_public()
            .unwrap()
            .to_string();
        assert!(matches!(
            parse_all([pq, x]),
            Err(CoreError::MixedPostQuantum)
        ));
    }

    #[test]
    fn small_rsa_recipients_are_refused_with_a_clear_error() {
        // A 1024-bit ssh-rsa public key (generated for this test, never used).
        let weak = include_str!("../tests/fixtures/rsa1024.pub");
        assert!(matches!(parse(weak), Err(CoreError::WeakRsaRecipient)));
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(matches!(
            parse("definitely not a recipient"),
            Err(CoreError::InvalidRecipient(_))
        ));
    }

    #[test]
    fn empty_recipient_list_is_rejected() {
        let empty: Vec<String> = vec![];
        assert!(matches!(parse_all(empty), Err(CoreError::NoRecipients)));
    }
}
