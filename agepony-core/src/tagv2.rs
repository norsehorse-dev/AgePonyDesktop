//! Tag recipients (`age1tag1…`, `age1tagpq1…`) written as the age 1.4 stanzas.
//!
//! age 1.4.0 replaced the `p256tag` and `mlkem768p256tag` stanzas with
//! `p256tagv2` and `mlkem768p256tagv2`. The keys are the same; what changed is
//! the label (it is the HPKE info and the salt of the 4-byte tag) and what the
//! tag hashes:
//!
//! ```text
//! label   "age-encryption.org/" + stanza type
//! v2 tag  HKDF-Extract(salt = label, ikm = enc || SHA-256(recipient))[..4]
//!         the whole recipient encoding (33 or 1249 bytes), the full hash
//! v1 tag  HKDF-Extract(salt = label, ikm = enc || SHA-256(P-256 part)[..4])[..4]
//! ```
//!
//! The pinned `age` crate (0.12.1) only writes v1. AgePony on the phones has
//! written v2 since 5.2.0 and read both since 5.1.2, so Desktop writes v2 here,
//! with its own HPKE (the key schedule in [`crate::pq::hpke`], which the
//! `age1pq1` recipient already uses) rather than moving the whole `age`
//! dependency for one label.
//!
//! - classic: DHKEM(P-256, HKDF-SHA256), KEM id `0x0010`, RFC 9180.
//! - hybrid: MLKEM768-P256, KEM id `0x0050`,
//!   draft-irtf-cfrg-concrete-hybrid-kems. Shared secret
//!   `SHA3-256(ss_pq || ss_t || ct_t || ek_t || "MLKEM768-P256")`.
//!
//! Desktop only encrypts to these (the private half lives in a phone's secure
//! hardware, a YubiKey or a TPM), so there is no identity here outside tests.

use crate::error::{CoreError, Result};
use age_core::format::{FileKey, Stanza};
use age_core::secrecy::ExposeSecret as _;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use hkdf::Hkdf;
use ml_kem::{B32, EncapsulateDeterministic as _, EncodedSizeUser as _, MlKem768};
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;
use std::collections::HashSet;
use zeroize::Zeroizing;

type EncapsulationKey = <MlKem768 as ml_kem::KemCore>::EncapsulationKey;

/// HRP of a classic tag recipient.
pub const HRP_CLASSIC: &str = "age1tag";
/// HRP of a hybrid (post-quantum) tag recipient.
pub const HRP_HYBRID: &str = "age1tagpq";

/// Stanza type written for a classic recipient.
pub const STANZA_CLASSIC: &str = "p256tagv2";
/// Stanza type written for a hybrid recipient.
pub const STANZA_HYBRID: &str = "mlkem768p256tagv2";

const KEM_P256: u16 = 0x0010;
const KEM_MLKEM768_P256: u16 = 0x0050;
const HYBRID_LABEL: &[u8] = b"MLKEM768-P256";

const COMPRESSED: usize = 33;
const UNCOMPRESSED: usize = 65;
const MLKEM_EK: usize = 1184;
const MLKEM_CT: usize = 1088;
const TAG: usize = 4;

fn bad(what: &str) -> CoreError {
    CoreError::InvalidRecipient(what.to_owned())
}

/// Which stanza a wrap produces. Production code writes [`Version::V2`]; v1 is
/// kept so the tests can hold this implementation against the `age` crate's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// `p256tag` / `mlkem768p256tag`, age 1.3.
    V1,
    /// `p256tagv2` / `mlkem768p256tagv2`, age 1.4.
    V2,
}

/// A tag recipient that writes the age 1.4 stanzas.
#[derive(Clone)]
pub struct Recipient {
    /// The bytes inside the bech32 string: a compressed P-256 point, or the
    /// ML-KEM-768 encapsulation key followed by an uncompressed P-256 point.
    encoded: Vec<u8>,
    point: p256::PublicKey,
    ek: Option<EncapsulationKey>,
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("tagv2::Recipient")
            .field("hybrid", &self.is_hybrid())
            .finish_non_exhaustive()
    }
}

impl Recipient {
    /// Parse `age1tag1…` or `age1tagpq1…`, in either case.
    ///
    /// # Errors
    ///
    /// [`CoreError::InvalidRecipient`] for another HRP, a wrong length, or a
    /// point that is not on the curve.
    pub fn from_bech32(s: &str) -> Result<Self> {
        let (hrp, data) = crate::pq::bech32::decode(s.trim())?;
        match hrp.as_str() {
            HRP_CLASSIC => Self::classic(&data),
            HRP_HYBRID => Self::hybrid(&data),
            _ => Err(bad("not a tag recipient")),
        }
    }

    fn classic(data: &[u8]) -> Result<Self> {
        if data.len() != COMPRESSED || !matches!(data.first(), Some(2 | 3)) {
            return Err(bad("a tag recipient holds a compressed P-256 point"));
        }
        let point =
            p256::PublicKey::from_sec1_bytes(data).map_err(|_| bad("not a point on P-256"))?;
        Ok(Self {
            encoded: data.to_vec(),
            point,
            ek: None,
        })
    }

    fn hybrid(data: &[u8]) -> Result<Self> {
        if data.len() != MLKEM_EK + UNCOMPRESSED {
            return Err(bad("a hybrid tag recipient is 1249 bytes"));
        }
        let (ek_bytes, point_bytes) = data.split_at(MLKEM_EK);
        if point_bytes.first() != Some(&4) {
            return Err(bad(
                "a hybrid tag recipient holds an uncompressed P-256 point",
            ));
        }
        let point = p256::PublicKey::from_sec1_bytes(point_bytes)
            .map_err(|_| bad("not a point on P-256"))?;
        let mut key = ml_kem::Encoded::<EncapsulationKey>::default();
        key.copy_from_slice(ek_bytes);
        Ok(Self {
            encoded: data.to_vec(),
            point,
            ek: Some(EncapsulationKey::from_bytes(&key)),
        })
    }

    /// Whether this is the post-quantum `age1tagpq1…` form.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        self.ek.is_some()
    }

    /// The stanza type `version` writes for this recipient.
    #[must_use]
    pub fn stanza_type(&self, version: Version) -> &'static str {
        match (self.is_hybrid(), version) {
            (false, Version::V1) => "p256tag",
            (false, Version::V2) => STANZA_CLASSIC,
            (true, Version::V1) => "mlkem768p256tag",
            (true, Version::V2) => STANZA_HYBRID,
        }
    }

    fn label(&self, version: Version) -> Vec<u8> {
        let mut l = b"age-encryption.org/".to_vec();
        l.extend_from_slice(self.stanza_type(version).as_bytes());
        l
    }

    fn kem_id(&self) -> u16 {
        if self.is_hybrid() {
            KEM_MLKEM768_P256
        } else {
            KEM_P256
        }
    }

    fn point_uncompressed(&self) -> Vec<u8> {
        self.point.to_encoded_point(false).as_bytes().to_vec()
    }

    /// The 4-byte tag for `enc` in a stanza of `version`.
    #[must_use]
    pub fn tag(&self, enc: &[u8], version: Version) -> [u8; TAG] {
        let mut ikm = enc.to_vec();
        match version {
            Version::V2 => ikm.extend_from_slice(&Sha256::digest(&self.encoded)),
            Version::V1 => {
                // v1 hashes the P-256 part only (compressed for the classic
                // form, uncompressed for the hybrid one) and keeps 4 bytes.
                let part = if self.is_hybrid() {
                    self.point_uncompressed()
                } else {
                    self.encoded.clone()
                };
                let digest = Sha256::digest(&part);
                ikm.extend_from_slice(digest.get(..TAG).unwrap_or_default());
            }
        }
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&self.label(version)), &ikm);
        let mut tag = [0_u8; TAG];
        tag.copy_from_slice(prk.get(..TAG).unwrap_or(&[0; TAG]));
        tag
    }

    /// Encapsulate to this recipient with the given ephemeral P-256 scalar and,
    /// for the hybrid form, ML-KEM message `m`. Returns `(enc, shared secret)`.
    fn encap_with(
        &self,
        scalar: &p256::NonZeroScalar,
        m: &[u8; 32],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let epk = p256::PublicKey::from_secret_scalar(scalar);
        let ct_t = epk.to_encoded_point(false);
        let dh = p256::ecdh::diffie_hellman(scalar, self.point.as_affine());
        let pk_r = self.point_uncompressed();

        match &self.ek {
            None => {
                let ss = dhkem_extract_and_expand(dh.raw_secret_bytes(), ct_t.as_bytes(), &pk_r)?;
                Ok((ct_t.as_bytes().to_vec(), ss))
            }
            Some(ek) => {
                let mut msg = B32::default();
                msg.copy_from_slice(m);
                let (ct_pq, ss_pq) = ek
                    .encapsulate_deterministic(&msg)
                    .map_err(|()| bad("ML-KEM encapsulation failed"))?;
                let mut ss_pq_owned = Zeroizing::new([0_u8; 32]);
                for (slot, byte) in ss_pq_owned.iter_mut().zip(ss_pq.iter()) {
                    *slot = *byte;
                }
                let mut h = Sha3_256::new();
                sha3::Digest::update(&mut h, &ss_pq_owned[..]);
                sha3::Digest::update(&mut h, dh.raw_secret_bytes());
                sha3::Digest::update(&mut h, ct_t.as_bytes());
                sha3::Digest::update(&mut h, &pk_r);
                sha3::Digest::update(&mut h, HYBRID_LABEL);
                let mut ss = Zeroizing::new([0_u8; 32]);
                ss.copy_from_slice(&sha3::Digest::finalize(h));

                let mut enc = Vec::with_capacity(MLKEM_CT + UNCOMPRESSED);
                enc.extend_from_slice(&ct_pq);
                enc.extend_from_slice(ct_t.as_bytes());
                Ok((enc, ss))
            }
        }
    }

    /// Wrap `file_key` in a stanza of `version`, with fresh randomness.
    ///
    /// # Errors
    ///
    /// Only if the OS random source or the key schedule fails.
    pub fn wrap(&self, file_key: &[u8], version: Version) -> Result<Stanza> {
        let scalar = p256::NonZeroScalar::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let mut m = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut m[..]).map_err(|e| CoreError::BareIo(std::io::Error::other(e)))?;
        let (enc, ss) = self.encap_with(&scalar, &m)?;
        let body =
            crate::pq::hpke::seal_for(self.kem_id(), &ss[..], &self.label(version), file_key)?;
        Ok(Stanza {
            tag: self.stanza_type(version).to_owned(),
            args: vec![
                STANDARD_NO_PAD.encode(self.tag(&enc, version)),
                STANDARD_NO_PAD.encode(&enc),
            ],
            body,
        })
    }
}

/// RFC 9180 `ExtractAndExpand` for DHKEM(P-256, HKDF-SHA256).
fn dhkem_extract_and_expand(dh: &[u8], enc: &[u8], pk_r: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    const SUITE: &[u8] = b"KEM\x00\x10";
    let mut ikm = Zeroizing::new(Vec::with_capacity(7 + SUITE.len() + 7 + dh.len()));
    ikm.extend_from_slice(b"HPKE-v1");
    ikm.extend_from_slice(SUITE);
    ikm.extend_from_slice(b"eae_prk");
    ikm.extend_from_slice(dh);
    let (_, hk) = Hkdf::<Sha256>::extract(Some(&[]), &ikm);

    let mut info = Vec::with_capacity(2 + 7 + SUITE.len() + 13 + enc.len() + pk_r.len());
    info.extend_from_slice(&32_u16.to_be_bytes());
    info.extend_from_slice(b"HPKE-v1");
    info.extend_from_slice(SUITE);
    info.extend_from_slice(b"shared_secret");
    info.extend_from_slice(enc);
    info.extend_from_slice(pk_r);
    let mut out = Zeroizing::new([0_u8; 32]);
    hk.expand(&info, &mut out[..])
        .map_err(|_| CoreError::BareIo(std::io::Error::other("DHKEM expand failed")))?;
    Ok(out)
}

impl age::Recipient for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> std::result::Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let stanza = self
            .wrap(file_key.expose_secret(), Version::V2)
            .map_err(|e| age::EncryptError::Io(std::io::Error::other(e.to_string())))?;
        // The same label the age crate gives its own hybrid recipients, so a
        // post-quantum file cannot quietly gain a classical recipient.
        let labels = if self.is_hybrid() {
            std::iter::once("postquantum".to_owned()).collect()
        } else {
            HashSet::new()
        };
        Ok((vec![stanza], labels))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::sec1::FromEncodedPoint as _;

    // The example stanzas from the age specification change (C2SP/C2SP#402),
    // which are also the vectors in age's own tag tests. The private keys are
    // not published, so these pin the tag computation and the stanza layout.
    const CLASSIC_RECIPIENT: &str =
        "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";
    const CLASSIC_TAG: &str = "idJmVA";
    const CLASSIC_ENC: &str =
        "BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo";
    const HYBRID_VECTOR: &str = include_str!("../tests/fixtures/tagv2_hybrid_vector.txt");
    const KEM_VECTOR: &str = include_str!("../tests/fixtures/mlkem768p256_kem_vector.txt");

    fn field<'a>(text: &'a str, name: &str) -> &'a str {
        text.lines()
            .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix('=')))
            .unwrap_or_else(|| panic!("fixture has no {name}"))
    }

    /// A software key for a tag recipient: opens the stanzas [`Recipient`]
    /// writes, the way a phone's hardware key would.
    struct TestKey {
        secret: p256::SecretKey,
        dk: Option<<MlKem768 as ml_kem::KemCore>::DecapsulationKey>,
        recipient: Recipient,
    }

    impl TestKey {
        fn classic() -> Self {
            let secret = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
            let point = secret.public_key().to_encoded_point(true);
            let recipient = Recipient::classic(point.as_bytes()).unwrap();
            Self {
                secret,
                dk: None,
                recipient,
            }
        }

        fn hybrid() -> Self {
            use ml_kem::KemCore as _;
            let secret = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
            let mut d = B32::default();
            let mut z = B32::default();
            getrandom::fill(d.as_mut_slice()).unwrap();
            getrandom::fill(z.as_mut_slice()).unwrap();
            let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
            let mut encoded = ek.as_bytes().to_vec();
            encoded.extend_from_slice(secret.public_key().to_encoded_point(false).as_bytes());
            let recipient = Recipient::hybrid(&encoded).unwrap();
            Self {
                secret,
                dk: Some(dk),
                recipient,
            }
        }

        fn unwrap(&self, stanza: &Stanza, version: Version) -> Option<Vec<u8>> {
            use ml_kem::kem::Decapsulate as _;
            if stanza.tag != self.recipient.stanza_type(version) || stanza.args.len() != 2 {
                return None;
            }
            let tag = STANDARD_NO_PAD.decode(&stanza.args[0]).ok()?;
            let enc = STANDARD_NO_PAD.decode(&stanza.args[1]).ok()?;
            if tag != self.recipient.tag(&enc, version) {
                return None;
            }
            let pk_r = self.recipient.point_uncompressed();
            let ss = match &self.dk {
                None => {
                    let epk = p256::PublicKey::from_sec1_bytes(&enc).ok()?;
                    let dh = p256::ecdh::diffie_hellman(
                        self.secret.to_nonzero_scalar(),
                        epk.as_affine(),
                    );
                    dhkem_extract_and_expand(dh.raw_secret_bytes(), &enc, &pk_r).ok()?
                }
                Some(dk) => {
                    let (ct_pq, ct_t) = enc.split_at(MLKEM_CT);
                    let mut ct = ml_kem::Ciphertext::<MlKem768>::default();
                    ct.copy_from_slice(ct_pq);
                    let ss_pq = dk.decapsulate(&ct).ok()?;
                    let epk = p256::PublicKey::from_sec1_bytes(ct_t).ok()?;
                    let dh = p256::ecdh::diffie_hellman(
                        self.secret.to_nonzero_scalar(),
                        epk.as_affine(),
                    );
                    let mut h = Sha3_256::new();
                    sha3::Digest::update(&mut h, ss_pq.as_slice());
                    sha3::Digest::update(&mut h, dh.raw_secret_bytes());
                    sha3::Digest::update(&mut h, ct_t);
                    sha3::Digest::update(&mut h, &pk_r);
                    sha3::Digest::update(&mut h, HYBRID_LABEL);
                    let mut ss = Zeroizing::new([0_u8; 32]);
                    ss.copy_from_slice(&sha3::Digest::finalize(h));
                    ss
                }
            };
            crate::pq::hpke::open_for(
                self.recipient.kem_id(),
                &ss[..],
                &self.recipient.label(version),
                &stanza.body,
            )
            .ok()?
            .map(|k| k.to_vec())
        }
    }

    impl age::Identity for TestKey {
        fn unwrap_stanza(
            &self,
            stanza: &Stanza,
        ) -> Option<std::result::Result<FileKey, age::DecryptError>> {
            let key = self.unwrap(stanza, Version::V2)?;
            let arr: [u8; 16] = key.as_slice().try_into().ok()?;
            Some(Ok(FileKey::new(Box::new(arr))))
        }
    }

    #[test]
    fn the_specification_examples_give_the_v2_tag() {
        let r = Recipient::from_bech32(CLASSIC_RECIPIENT).unwrap();
        assert!(!r.is_hybrid());
        assert_eq!(r.encoded.len(), 33);
        let enc = STANDARD_NO_PAD.decode(CLASSIC_ENC).unwrap();
        assert_eq!(enc.len(), 65);
        assert_eq!(
            STANDARD_NO_PAD.encode(r.tag(&enc, Version::V2)),
            CLASSIC_TAG
        );
        assert_ne!(r.tag(&enc, Version::V1), r.tag(&enc, Version::V2));

        let r = Recipient::from_bech32(field(HYBRID_VECTOR, "recipient")).unwrap();
        assert!(r.is_hybrid());
        assert_eq!(r.encoded.len(), 1249);
        let enc = STANDARD_NO_PAD.decode(field(HYBRID_VECTOR, "enc")).unwrap();
        assert_eq!(enc.len(), 1153);
        assert_eq!(
            STANDARD_NO_PAD.encode(r.tag(&enc, Version::V2)),
            field(HYBRID_VECTOR, "tag")
        );
        assert_ne!(r.tag(&enc, Version::V1), r.tag(&enc, Version::V2));
    }

    /// The hybrid KEM against the vector in the draft that defines it: fixed
    /// randomness in, the published ciphertext and shared secret out.
    #[test]
    fn the_hybrid_kem_matches_its_draft_vector() {
        let ek = hex::decode(field(KEM_VECTOR, "ek")).unwrap();
        let randomness = hex::decode(field(KEM_VECTOR, "randomness")).unwrap();
        let r = Recipient::hybrid(&ek).unwrap();
        let m: [u8; 32] = randomness[..32].try_into().unwrap();
        let scalar = p256::NonZeroScalar::try_from(&randomness[32..64]).unwrap();
        let (enc, ss) = r.encap_with(&scalar, &m).unwrap();
        assert_eq!(hex::encode(&enc), field(KEM_VECTOR, "ct"));
        assert_eq!(hex::encode(&ss[..]), field(KEM_VECTOR, "ss"));
    }

    /// DHKEM(P-256) and the key schedule against RFC 9180 appendix A.3.1
    /// (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM): the KEM is the
    /// same, so the shared secret must match even though the AEAD differs.
    #[test]
    fn dhkem_p256_matches_rfc_9180() {
        let sk_e = hex::decode("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb")
            .unwrap();
        let pk_r = hex::decode(
            "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
        )
        .unwrap();
        let expect_enc = "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4";
        let expect_ss = "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8";

        let point = p256::EncodedPoint::from_bytes(&pk_r).unwrap();
        let public = p256::PublicKey::from_encoded_point(&point).unwrap();
        let r = Recipient {
            encoded: public.to_encoded_point(true).as_bytes().to_vec(),
            point: public,
            ek: None,
        };
        let scalar = p256::NonZeroScalar::try_from(sk_e.as_slice()).unwrap();
        let (enc, ss) = r.encap_with(&scalar, &[0; 32]).unwrap();
        assert_eq!(hex::encode(&enc), expect_enc);
        assert_eq!(hex::encode(&ss[..]), expect_ss);
    }

    #[test]
    fn both_forms_wrap_and_open_in_both_versions() {
        let file_key = [9_u8; 16];
        for (key, enc_len) in [(TestKey::classic(), 65), (TestKey::hybrid(), 1153)] {
            for version in [Version::V1, Version::V2] {
                let s = key.recipient.wrap(&file_key, version).unwrap();
                assert_eq!(s.tag, key.recipient.stanza_type(version));
                assert_eq!(s.args.len(), 2);
                assert_eq!(STANDARD_NO_PAD.decode(&s.args[0]).unwrap().len(), 4);
                assert_eq!(STANDARD_NO_PAD.decode(&s.args[1]).unwrap().len(), enc_len);
                assert_eq!(s.body.len(), 32);
                assert_eq!(key.unwrap(&s, version).unwrap(), file_key);
                // The label is the HPKE info too: the other version's reader
                // does not claim it.
                let other = if version == Version::V1 {
                    Version::V2
                } else {
                    Version::V1
                };
                assert!(key.unwrap(&s, other).is_none());
            }
        }
    }

    /// The v1 stanza this module writes is byte-compatible with the `age`
    /// crate's own tag recipient: same tag for the same `enc`. Together with
    /// the RFC vector above this ties the two implementations together.
    #[test]
    fn the_v1_tag_agrees_with_the_age_crate() {
        use age::Recipient as _;
        let key = TestKey::classic();
        let encoded = crate::pq::bech32::encode(HRP_CLASSIC, &key.recipient.encoded).unwrap();
        let theirs: age::tag::Recipient = encoded.parse().unwrap();
        let fk = FileKey::new(Box::new([3_u8; 16]));
        let (stanzas, _) = theirs.wrap_file_key(&fk).unwrap();
        let s = &stanzas[0];
        assert_eq!(s.tag, "p256tag");
        // Our reader opens what the age crate wrote.
        assert_eq!(key.unwrap(s, Version::V1).unwrap(), [3_u8; 16]);
    }

    #[test]
    fn the_hybrid_v1_stanza_from_the_age_crate_opens_too() {
        use age::Recipient as _;
        let key = TestKey::hybrid();
        let encoded = crate::pq::bech32::encode(HRP_HYBRID, &key.recipient.encoded).unwrap();
        let theirs: age::tagpq::Recipient = encoded.parse().unwrap();
        let fk = FileKey::new(Box::new([5_u8; 16]));
        let (stanzas, labels) = theirs.wrap_file_key(&fk).unwrap();
        assert!(labels.contains("postquantum"));
        assert_eq!(key.unwrap(&stanzas[0], Version::V1).unwrap(), [5_u8; 16]);
    }

    #[test]
    fn a_whole_file_goes_out_with_the_v2_stanza_and_opens() {
        for key in [TestKey::classic(), TestKey::hybrid()] {
            let kind = if key.recipient.is_hybrid() {
                crate::recipient::Kind::TagPq
            } else {
                crate::recipient::Kind::Tag
            };
            let expect = key.recipient.stanza_type(Version::V2);
            let parsed = [crate::recipient::Parsed {
                recipient: Box::new(key.recipient.clone()),
                kind,
                encoded: String::new(),
            }];
            let ct = crate::encrypt::encrypt_bytes(
                b"written for age 1.4",
                crate::encrypt::To::Recipients(&parsed),
                false,
            )
            .unwrap();
            let head = String::from_utf8_lossy(&ct[..200.min(ct.len())]).into_owned();
            assert!(head.contains(&format!("-> {expect} ")), "{head}");
            let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(key)];
            let pt = crate::decrypt::decrypt_to_memory(&ct, &ids).unwrap();
            assert_eq!(pt.as_slice(), b"written for age 1.4");
        }
    }

    #[test]
    fn other_strings_are_refused() {
        let x = age::x25519::Identity::generate().to_public().to_string();
        assert!(Recipient::from_bech32(&x).is_err());
        assert!(Recipient::classic(&[4; 33]).is_err());
        assert!(Recipient::classic(&[2; 32]).is_err());
        assert!(Recipient::hybrid(&[0; 1249]).is_err());
    }
}
