//! The `piv-p256` recipient: an `age1yubikey1…` key from age-plugin-yubikey.
//!
//! A port of Android's `recipients/P256.kt`, verified there against
//! str4d/age-plugin-yubikey (`src/piv_p256.rs`, `src/recipient.rs`). AgePony
//! Desktop can encrypt to one of these in software; only the key in the PIV
//! slot can decrypt.
//!
//! ```text
//! ephemeral (e, E),  E = compressed 33-byte point
//! shared   = ECDH(e, recipient) x-coordinate (32 bytes)
//! salt     = E || recipient                (33 + 33 bytes)
//! wrapKey  = HKDF-SHA256(ikm = shared, salt, info = "piv-p256", L = 32)
//! body     = ChaCha20-Poly1305(wrapKey, zero nonce, fileKey)
//! tag      = SHA-256(recipient)[0..4]
//! stanza   = piv-p256 base64(tag) base64(E)
//! ```

use crate::error::{CoreError, Result};
use age::secrecy::ExposeSecret;
use age_core::format::{FileKey, Stanza};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::Zeroizing;

/// Bech32 HRP of a piv-p256 recipient.
pub const RECIPIENT_HRP: &str = "age1yubikey";

/// Prefix of the full recipient string (HRP plus the Bech32 separator).
pub const RECIPIENT_PREFIX: &str = "age1yubikey1";

/// Stanza type age-plugin-yubikey writes for this recipient.
pub const STANZA_TAG: &str = "piv-p256";

const INFO: &[u8] = b"piv-p256";
const TAG_BYTES: usize = 4;
const COMPRESSED_LEN: usize = 33;

/// An `age1yubikey1…` recipient.
#[derive(Clone)]
pub struct Recipient {
    compressed: [u8; COMPRESSED_LEN],
    public: PublicKey,
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("piv::Recipient").finish_non_exhaustive()
    }
}

impl Recipient {
    /// Parse an `age1yubikey1…` string (any case).
    ///
    /// # Errors
    ///
    /// [`CoreError::InvalidRecipient`] if the Bech32 is bad, the HRP is wrong,
    /// or the payload is not a compressed point on P-256.
    pub fn from_bech32(s: &str) -> Result<Self> {
        let invalid = || CoreError::InvalidRecipient(s.to_owned());
        let (hrp, data) = crate::pq::bech32::decode(&s.to_lowercase()).map_err(|_| invalid())?;
        if hrp != RECIPIENT_HRP {
            return Err(invalid());
        }
        Self::from_compressed(&data).map_err(|_| invalid())
    }

    /// Build from a 33-byte compressed SEC1 point.
    ///
    /// # Errors
    ///
    /// [`CoreError::InvalidRecipient`] for anything that is not a compressed
    /// point on the curve.
    pub fn from_compressed(bytes: &[u8]) -> Result<Self> {
        let invalid = || CoreError::InvalidRecipient("not a compressed P-256 point".to_owned());
        let compressed: [u8; COMPRESSED_LEN] = bytes.try_into().map_err(|_| invalid())?;
        if !matches!(compressed.first(), Some(0x02 | 0x03)) {
            return Err(invalid());
        }
        let encoded = EncodedPoint::from_bytes(compressed).map_err(|_| invalid())?;
        let public = Option::<PublicKey>::from(PublicKey::from_encoded_point(&encoded))
            .ok_or_else(invalid)?;
        Ok(Self { compressed, public })
    }

    /// The canonical lowercase Bech32 string.
    ///
    /// # Errors
    ///
    /// Only if Bech32 encoding itself fails, which it does not for 33 bytes.
    pub fn to_bech32(&self) -> Result<String> {
        crate::pq::bech32::encode(RECIPIENT_HRP, &self.compressed)
    }

    /// The 4-byte static tag: SHA-256 of the compressed point, truncated.
    #[must_use]
    pub fn static_tag(&self) -> [u8; TAG_BYTES] {
        static_tag(&self.compressed)
    }
}

/// SHA-256(compressed point)[0..4], as age-plugin-yubikey computes it.
#[must_use]
pub fn static_tag(compressed: &[u8]) -> [u8; TAG_BYTES] {
    let digest = Sha256::digest(compressed);
    let mut tag = [0_u8; TAG_BYTES];
    tag.copy_from_slice(digest.get(..TAG_BYTES).unwrap_or(&[0; TAG_BYTES]));
    tag
}

/// HKDF-SHA256 wrap key for one stanza.
fn wrap_key(shared_x: &[u8], epk: &[u8], recipient: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut salt = Vec::with_capacity(epk.len() + recipient.len());
    salt.extend_from_slice(epk);
    salt.extend_from_slice(recipient);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_x);
    let mut okm = Zeroizing::new([0_u8; 32]);
    hk.expand(INFO, okm.as_mut())
        .map_err(|_| CoreError::Signing("HKDF length".to_owned()))?;
    Ok(okm)
}

impl age::Recipient for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> std::result::Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let mut rng = p256::elliptic_curve::rand_core::OsRng;
        let esk = p256::ecdh::EphemeralSecret::random(&mut rng);
        let epk = esk.public_key().to_encoded_point(true);
        let shared = esk.diffie_hellman(&self.public);

        let key = wrap_key(shared.raw_secret_bytes(), epk.as_bytes(), &self.compressed)
            .map_err(|e| age::EncryptError::Io(std::io::Error::other(e.to_string())))?;
        let cipher = ChaCha20Poly1305::new(&Key::from(*key));
        let body = cipher
            .encrypt(
                &Nonce::from([0_u8; 12]),
                file_key.expose_secret().as_slice(),
            )
            .map_err(|_| age::EncryptError::Io(std::io::Error::other("piv-p256 seal failed")))?;

        let stanza = Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![
                STANDARD_NO_PAD.encode(self.static_tag()),
                STANDARD_NO_PAD.encode(epk.as_bytes()),
            ],
            body,
        };
        Ok((vec![stanza], HashSet::new()))
    }
}

/// Software counterpart of a PIV slot, for tests: a P-256 secret that unwraps
/// `piv-p256` stanzas exactly as the card would.
#[cfg(test)]
pub(crate) struct TestIdentity {
    secret: p256::SecretKey,
    compressed: Vec<u8>,
}

#[cfg(test)]
impl TestIdentity {
    pub(crate) fn generate() -> Self {
        let secret = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let compressed = secret
            .public_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        Self { secret, compressed }
    }

    pub(crate) fn recipient(&self) -> Recipient {
        Recipient::from_compressed(&self.compressed).unwrap()
    }
}

#[cfg(test)]
impl age::Identity for TestIdentity {
    fn unwrap_stanza(
        &self,
        stanza: &Stanza,
    ) -> Option<std::result::Result<FileKey, age::DecryptError>> {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        if stanza.tag != STANZA_TAG || stanza.args.len() != 2 {
            return None;
        }
        let tag = STANDARD_NO_PAD.decode(&stanza.args[0]).ok()?;
        if tag != static_tag(&self.compressed) {
            return None;
        }
        let epk = STANDARD_NO_PAD.decode(&stanza.args[1]).ok()?;
        let point = PublicKey::from_sec1_bytes(&epk).ok()?;
        let shared = p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), point.as_affine());
        let key = wrap_key(shared.raw_secret_bytes(), &epk, &self.compressed).ok()?;
        let cipher = ChaCha20Poly1305::new(&Key::from(*key));
        let plain = cipher
            .decrypt(&Nonce::from([0_u8; 12]), stanza.body.as_slice())
            .ok()?;
        let arr: [u8; 16] = plain.as_slice().try_into().ok()?;
        Some(Ok(FileKey::new(Box::new(arr))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_bech32() {
        let id = TestIdentity::generate();
        let r = id.recipient();
        let s = r.to_bech32().unwrap();
        assert!(s.starts_with(RECIPIENT_PREFIX));
        let back = Recipient::from_bech32(&s).unwrap();
        assert_eq!(back.compressed, r.compressed);
        let upper = Recipient::from_bech32(&s.to_uppercase()).unwrap();
        assert_eq!(upper.compressed, r.compressed);
    }

    #[test]
    fn rejects_other_hrps_and_bad_points() {
        let x = age::x25519::Identity::generate().to_public().to_string();
        assert!(Recipient::from_bech32(&x).is_err());
        let mut bad = [0x02_u8; 33];
        bad[1..].fill(0xff);
        assert!(Recipient::from_compressed(&bad).is_err());
        assert!(Recipient::from_compressed(&[0x04; 33]).is_err());
    }

    #[test]
    fn encrypt_then_decrypt_with_the_slot_key() {
        let id = TestIdentity::generate();
        let r = id.recipient();
        let ct = crate::encrypt::encrypt_bytes(
            b"to the card",
            crate::encrypt::To::Recipients(&[crate::recipient::Parsed {
                recipient: Box::new(r),
                kind: crate::recipient::Kind::YubiKey,
                encoded: String::new(),
            }]),
            false,
        )
        .unwrap();
        let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(id)];
        let pt = crate::decrypt::decrypt_to_memory(&ct, &ids).unwrap();
        assert_eq!(pt.as_slice(), b"to the card");
    }

    /// The stanza shape age-plugin-yubikey expects: two base64 args (4-byte tag,
    /// 33-byte compressed point) and a 32-byte body.
    #[test]
    fn stanza_shape_matches_the_plugin() {
        use age::Recipient as _;
        let id = TestIdentity::generate();
        let r = id.recipient();
        let fk = FileKey::new(Box::new([7_u8; 16]));
        let (stanzas, labels) = r.wrap_file_key(&fk).unwrap();
        assert!(labels.is_empty());
        let s = &stanzas[0];
        assert_eq!(s.tag, "piv-p256");
        assert_eq!(STANDARD_NO_PAD.decode(&s.args[0]).unwrap().len(), 4);
        assert_eq!(STANDARD_NO_PAD.decode(&s.args[1]).unwrap().len(), 33);
        assert_eq!(s.body.len(), 32);
    }
}
