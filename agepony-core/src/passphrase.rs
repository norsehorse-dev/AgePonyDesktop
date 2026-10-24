//! How much scrypt work AgePony spends, and how much it will spend for someone
//! else.
//!
//! The `age` crate picks a work factor by timing whatever machine it happens to
//! be running on, and the decrypting side independently times *its* machine and
//! then refuses anything more than four doublings above that measurement. Two
//! consequences, both bad. The same passphrase produces a differently-shaped
//! file on different hardware. And a file written on a fast machine can be
//! permanently unopenable on a slow one -- or on the same machine under load,
//! since the measurement is a single wall-clock sample and a scheduler hiccup
//! is enough to skew it. That second case is not hypothetical: it is how CI
//! found this, with encryption picking 2^20 and decryption, seconds later on
//! the same runner, refusing anything above 2^17.
//!
//! Being locked out of your own file because a core was busy is not a security
//! property. So AgePony pins both ends and never measures: it writes
//! [`WORK_FACTOR`] and it opens anything up to [`MAX_WORK_FACTOR`].

use crate::Result;
use age::secrecy::SecretString;

/// The work factor AgePony writes: `N = 2^18`, roughly 256 MiB and a second.
///
/// The same value the iOS and Android apps write, so a passphrase file is
/// byte-shaped the same whichever pony made it.
pub const WORK_FACTOR: u8 = 18;

/// The highest work factor AgePony will accept from a file: `N = 2^22`, or
/// about 4 GiB.
///
/// A desktop can afford to open a file a phone cannot, so this sits well above
/// what AgePony itself writes. Past it, the work is not merely slow but beyond
/// any machine AgePony targets, and refusing is more honest than thrashing
/// swap until the user force-quits.
pub const MAX_WORK_FACTOR: u8 = 22;

/// Reports how much memory scrypt may use, in bytes, or `None` when unknown.
/// The desktop crate installs one per platform with [`set_memory_probe`];
/// without one, Linux reads `/proc/meminfo` and other systems are not checked.
pub type MemoryProbe = fn() -> Option<u64>;

static MEMORY_PROBE: std::sync::OnceLock<MemoryProbe> = std::sync::OnceLock::new();

/// Install the platform memory probe. The first call wins.
pub fn set_memory_probe(probe: MemoryProbe) {
    let _ = MEMORY_PROBE.set(probe);
}

/// `MemAvailable` from `/proc/meminfo`, in bytes.
#[must_use]
pub fn linux_mem_available() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kib.checked_mul(1024)
}

fn available_memory() -> Option<u64> {
    match MEMORY_PROBE.get() {
        Some(probe) => probe(),
        None if cfg!(target_os = "linux") => linux_mem_available(),
        None => None,
    }
}

/// Memory scrypt needs at work factor `log_n` with age's r = 8: 128 * r * N.
#[must_use]
pub fn scrypt_memory(log_n: u8) -> u64 {
    1024_u64.checked_shl(u32::from(log_n)).unwrap_or(u64::MAX)
}

/// Refuse a work factor whose memory need exceeds what is available, so a
/// file made by a tool that benchmarks a big machine (rage picks 2^20 or more
/// on a fast desktop) gets a clear message instead of an aborted process.
/// Anything up to AgePony's own [`WORK_FACTOR`] is always allowed, and so is
/// everything when the probe cannot tell.
///
/// # Errors
///
/// [`crate::CoreError::ScryptMemory`].
pub fn check_memory(log_n: u8) -> Result<()> {
    check_memory_against(log_n, available_memory())
}

fn check_memory_against(log_n: u8, available: Option<u64>) -> Result<()> {
    if log_n <= WORK_FACTOR || log_n > MAX_WORK_FACTOR {
        // Above the max, age's own ExcessiveWork error is the right message.
        return Ok(());
    }
    let needed = scrypt_memory(log_n);
    match available {
        Some(avail) if needed > avail => Err(crate::CoreError::ScryptMemory {
            log_n,
            needed_mib: needed / (1024 * 1024),
            available_mib: avail / (1024 * 1024),
        }),
        _ => Ok(()),
    }
}

/// A passphrase recipient fixed at [`WORK_FACTOR`], whatever the hardware.
pub fn recipient(passphrase: SecretString) -> age::scrypt::Recipient {
    let mut recipient = age::scrypt::Recipient::new(passphrase);
    recipient.set_work_factor(WORK_FACTOR);
    recipient
}

/// A passphrase identity that accepts any file up to [`MAX_WORK_FACTOR`].
pub fn identity(passphrase: SecretString) -> age::scrypt::Identity {
    let mut identity = age::scrypt::Identity::new(passphrase);
    identity.set_max_work_factor(MAX_WORK_FACTOR);
    identity
}

/// Refuses a passphrase file whose scrypt work factor needs more memory than
/// is available, before scrypt allocates it (Android's #12, for desktop: a
/// failed allocation aborts the process, which looks like a crash).
pub struct ScryptGuard {
    inner: age::scrypt::Identity,
}

impl age::Identity for ScryptGuard {
    fn unwrap_stanza(
        &self,
        stanza: &age_core::format::Stanza,
    ) -> Option<std::result::Result<age_core::format::FileKey, age::DecryptError>> {
        self.inner.unwrap_stanza(stanza)
    }

    fn unwrap_stanzas(
        &self,
        stanzas: &[age_core::format::Stanza],
    ) -> Option<std::result::Result<age_core::format::FileKey, age::DecryptError>> {
        for s in stanzas.iter().filter(|s| s.tag == "scrypt") {
            if let Some(log_n) = s.args.get(1).and_then(|a| a.parse::<u8>().ok()) {
                if let Err(e) = check_memory(log_n) {
                    return Some(Err(age::DecryptError::Io(std::io::Error::other(
                        e.to_string(),
                    ))));
                }
            }
        }
        self.inner.unwrap_stanzas(stanzas)
    }
}

/// [`identity`] behind the memory check: what every AgePony decrypt with a
/// passphrase uses, files and identity files alike.
pub fn guarded_identity(passphrase: SecretString) -> ScryptGuard {
    ScryptGuard {
        inner: identity(passphrase),
    }
}

/// An encryptor for a passphrase, at AgePony's fixed work factor.
///
/// The drop-in replacement for [`age::Encryptor::with_user_passphrase`], which
/// measures the machine instead.
///
/// # Errors
///
/// [`crate::CoreError::Encrypt`] cannot actually occur for a lone scrypt
/// recipient -- age only rejects recipient *sets* -- but the error is returned
/// rather than unwrapped so that stays age's business and not an assumption
/// baked in here.
pub fn encryptor(passphrase: SecretString) -> Result<age::Encryptor> {
    let recipient = recipient(passphrase);
    Ok(age::Encryptor::with_recipients(std::iter::once(
        &recipient as &dyn age::Recipient,
    ))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read the `log_n` argument out of the scrypt stanza of an age header.
    ///
    /// The v1 header is plain ASCII up to the payload, and the stanza is
    /// `-> scrypt <base64 salt> <log_n>`.
    fn stanza_work_factor(file: &[u8]) -> u8 {
        let text = String::from_utf8_lossy(&file[..file.len().min(256)]).into_owned();
        let line = text
            .lines()
            .find(|l| l.starts_with("-> scrypt "))
            .expect("the file must have an scrypt stanza");
        line.split_whitespace()
            .nth(3)
            .expect("stanza has salt and log_n")
            .parse()
            .expect("log_n is a decimal number")
    }

    fn encrypt(passphrase: &str) -> Vec<u8> {
        let encryptor = encryptor(SecretString::from(passphrase.to_owned())).expect("encryptor");
        let mut out = Vec::new();
        let mut writer = encryptor.wrap_output(&mut out).expect("wrap");
        std::io::Write::write_all(&mut writer, b"pony").expect("write");
        writer.finish().expect("finish");
        out
    }

    fn decrypt(file: &[u8], passphrase: &str) -> Result<Vec<u8>> {
        let decryptor = age::Decryptor::new(file)?;
        let identity = identity(SecretString::from(passphrase.to_owned()));
        let mut reader = decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity))?;
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut out)?;
        Ok(out)
    }

    #[test]
    fn memory_check_refuses_only_what_does_not_fit() {
        assert_eq!(scrypt_memory(18), 256 * 1024 * 1024);
        assert_eq!(scrypt_memory(22), 4 * 1024 * 1024 * 1024);
        let gib = 1024 * 1024 * 1024;
        // 2^22 (4 GiB) with 2 GiB available: refused with the numbers.
        let err = check_memory_against(22, Some(2 * gib)).unwrap_err();
        assert!(matches!(
            err,
            crate::CoreError::ScryptMemory {
                log_n: 22,
                needed_mib: 4096,
                available_mib: 2048
            }
        ));
        // Fits: allowed. Unknown: allowed. Our own work factor: always allowed.
        assert!(check_memory_against(22, Some(8 * gib)).is_ok());
        assert!(check_memory_against(22, None).is_ok());
        assert!(check_memory_against(18, Some(1)).is_ok());
    }

    #[test]
    fn we_write_the_work_factor_we_promise() {
        assert_eq!(stanza_work_factor(&encrypt("correct horse")), WORK_FACTOR);
    }

    #[test]
    fn the_work_factor_does_not_depend_on_the_machine() {
        // age's default would be free to differ between these two calls; ours
        // is a constant, so the header bytes after the salt must agree.
        assert_eq!(
            stanza_work_factor(&encrypt("one")),
            stanza_work_factor(&encrypt("two"))
        );
    }

    #[test]
    fn what_we_write_is_what_we_read() {
        let file = encrypt("correct horse battery staple");
        assert_eq!(
            decrypt(&file, "correct horse battery staple").expect("round trip"),
            b"pony"
        );
    }

    #[test]
    fn a_wrong_passphrase_is_still_refused() {
        let file = encrypt("correct horse");
        assert!(decrypt(&file, "wrong horse").is_err());
    }

    /// The bug this module exists for: a file written above the work factor
    /// this machine would have measured must still open.
    #[test]
    fn a_file_from_a_faster_machine_still_opens() {
        let passphrase = SecretString::from("correct horse".to_owned());
        let mut recipient = age::scrypt::Recipient::new(passphrase);
        // Two doublings past ours, and past what age's own default ceiling
        // would allow on a runner that measured itself as slow.
        recipient.set_work_factor(WORK_FACTOR + 2);

        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .expect("encryptor");
        let mut file = Vec::new();
        let mut writer = encryptor.wrap_output(&mut file).expect("wrap");
        std::io::Write::write_all(&mut writer, b"pony").expect("write");
        writer.finish().expect("finish");

        assert_eq!(stanza_work_factor(&file), WORK_FACTOR + 2);
        assert_eq!(
            decrypt(&file, "correct horse").expect("still opens"),
            b"pony"
        );
    }

    #[test]
    fn we_refuse_work_beyond_the_ceiling() {
        // Built by hand rather than by encrypting: actually running 2^23 scrypt
        // to make the fixture would cost 8 GiB, which is the whole point of
        // refusing it. A forged stanza is enough, because the ceiling is
        // checked before any work is done.
        let file = encrypt("correct horse");
        let text = String::from_utf8_lossy(&file[..file.len().min(256)]).into_owned();
        let line = text
            .lines()
            .find(|l| l.starts_with("-> scrypt "))
            .expect("stanza");
        let forged = line.replace(
            &format!(" {WORK_FACTOR}"),
            &format!(" {}", MAX_WORK_FACTOR + 1),
        );
        assert_ne!(line, forged, "the substitution must have happened");

        let mut tampered = Vec::new();
        let cut = text.find(line).expect("stanza is in the prefix");
        tampered.extend_from_slice(&file[..cut]);
        tampered.extend_from_slice(forged.as_bytes());
        tampered.extend_from_slice(&file[cut + line.len()..]);

        assert!(decrypt(&tampered, "correct horse").is_err());
    }
}
