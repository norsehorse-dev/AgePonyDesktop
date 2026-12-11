# AgePony Desktop 3.0.0

Desktop catches up with AgePony 5.3.0 on iOS and Android: signed encryption, an app lock and notes,
whole folders, backups and key transfer between your devices, eight more languages, and the new
icon. Files, keys and backups move between the phone and the computer in both directions.

## New

**Encrypt and sign in one step.** Files and Text have a "Sign with" choice. The signature travels
inside the encrypted file, and Decrypt shows who signed it under each result: a trusted signer, a
valid signature from a key you have not trusted yet (with a Trust button), or a signature that
failed. Files signed by the phones verify here and the other way round.

**App lock.** Settings, General: a PIN or a password. AgePony locks at launch, after a few minutes
without use, and with Lock now. Wrong attempts are counted across restarts and slow down after
five. An optional duress PIN wipes everything and opens as a fresh install.

**Notes.** Short notes, each encrypted with its own passphrase as an ordinary age file. With the
app lock on, the titles are sealed under it too.

**Whole folders.** Choose or drop a folder on Encrypt and it goes out as one `.tar.age` with its
layout kept. Decrypt unpacks it back into a folder. The upgrade to quantum-safe can take a folder,
and Verify can check many files against their `.sig` files at once.

**Hide file name.** An option on Encrypt that keeps the real name inside the encrypted file. The
file on disk gets a random name, or one you type, and Decrypt gives the real name back.

**Back up everything, and restore.** Settings, Keys and backup: one passphrase-protected file with
your identities, signing keys, recipients, trusted signers and notes. Restoring shows exactly what
the file holds before anything is added, replaces nothing already here, and never changes your
active key. A backup made by AgePony on a phone restores here, and a Desktop backup restores on a
phone.

**Send and receive keys.** Move keys to or from AgePony on another device: over your local network
while both screens are open, as a file, or as pasted text. Both sides show a confirmation code
before and a transfer code after, so you can tell the transfer you were sent from any other.

**Paper backup.** Your age keys as a PDF with a QR code and the same text, protected by a
passphrase unless you ask otherwise. Restore by scanning, loading a photo of the code, or typing
the text. The protected sheet is a plain age file, so `age -d` opens it too.

**Eight more languages.** German, Spanish, French, Italian, Brazilian Portuguese, Russian,
Ukrainian and Simplified Chinese, alongside English. Settings, General, Language switches at once;
the default follows your system. The command line stays in English.

**Screenshots blocked by default.** On macOS and Windows the AgePony window shows as blank in
screenshots, recordings and screen sharing unless you allow it in Settings.

**More kinds of recipient.** Hardware-key recipients from the phones (`age1tag1`, `age1tagpq1`) and
YubiKey recipients (`age1yubikey1`) can be saved and encrypted to, in the form age 1.4 writes them.

**Trusted signers keep their restrictions.** Options in an `allowed_signers` file (namespaces,
validity dates, touch required) are now kept, shown and enforced. Signers imported before 3.0.0
lost theirs at the time; import those again.

**Verify under any namespace.** Verify no longer asks for a namespace. It reads the one the
signature was made under and shows it.

## Changed

**The new icon.** The padlock and horse the phones moved to in 5.3.0, in the window, the Dock and
taskbar, and the installers.

**Settings in three pages.** General, Keys and backup, and About, in place of one long page.

**More from NorseHorse** now lists HashPony, StegPony and TapPony.

**Search on Identities.** A search box appears over the identity and signing-key lists once a list
is long enough to want one.

**Errors and destructive buttons are red**, as on the phones.

**A Start menu entry on Windows.** The installer now adds one.

**An identity file with several keys.** Restore from a backup also opens an identity file, plain
or passphrase-protected, and offers every key in it.

## Fixed

- A crafted file with a low-order X25519 share in a post-quantum stanza is now refused.
- An armored file with blank lines or spaces before its first line now opens.
- Very large headers, oversized passphrase work factors and weak `ssh-rsa` recipients are refused
  with a clear message before any work is spent on them.
- Two segmented controls on one screen no longer share click targets.

## Good to know

- **The network.** AgePony still never connects to the internet. The one time it uses a network is
  a key transfer you start: Receive keys listens on your local network only while that screen is
  open, Send keys only connects to local addresses, and only the encrypted transfer crosses it.
  On macOS the firewall may ask to allow incoming connections the first time; declining leaves the
  file and paste routes working.
- **Not in 3.0.0:** keys held in the computer's own hardware, decrypting with a YubiKey over USB,
  the age plugin and the fuller command line. Hardware keys in a phone's backup are listed on
  restore and left out. Persian and Arabic, which the phones have, wait for right-to-left text
  support in the interface toolkit.
- **Keys with their own passphrase** are only included in a backup or a transfer if you type that
  passphrase on the screen. Otherwise they are named and left out.
- **The paper backup sheet is printed in English** in every language.
