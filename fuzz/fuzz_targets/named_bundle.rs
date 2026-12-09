#![no_main]
//! The named bundle reader ("Hide file name" for passphrase files).
//!
//! Its input is decrypted plaintext, which is whatever the sender chose to
//! encrypt, and the name it returns becomes a file name on disk. Both readers
//! must survive anything, agree with each other, and never hand back a name
//! that could leave the folder once it has been through `safe_file_name`.

use agepony_core::archive::named_bundle;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let whole = named_bundle::parse(data);
    let mut out = Vec::new();
    let streamed = named_bundle::parse_stream(data, &mut out);

    if let (Ok(Some(w)), Ok(Some(name))) = (&whole, &streamed) {
        assert_eq!(&w.name, name, "the two readers disagree on the name");
        assert_eq!(w.payload, out, "the two readers disagree on the payload");
    }
    if let Ok(Some(name)) = streamed {
        let safe = agepony_core::naming::safe_file_name(&name, "file");
        assert!(!safe.is_empty() && safe != "." && safe != "..");
        assert!(!safe.contains('/') && !safe.contains('\\') && !safe.contains('\0'));
    }
});
