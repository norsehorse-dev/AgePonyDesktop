//! Compact USTAR, used to bundle several files into one payload before age
//! encryption (so a multi-file encrypt produces one `.tar.age`).
//!
//! A direct port of Android's `archive/TarArchive.kt`. "Compact" means the
//! archive is exactly the entry blocks followed by the two zero blocks that mark
//! end-of-archive, with no padding out to a 10240-byte record. Headers use fixed
//! fields (mode `0644`, uid/gid `0`, empty uname/gname, mtime `0`) so the same
//! set of files always produces the same bytes — matching the iOS and Android
//! reference archives byte for byte. Standard `tar` tools extract it normally.
//!
//! The Rust `tar` crate is deliberately *not* used here: it writes uname/gname,
//! a real mtime, and record padding, none of which the reference format has.
//! This is a from-the-spec implementation so the bytes match exactly.

use crate::error::{CoreError, Result};

pub(crate) const BLOCK: usize = 512;
const NAME_MAX: usize = 100;
const MODE_0644: u64 = 0o644;

/// Largest entry a USTAR 12-byte octal size field can express: `8^11 - 1`.
pub const MAX_ENTRY_SIZE: u64 = 8_589_934_591;

/// One entry of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The entry name (path). At most 100 UTF-8 bytes.
    pub name: String,
    /// The file contents.
    pub data: Vec<u8>,
}

/// Build a compact USTAR archive from `entries`, with a fixed mtime of 0.
///
/// # Errors
///
/// [`CoreError::Signing`] (used here as a generic archive error) if a name is
/// longer than 100 bytes or an entry exceeds [`MAX_ENTRY_SIZE`].
pub fn create(entries: &[Entry]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for e in entries {
        write_entry(&mut out, &e.name, &e.data)?;
    }
    out.extend(std::iter::repeat_n(0_u8, BLOCK * 2));
    Ok(out)
}

fn write_entry(out: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<()> {
    out.extend_from_slice(&header(name, data.len() as u64, 0)?);
    out.extend_from_slice(data);
    let pad = (BLOCK - data.len() % BLOCK) % BLOCK;
    out.extend(std::iter::repeat_n(0_u8, pad));
    Ok(())
}

/// Parse a compact USTAR archive.
///
/// # Errors
///
/// [`CoreError::Signing`] if the archive is not a multiple of 512, a header
/// checksum is wrong, or an entry's size runs past the end.
pub fn extract(archive: &[u8]) -> Result<Vec<Entry>> {
    if archive.len() % BLOCK != 0 {
        return Err(tar_err("tar size is not a multiple of 512"));
    }
    let mut entries = Vec::new();
    let mut off = 0;
    while off + BLOCK <= archive.len() {
        let header = archive
            .get(off..off + BLOCK)
            .ok_or_else(|| tar_err("truncated header"))?;
        if header.iter().all(|&b| b == 0) {
            break; // end-of-archive marker
        }
        verify_checksum(header)?;
        let name = read_string(header, 0, NAME_MAX);
        let size = read_octal(header, 124, 12)? as usize;
        off += BLOCK;
        let end = off
            .checked_add(size)
            .filter(|&e| e <= archive.len())
            .ok_or_else(|| tar_err("entry size exceeds archive"))?;
        let data = archive
            .get(off..end)
            .ok_or_else(|| tar_err("entry size exceeds archive"))?
            .to_vec();
        entries.push(Entry { name, data });
        off += size.div_ceil(BLOCK) * BLOCK;
    }
    Ok(entries)
}

/// Parse one 512-byte header block: `Ok(None)` for the all-zero end marker,
/// otherwise the entry's name and size. The checksum is verified.
///
/// # Errors
///
/// A bad checksum or numeric field.
pub(crate) fn parse_header(block: &[u8]) -> Result<Option<(String, u64)>> {
    if block.len() != BLOCK {
        return Err(tar_err("truncated header"));
    }
    if block.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    verify_checksum(block)?;
    let name = read_string(block, 0, NAME_MAX);
    let size = read_octal(block, 124, 12)?;
    Ok(Some((name, size)))
}

/// Padding after `size` bytes of entry data.
pub(crate) fn padding(size: u64) -> usize {
    let rem = usize::try_from(size % BLOCK as u64).unwrap_or(0);
    if rem == 0 { 0 } else { BLOCK - rem }
}

// -------------------------------------------------------------- internals ---

pub(crate) fn header(name: &str, size: u64, mtime: u64) -> Result<[u8; BLOCK]> {
    let name_bytes = name.as_bytes();
    if name_bytes.len() > NAME_MAX {
        return Err(tar_err("name too long for USTAR (max 100)"));
    }
    if size > MAX_ENTRY_SIZE {
        return Err(tar_err("entry is too large for USTAR"));
    }
    let mut h = [0_u8; BLOCK];
    h.get_mut(..name_bytes.len())
        .ok_or_else(|| tar_err("name overflow"))?
        .copy_from_slice(name_bytes);
    write_octal(&mut h, 100, 8, MODE_0644)?; // mode
    write_octal(&mut h, 108, 8, 0)?; // uid
    write_octal(&mut h, 116, 8, 0)?; // gid
    write_octal(&mut h, 124, 12, size)?; // size
    write_octal(&mut h, 136, 12, mtime)?; // mtime
    for i in 148..156 {
        set(&mut h, i, b' ')?; // checksum field as spaces while summing
    }
    set(&mut h, 156, b'0')?; // typeflag: regular file
    for (i, &b) in b"ustar".iter().enumerate() {
        set(&mut h, 257 + i, b)?; // "ustar\0"
    }
    set(&mut h, 263, b'0')?; // version "00"
    set(&mut h, 264, b'0')?;
    write_checksum(&mut h)?;
    Ok(h)
}

fn write_checksum(h: &mut [u8; BLOCK]) -> Result<()> {
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let s = format!("{sum:06o}");
    if s.len() > 6 {
        return Err(tar_err("checksum overflow"));
    }
    for (i, b) in s.bytes().enumerate() {
        set(h, 148 + i, b)?;
    }
    set(h, 154, 0)?; // null
    set(h, 155, b' ')?; // space
    Ok(())
}

fn verify_checksum(header: &[u8]) -> Result<()> {
    let stored = read_octal(header, 148, 8)?;
    let mut calc = header.to_vec();
    for i in 148..156 {
        *calc.get_mut(i).ok_or_else(|| tar_err("short header"))? = b' ';
    }
    let sum: u64 = calc.iter().map(|&b| u64::from(b)).sum();
    if sum != stored {
        return Err(tar_err("tar header checksum mismatch"));
    }
    Ok(())
}

fn write_octal(buf: &mut [u8; BLOCK], off: usize, field_len: usize, value: u64) -> Result<()> {
    let digits = field_len - 1;
    let s = format!("{value:0width$o}", width = digits);
    if s.len() > digits {
        return Err(tar_err("octal field overflow"));
    }
    for (i, b) in s.bytes().enumerate() {
        set(buf, off + i, b)?;
    }
    set(buf, off + digits, 0)?;
    Ok(())
}

fn read_octal(buf: &[u8], off: usize, len: usize) -> Result<u64> {
    let mut s = String::new();
    for i in off..off + len {
        let c = *buf.get(i).ok_or_else(|| tar_err("short numeric field"))?;
        if c == 0 || c == b' ' {
            if s.is_empty() {
                continue;
            }
            break;
        }
        s.push(c as char);
    }
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(&s, 8).map_err(|_| tar_err("non-octal numeric field"))
}

fn read_string(buf: &[u8], off: usize, len: usize) -> String {
    let mut end = off;
    while end < off + len && buf.get(end).copied().unwrap_or(0) != 0 {
        end += 1;
    }
    String::from_utf8_lossy(buf.get(off..end).unwrap_or_default()).into_owned()
}

fn set(buf: &mut [u8; BLOCK], i: usize, b: u8) -> Result<()> {
    *buf.get_mut(i)
        .ok_or_else(|| tar_err("header index overflow"))? = b;
    Ok(())
}

/// Archive errors reuse the generic `Signing` variant to avoid growing the error
/// enum for one more subsystem; the message says what actually went wrong.
fn tar_err(msg: &str) -> CoreError {
    CoreError::Signing(format!("tar: {msg}"))
}

// ------------------------------------------------- folder archives (5.3.0) ---
//
// Paths and directories, under the rules both phones follow since 5.3.0:
//
// - a path of 100 bytes or less goes in the `name` field alone, as before;
// - a longer path is split at a `/` into `prefix` (155 bytes at most) and
//   `name` (100 at most), at the last `/` where both halves fit;
// - a path that cannot be split that way gets a pax extended header (typeflag
//   `x`, one `path` record) ahead of its entry, whose own header carries the
//   last path component cut to fit;
// - a directory is its own entry: typeflag `5`, path ending in `/`, size 0,
//   mode 0755.
//
// The strict reader above ([`parse_header`], [`extract`]) is untouched: the
// wrappers (signed bundle, named bundle) and the flat multi-file bundle keep
// using it. Folder archives are read by [`for_each_path_entry`], which also
// takes archives made by tar on a computer (prefix paths, pax `path` and
// `size` records, GNU long names). Neither reader accepts links or devices,
// and neither decides where an entry may be written: [`components`] does.

const PREFIX_MAX: usize = 155;
const MODE_0755: u64 = 0o755;
const PAX_HEADER_NAME: &str = "PaxHeader";
/// Longest pax or GNU long-name block the path reader holds in memory.
const MAX_EXTENSION_BYTES: u64 = 1 << 20;

/// `path` with exactly one trailing `/`.
fn directory_path(path: &str) -> String {
    format!("{}/", path.trim_end_matches('/'))
}

/// Where to cut a path longer than the name field: the index of the last `/`
/// that leaves at most 155 bytes before it and between 1 and 100 after it.
fn prefix_split(path: &[u8]) -> Option<usize> {
    let start = PREFIX_MAX.min(path.len().checked_sub(2)?);
    (1..=start)
        .rev()
        .find(|&i| path.get(i) == Some(&b'/') && path.len() - i - 1 <= NAME_MAX)
}

/// One pax record: `<length> <key>=<value>\n`, where length counts the whole
/// record, its own digits included.
fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n").into_bytes();
    let mut length = body.len() + 1;
    while length.to_string().len() + body.len() != length {
        length = length.to_string().len() + body.len();
    }
    let mut out = length.to_string().into_bytes();
    out.extend_from_slice(&body);
    out
}

/// The name an entry's own header carries when its real path travels in a pax
/// record: the last path component, cut to fit on a character boundary.
fn short_name(path: &str, directory: bool) -> Vec<u8> {
    let trimmed = path.trim_end_matches('/');
    let leaf = trimmed
        .rsplit('/')
        .next()
        .filter(|l| !l.is_empty())
        .unwrap_or("entry");
    let room = if directory { NAME_MAX - 1 } else { NAME_MAX };
    let mut end = leaf.len().min(room);
    while end > 0 && !leaf.is_char_boundary(end) {
        end -= 1;
    }
    let mut bytes = leaf.as_bytes().get(..end).unwrap_or_default().to_vec();
    if directory {
        bytes.push(b'/');
    }
    bytes
}

fn header_block(
    name: &[u8],
    prefix: Option<&[u8]>,
    size: u64,
    typeflag: u8,
) -> Result<[u8; BLOCK]> {
    if name.len() > NAME_MAX {
        return Err(tar_err("name too long for USTAR (max 100)"));
    }
    if size > MAX_ENTRY_SIZE {
        return Err(tar_err("entry is too large for USTAR"));
    }
    let mut h = [0_u8; BLOCK];
    h.get_mut(..name.len())
        .ok_or_else(|| tar_err("name overflow"))?
        .copy_from_slice(name);
    let mode = if typeflag == b'5' {
        MODE_0755
    } else {
        MODE_0644
    };
    write_octal(&mut h, 100, 8, mode)?;
    write_octal(&mut h, 108, 8, 0)?;
    write_octal(&mut h, 116, 8, 0)?;
    write_octal(&mut h, 124, 12, size)?;
    write_octal(&mut h, 136, 12, 0)?;
    for i in 148..156 {
        set(&mut h, i, b' ')?;
    }
    set(&mut h, 156, typeflag)?;
    for (i, &b) in b"ustar".iter().enumerate() {
        set(&mut h, 257 + i, b)?;
    }
    set(&mut h, 263, b'0')?;
    set(&mut h, 264, b'0')?;
    if let Some(prefix) = prefix {
        h.get_mut(345..345 + prefix.len())
            .ok_or_else(|| tar_err("prefix overflow"))?
            .copy_from_slice(prefix);
    }
    write_checksum(&mut h)?;
    Ok(h)
}

/// Everything that goes ahead of an entry's data: one header block, or for a
/// path that fits neither the name field nor a prefix split, a pax header, its
/// record and then the header. A directory's `path` gets its trailing `/`.
///
/// # Errors
///
/// An empty path, or an entry too large for a tar entry.
pub fn path_headers(path: &str, size: u64, directory: bool) -> Result<Vec<u8>> {
    let owned;
    let path = if directory {
        owned = directory_path(path);
        owned.as_str()
    } else {
        path
    };
    let bytes = path.as_bytes();
    if bytes.is_empty() || path == "/" {
        return Err(tar_err("entry has an empty name"));
    }
    let typeflag = if directory { b'5' } else { b'0' };
    if bytes.len() <= NAME_MAX {
        return Ok(header_block(bytes, None, size, typeflag)?.to_vec());
    }
    if let Some(split) = prefix_split(bytes) {
        let (prefix, rest) = bytes.split_at(split);
        let name = rest.get(1..).unwrap_or_default();
        return Ok(header_block(name, Some(prefix), size, typeflag)?.to_vec());
    }
    let record = pax_record("path", path);
    let mut out =
        header_block(PAX_HEADER_NAME.as_bytes(), None, record.len() as u64, b'x')?.to_vec();
    out.extend_from_slice(&record);
    out.extend(std::iter::repeat_n(0_u8, padding(record.len() as u64)));
    out.extend_from_slice(&header_block(
        &short_name(path, directory),
        None,
        size,
        typeflag,
    )?);
    Ok(out)
}

/// One entry of a folder archive, with its path as the archive states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEntry {
    /// The path, `/`-separated; a directory's ends in `/`.
    pub path: String,
    /// Whether it is a directory.
    pub is_directory: bool,
    /// The file's size; 0 for a directory.
    pub size: u64,
}

fn read_block(input: &mut dyn std::io::Read, block: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < block.len() {
        let n = input.read(block.get_mut(filled..).unwrap_or_default())?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn skip_bytes(input: &mut dyn std::io::Read, count: u64) -> Result<()> {
    let copied = std::io::copy(&mut std::io::Read::take(input, count), &mut std::io::sink())?;
    if copied < count {
        return Err(tar_err("truncated tar: an entry ended early"));
    }
    Ok(())
}

fn read_extension(input: &mut dyn std::io::Read, size: u64) -> Result<Vec<u8>> {
    if size > MAX_EXTENSION_BYTES {
        return Err(tar_err("an extended header is too large"));
    }
    let mut data = vec![0_u8; usize::try_from(size).unwrap_or(0)];
    if read_block(input, &mut data)? < data.len() {
        return Err(tar_err("truncated tar: an extended header ended early"));
    }
    skip_bytes(input, padding(size) as u64)?;
    Ok(data)
}

/// Parse pax records (`<length> <key>=<value>\n`), keeping `path` and `size`.
fn pax_records(data: &[u8]) -> Result<(Option<String>, Option<u64>)> {
    let bad = || tar_err("malformed pax record");
    let (mut path, mut size) = (None, None);
    let mut pos = 0;
    while pos < data.len() {
        if data.get(pos) == Some(&0) {
            break; // padding inside the declared size
        }
        let space = data
            .get(pos..)
            .and_then(|rest| rest.iter().position(|&b| b == b' '))
            .map(|i| pos + i)
            .ok_or_else(bad)?;
        if space == pos || space - pos > 9 {
            return Err(bad());
        }
        let length: usize = std::str::from_utf8(data.get(pos..space).unwrap_or_default())
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad)?;
        let end = pos.checked_add(length).ok_or_else(bad)?;
        if length < space - pos + 3 || end > data.len() || data.get(end - 1) != Some(&b'\n') {
            return Err(bad());
        }
        let record = data.get(space + 1..end - 1).ok_or_else(bad)?;
        let eq = record.iter().position(|&b| b == b'=').ok_or_else(bad)?;
        let (key, value) = record.split_at(eq);
        let value = String::from_utf8_lossy(value.get(1..).unwrap_or_default()).into_owned();
        match key {
            b"path" => path = Some(value),
            b"size" => {
                size = Some(
                    value
                        .parse()
                        .map_err(|_| tar_err("pax size record is not a number"))?,
                );
            }
            _ => {}
        }
        pos = end;
    }
    Ok((path, size))
}

/// The path a header states by itself: `prefix/name` for POSIX ustar, else the
/// name.
fn header_path(block: &[u8], name: String) -> String {
    if block.get(257..263) != Some(b"ustar\0".as_slice()) {
        return name;
    }
    let prefix = read_string(block, 345, PREFIX_MAX);
    if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

/// Walk a folder archive entry by entry. `handler` receives each entry and a
/// reader bounded to that entry's bytes (empty for a directory); whatever it
/// leaves unread is skipped. Links, devices and anything else stop the read.
///
/// Paths are not checked here. An archive can name `../x` or `/etc/x`, and
/// whoever writes entries to disk has to refuse those ([`components`]).
///
/// # Errors
///
/// A header that is not valid, an entry type that is not a file or a folder,
/// a truncated archive, I/O, or whatever `handler` returns.
pub fn for_each_path_entry(
    input: &mut dyn std::io::Read,
    handler: &mut dyn FnMut(&PathEntry, &mut dyn std::io::Read) -> Result<()>,
) -> Result<()> {
    let mut pending_path: Option<String> = None;
    let mut pending_size: Option<u64> = None;
    let mut block = [0_u8; BLOCK];
    loop {
        let got = read_block(input, &mut block)?;
        if got == 0 {
            break;
        }
        if got < BLOCK {
            return Err(tar_err("truncated tar header"));
        }
        if block.iter().all(|&b| b == 0) {
            break;
        }
        verify_checksum(&block)?;
        let header_name = read_string(&block, 0, NAME_MAX);
        let header_size = read_octal(&block, 124, 12)?;
        match block.get(156).copied().unwrap_or(0) {
            b'x' => {
                let (path, size) = pax_records(&read_extension(input, header_size)?)?;
                if path.is_some() {
                    pending_path = path;
                }
                if size.is_some() {
                    pending_size = size;
                }
            }
            b'g' => {
                skip_bytes(input, header_size)?;
                skip_bytes(input, padding(header_size) as u64)?;
            }
            b'L' => {
                let raw = read_extension(input, header_size)?;
                let end = raw.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                pending_path =
                    Some(String::from_utf8_lossy(raw.get(..end).unwrap_or_default()).into_owned());
            }
            flag @ (b'0' | 0 | b'5') => {
                let path = pending_path
                    .take()
                    .unwrap_or_else(|| header_path(&block, header_name));
                let size = pending_size.take().unwrap_or(header_size);
                if path.is_empty() {
                    return Err(tar_err("entry has an empty name"));
                }
                if flag == b'5' || path.ends_with('/') {
                    let entry = PathEntry {
                        path,
                        is_directory: true,
                        size: 0,
                    };
                    handler(&entry, &mut std::io::empty())?;
                    // A directory has no data, but skip any a careless writer declared.
                    skip_bytes(input, size)?;
                } else {
                    let entry = PathEntry {
                        path,
                        is_directory: false,
                        size,
                    };
                    let mut bounded = std::io::Read::take(&mut *input, size);
                    handler(&entry, &mut bounded)?;
                    let left = bounded.limit();
                    skip_bytes(input, left)?;
                }
                skip_bytes(input, padding(size) as u64)?;
            }
            _ => {
                return Err(tar_err(
                    "the archive holds something that is not a file or a folder (a link or a device)",
                ));
            }
        }
    }
    if pending_path.is_some() || pending_size.is_some() {
        return Err(tar_err("tar ends after an extended header with no entry"));
    }
    Ok(())
}

/// [`for_each_path_entry`] over an archive held in memory, each entry with its
/// bytes. For tests and small archives.
///
/// # Errors
///
/// As [`for_each_path_entry`].
pub fn extract_paths(archive: &[u8]) -> Result<Vec<(PathEntry, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut input = archive;
    for_each_path_entry(&mut input, &mut |entry, data| {
        let mut bytes = Vec::new();
        data.read_to_end(&mut bytes)?;
        out.push((entry.clone(), bytes));
        Ok(())
    })?;
    Ok(out)
}

/// Whether `first_block` opens an archive [`for_each_path_entry`] can read: a
/// valid header for a file, a directory, or a pax or GNU long-name block.
#[must_use]
pub fn starts_path_archive(first_block: &[u8]) -> bool {
    let Some(block) = first_block.get(..BLOCK) else {
        return false;
    };
    if block.iter().all(|&b| b == 0) || verify_checksum(block).is_err() {
        return false;
    }
    read_octal(block, 124, 12).is_ok()
        && matches!(
            block.get(156).copied(),
            Some(b'0' | 0 | b'5' | b'x' | b'g' | b'L')
        )
}

/// An entry's path as the folder names to create under a destination. Refuses
/// an absolute path and any `..`, so nothing is ever written outside the
/// folder being unpacked into. `.` and doubled slashes are dropped.
///
/// # Errors
///
/// A path that is absolute, climbs with `..`, holds a NUL, or names nothing.
pub fn components(path: &str) -> Result<Vec<String>> {
    let refused = || tar_err("the archive holds a path that is not allowed");
    if path.starts_with('/') || path.starts_with('\\') || path.contains('\0') {
        return Err(refused());
    }
    // A drive letter or a backslash is a path separator on Windows.
    if cfg!(windows) && (path.contains('\\') || path.as_bytes().get(1) == Some(&b':')) {
        return Err(refused());
    }
    let mut out = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(refused()),
            p => out.push(p.to_owned()),
        }
    }
    if out.is_empty() {
        return Err(refused());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, data: &[u8]) -> Entry {
        Entry {
            name: name.to_owned(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn round_trips_several_entries() {
        let entries = vec![
            entry("a.txt", b"hello"),
            entry("b.bin", &[0_u8; 700]),
            entry("c", b""),
        ];
        let archive = create(&entries).expect("create");
        assert_eq!(extract(&archive).expect("extract"), entries);
    }

    #[test]
    fn the_archive_is_deterministic() {
        // Same inputs, same bytes — the whole point of the fixed header fields.
        let e = vec![entry("x", b"data")];
        assert_eq!(create(&e).unwrap(), create(&e).unwrap());
    }

    #[test]
    fn header_fields_match_the_ustar_spec() {
        let archive = create(&[entry("note.txt", b"hi")]).unwrap();
        // name
        assert_eq!(&archive[0..8], b"note.txt");
        // mode 0644 as "0000644\0"
        assert_eq!(&archive[100..108], b"0000644\0");
        // size 2 as "00000000002\0"
        assert_eq!(&archive[124..136], b"00000000002\0");
        // ustar magic
        assert_eq!(&archive[257..263], b"ustar\0");
        // version "00"
        assert_eq!(&archive[263..265], b"00");
        // typeflag regular file
        assert_eq!(archive[156], b'0');
        // ends with two zero blocks
        assert!(archive[archive.len() - 1024..].iter().all(|&b| b == 0));
    }

    #[test]
    fn a_512_aligned_payload_needs_no_padding() {
        let data = vec![7_u8; 512];
        let archive = create(&[entry("full", &data)]).unwrap();
        // header(512) + data(512) + end(1024)
        assert_eq!(archive.len(), 512 + 512 + 1024);
    }

    #[test]
    fn a_bad_checksum_is_rejected() {
        let mut archive = create(&[entry("x", b"data")]).unwrap();
        archive[0] = b'y'; // change the name, invalidating the checksum
        assert!(extract(&archive).is_err());
    }

    #[test]
    fn a_name_over_100_bytes_is_refused() {
        let long = "a".repeat(101);
        assert!(create(&[entry(&long, b"x")]).is_err());
    }

    #[test]
    fn a_non_block_multiple_is_rejected() {
        assert!(extract(&[0_u8; 500]).is_err());
    }
}
