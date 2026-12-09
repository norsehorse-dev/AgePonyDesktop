//! Encrypt a whole folder, and unpack one (AgePony 5.3.0 on the phones).
//!
//! A folder becomes one tar with its layout kept ([`plan`], [`ArchiveReader`]),
//! streamed straight into the encryptor, so the archive never exists on disk
//! in the clear. On the way back [`unpack`] writes the entries under a folder
//! it creates itself.
//!
//! A folder archive is all or nothing. A batch can skip a file and say so; an
//! archive that quietly left out a subfolder would look complete and not be.
//! So everything that would make it partial (a limit reached, a folder that
//! will not list, a file too large for a tar entry, a file that changes size
//! while it is read) fails the run. The one thing left out on purpose is what
//! is not a file or a folder (a symbolic link, a socket), and those are handed
//! back by path.
//!
//! The walk follows the phones' rules, so the three apps write the same
//! archive for the same tree: names starting with a dot are skipped, and the
//! names in each folder are written in the byte order of their UTF-8.

use crate::archive::tar;
use crate::error::{CoreError, Result, io_at};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// The most files one folder archive takes. More than this fails the walk.
pub const MAX_FILES: usize = 50_000;
/// How deep a folder is followed. Deeper fails the walk.
pub const MAX_DEPTH: usize = 32;

fn refused(why: impl Into<String>) -> CoreError {
    CoreError::Folder(why.into())
}

/// One tar entry to write.
#[derive(Debug, Clone)]
pub struct Item {
    /// The path inside the archive, starting with the folder's own name.
    pub path: String,
    /// Whether it is a directory entry.
    pub is_directory: bool,
    /// Where the file is on disk. `None` for a directory.
    pub source: Option<PathBuf>,
    /// The file's size when the walk saw it.
    pub size: u64,
}

/// What a walk found: the entries, in the order they are written.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The folder's name, cleaned up: the archive's top level.
    pub root_name: String,
    /// A folder, then what is in it, names in byte order.
    pub items: Vec<Item>,
    /// Paths left out because they are neither a file nor a folder.
    pub skipped: Vec<String>,
}

impl Plan {
    /// Files in the archive.
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.items.iter().filter(|i| !i.is_directory).count()
    }

    /// Bytes of file content.
    #[must_use]
    pub fn content_bytes(&self) -> u64 {
        self.items.iter().map(|i| i.size).sum()
    }

    /// The payload's name: what a decrypt gives back.
    #[must_use]
    pub fn archive_name(&self) -> String {
        format!("{}.tar", self.root_name)
    }

    /// Exact length of the archive [`ArchiveReader`] produces.
    ///
    /// # Errors
    ///
    /// If an entry's headers cannot be built (it would fail the same way when
    /// read).
    pub fn archive_len(&self) -> Result<u64> {
        let mut total = 0_u64;
        for item in &self.items {
            let head = tar::path_headers(&item.path, item.size, item.is_directory)?;
            total += head.len() as u64 + item.size + tar::padding(item.size) as u64;
        }
        Ok(total + 2 * tar::BLOCK as u64)
    }
}

/// A name as one path component: no separators or control characters, and
/// never `.` or `..`.
fn clean_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || (c as u32) < 0x20 || c as u32 == 0x7f {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned == "." || cleaned == ".." {
        String::new()
    } else {
        cleaned.to_owned()
    }
}

/// `report.pdf` becomes `report-1.pdf` when the name is taken in this folder.
fn unique(name: &str, used: &mut HashSet<String>) -> String {
    if used.insert(name.to_owned()) {
        return name.to_owned();
    }
    let (base, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    };
    let mut i = 1;
    loop {
        let candidate = format!("{base}-{i}{ext}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        i += 1;
    }
}

/// Walk the folder at `root` into the entries of its archive.
///
/// # Errors
///
/// [`CoreError::Folder`] when the folder has no files, more than
/// [`MAX_FILES`], is nested deeper than [`MAX_DEPTH`], holds a file too large
/// for a tar entry, or a folder inside it cannot be listed.
pub fn plan(root: &Path) -> Result<Plan> {
    let given = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cleaned = clean_name(&given);
    let root_name = if cleaned.is_empty() {
        "folder".to_owned()
    } else {
        cleaned
    };
    let mut plan = Plan {
        root_name: root_name.clone(),
        items: Vec::new(),
        skipped: Vec::new(),
    };
    let mut files = 0_usize;
    visit(root, &root_name, 0, &mut plan, &mut files)?;
    if files == 0 {
        return Err(refused("There are no files in that folder to encrypt."));
    }
    Ok(plan)
}

fn visit(dir: &Path, path: &str, depth: usize, plan: &mut Plan, files: &mut usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(refused(format!(
            "The folder is nested more than {MAX_DEPTH} folders deep, which is more than one archive takes."
        )));
    }
    plan.items.push(Item {
        path: path.to_owned(),
        is_directory: true,
        source: None,
        size: 0,
    });

    let unreadable = |e: io::Error| {
        refused(format!(
            "The folder \"{path}\" could not be read ({e}), so nothing was encrypted."
        ))
    };
    let mut named: Vec<(String, fs::DirEntry)> = Vec::new();
    for entry in fs::read_dir(dir).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        let raw = entry.file_name().to_string_lossy().into_owned();
        if raw.is_empty() || raw.starts_with('.') {
            continue;
        }
        let cleaned = clean_name(&raw);
        if cleaned.is_empty() || cleaned.starts_with('.') {
            continue;
        }
        named.push((cleaned, entry));
    }
    named.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut used = HashSet::new();
    for (cleaned, entry) in named {
        // The entry's own type: a symbolic link is reported as a link, never
        // followed, so a folder cannot pull in something outside itself.
        let kind = entry.file_type().map_err(unreadable)?;
        if !kind.is_dir() && !kind.is_file() {
            plan.skipped.push(format!("{path}/{cleaned}"));
            continue;
        }
        let name = unique(&cleaned, &mut used);
        let child_path = format!("{path}/{name}");
        if kind.is_dir() {
            visit(&entry.path(), &child_path, depth + 1, plan, files)?;
        } else {
            *files += 1;
            if *files > MAX_FILES {
                return Err(refused(format!(
                    "The folder holds more than {MAX_FILES} files, which is more than one archive takes."
                )));
            }
            let size = entry.metadata().map_err(unreadable)?.len();
            if size > tar::MAX_ENTRY_SIZE {
                return Err(refused(format!(
                    "\"{child_path}\" is larger than 8 GiB, which is more than a file inside an archive can be."
                )));
            }
            plan.items.push(Item {
                path: child_path,
                is_directory: false,
                source: Some(entry.path()),
                size,
            });
        }
    }
    Ok(())
}

/// A [`Plan`] as one readable tar, built as it is read: the pull shape the
/// encryptors take. Files are opened one at a time, when reached.
///
/// A file that is no longer the size the walk recorded stops the read with an
/// error, shorter or longer: the tar header has already declared the size.
pub struct ArchiveReader<'a> {
    plan: &'a Plan,
    next: usize,
    /// Header, padding or end-of-archive bytes waiting to go out.
    pending: Vec<u8>,
    pending_at: usize,
    /// The file being copied: its handle, bytes left, and its path.
    file: Option<(File, u64, usize)>,
    ended: bool,
}

impl<'a> ArchiveReader<'a> {
    /// Start reading `plan` from its first entry.
    #[must_use]
    pub fn new(plan: &'a Plan) -> Self {
        Self {
            plan,
            next: 0,
            pending: Vec::new(),
            pending_at: 0,
            file: None,
            ended: false,
        }
    }

    fn changed(&self, index: usize) -> io::Error {
        let path = self
            .plan
            .items
            .get(index)
            .map_or_else(String::new, |i| i.path.clone());
        io::Error::other(format!(
            "\"{path}\" changed while it was being read, so nothing was encrypted. Try again."
        ))
    }

    /// Load the next thing to emit. Returns false at the end of the archive.
    fn advance(&mut self) -> io::Result<bool> {
        let Some(item) = self.plan.items.get(self.next) else {
            if self.ended {
                return Ok(false);
            }
            self.ended = true;
            self.pending = vec![0_u8; 2 * tar::BLOCK];
            self.pending_at = 0;
            return Ok(true);
        };
        let index = self.next;
        self.next += 1;
        self.pending = tar::path_headers(&item.path, item.size, item.is_directory)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.pending_at = 0;
        if let Some(source) = &item.source {
            let file = File::open(source).map_err(|e| {
                io::Error::other(format!("\"{}\" could not be opened: {e}", item.path))
            })?;
            self.file = Some((file, item.size, index));
        }
        Ok(true)
    }
}

impl Read for ArchiveReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            // Headers and padding first: a file's data follows its header.
            if let Some(rest) = self
                .pending
                .get(self.pending_at..)
                .filter(|r| !r.is_empty())
            {
                let n = rest.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..n), rest.get(..n)) {
                    dst.copy_from_slice(src);
                }
                self.pending_at += n;
                return Ok(n);
            }
            if let Some((file, left, index)) = self.file.as_mut() {
                let index = *index;
                if *left == 0 {
                    // Exactly the recorded size has gone out. One byte more
                    // means the file grew: the entry would be cut short.
                    let mut probe = [0_u8; 1];
                    let grew = file.read(&mut probe)? != 0;
                    let size = self.plan.items.get(index).map_or(0, |i| i.size);
                    self.file = None;
                    if grew {
                        return Err(self.changed(index));
                    }
                    self.pending = vec![0_u8; tar::padding(size)];
                    self.pending_at = 0;
                    continue;
                }
                let want = usize::try_from(*left).unwrap_or(usize::MAX).min(buf.len());
                let n = file.read(buf.get_mut(..want).unwrap_or_default())?;
                if n == 0 {
                    self.file = None;
                    return Err(self.changed(index));
                }
                *left -= n as u64;
                return Ok(n);
            }
            if !self.advance()? {
                return Ok(0);
            }
        }
    }
}

/// The most files one batch (upgrade a folder, verify a folder) takes.
pub const MAX_BATCH_FILES: usize = 5000;

/// The files under `root` for a batch run, as `(file, path relative to root)`
/// with `/` separators, folder by folder in byte order. Names starting with a
/// dot are skipped and links are not followed, as in [`plan`]. Unlike a folder
/// archive a batch may be partial, so a walk that reaches [`MAX_BATCH_FILES`]
/// or [`MAX_DEPTH`] stops there and says so with `truncated`.
///
/// # Errors
///
/// [`CoreError::Folder`] if `root` itself cannot be listed. A folder further
/// in that cannot be listed is skipped.
pub fn batch_files(root: &Path) -> Result<(Vec<(PathBuf, String)>, bool)> {
    let mut out = Vec::new();
    let mut truncated = false;
    fs::read_dir(root).map_err(|e| refused(format!("That folder could not be read ({e}).")))?;
    batch_visit(root, "", 0, &mut out, &mut truncated);
    Ok((out, truncated))
}

fn batch_visit(
    dir: &Path,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(PathBuf, String)>,
    truncated: &mut bool,
) {
    if depth > MAX_DEPTH {
        *truncated = true;
        return;
    }
    let Ok(listing) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(String, fs::DirEntry)> = listing
        .filter_map(std::result::Result::ok)
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e))
        .filter(|(name, _)| !name.is_empty() && !name.starts_with('.'))
        .collect();
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    for (name, entry) in entries {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let relative = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if kind.is_dir() {
            batch_visit(&entry.path(), &relative, depth + 1, out, truncated);
        } else if kind.is_file() {
            if out.len() >= MAX_BATCH_FILES {
                *truncated = true;
                return;
            }
            out.push((entry.path(), relative));
        }
        if *truncated {
            return;
        }
    }
}

/// Pair files with their detached signatures: `X` goes with `X.sig` in the
/// same folder. Returns `(file, signature)` pairs in the order the files were
/// given, then the files that have no `.sig` beside them. A `.sig` given
/// alongside its file is not listed twice, and one whose file is missing is
/// left out of both.
#[must_use]
pub fn pair_signatures(paths: &[PathBuf]) -> (Vec<(PathBuf, PathBuf)>, Vec<PathBuf>) {
    let is_sig = |p: &Path| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("sig"));
    let given: HashSet<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let mut pairs = Vec::new();
    let mut alone = Vec::new();
    let mut seen = HashSet::new();
    for path in paths {
        let file = if is_sig(path) {
            // A .sig picked without its file: use the file if it is there.
            let target = path.with_extension("");
            if given.contains(target.as_path()) || !target.is_file() {
                continue;
            }
            target
        } else {
            path.clone()
        };
        if !seen.insert(file.clone()) {
            continue;
        }
        let mut sig = file.clone().into_os_string();
        sig.push(".sig");
        let sig = PathBuf::from(sig);
        if sig.is_file() {
            pairs.push((file, sig));
        } else {
            alone.push(file);
        }
    }
    (pairs, alone)
}

/// What [`unpack`] wrote.
#[derive(Debug, Clone, Default)]
pub struct Unpacked {
    /// The folders created in the destination, each one new.
    pub roots: Vec<PathBuf>,
    /// Files written.
    pub files: usize,
}

/// A path component made safe for this file system.
fn component(part: &str) -> String {
    crate::naming::safe_file_name(part, "_")
}

/// Unpack the archive read from `input` into `dest`, keeping its layout.
///
/// Nothing that exists is replaced or added to. Each top-level folder of the
/// archive is created new (numbered when the name is taken), and files at the
/// top of a flat archive go into one new folder named `loose_name`. Absolute
/// paths, `..`, links and devices stop the run, and a run that stops for any
/// reason removes the folders it created.
///
/// `on_bytes` receives the count of content bytes written so far; returning
/// `false` cancels.
///
/// # Errors
///
/// [`CoreError::Folder`] for an archive entry that is not allowed or more
/// than [`MAX_FILES`] entries, a tar error for a damaged archive,
/// [`CoreError::Cancelled`], or I/O.
pub fn unpack(
    input: &mut dyn Read,
    dest: &Path,
    loose_name: &str,
    on_bytes: &mut dyn FnMut(u64) -> bool,
) -> Result<Unpacked> {
    let mut done = Unpacked::default();
    let mut roots: HashMap<String, PathBuf> = HashMap::new();
    let mut entries = 0_usize;
    let mut written = 0_u64;
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; crate::CHUNK]);

    let result = tar::for_each_path_entry(input, &mut |entry, data| {
        entries += 1;
        if entries > MAX_FILES * 2 {
            return Err(refused(
                "The archive holds more entries than AgePony unpacks.",
            ));
        }
        let parts = tar::components(&entry.path)?;
        if parts.len() > MAX_DEPTH + 2 {
            return Err(refused(
                "The archive is nested deeper than AgePony unpacks.",
            ));
        }
        // A file at the top level has no folder of its own: it goes in the
        // one named after the archive.
        let (root_key, inside): (String, &[String]) = match parts.split_first() {
            Some((first, rest)) if entry.is_directory || !rest.is_empty() => {
                (format!("d/{first}"), rest)
            }
            _ => ("loose".to_owned(), parts.as_slice()),
        };
        let root = match roots.get(&root_key) {
            Some(r) => r.clone(),
            None => {
                let wanted = match root_key.strip_prefix("d/") {
                    Some(first) => component(first),
                    None => component(loose_name),
                };
                let fresh = crate::encrypt::unique_path(&dest.join(wanted));
                // create_dir, not create_dir_all: the folder must be new.
                fs::create_dir(&fresh).map_err(io_at(&fresh))?;
                done.roots.push(fresh.clone());
                roots.insert(root_key, fresh.clone());
                fresh
            }
        };
        let mut target = root;
        for part in inside {
            target.push(component(part));
        }
        if entry.is_directory {
            fs::create_dir_all(&target).map_err(io_at(&target))?;
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(io_at(parent))?;
        }
        // create_new: two entries with one path never overwrite each other.
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(io_at(&target))?;
        loop {
            let n = data.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(buf.get(..n).unwrap_or_default())?;
            written += n as u64;
            if !on_bytes(written) {
                return Err(CoreError::Cancelled);
            }
        }
        out.flush()?;
        done.files += 1;
        Ok(())
    });

    match result {
        Ok(()) if done.roots.is_empty() => Err(refused("The archive is empty.")),
        Ok(()) => Ok(done),
        Err(e) => {
            // Only folders this run created, each made new above.
            for root in &done.roots {
                let _ = fs::remove_dir_all(root);
            }
            Err(e)
        }
    }
}

/// Whether the file at `path` starts like an archive [`unpack`] can read.
#[must_use]
pub fn is_archive_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut block = [0_u8; tar::BLOCK];
    let mut filled = 0;
    while filled < block.len() {
        match f.read(block.get_mut(filled..).unwrap_or_default()) {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    filled == tar::BLOCK && tar::starts_path_archive(&block)
}
