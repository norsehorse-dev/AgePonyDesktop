//! Folder archives (3.0.0 RC4): the tar rules shared with the phones, held to
//! the fixtures from the Android repo, and the walk and unpack around them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use agepony_core::archive::tar;
use agepony_core::folder::{self, ArchiveReader};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

const MANIFEST: &str = include_str!("fixtures/tar/tar-tree-manifest.txt");

fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tar")
            .join(name),
    )
    .unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join("agepony-folder-tests").join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// path -> None for a directory, Some((sha256, size)) for a file.
fn manifest() -> BTreeMap<String, Option<(String, u64)>> {
    let mut out = BTreeMap::new();
    for line in MANIFEST.lines().filter(|l| !l.trim().is_empty()) {
        if let Some(path) = line.strip_prefix("D ") {
            out.insert(path.to_owned(), None);
        } else if let Some(rest) = line.strip_prefix("F ") {
            let mut parts = rest.splitn(3, ' ');
            let sha = parts.next().unwrap().to_owned();
            let size = parts.next().unwrap().parse().unwrap();
            out.insert(parts.next().unwrap().to_owned(), Some((sha, size)));
        }
    }
    out
}

fn read_archive(bytes: &[u8]) -> BTreeMap<String, Option<(String, u64)>> {
    let mut out = BTreeMap::new();
    for (entry, data) in tar::extract_paths(bytes).unwrap() {
        let path = entry
            .path
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_owned();
        if path.is_empty() || path == "." {
            continue;
        }
        let value = if entry.is_directory {
            None
        } else {
            assert_eq!(entry.size as usize, data.len());
            Some((hex::encode(Sha256::digest(&data)), data.len() as u64))
        };
        out.insert(path, value);
    }
    out
}

#[test]
fn every_shared_fixture_reads_to_the_manifest() {
    let want = manifest();
    assert!(want.len() > 20);
    // These hold every path: pax records and GNU long names carry the ones a
    // ustar header cannot.
    for name in [
        "bsdtar-pax.tar",
        "gnutar-pax.tar",
        "gnutar-gnu.tar",
        "android-folder.tar",
    ] {
        assert_eq!(read_archive(&fixture(name)), want, "{name}");
    }
    // Plain ustar cannot express the longest paths, so those archives leave
    // some out. What they do hold must match.
    for name in ["bsdtar-ustar.tar", "gnutar-ustar.tar"] {
        let got = read_archive(&fixture(name));
        assert!(
            got.len() >= 20 && got.len() < want.len(),
            "{name} holds {}",
            got.len()
        );
        for (path, value) in &got {
            assert_eq!(want.get(path), Some(value), "{name}: {path}");
        }
    }
}

#[test]
fn the_writer_reproduces_the_phones_archive_byte_for_byte() {
    let reference = fixture("android-folder.tar");
    let mut out = Vec::new();
    for (entry, data) in tar::extract_paths(&reference).unwrap() {
        out.extend_from_slice(
            &tar::path_headers(&entry.path, data.len() as u64, entry.is_directory).unwrap(),
        );
        out.extend_from_slice(&data);
        out.extend(std::iter::repeat_n(0_u8, (512 - data.len() % 512) % 512));
    }
    out.extend(std::iter::repeat_n(0_u8, 1024));
    assert_eq!(out.len(), reference.len());
    assert!(
        out == reference,
        "the rewritten archive differs from android-folder.tar"
    );
}

/// The whole path: unpack the phones' archive to disk, walk that folder, and
/// stream it back. Same entries, same order, same bytes.
#[test]
fn walking_the_unpacked_tree_gives_back_the_same_archive() {
    let dir = scratch("roundtrip");
    let reference = fixture("android-folder.tar");
    let unpacked = folder::unpack(&mut reference.as_slice(), &dir, "loose", &mut |_| true).unwrap();
    assert_eq!(unpacked.roots, vec![dir.join("tree")]);
    assert_eq!(
        unpacked.files,
        manifest().values().filter(|v| v.is_some()).count()
    );

    let plan = folder::plan(&dir.join("tree")).unwrap();
    assert_eq!(plan.root_name, "tree");
    assert_eq!(plan.archive_name(), "tree.tar");
    assert!(plan.skipped.is_empty());
    let mut rebuilt = Vec::new();
    ArchiveReader::new(&plan).read_to_end(&mut rebuilt).unwrap();
    assert_eq!(rebuilt.len() as u64, plan.archive_len().unwrap());
    assert!(
        rebuilt == reference,
        "the walked archive differs from android-folder.tar"
    );

    // Unpacking again never adds to what is there: a second folder appears.
    let again = folder::unpack(&mut reference.as_slice(), &dir, "loose", &mut |_| true).unwrap();
    assert_eq!(again.roots, vec![dir.join("tree (2)")]);
}

#[test]
fn hostile_archives_are_refused_and_leave_nothing_behind() {
    for name in [
        "hostile-dotdot.tar",
        "hostile-absolute.tar",
        "hostile-symlink.tar",
    ] {
        let dir = scratch(&format!("hostile-{name}"));
        let inner = dir.join("inner");
        fs::create_dir_all(&inner).unwrap();
        let bytes = fixture(name);
        let result = folder::unpack(&mut bytes.as_slice(), &inner, "loose", &mut |_| true);
        assert!(result.is_err(), "{name} was unpacked");
        assert_eq!(
            fs::read_dir(&inner).unwrap().count(),
            0,
            "{name} left files"
        );
        // And nothing landed beside the destination either.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "{name} escaped");
    }
}

#[test]
fn path_rules_at_the_boundaries() {
    // 100 bytes: the name field alone, exactly as the flat writer does it.
    let p100 = format!("d/{}", "a".repeat(98));
    let h = tar::path_headers(&p100, 0, false).unwrap();
    assert_eq!(h.len(), 512);
    assert_eq!(&h[..100], p100.as_bytes());
    assert!(h[345..500].iter().all(|&b| b == 0));

    // 101 bytes with a slash: prefix and name.
    let p101 = format!("dir/{}", "b".repeat(97));
    assert_eq!(p101.len(), 101);
    let h = tar::path_headers(&p101, 0, false).unwrap();
    assert_eq!(h.len(), 512);
    assert_eq!(&h[345..348], b"dir");
    assert_eq!(&h[..97], "b".repeat(97).as_bytes());

    // No usable slash: a pax record ahead of the entry.
    let long = "c".repeat(180);
    let h = tar::path_headers(&long, 5, false).unwrap();
    assert_eq!(h.len(), 512 * 3);
    assert_eq!(&h[..9], b"PaxHeader");
    assert_eq!(h[156], b'x');
    let record = format!("{} path={long}\n", 7 + long.len() + 3);
    assert_eq!(&h[512..512 + record.len()], record.as_bytes());
    assert_eq!(&h[1024..1124], "c".repeat(100).as_bytes());

    // Every form reads back as the path it was given.
    for path in [
        p100,
        p101,
        long,
        format!("{}/{}", "é".repeat(120), "ü".repeat(90)),
    ] {
        let mut archive = tar::path_headers(&path, 3, false).unwrap();
        archive.extend_from_slice(b"abc");
        archive.extend(std::iter::repeat_n(0_u8, 509 + 1024));
        let entries = tar::extract_paths(&archive).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.path, path);
        assert_eq!(entries[0].1, b"abc");
    }

    // A directory: typeflag 5, trailing slash, mode 0755.
    let h = tar::path_headers("photos/2026", 0, true).unwrap();
    assert_eq!(&h[..12], b"photos/2026/");
    assert_eq!(h[156], b'5');
    assert_eq!(&h[100..107], b"0000755");
}

#[test]
fn the_walk_skips_hidden_names_and_orders_by_bytes() {
    let dir = scratch("walk");
    let root = dir.join("My Folder");
    fs::create_dir_all(root.join("b-dir/.git")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    fs::write(root.join("b-dir/.git/config"), b"x").unwrap();
    fs::write(root.join("b-dir/z.txt"), b"z").unwrap();
    fs::write(root.join("Zeta.txt"), b"Z").unwrap();
    fs::write(root.join("alpha.txt"), b"a").unwrap();
    fs::write(root.join(".DS_Store"), b"junk").unwrap();
    fs::write(root.join("étude.txt"), b"e").unwrap();

    let plan = folder::plan(&root).unwrap();
    let paths: Vec<&str> = plan.items.iter().map(|i| i.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "My Folder",
            "My Folder/Zeta.txt",
            "My Folder/alpha.txt",
            "My Folder/b-dir",
            "My Folder/b-dir/z.txt",
            "My Folder/empty",
            "My Folder/étude.txt",
        ]
    );
    assert_eq!(plan.file_count(), 4);
    assert_eq!(plan.content_bytes(), 4);
    assert_eq!(plan.archive_name(), "My Folder.tar");
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_is_left_out_and_named_never_followed() {
    let dir = scratch("symlink");
    let secret = dir.join("secret.txt");
    fs::write(&secret, b"outside the folder").unwrap();
    let root = dir.join("root");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("real.txt"), b"r").unwrap();
    std::os::unix::fs::symlink(&secret, root.join("link.txt")).unwrap();
    std::os::unix::fs::symlink(&dir, root.join("up")).unwrap();

    let plan = folder::plan(&root).unwrap();
    assert_eq!(plan.file_count(), 1);
    assert_eq!(plan.skipped, vec!["root/link.txt", "root/up"]);
    let mut archive = Vec::new();
    ArchiveReader::new(&plan).read_to_end(&mut archive).unwrap();
    assert!(!archive.windows(7).any(|w| w == b"outside"));
}

#[test]
fn an_empty_folder_and_a_changed_file_stop_the_run() {
    let dir = scratch("refusals");
    let empty = dir.join("empty");
    fs::create_dir_all(empty.join("only-folders")).unwrap();
    assert!(folder::plan(&empty).is_err());

    let root = dir.join("root");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.bin"), vec![1_u8; 2000]).unwrap();
    let plan = folder::plan(&root).unwrap();

    // Grew after the walk.
    fs::write(root.join("a.bin"), vec![1_u8; 2001]).unwrap();
    let mut out = Vec::new();
    let err = ArchiveReader::new(&plan).read_to_end(&mut out).unwrap_err();
    assert!(
        err.to_string().contains("changed while it was being read"),
        "{err}"
    );

    // Shrank after the walk.
    fs::write(root.join("a.bin"), vec![1_u8; 10]).unwrap();
    let mut out = Vec::new();
    assert!(ArchiveReader::new(&plan).read_to_end(&mut out).is_err());
}

#[test]
fn a_flat_archive_unpacks_into_one_new_folder() {
    let dir = scratch("flat");
    let flat = tar::create(&[
        tar::Entry {
            name: "one.txt".to_owned(),
            data: b"1".to_vec(),
        },
        tar::Entry {
            name: "two.txt".to_owned(),
            data: b"22".to_vec(),
        },
    ])
    .unwrap();
    assert!(tar::starts_path_archive(&flat));
    let done = folder::unpack(&mut flat.as_slice(), &dir, "bundle", &mut |_| true).unwrap();
    assert_eq!(done.roots, vec![dir.join("bundle")]);
    assert_eq!(fs::read(dir.join("bundle/two.txt")).unwrap(), b"22");

    // Cancelling removes what the run made.
    let cancelled = folder::unpack(&mut flat.as_slice(), &dir, "second", &mut |_| false);
    assert!(matches!(cancelled, Err(agepony_core::CoreError::Cancelled)));
    assert!(!dir.join("second").exists());

    // A truncated archive is an error and leaves nothing.
    let cut = &flat[..700];
    assert!(folder::unpack(&mut &cut[..], &dir, "third", &mut |_| true).is_err());
    assert!(!dir.join("third").exists());

    // Not an archive at all.
    assert!(!tar::starts_path_archive(&[0_u8; 512]));
    assert!(!tar::starts_path_archive(b"hello"));
    let text = dir.join("plain.txt");
    fs::write(&text, vec![b'a'; 2000]).unwrap();
    assert!(!folder::is_archive_file(&text));
}
