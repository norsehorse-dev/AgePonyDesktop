//! Holds the translations to the code (3.0.0 RC6).
//!
//! Three things can go wrong with a translated interface, and each has a test
//! here instead of relying on someone noticing:
//!
//! 1. A string the code shows is missing from a catalog, so that screen is
//!    half in English. `every_catalog_has_every_string`.
//! 2. A translation dropped or mangled a placeholder, so a number or a name
//!    vanishes from a sentence. Same test.
//! 3. A new sentence was typed into a panel without going through
//!    `i18n::t`, so no catalog ever hears of it. `no_sentence_is_left_unwrapped`.
//!
//! `lang/keys.json` is the list the translators work from. It is generated:
//! run this test with `AGEPONY_UPDATE_CATALOG=1` after changing a string.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// A string literal and where it sits.
#[derive(Debug, Clone)]
struct Lit {
    text: String,
    /// The name of the innermost call or macro it is an argument of.
    frame: String,
    line: usize,
    in_test: bool,
}

/// Every string literal in a Rust source file, with comments skipped. Not a
/// parser: enough of a scanner to tell code from comments and strings.
fn literals(src: &str) -> Vec<Lit> {
    let c: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut frames: Vec<String> = Vec::new();
    let mut ident = String::new();
    let mut last_ident = String::new();
    let mut line = 1;
    let mut in_test = false;
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied().unwrap_or('\0');
        if ch == '\n' {
            line += 1;
        }
        // Comments.
        if ch == '/' && next == '/' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && next == '*' {
            let mut depth = 1;
            i += 2;
            while i < c.len() && depth > 0 {
                if c[i] == '\n' {
                    line += 1;
                }
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 1;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 1;
                }
                i += 1;
            }
            continue;
        }
        // Raw strings: r"..", r#".."#, br"..".
        if (ch == 'r' || (ch == 'b' && next == 'r')) && ident.is_empty() {
            let mut j = i + if ch == 'b' { 2 } else { 1 };
            let mut hashes = 0;
            while c.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if c.get(j) == Some(&'"') {
                let start_line = line;
                j += 1;
                let mut text = String::new();
                while let Some(&d) = c.get(j) {
                    if d == '"' && (0..hashes).all(|h| c.get(j + 1 + h) == Some(&'#')) {
                        j += 1 + hashes;
                        break;
                    }
                    if d == '\n' {
                        line += 1;
                    }
                    text.push(d);
                    j += 1;
                }
                out.push(Lit {
                    text,
                    frame: frames.last().cloned().unwrap_or_default(),
                    line: start_line,
                    in_test,
                });
                i = j;
                continue;
            }
        }
        // Ordinary strings.
        if ch == '"' {
            let start_line = line;
            let mut text = String::new();
            let mut j = i + 1;
            while let Some(&d) = c.get(j) {
                if d == '"' {
                    break;
                }
                if d == '\n' {
                    line += 1;
                }
                if d == '\\' {
                    let e = c.get(j + 1).copied().unwrap_or('\0');
                    j += 2;
                    match e {
                        'n' => text.push('\n'),
                        't' => text.push('\t'),
                        'r' => text.push('\r'),
                        '0' => text.push('\0'),
                        '\n' => {
                            // A line continuation eats the following indent.
                            line += 1;
                            while c.get(j).is_some_and(|w| w.is_whitespace()) {
                                if c[j] == '\n' {
                                    line += 1;
                                }
                                j += 1;
                            }
                        }
                        'u' => {
                            let mut hex = String::new();
                            j += 1; // the opening brace
                            while let Some(&h) = c.get(j) {
                                j += 1;
                                if h == '}' {
                                    break;
                                }
                                hex.push(h);
                            }
                            if let Some(u) =
                                u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                            {
                                text.push(u);
                            }
                        }
                        'x' => {
                            let hex: String = c[j..(j + 2).min(c.len())].iter().collect();
                            j += 2;
                            if let Ok(v) = u8::from_str_radix(&hex, 16) {
                                text.push(v as char);
                            }
                        }
                        other => text.push(other),
                    }
                    continue;
                }
                text.push(d);
                j += 1;
            }
            out.push(Lit {
                text,
                frame: frames.last().cloned().unwrap_or_default(),
                line: start_line,
                in_test,
            });
            i = j + 1;
            ident.clear();
            continue;
        }
        // Char literals, as opposed to lifetimes.
        if ch == '\'' {
            if next == '\\' {
                let mut j = i + 2;
                while j < c.len() && c[j] != '\'' {
                    j += 1;
                }
                i = j + 1;
                continue;
            }
            if c.get(i + 2) == Some(&'\'') {
                i += 3;
                continue;
            }
        }
        if ch.is_alphanumeric() || ch == '_' {
            ident.push(ch);
        } else {
            if !ident.is_empty() {
                last_ident = std::mem::take(&mut ident);
            }
            match ch {
                '(' => {
                    frames.push(std::mem::take(&mut last_ident));
                }
                ')' => {
                    frames.pop();
                    last_ident.clear();
                }
                '!' | ' ' | '\n' | '\t' => {}
                '#' => {
                    let rest: String = c[i..(i + 12).min(c.len())].iter().collect();
                    if rest.starts_with("#[cfg(test)]") {
                        in_test = true;
                    }
                    last_ident.clear();
                }
                _ => last_ident.clear(),
            }
        }
        i += 1;
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    out.sort();
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The calls that mark a string for translation.
const WRAPPERS: &[&str] = &["t", "tf", "tn", "k"];

/// A sentence the core hands to the screen as an error: capitalised, with a
/// space, ending in a full stop, and not a format string.
fn is_core_sentence(text: &str) -> bool {
    text.chars().next().is_some_and(char::is_uppercase)
        && text.ends_with('.')
        && text.contains(' ')
        && !text.contains('{')
        && !text.contains('\n')
        && text.len() < 300
}

/// Every key the code uses: what the screens wrap, and the sentences the
/// core writes out in full.
fn keys() -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    for file in &files {
        let src = std::fs::read_to_string(file).unwrap();
        for lit in literals(&src) {
            if !lit.in_test && WRAPPERS.contains(&lit.frame.as_str()) {
                keys.insert(lit.text);
            }
        }
    }
    let mut core = Vec::new();
    rust_files(&root().join("../agepony-core/src"), &mut core);
    for file in &core {
        let src = std::fs::read_to_string(file).unwrap();
        for lit in literals(&src) {
            // A sentence written out in full, or a phrase the core marks
            // with its own `k(...)` for the screens to look up.
            if !lit.in_test && (is_core_sentence(&lit.text) || lit.frame == "k") {
                keys.insert(lit.text);
            }
        }
    }
    keys.remove("");
    keys
}

fn placeholders(text: &str) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        rest = &rest[open + 1..];
        if let Some(close) = rest.find('}') {
            let inner = &rest[..close];
            if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()) {
                *found.entry(inner.to_owned()).or_insert(0) += 1;
            }
        }
    }
    found
}

#[test]
fn the_scanner_reads_rust_well_enough() {
    let src = r##"
        // t("in a comment")
        /* t("in a block") */
        fn f<'a>(x: &'a str) {
            let c = '"'; let d = '\''; let e = 'x';
            ui.label(t("Plain"));
            ui.label(tf("With {0} and \"quotes\"", &[&name(t("Inner"))]));
            let s = tn(n, "{0} key", "{0} keys");
            let long = t("One \
                          two");
            let raw = r#"raw "text""#;
            other("Not wrapped");
        }
        #[cfg(test)]
        mod tests { fn g() { t("In a test"); } }
    "##;
    let lits = literals(src);
    let wrapped: Vec<&str> = lits
        .iter()
        .filter(|l| !l.in_test && WRAPPERS.contains(&l.frame.as_str()))
        .map(|l| l.text.as_str())
        .collect();
    assert_eq!(
        wrapped,
        [
            "Plain",
            "With {0} and \"quotes\"",
            "Inner",
            "{0} key",
            "{0} keys",
            "One two"
        ]
    );
    assert!(
        lits.iter()
            .any(|l| l.text == "raw \"text\"" && l.frame.is_empty())
    );
    assert!(
        lits.iter()
            .any(|l| l.text == "Not wrapped" && l.frame == "other")
    );
    assert!(lits.iter().any(|l| l.text == "In a test" && l.in_test));
    assert!(
        !lits
            .iter()
            .any(|l| l.text.contains("comment") || l.text.contains("block"))
    );
}

#[test]
fn every_catalog_has_every_string() {
    let keys = keys();
    let list = root().join("lang/keys.json");
    let wanted = serde_json::to_string_pretty(&keys.iter().collect::<Vec<_>>()).unwrap() + "\n";
    if std::env::var_os("AGEPONY_UPDATE_CATALOG").is_some() {
        std::fs::write(&list, &wanted).unwrap();
    }
    let have = std::fs::read_to_string(&list).unwrap_or_default();
    assert!(
        have == wanted,
        "lang/keys.json is out of date: run this test once with AGEPONY_UPDATE_CATALOG=1"
    );

    let mut problems = Vec::new();
    for lang in agepony_desktop::i18n::LANGS
        .iter()
        .filter(|l| l.code != "en")
    {
        let path = root().join(format!("lang/{}.json", lang.code));
        let catalog: BTreeMap<String, String> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        for key in &keys {
            match catalog.get(key) {
                None => problems.push(format!("{}: missing {key:?}", lang.code)),
                Some(v) if v.trim().is_empty() => {
                    problems.push(format!("{}: empty {key:?}", lang.code));
                }
                Some(v) if placeholders(v) != placeholders(key) => {
                    problems.push(format!(
                        "{}: placeholders differ in {key:?} -> {v:?}",
                        lang.code
                    ));
                }
                Some(v)
                    if key.ends_with(' ') != v.ends_with(' ')
                        || key.starts_with(' ') != v.starts_with(' ') =>
                {
                    problems.push(format!("{}: edge spaces differ in {key:?}", lang.code));
                }
                Some(_) => {}
            }
        }
        for key in catalog.keys() {
            if !keys.contains(key) {
                problems.push(format!("{}: no longer used {key:?}", lang.code));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} catalog problems, first 40:\n{}",
        problems.len(),
        problems
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Whether a literal reads as something meant for a person.
fn reads_as_text(text: &str) -> bool {
    let words: Vec<&str> = text
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| w.chars().count() >= 2)
        .collect();
    let trimmed = text.trim();
    let first = trimmed.chars().next().unwrap_or(' ');
    // Two words with a space between, or one capitalised word ("Open").
    (words.len() >= 2 && trimmed.contains(' '))
        || (words.len() == 1
            && first.is_uppercase()
            && trimmed.chars().skip(1).any(char::is_lowercase)
            && trimmed
                .chars()
                .all(|c| c.is_alphabetic() || "….:!?".contains(c)))
}

#[test]
fn no_sentence_is_left_unwrapped() {
    // Calls whose string arguments are never shown as interface text.
    const NOT_SHOWN: &[&str] = &[
        "expect",
        "panic",
        "unreachable",
        "assert",
        "assert_eq",
        "assert_ne",
        "debug_assert",
        "eprintln",
        "println",
        "write",
        "writeln",
        "starts_with",
        "ends_with",
        "contains",
        "strip_prefix",
        "strip_suffix",
        "split",
        "find",
        "replace",
        "trim_start_matches",
        "trim_end_matches",
        "split_once",
        "rsplit_once",
        "include_str",
        "include_bytes",
        "env",
        "cfg",
        "allow",
        "error",
        "doc",
        "derive",
        "concat",
        // `#[serde(alias = "...")]`: names in saved preferences.
        "serde",
    ];
    // The screens. The command line (`cli.rs`, `bin/`) is English by design,
    // like `age` itself, and `i18n.rs` and `errors.rs` are the wrappers.
    let scoped = |p: &Path| {
        let s = p.to_string_lossy().replace('\\', "/");
        s.contains("/src/panels/")
            || ["app.rs", "tasks.rs", "theme.rs", "lib.rs", "panels.rs"]
                .iter()
                .any(|f| s.ends_with(&format!("/src/{f}")))
    };
    let allowed: BTreeSet<String> = std::fs::read_to_string(root().join("lang/not-translated.txt"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.replace("\\n", "\n"))
        .collect();
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    let mut offenders = Vec::new();
    let mut used = BTreeSet::new();
    for file in files.iter().filter(|f| scoped(f)) {
        let src = std::fs::read_to_string(file).unwrap();
        for lit in literals(&src) {
            if lit.in_test
                || WRAPPERS.contains(&lit.frame.as_str())
                || NOT_SHOWN.contains(&lit.frame.as_str())
                || !reads_as_text(&lit.text)
            {
                continue;
            }
            if allowed.contains(&lit.text) {
                used.insert(lit.text);
                continue;
            }
            offenders.push(format!(
                "{}:{}: {:?} (in {}(...))",
                file.strip_prefix(root()).unwrap().display(),
                lit.line,
                lit.text,
                lit.frame
            ));
        }
    }
    assert!(
        offenders.is_empty(),
        "{} strings are shown without going through i18n::t / tf / tn. Wrap them, or if one \
         is never shown to a person add it to lang/not-translated.txt:\n{}",
        offenders.len(),
        offenders.join("\n")
    );
    let stale: Vec<&String> = allowed.difference(&used).collect();
    assert!(
        stale.is_empty(),
        "lang/not-translated.txt lists strings no longer in the code: {stale:?}"
    );
}

#[test]
fn switching_language_changes_what_t_returns() {
    use agepony_desktop::i18n::{LANGS, set_language, t, tf, tn};
    // The only test in this binary that touches the global language.
    for lang in LANGS.iter().filter(|l| l.code != "en") {
        set_language(lang.code);
        assert_ne!(t("Settings"), "Settings", "{}", lang.code);
        // A placeholder survives translation and is filled.
        let line = tf("Deleted {0}", &[&"NAME-7"]);
        assert!(line.contains("NAME-7"), "{}: {line}", lang.code);
        assert!(
            tn(5, "{0} file", "{0} files").contains('5'),
            "{}",
            lang.code
        );
    }
    set_language("en");
    assert_eq!(t("Settings"), "Settings");
    set_language("no-such-language");
    assert_eq!(t("Settings"), "Settings");
}
