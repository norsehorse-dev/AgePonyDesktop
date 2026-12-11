//! The words on screen, in the user's language (3.0.0 RC6).
//!
//! Every string the interface shows goes through [`t`], [`tf`] or [`tn`]. The
//! key is the English text itself, so the code still reads as what the screen
//! says, and a string with no translation falls back to English, never to a
//! blank or an identifier.
//!
//! The catalogs are `lang/<code>.json`, one flat object of English to
//! translation, built into the binary. `tests/catalog.rs` holds them to the
//! code: every key the source uses has to be in every catalog with the same
//! placeholders, and a sentence in a panel that is not wrapped fails the
//! build's tests. That is what stands in for a person noticing a screen left
//! half in English.
//!
//! Placeholders are numbered (`{0}`, `{1}`) so a translation can put them in
//! whatever order its grammar wants.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A language the interface can be shown in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lang {
    /// BCP 47 tag, the name of its catalog file.
    pub code: &'static str,
    /// Its name in itself, for the picker.
    pub name: &'static str,
    catalog: &'static str,
}

/// The languages, English first. The same set the phones ship, less the two
/// right-to-left ones (see the 3.0.0 plan, RC6).
pub const LANGS: &[Lang] = &[
    Lang {
        code: "en",
        name: "English",
        catalog: "{}",
    },
    Lang {
        code: "de",
        name: "Deutsch",
        catalog: include_str!("../lang/de.json"),
    },
    Lang {
        code: "es",
        name: "Español",
        catalog: include_str!("../lang/es.json"),
    },
    Lang {
        code: "fr",
        name: "Français",
        catalog: include_str!("../lang/fr.json"),
    },
    Lang {
        code: "it",
        name: "Italiano",
        catalog: include_str!("../lang/it.json"),
    },
    Lang {
        code: "pt-BR",
        name: "Português (Brasil)",
        catalog: include_str!("../lang/pt-BR.json"),
    },
    Lang {
        code: "ru",
        name: "Русский",
        catalog: include_str!("../lang/ru.json"),
    },
    Lang {
        code: "uk",
        name: "Українська",
        catalog: include_str!("../lang/uk.json"),
    },
    Lang {
        code: "zh-Hans",
        name: "简体中文",
        catalog: include_str!("../lang/zh-Hans.json"),
    },
];

static CURRENT: AtomicUsize = AtomicUsize::new(0);

type Table = HashMap<&'static str, &'static str>;

fn table(index: usize) -> &'static Table {
    static TABLES: OnceLock<Vec<OnceLock<Table>>> = OnceLock::new();
    static EMPTY: OnceLock<Table> = OnceLock::new();
    let tables = TABLES.get_or_init(|| LANGS.iter().map(|_| OnceLock::new()).collect());
    let (Some(slot), Some(lang)) = (tables.get(index), LANGS.get(index)) else {
        return EMPTY.get_or_init(Table::new);
    };
    slot.get_or_init(|| {
        // Parsed once per language and kept for the life of the program,
        // which is what lets `t` hand out `&'static str`.
        let parsed: HashMap<String, String> =
            serde_json::from_str(lang.catalog).unwrap_or_default();
        parsed
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| {
                (
                    &*Box::leak(k.into_boxed_str()),
                    &*Box::leak(v.into_boxed_str()),
                )
            })
            .collect()
    })
}

/// The language in use.
#[must_use]
pub fn language() -> Lang {
    LANGS
        .get(CURRENT.load(Ordering::Relaxed))
        .copied()
        .unwrap_or(LANGS[0])
}

/// Switch language. Takes effect on the next frame. An unknown code is
/// English.
pub fn set_language(code: &str) {
    let index = LANGS.iter().position(|l| l.code == code).unwrap_or(0);
    CURRENT.store(index, Ordering::Relaxed);
}

/// The catalog language closest to a system locale such as `de_DE.UTF-8`,
/// `pt-BR` or `zh-Hans-CN`. English when there is none.
#[must_use]
pub fn closest(locale: &str) -> &'static str {
    let tag = locale
        .split(['.', '@'])
        .next()
        .unwrap_or_default()
        .replace('_', "-")
        .to_lowercase();
    let primary = tag.split('-').next().unwrap_or_default();
    match primary {
        // Simplified is the only Chinese here; Traditional readers get
        // English, not the wrong script.
        "zh" if tag.contains("hant") || tag.ends_with("-tw") || tag.ends_with("-hk") => "en",
        "zh" => "zh-Hans",
        "pt" => "pt-BR",
        _ => LANGS
            .iter()
            .find(|l| l.code.to_lowercase() == primary)
            .map_or("en", |l| l.code),
    }
}

/// The system's language, as far as the environment says.
#[must_use]
pub fn system_language() -> &'static str {
    sys_locale::get_locale().map_or("en", |l| closest(&l))
}

/// Marks a string for the catalog where it is declared, in a `const` or a
/// table, so it can be passed to [`t`] later from a variable.
#[must_use]
pub const fn k(key: &'static str) -> &'static str {
    key
}

/// `key` in the current language.
#[must_use]
pub fn t(key: &'static str) -> &'static str {
    table(CURRENT.load(Ordering::Relaxed))
        .get(key)
        .copied()
        .unwrap_or(key)
}

/// A string only known at run time (a message from the core), if the catalog
/// has it. `None` in English and for a message with no translation.
#[must_use]
pub fn lookup(text: &str) -> Option<&'static str> {
    table(CURRENT.load(Ordering::Relaxed)).get(text).copied()
}

/// Fill `{0}`, `{1}`, ... in `template` from `args`. A placeholder with no
/// argument is left as it is; `{{` and `}}` are not special, since no string
/// in the interface needs a literal brace next to a number.
#[must_use]
pub fn fill(template: &str, args: &[&dyn Display]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let (before, after) = rest.split_at(open);
        out.push_str(before);
        let close = after.find('}');
        let index = close
            .and_then(|c| after.get(1..c))
            .and_then(|d| d.parse::<usize>().ok());
        match (close, index.and_then(|i| args.get(i))) {
            (Some(c), Some(arg)) => {
                let _ = write!(out, "{arg}");
                rest = after.get(c + 1..).unwrap_or_default();
            }
            _ => {
                out.push('{');
                rest = after.get(1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    out
}

/// `key` in the current language with its placeholders filled.
#[must_use]
pub fn tf(key: &'static str, args: &[&dyn Display]) -> String {
    fill(t(key), args)
}

/// A count with its noun: `one` when `n` is 1, `many` otherwise, each with
/// `{0}` for the number. Translations word the `many` form so that it reads
/// for any number ("Keys: {0}" where the language has several plural forms).
#[must_use]
pub fn tn(n: usize, one: &'static str, many: &'static str) -> String {
    tf(if n == 1 { one } else { many }, &[&n])
}

/// What went wrong, in the current language. The core's own messages are
/// English; this is where they are put into words for the screen.
#[must_use]
pub fn err(error: &agepony_core::CoreError) -> String {
    crate::errors::words(error)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_fill_in_any_order() {
        assert_eq!(fill("{1} of {0}", &[&3, &"x"]), "x of 3");
        assert_eq!(fill("no holes", &[]), "no holes");
        assert_eq!(fill("{0}{0}", &[&7]), "77");
        // Not placeholders: left alone, never a panic.
        assert_eq!(fill("{2} {x} { {", &[&1]), "{2} {x} { {");
        assert_eq!(fill("ends {", &[&1]), "ends {");
        assert_eq!(fill("é{0}é", &[&"ü"]), "éüé");
    }

    #[test]
    fn locales_map_to_catalogs() {
        assert_eq!(closest("de_DE.UTF-8"), "de");
        assert_eq!(closest("pt-PT"), "pt-BR");
        assert_eq!(closest("zh-Hans-CN"), "zh-Hans");
        assert_eq!(closest("zh_CN"), "zh-Hans");
        assert_eq!(closest("zh-Hant-TW"), "en");
        assert_eq!(closest("zh_TW"), "en");
        assert_eq!(closest("uk-UA"), "uk");
        assert_eq!(closest("ja-JP"), "en");
        assert_eq!(closest(""), "en");
    }

    #[test]
    fn every_catalog_is_valid_json_with_its_own_name() {
        for (i, lang) in LANGS.iter().enumerate() {
            let parsed: HashMap<String, String> =
                serde_json::from_str(lang.catalog).unwrap_or_else(|e| panic!("{}: {e}", lang.code));
            assert_eq!(
                table(i).len(),
                parsed.values().filter(|v| !v.is_empty()).count()
            );
        }
    }
}
