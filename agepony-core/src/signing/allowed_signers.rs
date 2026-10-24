//! The OpenSSH `allowed_signers` file format — AgePony's trusted-signers store
//! on the wire.
//!
//! A direct port of Android's `ssh/AllowedSigners.kt`. The two must parse and
//! serialize identically, so a list built on one platform imports losslessly on
//! the other, and either one drops straight onto a machine's
//! `ssh-keygen -Y verify -f allowed_signers`.
//!
//! Line format (ssh-keygen(1), ALLOWED SIGNERS):
//!
//! ```text
//! principals [options] keytype base64-key [comment]
//! ```
//!
//! `principals` is a comma-separated list (no spaces); `options` is an optional
//! comma-separated list of restrictions (e.g. `namespaces="agepony"`); comment
//! is free text. Blank lines and lines beginning with `#` are ignored.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

/// The key algorithms recognised as the start of the key field. Used to tell
/// whether the token after the principals is an options field or the key type.
/// Matches `AllowedSigners.knownKeyTypes`.
const KNOWN_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-mldsa44-ed25519@openssh.com",
];

/// One entry of an `allowed_signers` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedSigner {
    /// The principals authorised to sign (e.g. `["alice@example.com"]`).
    pub principals: Vec<String>,
    /// The options field, preserved verbatim if present (e.g. `namespaces="agepony"`).
    pub options: Option<String>,
    /// The key algorithm, e.g. `ssh-ed25519`.
    pub key_type: String,
    /// Base64 of the SSH public-key wire blob.
    pub key_base64: String,
    /// An optional trailing comment.
    pub comment: Option<String>,
}

impl AllowedSigner {
    /// The public key as raw SSH wire bytes, or `None` if the base64 is invalid.
    #[must_use]
    pub fn public_key_wire(&self) -> Option<Vec<u8>> {
        BASE64.decode(self.key_base64.as_bytes()).ok()
    }

    /// The options field, parsed.
    #[must_use]
    pub fn parsed_options(&self) -> Options {
        Options::parse(self.options.as_deref())
    }
}

/// The options field of an allowed_signers line, parsed the way OpenSSH's
/// sshsig.c reads it. A port of Android's `AllowedSignerOptions` (5.0.1,
/// audit L-6).
///
/// Understood: `cert-authority`, `namespaces="pattern,list"`, `valid-after=`
/// and `valid-before=` (`YYYYMMDD`, `YYYYMMDDHHMM` or `YYYYMMDDHHMMSS`, with a
/// trailing `Z` or `UTC` for UTC, otherwise local time), `no-touch-required`,
/// `verify-required`. Anything else lands in `unknown`. A duplicate clause, a
/// bad date, an unterminated quote, an empty item, or `valid-before` not after
/// `valid-after` sets `error`. Either makes [`Options::permits`] false, as
/// OpenSSH refuses such a line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// `cert-authority`: the key signs certificates. AgePony has no certificate
    /// support, so such an entry permits nothing.
    pub cert_authority: bool,
    /// The `namespaces=` pattern list, dequoted; `None` allows every namespace.
    pub namespaces: Option<String>,
    /// `valid-after`, as Unix seconds.
    pub valid_after: Option<i64>,
    /// `valid-before`, as Unix seconds.
    pub valid_before: Option<i64>,
    /// `no-touch-required`: a security-key signature need not carry the touch flag.
    pub no_touch_required: bool,
    /// `verify-required`: a security-key signature must carry user verification.
    /// AgePony cannot read that flag yet, so such an entry refuses sk signatures.
    pub verify_required: bool,
    /// Options AgePony does not know, verbatim.
    pub unknown: Vec<String>,
    /// Why the field is malformed, if it is.
    pub error: Option<String>,
}

impl Options {
    /// Parse an options field (`None` for a line without one).
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        let mut o = Self::default();
        let Some(raw) = raw.filter(|r| !r.is_empty()) else {
            return o;
        };
        let fail = |o: &mut Self, msg: &str| {
            if o.error.is_none() {
                o.error = Some(msg.to_owned());
            }
        };
        let Some(items) = split_items(raw) else {
            fail(&mut o, "unterminated quote in options");
            return o;
        };
        let mut after_seen = false;
        let mut before_seen = false;
        for item in items {
            let (name, value) = match item.find('=') {
                Some(i) => (
                    item.get(..i).unwrap_or_default().to_lowercase(),
                    item.get(i + 1..),
                ),
                None => (item.to_lowercase(), None),
            };
            match (name.as_str(), value) {
                _ if item.is_empty() => fail(&mut o, "empty option"),
                ("cert-authority", None) => o.cert_authority = true,
                ("no-touch-required", None) => o.no_touch_required = true,
                ("verify-required", None) => o.verify_required = true,
                ("namespaces", Some(v)) => {
                    if o.namespaces.is_some() {
                        fail(&mut o, "multiple namespaces clauses");
                    }
                    match dequote(v) {
                        Some(d) => o.namespaces = Some(d),
                        None => {
                            fail(&mut o, "bad namespaces value");
                            o.namespaces = Some(String::new());
                        }
                    }
                }
                (n @ ("valid-after" | "valid-before"), Some(v)) => {
                    let t = dequote(v).and_then(|d| parse_time(&d));
                    if t.is_none() {
                        fail(&mut o, &format!("invalid {n} time"));
                    }
                    if n == "valid-after" {
                        if after_seen {
                            fail(&mut o, "multiple valid-after clauses");
                        }
                        after_seen = true;
                        o.valid_after = t;
                    } else {
                        if before_seen {
                            fail(&mut o, "multiple valid-before clauses");
                        }
                        before_seen = true;
                        o.valid_before = t;
                    }
                }
                _ => o.unknown.push(item.clone()),
            }
        }
        if let (Some(a), Some(b)) = (o.valid_after, o.valid_before) {
            if b <= a {
                fail(&mut o, "valid-before is not after valid-after");
            }
        }
        o
    }

    /// Does this entry allow a signature in `namespace` at Unix time `now`?
    /// With `agepony_family`, an entry restricted to `namespaces="agepony"`
    /// also allows AgePony's v2 namespaces (`docs/SIGNATURE_FORMATS_v2.md`
    /// section 3) unless the list negates them.
    #[must_use]
    pub fn permits(&self, namespace: &str, now: i64, agepony_family: bool) -> bool {
        if self.error.is_some() || !self.unknown.is_empty() || self.cert_authority {
            return false;
        }
        if self.valid_after.is_some_and(|a| now < a) || self.valid_before.is_some_and(|b| now > b) {
            return false;
        }
        let Some(list) = self.namespaces.as_deref() else {
            return true;
        };
        match match_pattern_list(namespace, list) {
            1 => true,
            -1 => false,
            _ => {
                agepony_family
                    && AGEPONY_V2_NAMESPACES.contains(&namespace)
                    && match_pattern_list(super::NAMESPACE, list) == 1
            }
        }
    }

    /// Whole-entry policy for a verified signature: valid, namespace and time
    /// allowed, and a security-key signature carries the touch flag unless the
    /// entry says `no-touch-required`. The caller still checks that the
    /// verdict's key is this entry's key.
    #[must_use]
    pub fn accepts(&self, verdict: &super::Verdict, now: i64) -> bool {
        (verdict.valid || verdict.only_missing_touch()) && self.refusal(verdict, now).is_none()
    }

    /// Why this entry refuses an otherwise valid `verdict`, in plain words, or
    /// `None` when it accepts it.
    #[must_use]
    pub fn refusal(&self, verdict: &super::Verdict, now: i64) -> Option<String> {
        if let Some(e) = &self.error {
            return Some(format!("the signer's entry has malformed options ({e})"));
        }
        if let Some(u) = self.unknown.first() {
            return Some(format!(
                "the signer's entry has an option AgePony does not know ({u})"
            ));
        }
        if self.cert_authority {
            return Some(
                "the signer's entry is a cert-authority, which AgePony does not use".to_owned(),
            );
        }
        if self.valid_after.is_some_and(|a| now < a) {
            return Some("the signer's entry is not valid yet".to_owned());
        }
        if self.valid_before.is_some_and(|b| now > b) {
            return Some("the signer's entry has expired".to_owned());
        }
        if !self.permits(&verdict.namespace, now, true) {
            return Some(format!(
                "the signer's entry does not allow the namespace \"{}\"",
                verdict.namespace
            ));
        }
        if (verdict.user_presence == Some(false) || verdict.only_missing_touch())
            && !self.no_touch_required
        {
            return Some(
                "the security key was not touched, and the signer's entry requires a touch"
                    .to_owned(),
            );
        }
        if self.verify_required && verdict.user_presence.is_some() {
            return Some(
                "the signer's entry requires user verification, which AgePony cannot check yet"
                    .to_owned(),
            );
        }
        None
    }

    /// Plain-language lines for the import preview, one per restriction.
    #[must_use]
    pub fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(e) = &self.error {
            out.push(format!(
                "Malformed options ({e}): this entry permits nothing"
            ));
        }
        if self.cert_authority {
            out.push("cert-authority: signs certificates, which AgePony does not use, so this entry permits nothing".to_owned());
        }
        if let Some(n) = &self.namespaces {
            out.push(format!("Only namespaces: {n}"));
        }
        if let Some(a) = self.valid_after {
            out.push(format!("Valid after {}", crate::clock::format_unix(a)));
        }
        if let Some(b) = self.valid_before {
            out.push(format!("Valid before {}", crate::clock::format_unix(b)));
        }
        if self.no_touch_required {
            out.push("Security-key signatures without a touch are accepted".to_owned());
        }
        if self.verify_required {
            out.push("verify-required: AgePony cannot check user verification yet, so security-key signatures from this entry are refused".to_owned());
        }
        for u in &self.unknown {
            out.push(format!("Unknown option {u}: this entry permits nothing"));
        }
        out
    }
}

const AGEPONY_V2_NAMESPACES: &[&str] = &[
    super::stanza::NAMESPACE_V2,
    crate::archive::signed_bundle::NAMESPACE_V2,
];

/// Split on commas outside double quotes. `None` for an unterminated quote.
fn split_items(raw: &str) -> Option<Vec<String>> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'"') => {
                cur.push('\\');
                cur.push('"');
                chars.next();
            }
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            ',' if !quoted => items.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if quoted {
        return None;
    }
    items.push(cur);
    Some(items)
}

/// A quoted value loses its quotes (`\"` becomes `"`); the closing quote must
/// end the value. An unquoted value is taken as is.
fn dequote(v: &str) -> Option<String> {
    let Some(rest) = v.strip_prefix('"') else {
        return Some(v.to_owned());
    };
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'"') {
            out.push('"');
            chars.next();
            continue;
        }
        if c == '"' {
            return chars.peek().is_none().then_some(out);
        }
        out.push(c);
    }
    None
}

/// OpenSSH `parse_absolute_time`, to Unix seconds. Local time unless suffixed
/// `Z`/`UTC`. `None` if malformed or not after the epoch.
fn parse_time(s: &str) -> Option<i64> {
    use chrono::{Local, NaiveDate, TimeZone as _};
    let (body, utc) = if s.len() > 1 && (s.ends_with('Z') || s.ends_with('z')) {
        (s.get(..s.len() - 1)?, true)
    } else if s.len() > 3 && s.to_ascii_uppercase().ends_with("UTC") {
        (s.get(..s.len() - 3)?, true)
    } else {
        (s, false)
    };
    if ![8, 12, 14].contains(&body.len()) || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |from: usize, len: usize| -> Option<u32> { body.get(from..from + len)?.parse().ok() };
    let year = i32::try_from(num(0, 4)?).ok()?;
    let date = NaiveDate::from_ymd_opt(year, num(4, 2)?, num(6, 2)?)?;
    let (h, m, sec) = match body.len() {
        8 => (0, 0, 0),
        12 => (num(8, 2)?, num(10, 2)?, 0),
        _ => (num(8, 2)?, num(10, 2)?, num(12, 2)?),
    };
    let naive = date.and_hms_opt(h, m, sec)?;
    let t = if utc {
        naive.and_utc().timestamp()
    } else {
        // A time inside a spring-forward gap does not exist locally; move it
        // forward an hour the way Java's atZone and C's mktime do, so a line
        // Android accepts is not refused here.
        Local
            .from_local_datetime(&naive)
            .earliest()
            .or_else(|| {
                Local
                    .from_local_datetime(&(naive + chrono::Duration::hours(1)))
                    .earliest()
            })?
            .timestamp()
    };
    (t > 0).then_some(t)
}

/// OpenSSH `match_pattern_list` (case-sensitive): 1 if a pattern matches, -1 if
/// a `!` pattern matches (which wins), 0 if none does.
fn match_pattern_list(s: &str, list: &str) -> i8 {
    let mut positive = false;
    for entry in list.split(',') {
        let (negated, pattern) = match entry.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, entry),
        };
        if glob_match(s, pattern) {
            if negated {
                return -1;
            }
            positive = true;
        }
    }
    i8::from(positive)
}

/// `*` matches any run, `?` one character. Iterative, no backtracking blow-up.
fn glob_match(s: &str, p: &str) -> bool {
    let s: Vec<char> = s.chars().collect();
    let p: Vec<char> = p.chars().collect();
    let (mut si, mut pi) = (0, 0);
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while si < s.len() {
        match (p.get(pi), s.get(si)) {
            (Some(pc), Some(sc)) if *pc == '?' || pc == sc => {
                si += 1;
                pi += 1;
            }
            (Some('*'), _) => {
                star = Some(pi);
                pi += 1;
                mark = si;
            }
            _ => match star {
                Some(st) => {
                    pi = st + 1;
                    mark += 1;
                    si = mark;
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}

/// Parse an `allowed_signers` file body. Unparseable lines are skipped, exactly
/// as ssh-keygen tolerates them.
#[must_use]
pub fn parse(text: &str) -> Vec<AllowedSigner> {
    normalise(text)
        .split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(parse_line)
        .collect()
}

/// Parse a single non-comment line, or `None` if it is not well-formed.
///
/// Follows OpenSSH: the principals may be double-quoted, and the options field
/// runs to the first space or tab outside double quotes (so
/// `namespaces="a b"` stays one field).
#[must_use]
pub fn parse_line(line: &str) -> Option<AllowedSigner> {
    let chars: Vec<char> = line.chars().collect();
    let mut pos = 0;
    let skip_space = |pos: &mut usize| {
        while chars.get(*pos).is_some_and(|c| *c == ' ' || *c == '\t') {
            *pos += 1;
        }
    };
    let word = |pos: &mut usize| -> Option<String> {
        skip_space(pos);
        let start = *pos;
        while chars.get(*pos).is_some_and(|c| *c != ' ' && *c != '\t') {
            *pos += 1;
        }
        (*pos > start).then(|| chars.get(start..*pos).unwrap_or_default().iter().collect())
    };

    skip_space(&mut pos);
    let principals_field: String = if chars.get(pos) == Some(&'"') {
        let close = (pos + 1..chars.len()).find(|&i| chars.get(i) == Some(&'"'))?;
        let field = chars.get(pos + 1..close)?.iter().collect();
        pos = close + 1;
        field
    } else {
        word(&mut pos)?
    };
    let principals: Vec<String> = principals_field
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if principals.is_empty() {
        return None;
    }

    // The token after the principals is either options or the key type.
    skip_space(&mut pos);
    let after_principals = pos;
    let mut options = None;
    let mut key_type = word(&mut pos)?;
    if !KNOWN_KEY_TYPES.contains(&key_type.as_str()) {
        pos = after_principals;
        let start = pos;
        let mut quoted = false;
        while let Some(&c) = chars.get(pos) {
            if !quoted && (c == ' ' || c == '\t') {
                break;
            }
            if c == '\\' && chars.get(pos + 1) == Some(&'"') {
                pos += 1;
            } else if c == '"' {
                quoted = !quoted;
            }
            pos += 1;
        }
        if quoted {
            return None;
        }
        options = Some(chars.get(start..pos)?.iter().collect::<String>());
        key_type = word(&mut pos)?;
    }
    if !KNOWN_KEY_TYPES.contains(&key_type.as_str()) {
        return None;
    }

    let key_base64 = word(&mut pos)?;
    if BASE64.decode(key_base64.as_bytes()).is_err() {
        return None;
    }
    let mut rest = Vec::new();
    while let Some(w) = word(&mut pos) {
        rest.push(w);
    }
    let comment = (!rest.is_empty()).then(|| rest.join(" "));

    Some(AllowedSigner {
        principals,
        options,
        key_type,
        key_base64,
        comment,
    })
}

/// Serialize signers back into `allowed_signers` file text (LF-terminated).
#[must_use]
pub fn serialize(signers: &[AllowedSigner]) -> String {
    let mut out = String::new();
    for s in signers {
        let joined = s.principals.join(",");
        // A principal with a space only survives the round trip quoted (see
        // parse_line), the same as Android's AllowedSigners.serialize.
        let principals = if joined.contains([' ', '\t']) {
            format!("\"{joined}\"")
        } else {
            joined
        };
        let mut fields = vec![principals];
        if let Some(o) = s.options.as_deref().filter(|o| !o.is_empty()) {
            fields.push(o.to_owned());
        }
        fields.push(s.key_type.clone());
        fields.push(s.key_base64.clone());
        if let Some(c) = s.comment.as_deref().filter(|c| !c.is_empty()) {
            fields.push(c.to_owned());
        }
        out.push_str(&fields.join(" "));
        out.push('\n');
    }
    out
}

/// Build a signer entry from an SSH public-key line (`keytype base64 [comment]`)
/// for one or more principals. The "promote a recipient to a signer" path.
///
/// `namespace_restricted` adds `namespaces="agepony"` so the entry only
/// authorises AgePony-namespaced signatures.
#[must_use]
pub fn make_signer(
    principals: &[String],
    ssh_public_key_line: &str,
    namespace_restricted: bool,
) -> Option<AllowedSigner> {
    let parts: Vec<&str> = ssh_public_key_line
        .trim()
        .split(' ')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 2 {
        return None;
    }
    let key_type = (*parts.first()?).to_owned();
    if !KNOWN_KEY_TYPES.contains(&key_type.as_str()) {
        return None;
    }
    let key_base64 = (*parts.get(1)?).to_owned();
    if BASE64.decode(key_base64.as_bytes()).is_err() {
        return None;
    }
    let comment = if parts.len() >= 3 {
        Some(parts.get(2..)?.join(" "))
    } else {
        None
    };
    let options = if namespace_restricted {
        Some(format!("namespaces=\"{}\"", super::NAMESPACE))
    } else {
        None
    };
    Some(AllowedSigner {
        principals: principals.to_vec(),
        options,
        key_type,
        key_base64,
        comment,
    })
}

fn normalise(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real ssh-keygen allowed_signers line for the ed25519 fixture key.
    const ED_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHPufhC9ET6WoSU5oEErYNpBN4bTw2ZUA4wiyIYIOPlU kevin@agepony";

    #[test]
    fn a_plain_line_parses() {
        let line = format!("kevin@agepony {ED_PUB}");
        let s = parse_line(&line).expect("parses");
        assert_eq!(s.principals, vec!["kevin@agepony"]);
        assert_eq!(s.key_type, "ssh-ed25519");
        assert!(s.options.is_none());
        assert_eq!(s.comment.as_deref(), Some("kevin@agepony"));
        assert!(s.public_key_wire().is_some());
    }

    #[test]
    fn an_options_field_is_detected_and_preserved() {
        let line = format!("alice@example.com namespaces=\"agepony\" {ED_PUB}");
        let s = parse_line(&line).expect("parses");
        assert_eq!(s.options.as_deref(), Some("namespaces=\"agepony\""));
        assert_eq!(s.key_type, "ssh-ed25519");
    }

    #[test]
    fn several_principals_split_on_commas() {
        let line = format!("alice,bob {ED_PUB}");
        let s = parse_line(&line).expect("parses");
        assert_eq!(s.principals, vec!["alice", "bob"]);
    }

    #[test]
    fn parse_serialize_round_trips() {
        let body =
            format!("# a comment\nkevin@agepony {ED_PUB}\nalice namespaces=\"agepony\" {ED_PUB}\n");
        let parsed = parse(&body);
        assert_eq!(parsed.len(), 2);
        let round = parse(&serialize(&parsed));
        assert_eq!(parsed, round, "parse ∘ serialize must be stable");
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let body = format!("\n  \n# nope\nkevin@agepony {ED_PUB}\n");
        assert_eq!(parse(&body).len(), 1);
    }

    #[test]
    fn malformed_lines_are_skipped_not_fatal() {
        assert!(parse_line("only-principals").is_none());
        assert!(parse_line("kevin ssh-ed25519").is_none()); // no key
        assert!(parse_line("kevin not-a-keytype AAAA").is_none());
        assert!(parse_line("kevin ssh-ed25519 !!!not-base64!!!").is_none());
    }

    #[test]
    fn options_with_quoted_spaces_stay_one_field() {
        let line = format!("alice namespaces=\"a b,agepony\",valid-after=\"20200101Z\" {ED_PUB}");
        let s = parse_line(&line).expect("parses");
        assert_eq!(
            s.options.as_deref(),
            Some("namespaces=\"a b,agepony\",valid-after=\"20200101Z\"")
        );
        let o = s.parsed_options();
        assert_eq!(o.namespaces.as_deref(), Some("a b,agepony"));
        assert_eq!(o.valid_after, Some(1_577_836_800));
        assert!(o.error.is_none());
    }

    #[test]
    fn a_principal_with_a_space_round_trips_quoted() {
        let line = format!("alice {ED_PUB}");
        let mut s = parse_line(&line).unwrap();
        s.principals = vec!["Alice Smith".to_owned()];
        s.options = Some("namespaces=\"agepony\"".to_owned());
        let text = serialize(std::slice::from_ref(&s));
        assert!(text.starts_with("\"Alice Smith\" namespaces="), "{text}");
        let back = parse_line(text.trim()).unwrap();
        assert_eq!(back.principals, vec!["Alice Smith"]);
        assert!(
            back.parsed_options()
                .permits("agepony", 1_800_000_000, false)
        );
    }

    #[test]
    fn quoted_principals_parse() {
        let line = format!("\"alice,bob\" {ED_PUB}");
        assert_eq!(parse_line(&line).unwrap().principals, vec!["alice", "bob"]);
    }

    #[test]
    fn options_permit_the_way_ssh_keygen_does() {
        let now = 1_800_000_000; // 2027
        let o = Options::parse(Some("namespaces=\"agepony,git\""));
        assert!(o.permits("agepony", now, false));
        assert!(o.permits("git", now, false));
        assert!(!o.permits("file", now, false));
        // AgePony's v2 namespaces ride on "agepony" for AgePony's own formats only.
        assert!(o.permits("agepony-sig-v2", now, true));
        assert!(o.permits("agepony-bundle-v2", now, true));
        assert!(!o.permits("agepony-sig-v2", now, false));
        let neg = Options::parse(Some("namespaces=\"agepony,!agepony-sig-v2\""));
        assert!(!neg.permits("agepony-sig-v2", now, true));
        assert!(neg.permits("agepony-bundle-v2", now, true));

        let glob = Options::parse(Some("namespaces=\"age*,!agepony-bundle-v?\""));
        assert!(glob.permits("agepony", now, false));
        assert!(!glob.permits("agepony-bundle-v2", now, false));

        let window = Options::parse(Some("valid-after=20250101Z,valid-before=20260101Z"));
        assert!(!window.permits("agepony", now, false), "expired");
        assert!(window.permits("agepony", 1_760_000_000, false), "inside");
        assert!(!window.permits("agepony", 1_700_000_000, false), "not yet");

        for bad in [
            "cert-authority",
            "something-new",
            "valid-before=2026",
            "valid-after=20260101Z,valid-before=20250101Z",
            "namespaces=\"a\",namespaces=\"b\"",
            ",",
        ] {
            assert!(
                !Options::parse(Some(bad)).permits("agepony", now, false),
                "{bad}"
            );
        }
        assert!(Options::parse(None).permits("anything", now, false));
    }

    #[test]
    fn security_key_signatures_need_a_touch_unless_the_entry_waives_it() {
        // What verify_digests returns: an untouched sk signature is invalid
        // with NO_TOUCH_REASON, and only a no-touch-required entry accepts it.
        let verdict = |presence: Option<bool>| crate::signing::Verdict {
            valid: presence != Some(false),
            key_type: "sk-ssh-ed25519@openssh.com".to_owned(),
            signer_wire: vec![],
            namespace: "agepony".to_owned(),
            reason: (presence == Some(false)).then(|| crate::signing::NO_TOUCH_REASON.to_owned()),
            user_presence: presence,
        };
        let now = 1_800_000_000;
        let plain = Options::parse(None);
        assert!(plain.accepts(&verdict(Some(true)), now));
        assert!(!plain.accepts(&verdict(Some(false)), now));
        assert!(plain.accepts(&verdict(None), now), "not a security key");
        let waived = Options::parse(Some("no-touch-required"));
        assert!(waived.accepts(&verdict(Some(false)), now));
        let verify = Options::parse(Some("verify-required"));
        assert!(!verify.accepts(&verdict(Some(true)), now));
    }

    #[test]
    fn make_signer_from_a_public_key_line() {
        let s = make_signer(&["team@agepony".to_owned()], ED_PUB, true).expect("makes");
        assert_eq!(s.principals, vec!["team@agepony"]);
        assert_eq!(s.options.as_deref(), Some("namespaces=\"agepony\""));
        assert_eq!(s.key_type, "ssh-ed25519");
    }
}
