//! The printed sheet of a paper backup, as a PDF written by hand.
//!
//! A sheet is a title, a few lines of instructions, a QR code and the same
//! text in monospace. That needs so little of PDF (one built-in font pair,
//! filled squares, text) that a PDF library would be far more code brought in
//! than is written here, and this way nothing but AgePony ever handles the
//! key text.

use std::fmt::Write as _;

/// A4 in points. The content keeps inside margins that also fit US Letter,
/// so "fit to page" is never needed on either.
const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const LEFT: f32 = 54.0;
const TOP: f32 = 770.0;
const BOTTOM: f32 = 72.0;
const MONO_SIZE: f32 = 9.5;
const MONO_LEAD: f32 = 12.5;

/// What goes on the sheet.
pub struct Sheet<'a> {
    /// The heading.
    pub title: &'a str,
    /// Lines of instructions under it.
    pub notes: &'a [String],
    /// The backup text, printed in monospace exactly as given.
    pub text: &'a str,
    /// The QR code of the same text: width in modules, one flag per module.
    pub qr: Option<(usize, &'a [bool])>,
}

/// PDF string syntax, in the built-in fonts' encoding. Anything outside
/// printable ASCII becomes `?`: the backup text itself is always ASCII, and a
/// key's name in a comment line is only a convenience.
fn escaped(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn text_op(out: &mut String, font: &str, size: f32, x: f32, y: f32, s: &str) {
    let _ = writeln!(
        out,
        "BT /{font} {size} Tf {x:.2} {y:.2} Td ({}) Tj ET",
        escaped(s)
    );
}

/// Break one line of the backup text so it fits the page width.
fn wrapped(line: &str, max: usize) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    chars.chunks(max).map(|c| c.iter().collect()).collect()
}

/// Render the sheet.
#[must_use]
pub fn pdf(sheet: &Sheet<'_>) -> Vec<u8> {
    // Courier is 0.6 em wide.
    let max_chars = ((PAGE_W - LEFT * 2.0) / (MONO_SIZE * 0.6)) as usize;
    let mut lines: Vec<String> = Vec::new();
    for line in sheet.text.lines() {
        lines.extend(wrapped(line, max_chars));
    }

    let mut pages: Vec<String> = Vec::new();
    let mut page = String::new();
    let mut y = TOP;
    text_op(&mut page, "F1", 18.0, LEFT, y, sheet.title);
    y -= 24.0;
    for note in sheet.notes {
        text_op(&mut page, "F2", 10.0, LEFT, y, note);
        y -= 14.0;
    }
    y -= 8.0;

    if let Some((n, dark)) = sheet.qr {
        if n > 0 && dark.len() == n * n {
            // Up to 3.4 inches, and never under about 1.1 points a module.
            #[allow(clippy::cast_precision_loss)]
            let module = (245.0 / (n as f32 + 8.0)).clamp(1.1, 4.0);
            #[allow(clippy::cast_precision_loss)]
            let side = module * (n as f32 + 8.0);
            let top = y;
            page.push_str("0 g\n");
            for (i, d) in dark.iter().enumerate() {
                if *d {
                    #[allow(clippy::cast_precision_loss)]
                    let (mx, my) = ((i % n + 4) as f32, (i / n + 4) as f32);
                    let _ = writeln!(
                        page,
                        "{:.3} {:.3} {:.3} {:.3} re",
                        LEFT + mx * module,
                        top - (my + 1.0) * module,
                        module,
                        module
                    );
                }
            }
            page.push_str("f\n");
            y = top - side - 14.0;
        }
    }

    for line in &lines {
        if y < BOTTOM {
            pages.push(std::mem::take(&mut page));
            y = TOP;
        }
        text_op(&mut page, "F3", MONO_SIZE, LEFT, y, line);
        y -= MONO_LEAD;
    }
    pages.push(page);

    // Objects: 1 catalog, 2 pages, 3-5 fonts, then a page and its content
    // stream for each page.
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let kids: Vec<String> = (0..pages.len())
        .map(|i| format!("{} 0 R", 6 + i * 2))
        .collect();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            pages.len()
        )
        .into_bytes(),
    );
    for font in ["Helvetica-Bold", "Helvetica", "Courier"] {
        objects.push(
            format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{font} /Encoding /WinAnsiEncoding >>"
            )
            .into_bytes(),
        );
    }
    for (i, content) in pages.iter().enumerate() {
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> \
                 /Contents {} 0 R >>",
                7 + i * 2
            )
            .into_bytes(),
        );
        let mut stream = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        stream.extend_from_slice(content.as_bytes());
        stream.extend_from_slice(b"endstream");
        objects.push(stream);
    }

    let mut out: Vec<u8> = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_sheet_is_a_well_formed_pdf_with_the_text_on_it() {
        let text = "# name: Laptop (work) \\ caf\u{e9}\nAGE-SECRET-KEY-1EXAMPLE\n".repeat(40);
        let (n, dark) = crate::qr::modules_exact("AGE-SECRET-KEY-1EXAMPLE").unwrap();
        let notes = vec!["Keep this somewhere safe.".to_owned()];
        let bytes = pdf(&Sheet {
            title: "AgePony paper backup",
            notes: &notes,
            text: &text,
            qr: Some((n, &dark)),
        });
        let s = String::from_utf8(bytes.clone()).unwrap();
        assert!(s.starts_with("%PDF-1.4\n") && s.ends_with("%%EOF\n"));
        // 80 lines do not fit under a QR code on one page.
        assert!(s.contains("/Count 2"));
        assert!(s.contains("(AGE-SECRET-KEY-1EXAMPLE) Tj"));
        assert!(s.contains("(# name: Laptop \\(work\\) \\\\ caf?) Tj"));
        assert!(s.contains(" re\n"));

        // Every xref entry points at the object it names.
        let xref_at: usize = s
            .rsplit("startxref\n")
            .next()
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let table = &s[xref_at..];
        assert!(table.starts_with("xref\n"));
        for (i, line) in table
            .lines()
            .skip(3)
            .take_while(|l| l.ends_with(" n "))
            .enumerate()
        {
            let offset: usize = line[..10].parse().unwrap();
            assert!(
                s[offset..].starts_with(&format!("{} 0 obj\n", i + 1)),
                "object {}",
                i + 1
            );
        }
        // Each stream is as long as it says.
        for part in s.split("<< /Length ").skip(1) {
            let (len, rest) = part.split_once(" >>\nstream\n").unwrap();
            let len: usize = len.parse().unwrap();
            assert!(rest[len..].starts_with("endstream"));
        }
    }
}
