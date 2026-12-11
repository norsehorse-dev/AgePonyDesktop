//! QR codes for the porting flow.
//!
//! # Why the recipient is uppercased
//!
//! Bech32 is case-insensitive, and QR has an *alphanumeric* mode covering
//! `0-9 A-Z` and a few symbols that packs 5.5 bits per character against byte
//! mode's 8. An uppercase age recipient is pure `A-Z0-9`, so it qualifies.
//!
//! That is not a micro-optimisation here. Measured on a real post-quantum
//! recipient — 1960 characters, because the hybrid public key is 1216 bytes:
//!
//! | | QR version | modules |
//! |---|---|---|
//! | as-is, byte mode | 33 | 149 × 149 |
//! | uppercased, alphanumeric | 26 | 121 × 121 |
//!
//! Two whole versions, for free, on the one case where it matters. A classic
//! `age1…` recipient is 62 characters and lands at version 3 either way.
//!
//! A 121-module code is still dense. [`Rendered::is_dense`] says so, and the
//! panel offers saving the recipient to a file as the alternative.

use egui::{Color32, ColorImage, Context, TextureHandle, TextureOptions};

/// A QR code ready to draw.
pub struct Rendered {
    /// The texture, one pixel per module plus a quiet zone.
    pub texture: TextureHandle,
    /// Modules across, excluding the quiet zone.
    pub modules: usize,
    /// The exact string encoded — uppercased, so it can be shown as the
    /// scanned value rather than something subtly different.
    pub encoded: String,
}

impl Rendered {
    /// Whether this code is dense enough that scanning may be fiddly.
    ///
    /// Version 10 is 57 modules; past roughly that, a phone needs the code
    /// displayed large and held steady.
    #[must_use]
    pub fn is_dense(&self) -> bool {
        self.modules > 57
    }

    /// A sensible on-screen size in points: enough pixels per module to scan.
    #[must_use]
    pub fn preferred_size(&self) -> f32 {
        // Roughly 3 points per module, clamped so a tiny code is not enormous
        // and a huge one still fits a window.
        #[allow(clippy::cast_precision_loss)]
        let ideal = self.modules as f32 * 3.0;
        ideal.clamp(180.0, 460.0)
    }
}

/// Encode `text` as a QR code and upload it as a texture.
///
/// Returns `None` if the string is too long for any QR version, which for age
/// recipients cannot happen — the largest is ~1960 characters against a
/// 4296-character alphanumeric ceiling — but is not worth a panic.
#[must_use]
pub fn render(ctx: &Context, name: &str, text: &str) -> Option<Rendered> {
    // Uppercase to reach alphanumeric mode. Safe: Bech32 decoding is
    // case-insensitive, and `agepony_core::recipient::parse` accepts either
    // case precisely so this round-trips.
    let encoded = text.to_uppercase();

    let code =
        qrcode::QrCode::with_error_correction_level(encoded.as_bytes(), qrcode::EcLevel::L).ok()?;
    let modules = code.width();
    let colors = code.to_colors();

    // The quiet zone is part of the spec, not decoration: scanners need four
    // clear modules of margin to find the code at all.
    const QUIET: usize = 4;
    let side = modules + QUIET * 2;

    let mut pixels = vec![Color32::WHITE; side * side];
    for (i, color) in colors.iter().enumerate() {
        if matches!(color, qrcode::Color::Dark) {
            let (x, y) = (i % modules + QUIET, i / modules + QUIET);
            if let Some(px) = pixels.get_mut(y * side + x) {
                *px = Color32::BLACK;
            }
        }
    }

    let image = ColorImage {
        size: [side, side],
        pixels,
        ..Default::default()
    };

    // NEAREST, or the scaled-up code turns into a blur no camera can read.
    let texture = ctx.load_texture(name, image, TextureOptions::NEAREST);

    Some(Rendered {
        texture,
        modules,
        encoded,
    })
}

/// The modules of a QR code for `text` exactly as given (byte mode), for
/// text that cannot be upper-cased: a paper backup's armor. Returns the width
/// in modules and one flag per module, dark is `true`. `None` if it does not
/// fit a code.
#[must_use]
pub fn modules_exact(text: &str) -> Option<(usize, Vec<bool>)> {
    let code =
        qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L).ok()?;
    let dark = code
        .to_colors()
        .iter()
        .map(|c| matches!(c, qrcode::Color::Dark))
        .collect();
    Some((code.width(), dark))
}

/// Read the first QR code found in an image file (a screenshot, a scan, a
/// photo). `None` when the file is not a PNG or JPEG, or holds no readable
/// code.
#[must_use]
pub fn decode_image(path: &std::path::Path) -> Option<String> {
    // A photo is a few megabytes; anything far past that is not one.
    const MAX_FILE: u64 = 64 * 1024 * 1024;
    if std::fs::metadata(path).ok()?.len() > MAX_FILE {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    decode_image_bytes(&bytes)
}

/// [`decode_image`] over bytes already in memory.
#[must_use]
pub fn decode_image_bytes(bytes: &[u8]) -> Option<String> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(12_000);
    limits.max_image_height = Some(12_000);
    limits.max_alloc = Some(512 * 1024 * 1024);
    reader.limits(limits);
    let luma = reader.decode().ok()?.into_luma8();
    let (w, h) = (luma.width() as usize, luma.height() as usize);
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        luma.get_pixel(x as u32, y as u32).0[0]
    });
    prepared
        .detect_grids()
        .into_iter()
        .find_map(|grid| grid.decode().ok().map(|(_, text)| text))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn png_of(text: &str, scale: usize) -> Vec<u8> {
        let (n, dark) = modules_exact(text).unwrap();
        let quiet = 4;
        let side = (n + quiet * 2) * scale;
        let mut img = image::GrayImage::from_pixel(side as u32, side as u32, image::Luma([255]));
        for (i, d) in dark.iter().enumerate() {
            if *d {
                let (mx, my) = (i % n + quiet, i / n + quiet);
                for y in 0..scale {
                    for x in 0..scale {
                        img.put_pixel(
                            (mx * scale + x) as u32,
                            (my * scale + y) as u32,
                            image::Luma([0]),
                        );
                    }
                }
            }
        }
        let mut out = Vec::new();
        image::DynamicImage::ImageLuma8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    #[test]
    fn a_code_survives_being_drawn_and_read_back() {
        // Mixed case and line breaks: what a paper backup's armor looks like.
        let armor = "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBh\n-----END AGE ENCRYPTED FILE-----\n";
        assert_eq!(
            decode_image_bytes(&png_of(armor, 4)).as_deref(),
            Some(armor)
        );
        // A phone's receive code with a post-quantum recipient: about 2000
        // characters, the densest code the app ever has to read.
        let recipient = agepony_core::identity::generate_pq()
            .unwrap()
            .to_public()
            .unwrap()
            .to_string();
        let invite = format!(
            "AGEPONY:XFER1/{}/000102030405060708090A0B0C0D0E0F/49152/192.168.1.20",
            recipient.to_uppercase()
        );
        assert_eq!(
            decode_image_bytes(&png_of(&invite, 3)).as_deref(),
            Some(invite.as_str())
        );
        assert!(decode_image_bytes(b"not an image").is_none());
    }
}
