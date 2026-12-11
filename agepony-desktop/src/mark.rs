//! The AgePony mark, as vector meshes.
//!
//! Traced from the app icon the phones use since 5.3.0: a padlock whose body
//! carries the horse head. Each shape is simplified to polygons and
//! triangulated ahead of time, so drawing the mark is a plain `egui::Mesh`:
//! crisp at any size, any colour, no image decoding, no raster to scale badly.
//!
//! Coordinates are normalised into the unit square of the whole icon, origin
//! top-left, so they map onto any `Rect` by multiply-and-offset.
//!
//! Two layers. The lock is the shackle and a solid body. The horse is drawn
//! over the body in whatever is behind the mark, so it reads as cut out of
//! it; its eye is a hole in the horse, which lets the lock show through as
//! the dot. Where the neck leaves the bottom of the lock the horse runs a
//! hair past the edge, so no sliver of lock is left along it.
//!
//! Regenerate with `tools/trace-mark.py <icon.png>`; the numbers below are
//! generated, not hand-tuned.

/// The padlock (shackle and body) vertices, normalised into a unit square.
pub const LOCK_VERTS: [[f32; 2]; 53] = [
    [0.22168, 0.39404],
    [0.22168, 0.65625],
    [0.22461, 0.67725],
    [0.23242, 0.70996],
    [0.24951, 0.75293],
    [0.271, 0.78809],
    [0.29785, 0.81934],
    [0.55371, 0.91064],
    [0.6123, 0.88477],
    [0.65527, 0.85889],
    [0.69092, 0.83057],
    [0.7207, 0.79883],
    [0.74268, 0.7666],
    [0.75732, 0.7373],
    [0.76855, 0.70508],
    [0.77637, 0.66797],
    [0.77637, 0.39258],
    [0.30176, 0.23438],
    [0.29346, 0.27637],
    [0.29346, 0.35547],
    [0.3584, 0.35645],
    [0.35938, 0.29395],
    [0.3623, 0.26611],
    [0.375, 0.23096],
    [0.39404, 0.20312],
    [0.42676, 0.17529],
    [0.46191, 0.15967],
    [0.49268, 0.15479],
    [0.51611, 0.15527],
    [0.5376, 0.15967],
    [0.56689, 0.17188],
    [0.58838, 0.18652],
    [0.6084, 0.20654],
    [0.62451, 0.23096],
    [0.63477, 0.25635],
    [0.63916, 0.27686],
    [0.64062, 0.35596],
    [0.70605, 0.35547],
    [0.70605, 0.27637],
    [0.7041, 0.26123],
    [0.69531, 0.22705],
    [0.68066, 0.19434],
    [0.65967, 0.16357],
    [0.6333, 0.13672],
    [0.6001, 0.11377],
    [0.55957, 0.09668],
    [0.5166, 0.088379],
    [0.48291, 0.088379],
    [0.44824, 0.094238],
    [0.40771, 0.10938],
    [0.37549, 0.12939],
    [0.34229, 0.16064],
    [0.31641, 0.19873],
];

/// The padlock (shackle and body) triangles, as indices into [`LOCK_VERTS`].
pub const LOCK_INDICES: [u32; 147] = [
    1, 0, 16, 1, 16, 15, 1, 15, 14, 1, 14, 13, 1, 13, 12, 1, 12, 11, 1, 11, 10, 1, 10, 9, 1, 9, 8,
    1, 8, 7, 1, 7, 6, 1, 6, 5, 1, 5, 4, 1, 4, 3, 1, 3, 2, 18, 17, 52, 18, 52, 51, 18, 51, 50, 18,
    50, 49, 18, 49, 48, 18, 48, 47, 18, 47, 46, 46, 45, 44, 46, 44, 43, 46, 43, 42, 46, 42, 41, 46,
    41, 40, 46, 40, 39, 46, 39, 38, 38, 37, 36, 38, 36, 35, 38, 35, 34, 38, 34, 33, 38, 33, 32, 38,
    32, 31, 21, 20, 19, 21, 19, 18, 46, 38, 31, 46, 31, 30, 46, 30, 29, 46, 29, 28, 46, 28, 27, 46,
    27, 26, 46, 26, 25, 46, 25, 24, 22, 21, 18, 18, 46, 24, 18, 24, 23, 18, 23, 22,
];

/// The horse head, with its eye left out, vertices, normalised into a unit square.
pub const HORSE_VERTS: [[f32; 2]; 64] = [
    [0.55713, 0.4375],
    [0.54297, 0.43945],
    [0.53027, 0.44434],
    [0.49854, 0.46631],
    [0.45264, 0.46436],
    [0.42383, 0.46826],
    [0.40332, 0.47412],
    [0.38379, 0.48291],
    [0.3667, 0.49414],
    [0.34912, 0.51074],
    [0.33887, 0.52441],
    [0.32373, 0.55469],
    [0.31396, 0.59229],
    [0.31055, 0.62646],
    [0.30615, 0.74658],
    [0.2998, 0.81982],
    [0.29443, 0.81641],
    [0.29541, 0.82666],
    [0.53857, 0.91406],
    [0.55371, 0.91406],
    [0.55371, 0.91113],
    [0.54688, 0.90918],
    [0.54834, 0.90576],
    [0.5332, 0.84912],
    [0.52539, 0.79639],
    [0.52002, 0.73193],
    [0.52246, 0.72949],
    [0.62109, 0.73389],
    [0.66992, 0.75195],
    [0.68262, 0.75146],
    [0.69238, 0.74609],
    [0.70605, 0.72852],
    [0.7207, 0.69775],
    [0.72559, 0.67822],
    [0.72412, 0.66846],
    [0.71436, 0.65576],
    [0.67676, 0.63428],
    [0.56934, 0.54248],
    [0.57031, 0.54053],
    [0.59326, 0.53906],
    [0.60547, 0.53418],
    [0.61914, 0.52295],
    [0.62402, 0.51416],
    [0.60303, 0.51562],
    [0.59229, 0.51318],
    [0.54346, 0.48193],
    [0.54297, 0.47852],
    [0.55859, 0.43994],
    [0.50684, 0.56836],
    [0.51514, 0.56836],
    [0.52002, 0.57031],
    [0.52539, 0.57471],
    [0.52881, 0.58105],
    [0.5293, 0.59033],
    [0.52686, 0.59668],
    [0.52197, 0.60205],
    [0.51611, 0.60498],
    [0.50928, 0.60547],
    [0.50195, 0.60352],
    [0.49609, 0.59863],
    [0.49219, 0.59033],
    [0.49219, 0.5835],
    [0.49414, 0.57812],
    [0.49951, 0.57178],
];

/// The horse head, with its eye left out, triangles, as indices into [`HORSE_VERTS`].
pub const HORSE_INDICES: [u32; 192] = [
    12, 61, 60, 12, 60, 59, 12, 59, 58, 12, 58, 57, 62, 61, 12, 62, 12, 11, 62, 11, 10, 62, 10, 9,
    62, 9, 8, 62, 8, 7, 62, 7, 6, 62, 6, 5, 62, 5, 4, 62, 4, 3, 62, 3, 2, 62, 2, 1, 62, 1, 0, 62,
    0, 47, 62, 47, 46, 62, 46, 45, 43, 42, 41, 43, 41, 40, 43, 40, 39, 43, 39, 38, 36, 35, 34, 36,
    34, 33, 36, 33, 32, 36, 32, 31, 36, 31, 30, 36, 30, 29, 36, 29, 28, 36, 28, 27, 36, 27, 26, 23,
    22, 21, 21, 20, 19, 21, 19, 18, 21, 18, 17, 17, 16, 15, 14, 13, 12, 14, 12, 57, 14, 57, 56, 14,
    56, 55, 63, 62, 45, 63, 45, 44, 63, 44, 43, 37, 36, 26, 37, 26, 25, 23, 21, 17, 23, 17, 15, 23,
    15, 14, 48, 63, 43, 48, 43, 38, 48, 38, 37, 24, 23, 14, 49, 48, 37, 25, 24, 14, 25, 14, 55, 25,
    55, 54, 25, 54, 53, 50, 49, 37, 37, 25, 53, 37, 53, 52, 37, 52, 51, 37, 51, 50,
];

/// Rasterise the full icon (the gradient, the pale lock, the horse cut out
/// of it) into RGBA pixels.
///
/// Generated from the same vertex data the UI draws, rather than embedding the
/// PNG: one source of truth, no image decoding at startup, nothing to fall out
/// of step if the mark is ever retraced. Called once to build the window icon,
/// so the per-pixel triangle test is not worth optimising.
#[must_use]
pub fn rasterise(size: usize) -> Vec<u8> {
    // The icon's own colours, sampled from the phones' icon so the taskbar
    // icon and the packaged one are the same picture.
    const CYAN: [f32; 3] = [42.0, 206.0, 234.0];
    const TEAL: [f32; 3] = [21.0, 165.0, 185.0];
    const DEEP: [f32; 3] = [4.0, 126.0, 137.0];
    const LOCK: [f32; 3] = [238.0, 250.0, 251.0];

    let mut out = vec![0_u8; size * size * 4];
    #[allow(clippy::cast_precision_loss)]
    let n = size as f32;

    for y in 0..size {
        for x in 0..size {
            #[allow(clippy::cast_precision_loss)]
            let (fx, fy) = ((x as f32 + 0.5) / n, (y as f32 + 0.5) / n);

            // The icon's diagonal ramp: cyan at top-left through teal to deep.
            let t = (fx + fy) / 2.0;
            let (a, b, k) = if t < 0.5 {
                (CYAN, TEAL, t * 2.0)
            } else {
                (TEAL, DEEP, (t - 0.5) * 2.0)
            };
            let gradient = [
                a[0] + (b[0] - a[0]) * k,
                a[1] + (b[1] - a[1]) * k,
                a[2] + (b[2] - a[2]) * k,
            ];
            // The horse is the gradient showing through the lock.
            let rgb = if inside(fx, fy, &LOCK_VERTS, &LOCK_INDICES)
                && !inside(fx, fy, &HORSE_VERTS, &HORSE_INDICES)
            {
                LOCK
            } else {
                gradient
            };

            let i = (y * size + x) * 4;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                out[i] = rgb[0] as u8;
                out[i + 1] = rgb[1] as u8;
                out[i + 2] = rgb[2] as u8;
                out[i + 3] = 255;
            }
        }
    }
    out
}

/// Whether a normalised point falls inside a triangulated mesh.
fn inside(px: f32, py: f32, verts: &[[f32; 2]], indices: &[u32]) -> bool {
    indices.chunks_exact(3).any(|t| {
        let (a, b, c) = (
            verts[t[0] as usize],
            verts[t[1] as usize],
            verts[t[2] as usize],
        );
        let sign = |p: [f32; 2], q: [f32; 2], r: [f32; 2]| {
            (p[0] - r[0]) * (q[1] - r[1]) - (q[0] - r[0]) * (p[1] - r[1])
        };
        let p = [px, py];
        let (d1, d2, d3) = (sign(p, a, b), sign(p, b, c), sign(p, c, a));
        let neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
        let pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
        !(neg && pos)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mesh_data_is_well_formed() {
        for (verts, indices) in [
            (&LOCK_VERTS[..], &LOCK_INDICES[..]),
            (&HORSE_VERTS[..], &HORSE_INDICES[..]),
        ] {
            assert_eq!(indices.len() % 3, 0);
            assert!(indices.iter().all(|&i| (i as usize) < verts.len()));
            assert!(
                verts
                    .iter()
                    .all(|v| (0.0..=1.0).contains(&v[0]) && (0.0..=1.0).contains(&v[1])),
                "vertices must stay inside the unit square"
            );
        }
    }

    #[test]
    fn the_horse_stays_with_the_lock() {
        // The horse is drawn over the lock in the background's colour. It may
        // run a hair past the lock's edge where the neck leaves it, and no
        // further: anything more would show as a smear beside the mark when
        // the background is not one flat colour.
        const SLACK: f32 = 0.03;
        for v in &HORSE_VERTS {
            let near = [
                (0.0, 0.0),
                (SLACK, 0.0),
                (-SLACK, 0.0),
                (0.0, SLACK),
                (0.0, -SLACK),
                (SLACK, -SLACK),
                (-SLACK, -SLACK),
            ]
            .iter()
            .any(|(dx, dy)| inside(v[0] + dx, v[1] + dy, &LOCK_VERTS, &LOCK_INDICES));
            assert!(near, "horse vertex {v:?} is away from the lock");
        }
    }

    #[test]
    fn the_eye_and_the_shackle_are_there() {
        // The two details that make it read as a horse in a padlock at small
        // sizes: the eye (lock showing through the horse) and the opening of
        // the shackle (background showing through the lock).
        let lock = |x, y| inside(x, y, &LOCK_VERTS, &LOCK_INDICES);
        let horse = |x, y| inside(x, y, &HORSE_VERTS, &HORSE_INDICES);
        assert!(lock(0.51, 0.585) && !horse(0.51, 0.585), "the eye");
        assert!(horse(0.45, 0.62), "the head");
        assert!(lock(0.31, 0.25) && lock(0.69, 0.25), "the shackle's arms");
        assert!(!lock(0.50, 0.28), "the shackle's opening");
        assert!(lock(0.50, 0.12), "the top of the shackle");
    }

    #[test]
    fn the_rasterised_icon_looks_like_the_icon() {
        let size = 64;
        let px = rasterise(size);
        assert_eq!(px.len(), size * size * 4);
        assert!(
            px.chunks_exact(4).all(|p| p[3] == 255),
            "icon must be opaque"
        );

        // A corner is gradient, the centre-ish is horse, and some pale lock
        // exists between them. Cheap, but it catches a mesh that failed to load
        // or a rasteriser that filled everything one colour.
        let at = |x: usize, y: usize| {
            let i = (y * size + x) * 4;
            [px[i], px[i + 1], px[i + 2]]
        };
        let white = px
            .chunks_exact(4)
            .filter(|p| p[0] > 230 && p[1] > 240 && p[2] > 240)
            .count();
        assert!(white > size * size / 20, "expected a visible lock");
        assert_ne!(at(1, 1), [255, 255, 255], "the corner should be gradient");
    }
}
