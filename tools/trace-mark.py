#!/usr/bin/env python3
"""trace-mark.py -- trace the app icon into the meshes in mark.rs.

    tools/trace-mark.py path/to/icon.png     (the phones' 512px icon)

Writes, into the current directory:

    mark_data.rs      the LOCK_* and HORSE_* constants to paste into
                      agepony-desktop/src/mark.rs
    master-1024.png   the icon redrawn from those meshes at 1024px, the master
                      tools/make-icons.py turns into the icns, ico and png
    check.png         the source icon beside the redrawn one, to compare by eye

The lock is the shackle plus the body with the horse filled in; the horse is
what the body is missing, drawn over it in the background's colour.

Needs opencv-python, numpy and mapbox-earcut.
"""
import cv2, numpy as np, mapbox_earcut as earcut, sys
src = sys.argv[1]
im = cv2.imread(src, cv2.IMREAD_UNCHANGED)[:, :, :3]
S = 4
big = cv2.resize(im, None, fx=S, fy=S, interpolation=cv2.INTER_CUBIC)
white = (big[:, :, 2].astype(int) > 200).astype(np.uint8)  # R channel (BGR order)
white = cv2.medianBlur(white * 255, 9) // 255
H, W = white.shape
ys, xs = np.nonzero(white)
x0, x1, y0, y1 = xs.min(), xs.max(), ys.min(), ys.max()
widths = white.sum(axis=1)
# The body starts where the row width jumps to (nearly) the full width.
full = widths.max()
body_top = next(y for y in range(y0, y1) if widths[y] > 0.9 * full)
shackle = white.copy(); shackle[body_top:, :] = 0
body = white.copy(); body[:body_top, :] = 0
pts = cv2.findNonZero(body)
hull = cv2.convexHull(pts)
solid = np.zeros_like(white); cv2.fillConvexPoly(solid, hull, 1)
lock = np.maximum(solid, shackle)
# Close the hairline between shackle feet and body top.
lock = cv2.morphologyEx(lock, cv2.MORPH_CLOSE, np.ones((5, 5), np.uint8))
horse = ((solid == 1) & (white == 0)).astype(np.uint8)
horse = cv2.morphologyEx(horse, cv2.MORPH_OPEN, np.ones((7, 7), np.uint8))
# Where the neck leaves the lock the horse runs a little past the edge, so no
# hairline of lock is left along it. It is drawn in the background's colour,
# so the overshoot cannot be seen.
horse = cv2.dilate(horse, np.ones((25, 25), np.uint8)) & (white == 0).astype(np.uint8) & (cv2.dilate(horse, np.ones((3,3),np.uint8)) | (solid == 0).astype(np.uint8))
horse[:body_top + 8, :] = 0

def mesh(mask, eps):
    cs, hier = cv2.findContours(mask, cv2.RETR_CCOMP, cv2.CHAIN_APPROX_NONE)
    verts, idx = [], []
    for i, c in enumerate(cs):
        if hier[0][i][3] != -1 or cv2.contourArea(c) < 0.0004 * W * H:
            continue
        rings = [cv2.approxPolyDP(c, eps, True).reshape(-1, 2)]
        j = hier[0][i][2]
        while j != -1:
            if cv2.contourArea(cs[j]) > 0.00005 * W * H:
                rings.append(cv2.approxPolyDP(cs[j], eps * 0.6, True).reshape(-1, 2))
            j = hier[0][j][0]
        flat = np.concatenate(rings).astype(np.float64)
        ends = np.cumsum([len(r) for r in rings]).astype(np.uint32)
        tri = earcut.triangulate_float64(flat, ends)
        idx += [int(t) + len(verts) for t in tri]
        verts += [(float(x) / W, float(y) / H) for x, y in flat]
    return verts, idx

lv, li = mesh(lock, 0.0016 * W)
hv, hi = mesh(horse, 0.0016 * W)

def rust(name, doc, verts, idx):
    out = f"/// {doc} vertices, normalised into a unit square.\npub const {name}_VERTS: [[f32; 2]; {len(verts)}] = [\n"
    for x, y in verts:
        out += f"    [{x:.5}, {y:.5}],\n"
    out += f"];\n\n/// {doc} triangles, as indices into [`{name}_VERTS`].\npub const {name}_INDICES: [u32; {len(idx)}] = [\n"
    for k in range(0, len(idx), 12):
        out += "    " + ", ".join(str(v) for v in idx[k:k + 12]) + ",\n"
    return out + "];\n"

open("mark_data.rs", "w").write(rust("LOCK", "The padlock (shackle and body)", lv, li) + "\n" + rust("HORSE", "The horse head, with its eye left out,", hv, hi))
print(len(lv), len(li) // 3, len(hv), len(hi) // 3, "bbox", x0 / W, x1 / W, y0 / H, y1 / H)

# Render a check image from the meshes.
def draw(size):
    img = np.zeros((size, size, 3), np.uint8)
    yy, xx = np.mgrid[0:size, 0:size]
    t = (xx + yy) / (2 * size)
    o = cv2.cvtColor(cv2.imread(src)[:, :, :3], cv2.COLOR_BGR2RGB)
    n = o.shape[0]
    # The icon's diagonal ramp: top-left corner, centre, bottom-right corner.
    cy, te, de = (o[y, x].astype(float) for y, x in ((3, 3), (n // 2, n // 2), (n - 4, n - 4)))
    print('gradient', cy, te, de)
    for ch in range(3):
        img[:, :, ch] = np.where(t < .5, cy[ch] + (te[ch] - cy[ch]) * t * 2, te[ch] + (de[ch] - te[ch]) * (t - .5) * 2)
    grad = img.copy()
    for verts, idx, col in ((lv, li, (238, 250, 251)), (hv, hi, None)):
        m = np.zeros((size * 4, size * 4), np.uint8)
        for k in range(0, len(idx), 3):
            p = np.array([[verts[i][0] * size * 4, verts[i][1] * size * 4] for i in idx[k:k + 3]], np.int32)
            cv2.fillConvexPoly(m, p, 255)
        m = cv2.resize(m, (size, size), interpolation=cv2.INTER_AREA)[:, :, None] / 255.0
        fill = np.array(col)[None, None, :] if col else grad
        img = (img * (1 - m) + fill * m).astype(np.uint8)
    return img
big_check = draw(1024)
cv2.imwrite("master-1024.png", cv2.cvtColor(big_check, cv2.COLOR_RGB2BGR))
orig = cv2.resize(cv2.imread(src)[:, :, :3], (400, 400))
mine = cv2.resize(cv2.cvtColor(big_check, cv2.COLOR_RGB2BGR), (400, 400), interpolation=cv2.INTER_AREA)
small = cv2.resize(mine, (48, 48), interpolation=cv2.INTER_AREA); pad = np.zeros((400, 100, 3), np.uint8); pad[:48, :48] = small
cv2.imwrite("check.png", np.hstack([orig, mine, pad]))
