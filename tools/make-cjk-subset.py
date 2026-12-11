#!/usr/bin/env python3
"""make-cjk-subset.py -- the Chinese glyphs the interface draws, as one small font.

    tools/make-cjk-subset.py path/to/fontsource-noto-sans-sc/files

Noto Sans SC is about 8 MB a weight. The interface needs a few hundred of its
characters, so this builds `agepony-desktop/assets/fonts/NotoSansSC-subset.ttf`
holding exactly the characters in `lang/zh-Hans.json` (plus the language's own
name for the picker and CJK punctuation). Run it again whenever the Chinese
catalog changes; `theme.rs` has a test that fails if a catalog uses a
character no shipped font can draw.

Text a person types or a file name can hold any character, which no subset
can promise. For those the app also looks for the system's own CJK font at
startup (see `install_fonts`).

The source is the `@fontsource/noto-sans-sc` npm package (SIL OFL 1.1), which
ships the regular weight as about a hundred woff2 slices. The slices that hold
a needed character are subset to just those characters and merged.

Needs fonttools and brotli:  pip install fonttools brotli
"""

import glob
import io
import json
import os
import sys

from fontTools import subset
from fontTools.merge import Merger
from fontTools.ttLib import TTFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CATALOG = os.path.join(ROOT, "agepony-desktop", "lang", "zh-Hans.json")
OUT = os.path.join(ROOT, "agepony-desktop", "assets", "fonts", "NotoSansSC-subset.ttf")
ALWAYS = "简体中文，。、；：？！“”‘’（）《》【】…—·"


def wanted():
    with open(CATALOG, encoding="utf-8") as f:
        text = "".join(json.load(f).values())
    return {c for c in text + ALWAYS if ord(c) > 0x2000}


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    need = wanted()
    pieces = []
    found = set()
    for path in sorted(glob.glob(os.path.join(sys.argv[1], "noto-sans-sc-*-400-normal.woff2"))):
        font = TTFont(path)
        have = {chr(c) for c in font.getBestCmap()} & (need - found)
        if not have:
            continue
        font.flavor = None
        options = subset.Options()
        options.layout_features = []
        options.name_IDs = [1, 2]
        options.notdef_outline = True
        options.glyph_names = False
        sub = subset.Subsetter(options)
        sub.populate(unicodes=[ord(c) for c in have])
        sub.subset(font)
        buf = io.BytesIO()
        font.save(buf)
        buf.seek(0)
        pieces.append(buf)
        found |= have
    missing = sorted(need - found)
    if not pieces:
        sys.exit("no slice held any needed character; is the path right?")
    merged = Merger().merge(pieces)
    merged.save(OUT)
    print(f"{OUT}: {len(found)} characters from {len(pieces)} slices, {os.path.getsize(OUT)} bytes")
    if missing:
        print("not in Noto Sans SC (left to the Latin fonts):", "".join(missing))


if __name__ == "__main__":
    main()
