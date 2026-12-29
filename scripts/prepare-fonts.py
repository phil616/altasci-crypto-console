#!/usr/bin/env python3
"""Prepare the bundled desktop fonts from verified Sarasa Gothic 1.0.44 TTFs.

Only for maintainers refreshing the checked-in fonts. Requires fonttools 4.69.1
and the original, extracted SarasaMonoSC and SarasaUiSC desktop archives.
"""

import argparse
import hashlib
from pathlib import Path
import shutil

from fontTools import subset
from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "native/fonts"
HASHES = {
    "SarasaMonoSC-Regular.ttf": "5b772d5570ca1f09e478c530ef3570934c3979a139e0d018e3fa7e6a8716105d",
    "SarasaUiSC-Regular.ttf": "d353d39e948f6f826a9db6cf86ee93a68c435fc7133c33fbf29ff9d0e2edd2c0",
    "SarasaUiSC-SemiBold.ttf": "7b880eb9a55b4446f3991d5cc82423c1df164cb8cc0a3fb584398400cfdf7bac",
}


def ui_codepoints():
    # Keep common Simplified Chinese, punctuation and all existing UI strings.
    # The full programming face covers additional user-entered CJK characters.
    codes = set()
    for first, last in [
        (0x20, 0x024F),
        (0x0300, 0x052F),
        (0x1E00, 0x1EFF),
        (0x2000, 0x22FF),
        (0x2500, 0x25FF),
        (0x3000, 0x303F),
        (0xFF00, 0xFFEF),
    ]:
        codes.update(range(first, last + 1))
    for row in range(0xA1, 0xF8):
        for col in range(0xA1, 0xFF):
            codes.update(map(ord, bytes([row, col]).decode("gb2312", errors="ignore")))
    for src in [ROOT / "Cargo.toml", *(ROOT / "src").rglob("*.rs")]:
        codes.update(map(ord, src.read_text(encoding="utf-8")))
    return codes


def ui_font(source, codes):
    weight = source.stem.split("-")[-1]
    with TTFont(source, recalcTimestamp=False) as face:
        options = subset.Options()
        options.name_IDs = ["*"]
        options.name_languages = ["*"]
        options.layout_features = ["*"]
        options.notdef_outline = True
        subsetter = subset.Subsetter(options=options)
        subsetter.populate(unicodes=codes)
        subsetter.subset(face)

        # Use a distinct family for the UI subsets, leaving attribution,
        # copyright, licence and source version records intact.
        names = face["name"]
        for index in [1, 2, 3, 4, 6, 16, 17, 21, 22]:
            names.removeNames(nameID=index)
        family = "AltasCI UI SC"
        full = f"{family} {weight}"
        postscript = f"AltasCIUiSC-{weight}"
        for index, value in {
            1: family if weight == "Regular" else full,
            2: "Regular",
            3: f"1.0.44;{postscript}",
            4: full,
            6: postscript,
            16: family,
            17: weight,
        }.items():
            names.setName(value, index, 3, 1, 0x409)
        face.save(DEST / (postscript + ".ttf"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("extracted", type=Path)
    args = parser.parse_args()
    files = {}
    for name, digest in HASHES.items():
        (file,) = args.extracted.rglob(name)
        if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Unexpected source file for {name}")
        files[name] = file
    DEST.mkdir(exist_ok=True)
    codes = ui_codepoints()
    for name, file in files.items():
        if name.startswith("SarasaMono"):
            shutil.copyfile(file, DEST / name)
        else:
            ui_font(file, codes)


if __name__ == "__main__":
    main()
