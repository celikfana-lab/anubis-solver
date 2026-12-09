#!/usr/bin/env python3
"""Generate the Mega Drive port's UI art.

Outputs (all checked in, all indexed to a 16-colour palette):

    src/sega/md/res/ui/bg_entry.png     320x224
    src/sega/md/res/ui/bg_diff.png      320x224
    src/sega/md/res/ui/bg_solve.png     320x224
    src/sega/md/res/ui/bg_done.png      320x224
    src/sega/md/res/ui/bigdigits.png    240x32   (ten 24x32 digits, 3x4 tiles)
    src/sega/md/res/ui/ui_tiles.png     16x8     (solid gold / dark amber tiles)

The code overlays the SGDK 8x8 font on BG_A; these images are BG_B. Keeping
the layout here means the C file only has to draw values, not chrome.

Run from the repository root:

    python3 tools/gen_md_ui.py

Part of anubis-solver; MIT, see LICENSE.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "src" / "sega" / "md" / "res" / "ui"

W, H = 320, 224

# 0..15. 0 is the transparent/backdrop colour; 15 is the bright text/foreground
# index used by the font and by the solid UI tiles.
PALETTE = [
    (4, 4, 10),
    (7, 7, 16),
    (11, 11, 26),
    (16, 16, 38),
    (24, 22, 58),
    (37, 28, 82),
    (58, 42, 120),
    (86, 64, 170),
    (16, 62, 72),
    (24, 110, 130),
    (58, 180, 200),
    (90, 68, 28),
    (160, 118, 38),
    (224, 180, 64),
    (190, 190, 210),
    (245, 245, 255),
]

BG = 1
PANEL = 2
PANEL_HI = 3
LINE = 4
EDGE = 5
EDGE_HI = 6
TEAL = 9
CYAN = 10
DARK_GOLD = 12
GOLD = 13
DIM = 14
WHITE = 15

BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
REG = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"


def new_image() -> Image.Image:
    img = Image.new("P", (W, H), BG)
    img.putpalette([c for rgb in PALETTE for c in rgb])
    return img


def font(size: int, bold: bool = True) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(BOLD if bold else REG, size)


def pixel_text(img: Image.Image, x: int, y: int, text: str, size: int,
               colour: int, bold: bool = True, anchor: str = "la") -> None:
    """Draw hard-edged text (no antialiasing) at 1:1."""
    mask = Image.new("L", img.size, 0)
    d = ImageDraw.Draw(mask)
    d.text((x, y), text, font=font(size, bold), fill=255, anchor=anchor)
    mask = mask.point(lambda p: 255 if p >= 128 else 0)
    img.paste(colour, (0, 0), mask)


def dither_rect(draw: ImageDraw.ImageDraw, box, c0: int, c1: int,
                step: int = 4) -> None:
    x0, y0, x1, y1 = box
    for y in range(y0, y1, step):
        for x in range(x0, x1, step):
            c = c0 if ((x // step + y // step) & 1) == 0 else c1
            draw.rectangle([x, y, x + step - 1, y + step - 1], fill=c)


def base() -> Image.Image:
    img = new_image()
    d = ImageDraw.Draw(img)

    # Background: a deep vertical gradient made of 8px bands, with a very
    # light checker between neighbours so it doesn't look like stripes.
    bands = [BG, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 5, 4, 3]
    y = 0
    for i, c in enumerate(bands):
        h = 16
        d.rectangle([0, y, W - 1, y + h - 1], fill=c)
        y += h
    # A subtle diagonal hatch over the top half.
    for x in range(-H, W, 24):
        d.line([x, 32, x + 120, 152], fill=4, width=1)
    # Dot grid.
    for yy in range(48, 200, 16):
        for xx in range(24, 312, 16):
            d.point((xx, yy), fill=5)

    # Header.
    d.rectangle([0, 0, W - 1, 31], fill=5)
    d.rectangle([0, 0, W - 1, 3], fill=6)
    d.rectangle([0, 30, W - 1, 31], fill=GOLD)
    for x in range(-20, W, 18):
        d.line([x, 32, x + 18, 0], fill=6, width=1)

    # Hexagon logo with an "A" cut through it.
    cx, cy, r = 22, 16, 11
    pts = [(cx + r * (1 if i % 2 == 0 else 0.5) * (1 if i < 3 else -1),
            cy + r * (1 if i in (1, 2) else 0.5) * (1 if i < 2 else -1))
           for i in range(6)]
    # simpler, reliable hexagon
    import math
    pts = [(cx + r * math.cos(math.pi / 3 * i - math.pi / 6),
            cy + r * math.sin(math.pi / 3 * i - math.pi / 6)) for i in range(6)]
    d.polygon(pts, fill=8, outline=CYAN)
    d.line(pts + [pts[0]], fill=CYAN, width=1)
    pixel_text(img, cx, cy - 6, "A", 12, WHITE, anchor="ma")

    pixel_text(img, 38, 5, "ANUBIS", 16, GOLD)
    # MD badge
    d.rectangle([100, 8, 126, 24], fill=8, outline=CYAN)
    pixel_text(img, 113, 16, "MD", 10, WHITE, anchor="mm")
    pixel_text(img, 136, 8, "SHA-256 PROOF OF WORK", 9, DIM)
    pixel_text(img, 306, 6, "68000", 8, CYAN, anchor="ra")
    pixel_text(img, 306, 16, "+ Z80", 8, TEAL, anchor="ra")

    # Main panel.
    d.rounded_rectangle([8, 40, 311, 200], radius=6, fill=PANEL,
                        outline=EDGE_HI, width=1)
    d.rounded_rectangle([11, 43, 308, 197], radius=4, outline=LINE, width=1)
    # Title underline area and corner ticks.
    d.line([16, 60, 303, 60], fill=LINE)
    for x, y, dx, dy in ((14, 46, 1, 1), (305, 46, -1, 1),
                         (14, 194, 1, -1), (305, 194, -1, -1)):
        d.line([x, y, x + 8 * dx, y], fill=GOLD)
        d.line([x, y, x, y + 6 * dy], fill=GOLD)

    # Footer.
    d.rectangle([0, 204, W - 1, H - 1], fill=5)
    d.rectangle([0, 204, W - 1, 204], fill=GOLD)
    return img


def entry() -> Image.Image:
    img = base()
    d = ImageDraw.Draw(img)

    # Hex input well.
    d.rounded_rectangle([16, 64, 303, 96], radius=3, fill=1, outline=EDGE)
    d.line([20, 68, 299, 68], fill=LINE)

    # Keypad cells.
    for row in range(4):
        for col in range(4):
            x = 24 + col * 72
            y = 128 + row * 16
            d.rectangle([x, y, x + 63, y + 15], fill=PANEL_HI, outline=EDGE)
            d.line([x + 1, y + 1, x + 62, y + 1], fill=LINE)
    return img


def diff() -> Image.Image:
    img = base()
    d = ImageDraw.Draw(img)

    # Glow rings behind the big number.
    for r, c in ((52, 4), (46, 5), (40, 6)):
        d.ellipse([160 - r, 80 - r, 160 + r, 80 + r], outline=c)
    d.ellipse([160 - 34, 80 - 34, 160 + 34, 80 + 34], fill=3, outline=EDGE)
    d.ellipse([160 - 30, 80 - 30, 160 + 30, 80 + 30], outline=LINE)

    # 1..32 scale.
    d.line([32, 144, 288, 144], fill=EDGE)
    for i in range(32):
        x = 32 + i * 8
        h = 10 if i % 4 == 0 else 5
        d.line([x, 144 - h, x, 144], fill=6 if i % 4 == 0 else LINE)
    d.line([24, 144, 32, 144], fill=GOLD)
    d.line([288, 144, 296, 144], fill=GOLD)
    return img


def solve() -> Image.Image:
    img = base()
    d = ImageDraw.Draw(img)

    # Stats separator and progress groove.
    d.rounded_rectangle([20, 110, 299, 132], radius=3, fill=1, outline=EDGE)
    d.line([24, 114, 295, 114], fill=4)
    # Small tick marks over the bar.
    for x in range(24, 296, 27):
        d.line([x, 108, x, 111], fill=EDGE)
    return img


def done() -> Image.Image:
    img = base()
    d = ImageDraw.Draw(img)

    # Success glow and a check mark.
    for r, c in ((54, 4), (48, 5), (42, 6)):
        d.ellipse([278 - r, 52 - r, 278 + r, 52 + r], outline=c)
    d.line([266, 52, 274, 61], fill=CYAN, width=3)
    d.line([274, 61, 292, 40], fill=CYAN, width=3)

    # Response well.
    d.rounded_rectangle([16, 88, 303, 128], radius=3, fill=1, outline=EDGE)
    d.line([20, 92, 299, 92], fill=LINE)

    # A few celebratory pixels.
    for x, y in ((30, 54), (48, 62), (70, 50), (250, 74), (300, 58)):
        d.rectangle([x, y, x + 1, y + 1], fill=GOLD)
    return img


def big_digits() -> Image.Image:
    img = Image.new("P", (240, 32), 0)
    img.putpalette([c for rgb in PALETTE for c in rgb])
    for digit in range(10):
        # Draw into a 24x32 cell; the destination is the digit's column.
        mask = Image.new("L", (24, 32), 0)
        d = ImageDraw.Draw(mask)
        f = font(30)
        bbox = d.textbbox((0, 0), str(digit), font=f)
        tw = bbox[2] - bbox[0]
        th = bbox[3] - bbox[1]
        d.text(((24 - tw) // 2 - bbox[0],
                (32 - th) // 2 - bbox[1]), str(digit), font=f, fill=255)
        mask = mask.point(lambda p: 255 if p >= 128 else 0)
        img.paste(15, (digit * 24, 0), mask)
    return img


def ui_tiles() -> Image.Image:
    img = Image.new("P", (16, 8), 0)
    img.putpalette([c for rgb in PALETTE for c in rgb])
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, 7, 7], fill=15)
    d.rectangle([8, 0, 15, 7], fill=14)
    return img


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn in (("bg_entry", entry), ("bg_diff", diff),
                     ("bg_solve", solve), ("bg_done", done),
                     ("bigdigits", big_digits), ("ui_tiles", ui_tiles)):
        im = fn()
        path = OUT / f"{name}.png"
        im.save(path)
        print(f"wrote {path} ({im.size[0]}x{im.size[1]})")


if __name__ == "__main__":
    main()
