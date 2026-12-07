#!/usr/bin/env python3
"""
Builds CipherPunk (Quantum Quint <-> Quantum Quinn) canonical 512x512 Serrated Tax-Stamp
Verification Medallion seals (PNG + exact-parity SVG) directly from the monochrome comic-ink
die-cut sticker portraits (`assets/quint-sticker.png`, `assets/quinn-sticker.png`).

CipherPunk is a DARK-IDENTITY persona (`themePosture: "dark-only"`):
  - Default polarity: DARK (`seal.{png,svg}` = Quint Dark, `seal-quint.{png,svg}` = Quint Dark,
    `seal-quinn.{png,svg}` = Quinn Dark)
  - Explicit polarity twins: `seal-dark.{png,svg}`, `seal-light.{png,svg}`,
    `seal-quint-dark.{png,svg}`, `seal-quint-light.{png,svg}`,
    `seal-quinn-dark.{png,svg}`, `seal-quinn-light.{png,svg}`

Usage:
  uv run --with pillow python3 scripts/build-assets.py
  # or if Pillow is already installed in python3:
  python3 scripts/build-assets.py
"""

import base64
import io
import math
import os
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"

# Canonical 512x512 Serrated Tax-Stamp Medallion palettes (WCAG AA/AAA verified).
# Bottom ribbon fill maintains >= 5.4:1 contrast against pure #FFFFFF text/icons.
SEAL_PALETTES = {
    "quint": {
        "dark": {
            "ground": (11, 15, 23, 255),        # #0B0F17 CipherPunk Obsidian Stage
            "surface": (20, 28, 43, 255),       # #141C2B Obsidian Card Surface
            "ink": (241, 245, 249, 255),        # #F1F5F9 High-contrast Slate Ink (17.4:1 on ground)
            "accent": (0, 224, 168, 255),       # #00E0A8 Emerald-Cyan Primary Accent
            "accent2": (56, 189, 248, 255),     # #38BDF8 Sky Secondary Accent
            "ribbon_fill": (4, 120, 87, 255),   # #047857 Deep Emerald (5.48:1 WCAG AA+ w/ #FFF)
            "rim_outline": (241, 245, 249, 64),
        },
        "light": {
            "ground": (248, 250, 252, 255),     # #F8FAFC Crisp Architectural Slate Light
            "surface": (232, 239, 245, 255),    # #E8EFF5 Frosted Medallion Surface
            "ink": (15, 23, 42, 255),           # #0F172A Deep Obsidian Ink (17.0:1 on ground)
            "accent": (4, 120, 87, 255),        # #047857 Deep Emerald Primary Accent
            "accent2": (3, 105, 161, 255),      # #0369A1 Deep Cerulean Secondary Accent
            "ribbon_fill": (6, 95, 70, 255),    # #065F46 Forest Emerald (7.68:1 WCAG AAA w/ #FFF)
            "rim_outline": (15, 23, 42, 64),
        },
    },
    "quinn": {
        "dark": {
            "ground": (11, 15, 23, 255),        # #0B0F17 CipherPunk Obsidian Stage
            "surface": (20, 28, 43, 255),       # #141C2B Obsidian Card Surface
            "ink": (241, 245, 249, 255),        # #F1F5F9 High-contrast Slate Ink (17.4:1 on ground)
            "accent": (56, 189, 248, 255),      # #38BDF8 Sky Primary Accent (Quinn)
            "accent2": (0, 224, 168, 255),      # #00E0A8 Emerald-Cyan Secondary Accent
            "ribbon_fill": (3, 105, 161, 255),  # #0369A1 Deep Cerulean (5.93:1 WCAG AA+ w/ #FFF)
            "rim_outline": (241, 245, 249, 64),
        },
        "light": {
            "ground": (248, 250, 252, 255),     # #F8FAFC Crisp Architectural Slate Light
            "surface": (232, 239, 245, 255),    # #E8EFF5 Frosted Medallion Surface
            "ink": (15, 23, 42, 255),           # #0F172A Deep Obsidian Ink (17.0:1 on ground)
            "accent": (3, 105, 161, 255),       # #0369A1 Deep Cerulean Primary Accent (Quinn)
            "accent2": (4, 120, 87, 255),       # #047857 Deep Emerald Secondary Accent
            "ribbon_fill": (7, 89, 133, 255),   # #075985 Deep Ocean Sky (7.56:1 WCAG AAA w/ #FFF)
            "rim_outline": (15, 23, 42, 64),
        },
    },
}

ALTER_EGO_META = {
    "quint": {
        "codename": "QUANTUM QUINT",
        "display": "Quantum Quint",
        "sticker": ASSETS / "quint-sticker.png",
    },
    "quinn": {
        "codename": "QUANTUM QUINN",
        "display": "Quantum Quinn",
        "sticker": ASSETS / "quinn-sticker.png",
    },
}


def load_mono_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    linux_paths = (
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf",
            "/usr/share/fonts/liberation-mono/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
            "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
            "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf",
        ]
    )
    windows_paths = (
        ["C:/Windows/Fonts/consolab.ttf", "C:/Windows/Fonts/consola.ttf"]
        if bold
        else ["C:/Windows/Fonts/consola.ttf"]
    )
    candidates = [
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New Bold.ttf" if bold else "/Library/Fonts/Courier New.ttf",
        "/System/Library/Fonts/Supplemental/Courier New Bold.ttf"
        if bold
        else "/System/Library/Fonts/Supplemental/Courier New.ttf",
        *linux_paths,
        *windows_paths,
    ]
    for c in candidates:
        if os.path.exists(c):
            try:
                idx = 1 if (bold and c.endswith(".ttc")) else 0
                return ImageFont.truetype(c, size=size, index=idx)
            except Exception:
                try:
                    return ImageFont.truetype(c, size=size)
                except Exception:
                    continue
    return ImageFont.load_default()


def png_to_data_uri(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def wrap_svg_with_png(png_img: Image.Image, width: int, height: int, title: str, aria: str) -> str:
    uri = png_to_data_uri(png_img)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label={quoteattr(aria)}>\n'
        f'  <title>{escape(title)}</title>\n'
        f'  <image href="{uri}" x="0" y="0" width="{width}" height="{height}"/>\n'
        f'</svg>\n'
    )


def _star4_points(cx: float, cy: float, r_outer: float, r_inner: float) -> list[tuple[float, float]]:
    pts = []
    for i in range(8):
        ang = -math.pi / 2 + i * (math.pi / 4)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def _rosette_points(
    cx: float, cy: float, r_outer: float, notches: int, tooth_depth: float
) -> list[tuple[float, float]]:
    pts = []
    total = notches * 2
    r_inner = r_outer - tooth_depth
    for i in range(total):
        ang = -math.pi / 2 + i * (2 * math.pi / total)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def build_seal_png(sticker_img: Image.Image, alter_ego: str = "quint", theme: str = "dark") -> Image.Image:
    """Build canonical 512x512 serrated tax-stamp verification medallion (2x supersampled)."""
    S = 2  # 2x supersampling -> 1024x1024 downsampled to 512x512 via LANCZOS
    W = H = 512 * S
    cx = cy = 256 * S

    pal = SEAL_PALETTES[alter_ego][theme]
    meta = ALTER_EGO_META[alter_ego]

    ground = pal["ground"]
    surface = pal["surface"]
    ink = pal["ink"]
    accent = pal["accent"]
    accent2 = pal["accent2"]
    ribbon_fill = pal["ribbon_fill"]
    rim_outline = pal["rim_outline"]

    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # 1. Outer 36-tooth serrated tax-stamp rosette (r_outer=238, valley=222, tooth_depth=16)
    rosette = _rosette_points(cx, cy, 238 * S, 36, 16 * S)
    draw.polygon(rosette, fill=accent)

    # 2. Inner verification ring band (r=210 ground, r=203 accent2 stroke=5, r=182 accent stroke=2.5)
    r_band = 210 * S
    draw.ellipse([cx - r_band, cy - r_band, cx + r_band, cy + r_band], fill=ground)

    r_ring1 = 203 * S
    draw.ellipse([cx - r_ring1, cy - r_ring1, cx + r_ring1, cy + r_ring1], outline=accent2, width=5 * S)

    r_ring2 = 182 * S
    draw.ellipse([cx - r_ring2, cy - r_ring2, cx + r_ring2, cy + r_ring2], outline=accent, width=int(2.5 * S))

    # 3. 6 perimeter 4-point stars along the open left/right verification ring arcs
    #    (2, 3, 4, 8, 9, 10 o'clock — omitted behind top/bottom pills so zero clipping)
    for i in (0, 1, 5, 6, 7, 11):
        ang = i * (2 * math.pi / 12)
        sx = cx + math.cos(ang) * (192.5 * S)
        sy = cy + math.sin(ang) * (192.5 * S)
        star_col = accent2 if i in (0, 6) else accent
        draw.polygon(_star4_points(sx, sy, 8.0 * S, 2.8 * S), fill=star_col)

    # 4. Centerpiece circular portrait medallion (r=156 surface fill)
    med_cx, med_cy = cx, 256 * S
    r_med = 156 * S
    draw.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        fill=surface,
    )

    # Clip canonical comic-ink die-cut sticker portrait to r=150 and alpha-composite
    # over the themed surface fill (never overwrite surface with transparent pixels).
    r_clip = 150 * S
    portrait_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    char_size = int(324 * S)
    char_resized = sticker_img.resize((char_size, char_size), Image.Resampling.LANCZOS)
    px = int(med_cx - char_size // 2)
    py = int(med_cy - char_size // 2 + 2 * S)
    portrait_layer.alpha_composite(char_resized, (px, py))

    clip_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(clip_mask).ellipse(
        [med_cx - r_clip, med_cy - r_clip, med_cx + r_clip, med_cy + r_clip],
        fill=255,
    )
    r_ch, g_ch, b_ch, a_ch = portrait_layer.split()
    clipped_alpha = Image.composite(a_ch, Image.new("L", (W, H), 0), clip_mask)
    clipped_portrait = Image.merge("RGBA", (r_ch, g_ch, b_ch, clipped_alpha))
    img.alpha_composite(clipped_portrait)

    # Crisp 4.5px primary-accent outer rim + subtle 1.5px inner hairline
    draw.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        outline=accent,
        width=int(4.5 * S),
    )
    r_inner_rim = 149 * S
    draw.ellipse(
        [med_cx - r_inner_rim, med_cy - r_inner_rim, med_cx + r_inner_rim, med_cy + r_inner_rim],
        outline=rim_outline,
        width=int(1.5 * S),
    )

    # 5. Top Identity Pill: x=103..409 (w=306, h=40, rx=20), y=54..94
    top_w, top_h = 306 * S, 40 * S
    top_x = cx - top_w // 2
    top_y = 54 * S
    draw.rounded_rectangle(
        [top_x, top_y, top_x + top_w, top_y + top_h],
        radius=20 * S,
        fill=ground,
        outline=accent,
        width=3 * S,
    )
    f_top = load_mono_font(15 * S, bold=True)
    top_label = f"CIPHERPUNK · {meta['codename']}"
    tb = draw.textbbox((0, 0), top_label, font=f_top)
    tw, th = tb[2] - tb[0], tb[3] - tb[1]
    draw.text(
        (cx - tw / 2 - tb[0], top_y + (top_h - th) / 2 - tb[1]),
        top_label,
        fill=ink,
        font=f_top,
    )

    # 6. Bottom Verification Ribbon Pill: x=100..412 (w=312, h=44, rx=22), y=406..450
    bot_w, bot_h = 312 * S, 44 * S
    bot_x = cx - bot_w // 2
    bot_y = 406 * S
    draw.rounded_rectangle(
        [bot_x, bot_y, bot_x + bot_w, bot_y + bot_h],
        radius=22 * S,
        fill=ribbon_fill,
        outline=ground,
        width=int(3.5 * S),
    )
    f_bot = load_mono_font(16 * S, bold=True)
    bot_label = "3-GATE VERIFIED"
    bb = draw.textbbox((0, 0), bot_label, font=f_bot)
    bw, bh = bb[2] - bb[0], bb[3] - bb[1]
    check_w = 14 * S
    star_w = 14 * S
    gap = 11 * S
    total_w = check_w + gap + bw + gap + star_w
    start_x = cx - total_w / 2
    mid_y = bot_y + bot_h / 2

    # Geometric vector checkmark (left)
    ck_x = start_x
    draw.line(
        [
            (ck_x, mid_y + 1 * S),
            (ck_x + 4.5 * S, mid_y + 5.5 * S),
            (ck_x + 13 * S, mid_y - 5.5 * S),
        ],
        fill=(255, 255, 255, 255),
        width=int(2.8 * S),
        joint="curve",
    )
    # Centered bold uppercase monospace verification label
    text_x = start_x + check_w + gap
    draw.text(
        (text_x - bb[0], mid_y - bh / 2 - bb[1]),
        bot_label,
        fill=(255, 255, 255, 255),
        font=f_bot,
    )
    # Geometric vector 4-point star (right)
    star_cx = text_x + bw + gap + star_w / 2
    draw.polygon(_star4_points(star_cx, mid_y, 7.2 * S, 2.5 * S), fill=(255, 255, 255, 255))

    return img.resize((512, 512), Image.Resampling.LANCZOS)


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)

    rendered: dict[tuple[str, str], tuple[Image.Image, str]] = {}
    for alter_ego in ("quint", "quinn"):
        meta = ALTER_EGO_META[alter_ego]
        if not meta["sticker"].exists():
            raise SystemExit(f"Missing canonical sticker portrait: {meta['sticker']}")
        sticker = Image.open(meta["sticker"]).convert("RGBA")

        for theme in ("dark", "light"):
            seal_png = build_seal_png(sticker, alter_ego=alter_ego, theme=theme)
            polarity_label = "Dark" if theme == "dark" else "Light"
            title = f"CipherPunk Verification Seal — {meta['display']} 3-Gate Verified ({polarity_label})"
            aria = (
                f"CipherPunk {meta['display']} 512x512 serrated verification seal ({polarity_label}): "
                "Agile & Audited, Hybrid & Verified, Cutover-Proven"
            )
            seal_svg = wrap_svg_with_png(seal_png, 512, 512, title, aria)
            rendered[(alter_ego, theme)] = (seal_png, seal_svg)

    # Dark-identity polarity contract:
    #   assets/seal.{png,svg}       = DARK default (Quantum Quint)
    #   assets/seal-dark.{png,svg}  = DARK (Quantum Quint)
    #   assets/seal-light.{png,svg} = LIGHT (Quantum Quint)
    # Dual-variant twins:
    #   assets/seal-quint.{png,svg}       = DARK default
    #   assets/seal-quint-dark.{png,svg}  = DARK
    #   assets/seal-quint-light.{png,svg} = LIGHT
    #   assets/seal-quinn.{png,svg}       = DARK default
    #   assets/seal-quinn-dark.{png,svg}  = DARK
    #   assets/seal-quinn-light.{png,svg} = LIGHT
    targets = [
        ("seal", "quint", "dark"),
        ("seal-dark", "quint", "dark"),
        ("seal-light", "quint", "light"),
        ("seal-quint", "quint", "dark"),
        ("seal-quint-dark", "quint", "dark"),
        ("seal-quint-light", "quint", "light"),
        ("seal-quinn", "quinn", "dark"),
        ("seal-quinn-dark", "quinn", "dark"),
        ("seal-quinn-light", "quinn", "light"),
    ]

    for stem, alter_ego, theme in targets:
        png_img, svg_xml = rendered[(alter_ego, theme)]
        png_img.save(ASSETS / f"{stem}.png", format="PNG", optimize=True)
        (ASSETS / f"{stem}.svg").write_text(svg_xml, encoding="utf-8")

    print(f"Built {len(targets) * 2} CipherPunk 512x512 serrated verification seals (PNG + SVG).")


if __name__ == "__main__":
    main()
