"""Builds every Mjolnir logo file and icon from the shapes below.

    pip install cairosvg pillow && python docs/brand/build_assets.py

The wordmark is Inter Bold (SIL Open Font License), tracked -2 % and converted to outlines.
"""
from __future__ import annotations

import io
import json
import math
from pathlib import Path

import cairosvg
from PIL import Image

HERE = Path(__file__).parent
WEB = HERE / "web"

STORM = "#2F4F86"  # primary
STEEL = "#3F5F92"  # start of the tile gradient
NIGHT = "#121D36"  # end of the tile gradient, ink, dark backgrounds
FROST = "#A9C8F5"  # the symbol on dark backgrounds
SPARK = "#FFC44D"  # small highlights in the app, never in the logo

WORD_WIDTH = 577.6
# Baseline at y=0, starting at x=0.
WORD = (
    "M9.7 0V-98H36V-75.9H34.4Q36.9 -84.1 41.6 -89.4Q46.4 -94.8 52.6 -97.4Q58.8 -100 65.7 -100"
    "Q76.9 -100 85.2 -93.6Q93.5 -87.1 95.2 -75.9H92.3Q94.1 -83.4 98.9 -88.8Q103.6 -94.2 110.5"
    " -97.1Q117.3 -100 125.3 -100Q134.7 -100 142.2 -95.9Q149.6 -91.8 153.9 -84Q158.2 -76.2 15"
    "8.2 -64.9V0H130.9V-59.9Q130.9 -68.7 126.1 -73.1Q121.3 -77.4 114.3 -77.4Q109.1 -77.4 105."
    "2 -75.1Q101.4 -72.8 99.2 -68.7Q97.1 -64.5 97.1 -59V0H70.8V-60.7Q70.8 -68.3 66.3 -72.9Q61"
    ".7 -77.4 54.5 -77.4Q49.7 -77.4 45.7 -75.2Q41.7 -72.9 39.3 -68.5Q37 -64.1 37 -57.8V0ZM173"
    ".9 -98H201.2V8.2Q201.2 17.8 197.5 24.7Q193.8 31.5 186.5 35.2Q179.2 38.8 168.3 38.8H157.4"
    "V17.1H163.6Q169 17.1 171.5 14.3Q173.9 11.5 173.9 5.2ZM187.5 -110.3Q180.7 -110.3 176.3 -1"
    "14.4Q171.9 -118.6 171.9 -124.9Q171.9 -131.1 176.3 -135.3Q180.7 -139.4 187.5 -139.4Q194.2"
    " -139.4 198.7 -135.3Q203.1 -131.2 203.1 -124.8Q203.1 -118.6 198.7 -114.4Q194.2 -110.3 18"
    "7.5 -110.3ZM262.2 2.2Q247.4 2.2 236.2 -4.2Q225 -10.6 218.7 -22.1Q212.5 -33.6 212.5 -48.9"
    "Q212.5 -64.3 218.7 -75.8Q225 -87.3 236.2 -93.8Q247.4 -100.2 262.2 -100.2Q277.1 -100.2 28"
    "8.3 -93.8Q299.5 -87.3 305.7 -75.8Q312 -64.3 312 -48.9Q312 -33.6 305.7 -22.1Q299.5 -10.6 "
    "288.3 -4.2Q277.1 2.2 262.2 2.2ZM262.2 -20Q268.9 -20 273.9 -23.4Q278.9 -26.9 281.6 -33.4Q"
    "284.4 -39.9 284.4 -48.9Q284.4 -58.1 281.6 -64.5Q278.9 -71 273.9 -74.5Q268.9 -78 262.2 -7"
    "8Q255.6 -78 250.6 -74.5Q245.6 -71.1 242.8 -64.6Q240 -58.1 240 -48.9Q240 -39.8 242.8 -33."
    "3Q245.6 -26.9 250.6 -23.4Q255.6 -20 262.2 -20ZM350.6 -138.2V0H323.3V-138.2ZM393.4 -54.4V"
    "0H366.1V-98H393V-72.5H388.4Q393 -85.5 401.6 -92.8Q410.2 -100 423.6 -100Q434.1 -100 441.8"
    " -95.5Q449.5 -91 453.7 -82.4Q458 -73.7 458 -61.4V0H430.7V-56.3Q430.7 -66.2 426 -71.3Q421"
    ".3 -76.4 412.7 -76.4Q407 -76.4 402.7 -74.1Q398.3 -71.8 395.9 -66.9Q393.4 -62.1 393.4 -54"
    ".4ZM473.6 0V-98H500.9V0ZM487.2 -110.3Q480.4 -110.3 476 -114.4Q471.5 -118.6 471.5 -124.9Q"
    "471.5 -131.1 476 -135.3Q480.4 -139.4 487.1 -139.4Q493.9 -139.4 498.4 -135.3Q502.8 -131.2"
    " 502.8 -124.8Q502.8 -118.6 498.3 -114.4Q493.9 -110.3 487.2 -110.3ZM516.4 0V-98H542.8V-81"
    ".3H543.1Q545.7 -90.1 551.5 -94.4Q557.2 -98.7 566.9 -98.7Q569.4 -98.7 571.4 -98.6Q573.4 -"
    "98.5 575 -98.4V-75.1Q573.5 -75.2 570.1 -75.4Q566.7 -75.6 563.3 -75.6Q557.7 -75.6 553.2 -"
    "73.1Q548.8 -70.5 546.3 -65.5Q543.7 -60.5 543.7 -53.1V0Z"
)


def hammer_check(arm: float, head: float, span: float, short: float, size: float) -> str:
    """A check mark whose long arm is a hammer, centred on (128, 128).

    arm: thickness of both arms; head: thickness of the hammer head; span: its width;
    short: length of the short arm; size: width of the whole mark. All but `size` are relative.
    """
    grip, over = 168, (span - arm) / 2
    # u runs up the handle, v across it; the check's outer corner is at (0, 0).
    points = [
        (0, 0), (grip, 0), (grip, over), (grip + head, over), (grip + head, -arm - over),
        (grip, -arm - over), (grip, -arm), (arm, -arm), (arm, -short), (0, -short),
    ]
    k = math.sqrt(0.5)
    turned = [((u + v) * k, (v - u) * k) for u, v in points]
    xs, ys = [p[0] for p in turned], [p[1] for p in turned]
    scale = size / (max(xs) - min(xs))
    cx, cy = (max(xs) + min(xs)) / 2, (max(ys) + min(ys)) / 2
    return "M" + "L".join(
        f"{128 + (x - cx) * scale:.1f} {128 + (y - cy) * scale:.1f}" for x, y in turned
    ) + "Z"


SYMBOL = hammer_check(arm=44, head=68, span=152, short=112, size=232)
# Heavier, for 32 px and below.
SMALL = hammer_check(arm=58, head=80, span=172, short=130, size=240)


def svg(body: str, width: float = 256, height: float = 256) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:g} {height:g}" '
        f'width="{width:g}" height="{height:g}" role="img"><title>Mjolnir</title>{body}</svg>\n'
    )


def path(d: str, fill: str, x: float = 0, y: float = 0, scale: float = 1) -> str:
    move = ""
    if (x, y, scale) != (0, 0, 1):
        move = f' transform="translate({x:g} {y:g}) scale({scale:g})"'
    return f'<path fill="{fill}"{move} d="{d}"/>'


def tile(d: str, scale: float, radius: int) -> str:
    offset = 128 * (1 - scale)
    return svg(
        '<defs><linearGradient id="storm" x1="0" y1="0" x2="256" y2="256" '
        f'gradientUnits="userSpaceOnUse"><stop stop-color="{STEEL}"/>'
        f'<stop offset="1" stop-color="{NIGHT}"/></linearGradient></defs>'
        f'<rect width="256" height="256" rx="{radius}" fill="url(#storm)"/>'
        + path(d, "#FFFFFF", offset, offset, scale)
    )


def horizontal(symbol: str, word: str) -> str:
    return svg(path(SYMBOL, symbol) + path(WORD, word, 284, 180), 296 + WORD_WIDTH)


def stacked(symbol: str, word: str) -> str:
    width = WORD_WIDTH + 24
    return svg(
        path(SYMBOL, symbol, (width - 256) / 2, -8) + path(WORD, word, 12, 396), width, 448
    )


def png(source: str, size: int) -> Image.Image:
    data = cairosvg.svg2png(bytestring=source.encode(), output_width=size, output_height=size)
    return Image.open(io.BytesIO(data))


def overview() -> Image.Image:
    """One picture of the whole set, for the guidelines."""
    board = Image.new("RGB", (1600, 900), "#FFFFFF")
    board.paste(NIGHT, (800, 0, 1600, 520))

    def put(name: str, x: int, y: int, width: int) -> None:
        data = cairosvg.svg2png(url=str(HERE / name), output_width=width)
        image = Image.open(io.BytesIO(data)).convert("RGBA")
        board.paste(image, (x, y), image)

    put("mjolnir-horizontal-light.svg", 100, 155, 600)
    put("mjolnir-horizontal-dark.svg", 900, 155, 600)
    put("mjolnir-icon.svg", 100, 590, 240)
    put("mjolnir-symbol-light.svg", 420, 590, 240)
    x = 720
    for size in (48, 32, 16):
        icon = png((WEB / "favicon.svg").read_text(), size)
        board.paste(icon, (x, 710 - size // 2), icon)
        x += size + 28
    for i, color in enumerate((STORM, STEEL, NIGHT, FROST, SPARK)):
        board.paste(color, (900 + i * 124, 590, 1004 + i * 124, 830))
    return board


def main() -> None:
    WEB.mkdir(exist_ok=True)
    for name, symbol, word in (
        ("light", STORM, NIGHT), ("dark", FROST, "#FFFFFF"),
        ("black", "#000000", "#000000"), ("white", "#FFFFFF", "#FFFFFF"),
    ):
        (HERE / f"mjolnir-symbol-{name}.svg").write_text(svg(path(SYMBOL, symbol)))
        (HERE / f"mjolnir-horizontal-{name}.svg").write_text(horizontal(symbol, word))
        (HERE / f"mjolnir-stacked-{name}.svg").write_text(stacked(symbol, word))
    (HERE / "mjolnir-symbol-small.svg").write_text(svg(path(SMALL, STORM)))

    icon, small = tile(SYMBOL, 0.68, 56), tile(SMALL, 0.76, 56)
    (HERE / "mjolnir-icon.svg").write_text(icon)
    (WEB / "favicon.svg").write_text(small)
    png(small, 32).save(WEB / "favicon-32.png", optimize=True)
    for size in (192, 256, 512):
        name = "logo-256" if size == 256 else f"icon-{size}"
        png(icon, size).save(WEB / f"{name}.png", optimize=True)
    # Phones cut these to their own shape, so they fill the square; "maskable" keeps the
    # symbol inside the part that is always visible.
    png(tile(SYMBOL, 0.68, 0), 180).convert("RGB").save(WEB / "apple-touch-icon.png", optimize=True)
    png(tile(SYMBOL, 0.56, 0), 512).save(WEB / "icon-maskable-512.png", optimize=True)
    sizes = [png(small, n) for n in (48, 32, 16)]
    sizes[0].save(
        WEB / "favicon.ico", sizes=[(48, 48), (32, 32), (16, 16)], append_images=sizes[1:]
    )
    manifest = {
        "name": "Mjolnir",
        "short_name": "Mjolnir",
        "icons": [
            {"src": "/icons/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/icons/icon-512.png", "sizes": "512x512", "type": "image/png"},
            {
                "src": "/icons/icon-maskable-512.png", "sizes": "512x512", "type": "image/png",
                "purpose": "maskable",
            },
        ],
        "theme_color": NIGHT,
        "background_color": NIGHT,
        "display": "standalone",
    }
    (WEB / "site.webmanifest").write_text(json.dumps(manifest, indent=2) + "\n")
    overview().save(HERE / "brand-kit.png", optimize=True)


if __name__ == "__main__":
    main()
