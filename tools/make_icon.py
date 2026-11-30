"""Generate the Aegis application icon (PNG + multi-size ICO).

Run from the project root:  python tools/make_icon.py
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
SCALE = 4
SIZE = 512

BG = (10, 16, 23, 255)
BG2 = (16, 25, 35, 255)
LINE = (28, 43, 58, 255)
GREEN = (34, 197, 94, 255)
GREEN_DARK = (18, 53, 36, 255)
GLOW = (34, 197, 94, 90)


def _shield_points(width: int, height: int) -> list[tuple[float, float]]:
    return [
        (width * 0.50, height * 0.10),
        (width * 0.86, height * 0.23),
        (width * 0.86, height * 0.50),
        (width * 0.50, height * 0.91),
        (width * 0.14, height * 0.50),
        (width * 0.14, height * 0.23),
    ]


def build(size: int = SIZE) -> Image.Image:
    canvas = Image.new("RGBA", (size * SCALE, size * SCALE), (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)
    unit = size * SCALE

    # Rounded dark tile with a subtle border.
    margin = int(unit * 0.035)
    radius = int(unit * 0.22)
    draw.rounded_rectangle(
        (margin, margin, unit - margin, unit - margin),
        radius=radius,
        fill=BG,
        outline=LINE,
        width=max(2, int(unit * 0.012)),
    )

    # Soft radial glow behind the shield.
    glow = Image.new("RGBA", canvas.size, (0, 0, 0, 0))
    glow_draw = ImageDraw.Draw(glow)
    center = (unit * 0.5, unit * 0.52)
    glow_radius = unit * 0.34
    glow_draw.ellipse(
        (
            center[0] - glow_radius,
            center[1] - glow_radius,
            center[0] + glow_radius,
            center[1] + glow_radius,
        ),
        fill=GLOW,
    )
    glow = glow.filter(ImageFilter.GaussianBlur(unit * 0.045))
    canvas = Image.alpha_composite(canvas, glow)
    draw = ImageDraw.Draw(canvas)

    # Shield.
    shield_w, shield_h = unit * 0.62, unit * 0.70
    left = (unit - shield_w) / 2
    top = unit * 0.15
    points = [(left + x, top + y) for x, y in _shield_points(shield_w, shield_h)]
    draw.polygon(points, fill=GREEN_DARK)
    draw.line(
        points + [points[0]],
        fill=GREEN,
        width=max(3, int(unit * 0.022)),
        joint="curve",
    )

    # Inner check mark.
    check = [
        (left + shield_w * 0.28, top + shield_h * 0.52),
        (left + shield_w * 0.44, top + shield_h * 0.68),
        (left + shield_w * 0.74, top + shield_h * 0.33),
    ]
    draw.line(
        check,
        fill=GREEN,
        width=max(4, int(unit * 0.045)),
        joint="curve",
    )
    # Round the check ends for a cleaner look.
    cap = max(2, int(unit * 0.023))
    for x, y in (check[0], check[2]):
        draw.ellipse((x - cap, y - cap, x + cap, y + cap), fill=GREEN)

    return canvas.resize((size, size), Image.LANCZOS)


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    image = build(512)
    png_path = ASSETS / "aegis.png"
    image.save(png_path, "PNG")

    ico_sizes = [(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)]
    ico_path = ASSETS / "aegis.ico"
    image.save(ico_path, "ICO", sizes=ico_sizes)
    print(f"PNG: {png_path}")
    print(f"ICO: {ico_path} ({', '.join(str(s[0]) for s in ico_sizes)})")


if __name__ == "__main__":
    main()
