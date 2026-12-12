#!/usr/bin/env python3
"""Render the TorVeil app icon (shield + Tor onion) with Pillow."""
from PIL import Image, ImageDraw

def lerp(a, b, t):
    return tuple(int(a[i] + (b[i]-a[i])*t) for i in range(3))

def make(size):
    S = size * 4  # supersample
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # rounded gradient background
    bg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    bd = ImageDraw.Draw(bg)
    bd.rounded_rectangle([0, 0, S, S], radius=int(S*0.22), fill=(125, 70, 152, 255))
    # vertical gradient overlay
    grad = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grad)
    c1 = (157, 92, 192); c2 = (91, 75, 183)
    for y in range(S):
        gd.line([(0, y), (S, y)], fill=lerp(c1, c2, y/S) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, S, S], radius=int(S*0.22), fill=255)
    bg.paste(grad, (0, 0), mask)
    img = bg
    d = ImageDraw.Draw(img)

    # shield
    cx = S/2
    top = S*0.16; bottom = S*0.86
    left = S*0.24; right = S*0.76
    shield = [
        (cx, top),
        (right, top + S*0.10),
        (right, S*0.52),
        (cx, bottom),
        (left, S*0.52),
        (left, top + S*0.10),
    ]
    d.polygon(shield, fill=(245, 243, 250, 250))

    # onion rings
    colors = [(125, 70, 152), (157, 92, 192), (91, 75, 183)]
    for i, r in enumerate([0.19, 0.125, 0.06]):
        rr = S*r
        lw = max(2, int(S*0.035))
        d.ellipse([cx-rr, S*0.50-rr, cx+rr, S*0.50+rr],
                  outline=colors[i], width=lw)
    # sprout
    lw = max(2, int(S*0.03))
    d.arc([cx-S*0.07, top+S*0.02, cx+S*0.07, top+S*0.14], 200, 340,
          fill=(125, 70, 152), width=lw)

    return img.resize((size, size), Image.LANCZOS)

for sz in (48, 64, 128, 256, 512):
    make(sz).save(f"/home/nerdy-prince/.gemini/antigravity/scratch/torveil/torveil/assets/icons/torveil_{sz}.png")
    print("made", sz)
make(256).save("/home/nerdy-prince/.gemini/antigravity/scratch/torveil/torveil/assets/torveil.png")
print("done")
