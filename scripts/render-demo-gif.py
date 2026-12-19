#!/usr/bin/env python3
"""Render docs/demo.gif directly from live blackbox CLI output."""
import subprocess
import os
from PIL import Image, ImageDraw, ImageFont

FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
]
FONT_PATH = next((p for p in FONT_CANDIDATES if os.path.exists(p)), None)
FONT = ImageFont.truetype(FONT_PATH, 14) if FONT_PATH else ImageFont.load_default()
FONT_SM = ImageFont.truetype(FONT_PATH, 12) if FONT_PATH else ImageFont.load_default()

W, H = 980, 560
BG = (12, 14, 15)
BAR = (18, 21, 23)
RULE = (37, 44, 49)
INK = (232, 238, 240)
MUTED = (138, 152, 160)
GREEN = (74, 246, 153)
AMBER = (246, 196, 74)
RED = (246, 106, 106)
PURPLE = (199, 146, 234)


def run_cmd(args):
    p = subprocess.run(args, capture_output=True, text=True)
    return (p.stdout + p.stderr).strip().splitlines()


def line_color(line):
    if line.startswith("$ "):
        return GREEN
    if "DIVERGED" in line or "MODIFIED" in line or line.startswith("    +"):
        return AMBER if ("DIVERGED" in line or "MODIFIED" in line) else GREEN
    if "BLOCKED" in line or line.startswith("    -"):
        return RED
    if "CASCADED" in line or "cascaded" in line:
        return PURPLE
    if line.startswith("OK  ") or "PASS (" in line:
        return GREEN
    return INK


def draw_frame(lines, caption):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W - 1, H - 1], outline=RULE, width=1)
    d.rectangle([0, 0, W, 36], fill=BAR)
    d.line([(0, 36), (W, 36)], fill=RULE, width=1)
    for i, c in enumerate([(246, 106, 106), (246, 196, 74), (74, 246, 153)]):
        d.ellipse([16 + i * 18, 13, 26 + i * 18, 23], fill=c)
    d.text((82, 10), f"blackbox // {caption}", fill=MUTED, font=FONT_SM)

    y = 52
    for line in lines[:24]:
        text = line[:110]
        d.text((22, y), text, fill=line_color(line), font=FONT)
        y += 20
    return img


scenes = [
    ("verify & inspect (real cartograph MCP)", [
        "$ blackbox verify .blackbox/cartograph-demo/cassette",
        *run_cmd(["node", "bin/blackbox.js", "verify", ".blackbox/cartograph-demo/cassette"]),
        "",
        "$ blackbox inspect .blackbox/cartograph-demo/cassette",
        *run_cmd(["node", "bin/blackbox.js", "inspect", ".blackbox/cartograph-demo/cassette"])[:11],
    ]),
    ("counterfactual replay + unified diff", [
        "$ blackbox replay --cassette .blackbox/demo/cassette --intervene fixtures/demo-intervention.json",
        *run_cmd(["node", "bin/blackbox.js", "replay", "--cassette", ".blackbox/demo/cassette", "--intervene", "fixtures/demo-intervention.json"]),
    ]),
    ("frozen scorecard v2 (32 cases)", [
        "$ blackbox scorecard",
        *run_cmd(["node", "bin/blackbox.js", "scorecard"]),
    ]),
]

frames = []
durations = []
for caption, lines in scenes:
    # Type-on prompt frame
    frames.append(draw_frame([lines[0]], caption))
    durations.append(700)
    # Full output frame
    frames.append(draw_frame(lines, caption))
    durations.append(2600)

os.makedirs("docs", exist_ok=True)
frames[0].save(
    "docs/demo.gif",
    save_all=True,
    append_images=frames[1:],
    duration=durations,
    loop=0,
    optimize=True,
)
print(f"wrote docs/demo.gif ({os.path.getsize('docs/demo.gif')} bytes, {len(frames)} frames)")
