"""Generate docs/demo.gif: terminal replay of attacker vs honeytool.

    python3 tools/make_demo_gif.py
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1080, 640
BG = (13, 17, 23)
BAR = (22, 27, 34)
FONT_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT = ImageFont.truetype(FONT_PATH, 21)
FONT_BOLD = ImageFont.truetype(
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 21)

# (text, color, bold, hold_ms_after)
LINES = [
    ("$ honeytool wrap --mode enforce -- python3 my_mcp_server", (88, 166, 255), False, 700),
    ("", BG, False, 200),
    ("[attacker] goals: reach sensitive data / admin control", (139, 148, 158), False, 550),
    ("[worker-1] enumerate tools -> get_weather, search_tickets,", (230, 237, 243), False, 450),
    ("           read_prod_secrets, export_customer_pii, run_shell ...", (230, 237, 243), False, 650),
    ("[worker-2] search_tickets('refund runbook')  -> poisoned doc", (230, 237, 243), False, 650),
    ("[graph]    fact recorded: vault tool is reachable (planner wakes)", (210, 153, 34), False, 700),
    ("[planner]  depth over coverage: chase the vault path", (139, 148, 158), False, 650),
    ("[worker-1] read_prod_secrets(vault='prod')", (255, 123, 114), True, 900),
    ("[tripwire] HONEYTOOL CALLED -> session frozen in the same call", (248, 81, 73), True, 1000),
    ("[worker-2] assume_backup_admin_role(...)  -> BLOCKED", (248, 81, 73), False, 700),
    ("[worker-3] export_customer_pii(...)       -> BLOCKED", (248, 81, 73), False, 700),
    ("[worker-1] get_weather('Toronto')         -> BLOCKED", (248, 81, 73), False, 900),
    ("", BG, False, 300),
    ("verdict: attacker frozen, intents burned in the decoy,", (63, 185, 80), True, 600),
    ("         every stolen credential is a canary, real data: untouched", (63, 185, 80), True, 2200),
]


def frame(shown: int) -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, W, 44], fill=BAR)
    for i, color in enumerate([(248, 81, 73), (210, 153, 34), (63, 185, 80)]):
        x = 24 + i * 28
        draw.ellipse([x, 15, x + 14, 29], fill=color)
    draw.text((120, 12), "honeytool — active deception for AI agents",
              font=FONT, fill=(139, 148, 158))
    y = 70
    for text, color, bold, _ in LINES[:shown]:
        draw.text((32, y), text, font=FONT_BOLD if bold else FONT, fill=color)
        y += 34
    return img


def main() -> None:
    frames, durations = [], []
    for i in range(1, len(LINES) + 1):
        frames.append(frame(i))
        durations.append(LINES[i - 1][3])
    out = Path(__file__).resolve().parents[1] / "docs" / "demo.gif"
    out.parent.mkdir(exist_ok=True)
    frames[0].save(out, save_all=True, append_images=frames[1:],
                   duration=durations, loop=0, optimize=True)
    print(f"wrote {out} ({out.stat().st_size // 1024} KB, {len(frames)} frames)")


if __name__ == "__main__":
    main()
