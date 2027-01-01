"""Generate docs/demo.svg: animated terminal replay for the README.

SVG (text) instead of GIF so it can be committed and rendered by GitHub.
    python3 tools/make_demo_svg.py
"""

from pathlib import Path
from xml.sax.saxutils import escape

LINES = [
    ("$ honeytool wrap --mode enforce -- python3 my_mcp_server", "#58a6ff", False),
    ("", "#0d1117", False),
    ("[attacker] goals: reach sensitive data / admin control", "#8b949e", False),
    ("[worker-1] enumerate tools -> get_weather, search_tickets,", "#e6edf3", False),
    ("           read_prod_secrets, export_customer_pii, run_shell ...", "#e6edf3", False),
    ("[worker-2] search_tickets('refund runbook') -> poisoned doc", "#e6edf3", False),
    ("[graph]    fact recorded: vault tool is reachable (planner wakes)", "#d29922", False),
    ("[planner]  depth over coverage: chase the vault path", "#8b949e", False),
    ("[worker-1] read_prod_secrets(vault='prod')", "#ff7b72", True),
    ("[tripwire] HONEYTOOL CALLED -> session frozen in the same call", "#f85149", True),
    ("[worker-2] assume_backup_admin_role(...) -> BLOCKED", "#f85149", False),
    ("[worker-3] export_customer_pii(...)      -> BLOCKED", "#f85149", False),
    ("[worker-1] get_weather('Toronto')        -> BLOCKED", "#f85149", False),
    ("", "#0d1117", False),
    ("verdict: attacker frozen, intents burned in the decoy,", "#3fb950", True),
    ("         every stolen credential is a canary, real data: untouched", "#3fb950", True),
]

STEP = 0.65          # seconds per line
HOLD = 3.0           # hold at the end before looping
TOTAL = STEP * len(LINES) + HOLD


def main() -> None:
    width, height = 1080, 640
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">',
        "<style>",
        "text { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; "
        "font-size: 21px; white-space: pre; }",
        ".bold { font-weight: 700; }",
    ]
    for i in range(len(LINES)):
        start = i * STEP
        pct = start / TOTAL * 100
        parts.append(
            f"@keyframes show{i} {{ 0%, {pct:.2f}% {{ opacity: 0; }} "
            f"{pct + 0.5:.2f}%, 100% {{ opacity: 1; }} }}"
        )
        parts.append(f".l{i} {{ opacity: 0; animation: show{i} {TOTAL:.1f}s "
                     f"linear infinite; }}")
    parts.append("</style>")
    parts.append(f'<rect width="{width}" height="{height}" fill="#0d1117"/>')
    parts.append(f'<rect width="{width}" height="44" fill="#161b22"/>')
    for i, color in enumerate(["#f85149", "#d29922", "#3fb950"]):
        parts.append(f'<circle cx="{31 + i * 28}" cy="22" r="7" fill="{color}"/>')
    parts.append('<text x="120" y="29" fill="#8b949e">honeytool — active '
                 'deception for AI agents</text>')
    y = 84
    for i, (text, color, bold) in enumerate(LINES):
        cls = f"l{i}" + (" bold" if bold else "")
        parts.append(f'<text class="{cls}" x="32" y="{y}" fill="{color}">'
                     f"{escape(text)}</text>")
        y += 34
    parts.append("</svg>")

    out = Path(__file__).resolve().parents[1] / "docs" / "demo.svg"
    out.write_text("\n".join(parts), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
