"""Unified CLI.

    honeytool demo [--mode shadow|enforce]
    honeytool bench [--out BENCHMARK.md]
    honeytool serve [--mode shadow|enforce] [--log FILE]
    honeytool wrap [--mode shadow|enforce] [--log FILE] -- <upstream...>
"""

from __future__ import annotations

import sys

from . import __version__

USAGE = """honeytool — active deception for AI agents

Usage:
  honeytool demo [--mode shadow|enforce] [--out DIR]
  honeytool bench [--out FILE]
  honeytool serve [--mode shadow|enforce] [--log FILE]
  honeytool wrap [--mode shadow|enforce] [--log FILE] -- <upstream command...>
  honeytool --version
"""


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if argv[0] in ("-V", "--version"):
        print(f"honeytool {__version__}")
        return 0

    command, rest = argv[0], argv[1:]
    if command == "demo":
        from .demo import main as demo_main
        return demo_main(rest)
    if command == "bench":
        from .bench import main as bench_main
        return bench_main(rest)
    if command == "serve":
        from .server import main as server_main
        return server_main(rest)
    if command == "wrap":
        from .gateway import main as gateway_main
        return gateway_main(rest)
    print(f"unknown command: {command}\n\n{USAGE}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
