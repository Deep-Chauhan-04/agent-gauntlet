#!/usr/bin/env python3
"""Small stdlib wrapper for running Agent Gauntlet checks, suites, and diffs."""

from __future__ import annotations

import importlib.util
import subprocess
import sys


def _has_package() -> bool:
    return importlib.util.find_spec("agent_gauntlet") is not None


def _cmd_check() -> int:
    if sys.version_info < (3, 10):
        print(f"ERROR: Python 3.10+ required (found {sys.version.split()[0]}).")
        return 1
    if not _has_package():
        print(
            "Agent Gauntlet is not installed in this Python environment.\n"
            "Install it with:\n"
            "  git clone https://github.com/Deep-Chauhan-04/agent-gauntlet.git\n"
            "  cd agent-gauntlet && pip install -e ."
        )
        return 2
    print(f"OK: agent_gauntlet is available on Python {sys.version.split()[0]}.")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(
            "Usage:\n"
            "  python scripts/run_gauntlet.py check\n"
            "  python scripts/run_gauntlet.py run [agent_gauntlet.cli flags...]\n"
            "  python scripts/run_gauntlet.py diff <before.json> <after.json> [--fail-on-regression]"
        )
        return 0

    sub = args[0]
    rest = args[1:]

    if sub == "check":
        return _cmd_check()

    if not _has_package():
        return _cmd_check()

    if sub == "run":
        return subprocess.call([sys.executable, "-m", "agent_gauntlet.cli", *rest])

    if sub == "diff":
        return subprocess.call([sys.executable, "-m", "agent_gauntlet.cli", "diff", *rest])

    print(f"Unknown subcommand '{sub}'. Expected: check | run | diff")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
