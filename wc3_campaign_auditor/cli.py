"""Unified CLI entrypoint for wc3-campaign-auditor."""
from __future__ import annotations

import argparse
import sys

from . import __version__, gamecache_lineage, gameplay_logic_audit


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wc3-audit",
        description="Static gameplay-logic and GameCache lineage auditors for Warcraft III (.w3n / .w3x / .w3m).",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="subcommand", required=True)

    sub.add_parser(
        "logic",
        add_help=False,
        help="Run the 5-category gameplay-logic static auditor (--w3n / --map / --selftest).",
    )
    sub.add_parser(
        "gamecache",
        add_help=False,
        help="Run the campaign GameCache lineage & anomaly auditor (--w3n / --out-dir).",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list or args_list[0] in ("-h", "--help", "--version"):
        build_parser().parse_args(args_list)
        return 0

    cmd, rest = args_list[0], args_list[1:]
    old_argv = sys.argv
    try:
        if cmd == "logic":
            sys.argv = ["wc3-audit logic", *rest]
            return int(gameplay_logic_audit.main() or 0)
        if cmd == "gamecache":
            sys.argv = ["wc3-audit gamecache", *rest]
            gamecache_lineage.main()
            return 0
    finally:
        sys.argv = old_argv

    build_parser().error(f"Unknown subcommand: {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
