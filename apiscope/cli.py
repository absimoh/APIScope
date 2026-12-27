"""Command-line interface for APIScope."""

import argparse
from pathlib import Path
import sys

from . import __version__
from .parser import SpecError, load_spec
from .report import to_html, to_json, to_text
from .rules import analyze_spec


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apiscope",
        description="Review a local OpenAPI 3.x JSON document for common security design issues.",
    )
    parser.add_argument("spec", help="Path to a local OpenAPI 3.x JSON file")
    parser.add_argument(
        "--format",
        choices=("text", "json", "html"),
        default="text",
        help="Report format (default: text)",
    )
    parser.add_argument("--output", type=Path, help="Save report to a file")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        spec = load_spec(args.spec)
        findings = analyze_spec(spec)
        renderer = {"text": to_text, "json": to_json, "html": to_html}[args.format]
        report = renderer(str(args.spec), findings)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(report + "\n", encoding="utf-8")
            print(f"Report saved to: {args.output}")
        else:
            print(report)
        return 0
    except (SpecError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
