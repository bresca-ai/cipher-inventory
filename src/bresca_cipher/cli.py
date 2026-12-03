import argparse
import json
import sys

from . import __version__
from .scan import InvalidSelection, demo as sample_inventory, scan


def render(report):
    stats = report["coverage"]
    print(f"Bresca Cipher Inventory {report['tool_version']}")
    print(f"{stats['files_scanned']} files scanned | {len(report['findings'])} observations")
    if stats["skipped"]:
        print("Skipped: " + ", ".join(f"{key}={value}" for key, value in stats["skipped"].items()))
    if stats["partial"]:
        print("Partial inventory. Review skipped inputs before drawing conclusions.")
    for finding in report["findings"]:
        # ascii() quotes control characters, terminal escapes and bidirectional text.
        print(f"\n{ascii(finding['path'])}:{finding['line']}  {finding['category']} | {finding['algorithm']}")
        print(f"  {finding['context']} | {finding['confidence']} confidence | {finding['rule_id']}")
        for field in ("evidence", "recommendation", "verification", "reference"):
            print(f"  {field.title()}: {finding[field]}")
    if not report["findings"]:
        print("No covered rule matched. Inspect the coverage and review other languages and runtime settings.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="bresca-cipher", description="Inventory selected source and configuration locally.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    live = commands.add_parser("scan", help="inspect one local directory or source file")
    live.add_argument("path")
    demo = commands.add_parser("demo", help="inspect the bundled synthetic service")
    for command in (live, demo):
        command.add_argument("--format", choices=("text", "json"), default="text")
        command.add_argument("--redact-paths", action="store_true", help="replace relative paths with stable pseudonyms")
    args = parser.parse_args(argv)
    try:
        report = sample_inventory(args.redact_paths) if args.command == "demo" else scan(args.path, args.redact_paths)
    except InvalidSelection as error:
        print(f"bresca-cipher: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        render(report)
    return 3 if report["coverage"]["partial"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
