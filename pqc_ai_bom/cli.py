"""Command-line interface for the unified CBOM + AI/ML-BOM toolkit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pqc_ai_bom.cyclonedx import build_cyclonedx
from pqc_ai_bom.ingest import load_inventory
from pqc_ai_bom.models import InventoryError
from pqc_ai_bom.prioritize import prioritize_inventory
from pqc_ai_bom.report import render_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-ai-bom",
        description=(
            "Ingest a cryptographic and AI/agent inventory and emit a unified "
            "CycloneDX-aligned BOM plus a Data Lifetime × Agent Autonomy summary."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    generate = sub.add_parser("generate", help="Generate CycloneDX JSON and/or Markdown")
    generate.add_argument("inventory", help="Path to inventory JSON")
    generate.add_argument(
        "--format",
        choices=("json", "markdown", "both"),
        default="both",
        help="Output format (default: both)",
    )
    generate.add_argument("-o", "--output", help="Output file for json or markdown")
    generate.add_argument("--out-dir", help="Directory for both outputs")

    prioritize = sub.add_parser("prioritize", help="Print the prioritization summary")
    prioritize.add_argument("inventory", help="Path to inventory JSON")
    prioritize.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
    )
    return parser


def _write(path: Path | None, content: str) -> None:
    if path is None:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        inventory = load_inventory(args.inventory)
        priorities = prioritize_inventory(inventory)
    except (InventoryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.command == "prioritize":
        if args.format == "json":
            payload = [
                {
                    "bom_ref": item.workload.bom_ref,
                    "name": item.workload.name,
                    "tier": item.tier,
                    "tier_name": item.tier_name,
                    "hndl_exposure": item.hndl_exposure,
                    "findings": list(item.findings),
                }
                for item in priorities
            ]
            _write(None, json.dumps(payload, indent=2))
        else:
            _write(None, render_markdown(inventory, priorities))
        return 0

    bom = build_cyclonedx(inventory, priorities)
    markdown = render_markdown(inventory, priorities)
    json_text = json.dumps(bom, indent=2) + "\n"

    if args.format == "both":
        out_dir = Path(args.out_dir or ".")
        _write(out_dir / "unified-bom.cdx.json", json_text)
        _write(out_dir / "prioritization.md", markdown)
        print(f"wrote {out_dir / 'unified-bom.cdx.json'}", file=sys.stderr)
        print(f"wrote {out_dir / 'prioritization.md'}", file=sys.stderr)
        return 0

    output = Path(args.output) if args.output else None
    if args.format == "json":
        _write(output, json_text)
    else:
        _write(output, markdown)
    return 0
