import json
from pathlib import Path

from pqc_ai_bom.cli import main
from pqc_ai_bom.cyclonedx import build_cyclonedx
from pqc_ai_bom.ingest import load_inventory
from pqc_ai_bom.models import InventoryError
from pqc_ai_bom.prioritize import prioritize_inventory
from pqc_ai_bom.report import render_markdown


def test_cyclonedx_report_is_aligned(inventory_path):
    inventory = load_inventory(inventory_path)
    bom = build_cyclonedx(inventory)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.7"
    types = {component["type"] for component in bom["components"]}
    assert "cryptographic-asset" in types
    assert "machine-learning-model" in types
    assert "data" in types
    refs = {component["bom-ref"] for component in bom["components"]}
    assert "wl-clinical-agent" in refs
    assert "mcp-ehr" in refs


def test_markdown_summary_mentions_matrix(inventory_path):
    inventory = load_inventory(inventory_path)
    text = render_markdown(inventory, prioritize_inventory(inventory))
    assert "Data Lifetime × Agent Autonomy" in text
    assert "Tier 1" in text
    assert "harvest-now" in text.lower() or "HNDL" in text


def test_cli_generate_json_and_markdown(inventory_path, tmp_path: Path):
    json_out = tmp_path / "bom.json"
    md_out = tmp_path / "summary.md"
    assert main(["generate", str(inventory_path), "--format", "json", "-o", str(json_out)]) == 0
    assert main(["generate", str(inventory_path), "--format", "markdown", "-o", str(md_out)]) == 0
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["specVersion"] == "1.7"
    assert "Clinical documentation agent" in md_out.read_text(encoding="utf-8")


def test_cli_rejects_bad_schema(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema": "nope"}', encoding="utf-8")
    assert main(["generate", str(bad), "--format", "json"]) == 1


def test_missing_reference_fails(tmp_path: Path, inventory_path):
    raw = json.loads(inventory_path.read_text(encoding="utf-8"))
    raw["workloads"][0]["crypto_refs"].append("does-not-exist")
    path = tmp_path / "broken.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    try:
        load_inventory(path)
        raise AssertionError("expected InventoryError")
    except InventoryError as exc:
        assert "does-not-exist" in str(exc)
