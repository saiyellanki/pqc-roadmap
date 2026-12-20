from pathlib import Path

from agent_security.cli import main
from agent_security.controls import CONTROL_CARDS, evaluate_controls

ROOT = Path(__file__).resolve().parent.parent


def test_eight_control_cards_are_mapped():
    assert len(CONTROL_CARDS) == 8
    frameworks = {item for card in CONTROL_CARDS for item in card["frameworks"]}
    assert "LLM01:2026" in frameworks
    assert "ASI01" in frameworks
    assert "AML.TA0004" in frameworks


def test_tier1_evidence_passes():
    import json

    evidence = json.loads((ROOT / "examples" / "controls" / "tier1-platform.json").read_text())
    results = evaluate_controls(evidence)
    assert all(item.status == "Pass" for item in results)
    evidence_path = ROOT / "examples" / "controls" / "tier1-platform.json"
    assert main(["check-controls", str(evidence_path)]) == 0


def test_gapped_evidence_reports_partial_and_gap():
    import json

    evidence = json.loads((ROOT / "examples" / "controls" / "gapped-platform.json").read_text())
    results = {item.card_id: item.status for item in evaluate_controls(evidence)}
    assert results["card-1"] == "Partial"
    assert results["card-2"] == "Gap"
    assert results["card-3"] == "Gap"
    evidence_path = ROOT / "examples" / "controls" / "gapped-platform.json"
    assert main(["check-controls", str(evidence_path)]) == 2
