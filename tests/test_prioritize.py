from pqc_ai_bom.ingest import load_inventory
from pqc_ai_bom.prioritize import matrix_tier, prioritize_inventory


def test_matrix_covers_four_tiers():
    assert matrix_tier(25, "high") == 1
    assert matrix_tier(10, "low") == 2
    assert matrix_tier(1, "high") == 3
    assert matrix_tier(1, "low") == 4


def test_medium_lifetime_uses_long_lived_column():
    assert matrix_tier(5, "high") == 1
    assert matrix_tier(5, "read-only") == 2


def test_enterprise_fixture_ranks_all_tiers(inventory_path):
    inventory = load_inventory(inventory_path)
    ranked = prioritize_inventory(inventory)
    tiers = {item.workload.bom_ref: item.tier for item in ranked}
    assert tiers["wl-clinical-agent"] == 1
    assert tiers["wl-records-rag"] == 2
    assert tiers["wl-devops-agent"] == 3
    assert tiers["wl-public-qa"] == 4
    clinical = next(item for item in ranked if item.workload.bom_ref == "wl-clinical-agent")
    assert clinical.hndl_exposure is True
    assert clinical.crosses_2030 is True
    assert any(
        "RSA" in finding or "rsa" in finding.lower() or "1024" in finding
        for finding in clinical.findings
    )
