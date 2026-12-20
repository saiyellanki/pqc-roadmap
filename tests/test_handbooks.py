import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXPECTED = {
    "pqc-oqs-lab-operators-handbook.pdf": "ed630e24848359c8b41f75392e7b3bdd",
    "pqc-ai-agent-audit-readiness-checklist.pdf": "0a5da1acdb50b2a5f67776f45d3aa402",
}


def test_handbook_pdfs_match_zenodo_md5():
    for name, expected in EXPECTED.items():
        path = ROOT / "docs" / "handbooks" / name
        digest = hashlib.md5(path.read_bytes()).hexdigest()
        assert digest == expected, f"{name} MD5 {digest} != {expected}"
