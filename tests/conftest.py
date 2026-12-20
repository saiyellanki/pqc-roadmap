from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def repo_root() -> Path:
    return ROOT


@pytest.fixture
def inventory_path(repo_root: Path) -> Path:
    return repo_root / "examples" / "inventory-enterprise.json"
