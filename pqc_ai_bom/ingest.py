"""Load and validate unified CBOM + AI/ML-BOM inventory documents."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pqc_ai_bom.models import (
    AgentAsset,
    CryptoAsset,
    Inventory,
    InventoryError,
    McpServer,
    ModelAsset,
    RagCorpus,
    ToolAsset,
    Workload,
)
from pqc_ai_bom.prioritize import normalize_autonomy


def load_inventory(path: str | Path) -> Inventory:
    source = Path(path)
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise InventoryError(f"inventory file not found: {source}") from exc
    except json.JSONDecodeError as exc:
        raise InventoryError(f"inventory is not valid JSON: {exc}") from exc
    return parse_inventory(raw)


def parse_inventory(raw: dict[str, Any]) -> Inventory:
    if not isinstance(raw, dict):
        raise InventoryError("inventory root must be a JSON object")
    if raw.get("schema") != "pqc-ai-bom-inventory/1.0":
        raise InventoryError("schema must be 'pqc-ai-bom-inventory/1.0'")
    metadata = raw.get("metadata")
    if not isinstance(metadata, dict):
        raise InventoryError("metadata object is required")
    name = metadata.get("name")
    as_of = metadata.get("as_of")
    if not name or not as_of:
        raise InventoryError("metadata.name and metadata.as_of are required")

    inventory = Inventory(
        name=str(name),
        as_of=str(as_of),
        organization=str(metadata.get("organization", "Unspecified")),
        crypto_assets=tuple(CryptoAsset.from_dict(item) for item in raw.get("crypto_assets", [])),
        models=tuple(ModelAsset.from_dict(item) for item in raw.get("models", [])),
        mcp_servers=tuple(McpServer.from_dict(item) for item in raw.get("mcp_servers", [])),
        tools=tuple(ToolAsset.from_dict(item) for item in raw.get("tools", [])),
        rag_corpora=tuple(RagCorpus.from_dict(item) for item in raw.get("rag_corpora", [])),
        agents=tuple(AgentAsset.from_dict(item) for item in raw.get("agents", [])),
        workloads=tuple(Workload.from_dict(item) for item in raw.get("workloads", [])),
    )
    if not inventory.workloads:
        raise InventoryError("at least one workload is required")
    index = inventory.index()
    for workload in inventory.workloads:
        normalize_autonomy(workload.autonomy)
        for ref in (
            *workload.crypto_refs,
            *workload.model_refs,
            *workload.mcp_refs,
            *workload.tool_refs,
            *workload.rag_refs,
            *workload.agent_refs,
        ):
            if ref not in index:
                raise InventoryError(f"{workload.bom_ref}: unknown reference '{ref}'")
    return inventory
