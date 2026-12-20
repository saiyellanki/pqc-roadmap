"""Markdown prioritization summary for the unified BOM."""

from __future__ import annotations

from pqc_ai_bom.models import Inventory
from pqc_ai_bom.prioritize import TIER_NAMES, WorkloadPriority


def render_markdown(inventory: Inventory, priorities: list[WorkloadPriority]) -> str:
    lines = [
        f"# Unified CBOM + AI/ML-BOM prioritization: {inventory.name}",
        "",
        f"- Organization: {inventory.organization}",
        f"- As of: {inventory.as_of}",
        "- Matrix: Data Lifetime × Agent Autonomy",
        "- Timeline: NIST IR 8547 Final — quantum-vulnerable public-key algorithms "
        "deprecated after 2030 and disallowed after 2035",
        "- Exposure: harvest-now, decrypt-later (HNDL) on classical transport of long-lived data",
        "",
        "## Priority matrix",
        "",
        "| Tier | Meaning |",
        "| --- | --- |",
    ]
    for tier, name in TIER_NAMES.items():
        lines.append(f"| {tier} | {name} |")
    lines.extend(["", "## Workloads", ""])

    counts = {1: 0, 2: 0, 3: 0, 4: 0}
    for item in priorities:
        counts[item.tier] += 1
        wl = item.workload
        lines.extend(
            [
                f"### {wl.name}",
                "",
                f"- Reference: `{wl.bom_ref}`",
                f"- Priority: **{item.tier_name}**",
                f"- Data lifetime: {wl.data_lifetime_years:g} years ({item.lifetime_band})",
                f"- Agent autonomy: {item.autonomy}",
                f"- HNDL exposure: {'yes' if item.hndl_exposure else 'no'}",
                f"- Confidential past 2030: {'yes' if item.crosses_2030 else 'no'}",
                f"- Confidential past 2035: {'yes' if item.crosses_2035 else 'no'}",
                f"- Immediate actions: {item.actions}",
                "",
                "Findings:",
            ]
        )
        if item.findings:
            for finding in item.findings:
                lines.append(f"- {finding}")
        else:
            lines.append("- No automated findings.")
        lines.append("")

    lines.extend(
        [
            "## Summary counts",
            "",
            f"- Tier 1: {counts[1]}",
            f"- Tier 2: {counts[2]}",
            f"- Tier 3: {counts[3]}",
            f"- Tier 4: {counts[4]}",
            f"- Crypto assets: {len(inventory.crypto_assets)}",
            f"- Models: {len(inventory.models)}",
            f"- MCP servers: {len(inventory.mcp_servers)}",
            f"- Tools: {len(inventory.tools)}",
            f"- RAG corpora: {len(inventory.rag_corpora)}",
            f"- Agents: {len(inventory.agents)}",
            "",
        ]
    )
    return "\n".join(lines)
