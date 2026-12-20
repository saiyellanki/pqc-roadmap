"""Data Lifetime × Agent Autonomy prioritization matrix."""

from __future__ import annotations

from dataclasses import dataclass

from pqc_ai_bom.classify import (
    NIST_IR_8547_DEPRECATE_YEAR,
    NIST_IR_8547_DISALLOW_YEAR,
    classify_algorithm,
    confidentiality_crosses_milestone,
)
from pqc_ai_bom.models import Inventory, Workload

HIGH_AUTONOMY = {
    "high",
    "autonomous",
    "write",
    "code-execution",
    "multi-agent",
    "external-action",
}
LOW_AUTONOMY = {"low", "read-only", "assistive", "summarization", "qa"}

TIER_ACTIONS = {
    1: (
        "Mandatory hybrid PQC TLS (X25519MLKEM768), HSM-brokered secrets, "
        "ML-DSA signed manifests, strict HITL gates, full CBOM + AI/ML-BOM, kill-switch."
    ),
    2: (
        "Hybrid PQC TLS on ingestion/inference/vector DBs, DLP redaction, vendor ZDR, "
        "document-level retrieval ACLs, CBOM + AI/ML-BOM."
    ),
    3: (
        "Sandboxed execution, least-privilege scoped tokens, signed tool manifests, "
        "deterministic policy engine, circuit breakers, kill-switch."
    ),
    4: "Baseline TLS 1.3, prompt/output logging, token/cost quotas, periodic inventory review.",
}

TIER_NAMES = {
    1: "Tier 1 — Act first (Critical)",
    2: "Tier 2 — Protect data (High PQC)",
    3: "Tier 3 — Contain blast radius (High Agentic)",
    4: "Tier 4 — Standard baseline (Monitor)",
}


def normalize_autonomy(value: str) -> str:
    token = value.strip().lower().replace("_", "-")
    if token in HIGH_AUTONOMY:
        return "high"
    if token in LOW_AUTONOMY:
        return "low"
    raise ValueError(f"unsupported autonomy value '{value}'")


def lifetime_band(years: float) -> str:
    if years >= 7:
        return "long"
    if years >= 2:
        return "medium"
    return "short"


def matrix_tier(lifetime_years: float, autonomy: str) -> int:
    """Map a workload onto the published 4-tier matrix.

    Long-lived data is confidentiality of 7 years or more. Medium-lived data
    (2–7 years) is treated as long-lived when autonomy is low only if the
    record remains confidential; for the published matrix, medium data is
    scored with the long-lived column because harvest-now-decrypt-later
    exposure still applies through the NIST IR 8547 window.
    """
    band = lifetime_band(lifetime_years)
    auto = normalize_autonomy(autonomy)
    long_lived = band in {"long", "medium"}
    if long_lived and auto == "high":
        return 1
    if long_lived and auto == "low":
        return 2
    if auto == "high":
        return 3
    return 4


@dataclass(frozen=True)
class WorkloadPriority:
    workload: Workload
    tier: int
    tier_name: str
    lifetime_band: str
    autonomy: str
    hndl_exposure: bool
    quantum_vulnerable_refs: tuple[str, ...]
    crosses_2030: bool
    crosses_2035: bool
    actions: str
    findings: tuple[str, ...]


def _crypto_findings(
    inventory: Inventory, workload: Workload
) -> tuple[bool, tuple[str, ...], list[str]]:
    findings: list[str] = []
    vulnerable: list[str] = []
    index = {asset.bom_ref: asset for asset in inventory.crypto_assets}
    hndl = False
    for ref in workload.crypto_refs:
        asset = index.get(ref)
        if asset is None:
            findings.append(f"Missing crypto asset '{ref}'.")
            continue
        classified = classify_algorithm(asset.named_group or asset.algorithm, asset.key_size)
        if classified.retire_now:
            findings.append(f"{asset.name}: retire {asset.algorithm} immediately.")
            vulnerable.append(ref)
            hndl = True
        elif classified.quantum_vulnerable:
            findings.append(
                f"{asset.name}: {asset.algorithm} is quantum-vulnerable "
                f"(NIST IR 8547 deprecate after {NIST_IR_8547_DEPRECATE_YEAR}, "
                f"disallow after {NIST_IR_8547_DISALLOW_YEAR})."
            )
            vulnerable.append(ref)
            hndl = True
        elif classified.hybrid or classified.pqc:
            findings.append(f"{asset.name}: {asset.algorithm} is PQC-ready.")
    return hndl, tuple(vulnerable), findings


def _ai_findings(inventory: Inventory, workload: Workload) -> list[str]:
    findings: list[str] = []
    models = {item.bom_ref: item for item in inventory.models}
    mcps = {item.bom_ref: item for item in inventory.mcp_servers}
    tools = {item.bom_ref: item for item in inventory.tools}
    rags = {item.bom_ref: item for item in inventory.rag_corpora}
    agents = {item.bom_ref: item for item in inventory.agents}

    for ref in workload.model_refs:
        model = models.get(ref)
        if model is None:
            findings.append(f"Missing model '{ref}'.")
            continue
        if model.serialization.lower() in {"pickle", "pkl", "pytorch-pickle"}:
            findings.append(f"{model.name}: unsafe serialization '{model.serialization}'.")
        if not model.signed:
            findings.append(f"{model.name}: model artifact is unsigned.")
        elif model.signature_algorithm:
            classified = classify_algorithm(model.signature_algorithm)
            if classified.quantum_vulnerable:
                findings.append(
                    f"{model.name}: signature algorithm {model.signature_algorithm} "
                    "should migrate to ML-DSA-65 or a hybrid dual signature."
                )

    for ref in workload.mcp_refs:
        server = mcps.get(ref)
        if server is None:
            findings.append(f"Missing MCP server '{ref}'.")
            continue
        if not server.signed_manifest:
            findings.append(f"{server.name}: MCP tool manifest is unsigned.")
        if not server.hash_pinned:
            findings.append(f"{server.name}: MCP schema is not hash-pinned (rug-pull risk).")

    for ref in workload.tool_refs:
        tool = tools.get(ref)
        if tool is None:
            findings.append(f"Missing tool '{ref}'.")
            continue
        if tool.scope.lower() not in {"read-only", "readonly"} and not tool.requires_approval:
            findings.append(f"{tool.name}: state-changing tool lacks HITL approval.")
        if "exec" in tool.scope.lower() and not tool.sandboxed:
            findings.append(f"{tool.name}: code execution is not sandboxed.")

    for ref in workload.rag_refs:
        corpus = rags.get(ref)
        if corpus is None:
            findings.append(f"Missing RAG corpus '{ref}'.")
            continue
        if not corpus.tenant_acl:
            findings.append(f"{corpus.name}: retrieval ACLs are not enforced.")
        if corpus.confidentiality_years >= 7 and not corpus.encrypted_at_rest:
            findings.append(f"{corpus.name}: long-lived corpus is not encrypted at rest.")
        if corpus.transport_group:
            classified = classify_algorithm(corpus.transport_group)
            if classified.quantum_vulnerable and corpus.confidentiality_years >= 2:
                findings.append(
                    f"{corpus.name}: RAG transport {corpus.transport_group} is HNDL-exposed."
                )

    for ref in workload.agent_refs:
        agent = agents.get(ref)
        if agent is None:
            findings.append(f"Missing agent '{ref}'.")
            continue
        if not agent.workload_identity:
            findings.append(f"{agent.name}: missing short-lived workload identity.")
        if agent.ambient_secrets:
            findings.append(f"{agent.name}: ambient secrets are present in the agent runtime.")
        if normalize_autonomy(agent.autonomy) == "high" and not agent.kill_switch:
            findings.append(f"{agent.name}: high-autonomy agent has no tested kill-switch.")

    return findings


def prioritize_inventory(inventory: Inventory) -> list[WorkloadPriority]:
    as_of_year = int(inventory.as_of[:4])
    ranked: list[WorkloadPriority] = []
    for workload in inventory.workloads:
        hndl, vulnerable, crypto_findings = _crypto_findings(inventory, workload)
        findings = crypto_findings + _ai_findings(inventory, workload)
        crosses_2030 = confidentiality_crosses_milestone(
            as_of_year, workload.data_lifetime_years, NIST_IR_8547_DEPRECATE_YEAR
        )
        crosses_2035 = confidentiality_crosses_milestone(
            as_of_year, workload.data_lifetime_years, NIST_IR_8547_DISALLOW_YEAR
        )
        if hndl and crosses_2030:
            findings.append(
                "Harvest-now-decrypt-later: classical transport protects data that "
                f"remains confidential past {NIST_IR_8547_DEPRECATE_YEAR}."
            )
        tier = matrix_tier(workload.data_lifetime_years, workload.autonomy)
        ranked.append(
            WorkloadPriority(
                workload=workload,
                tier=tier,
                tier_name=TIER_NAMES[tier],
                lifetime_band=lifetime_band(workload.data_lifetime_years),
                autonomy=normalize_autonomy(workload.autonomy),
                hndl_exposure=hndl and workload.data_lifetime_years >= 2,
                quantum_vulnerable_refs=vulnerable,
                crosses_2030=crosses_2030,
                crosses_2035=crosses_2035,
                actions=TIER_ACTIONS[tier],
                findings=tuple(findings),
            )
        )
    ranked.sort(
        key=lambda item: (item.tier, -item.workload.data_lifetime_years, item.workload.name)
    )
    return ranked
