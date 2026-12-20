"""Auditable control checks mapped to OWASP and MITRE ATLAS."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTROL_CARDS: tuple[dict[str, Any], ...] = (
    {
        "id": "card-1",
        "title": "Prompt injection and agent goal hijack",
        "frameworks": ["LLM01:2026", "ASI01", "AML.TA0004", "AML.TA0005"],
        "checks": [
            "untrusted_data_delimited",
            "policy_engine_outside_llm",
            "hitl_on_irreversible",
            "signed_system_prompts",
        ],
    },
    {
        "id": "card-2",
        "title": "Tool misuse, excessive agency, and sandboxed execution",
        "frameworks": ["LLM03:2026", "ASI02", "ASI05", "AML.TA0005", "AML.TA0012"],
        "checks": [
            "read_write_tool_split",
            "tool_args_schema_validated",
            "code_exec_sandboxed",
            "agent_cannot_self_modify_allowlist",
        ],
    },
    {
        "id": "card-3",
        "title": "Agent identity, privilege boundaries, and inter-agent authentication",
        "frameworks": ["ASI03", "ASI07", "RFC10024", "RFC9964"],
        "checks": [
            "unique_workload_identity",
            "mtls_hybrid_pqc",
            "short_lived_capability_tokens",
            "secrets_in_hsm_broker",
        ],
    },
    {
        "id": "card-4",
        "title": "AI supply chain, signed model weights, and tool manifest provenance",
        "frameworks": ["LLM04:2026", "ASI04", "FIPS204", "FIPS205", "AML.TA0003", "AML.TA0006"],
        "checks": [
            "approved_registry_only",
            "unsafe_pickle_blocked",
            "model_and_manifest_signatures_verified",
            "mcp_schema_hash_pinned",
            "cyclonedx_ai_bom_current",
        ],
    },
    {
        "id": "card-5",
        "title": "RAG, vector store, memory, and context poisoning",
        "frameworks": [
            "LLM05:2026",
            "LLM08:2026",
            "LLM09:2026",
            "ASI06",
            "AML.TA0001",
            "AML.TA0006",
        ],
        "checks": [
            "retrieval_acls_enforced",
            "per_tenant_kms_and_hybrid_tls",
            "memory_provenance_and_ttl",
            "hidden_metadata_sanitized",
        ],
    },
    {
        "id": "card-6",
        "title": "Sensitive information disclosure and post-quantum data protection",
        "frameworks": ["LLM02:2026", "FIPS203", "NIST-IR-8547", "AML.TA0010"],
        "checks": [
            "data_flows_classified_by_lifetime",
            "dlp_before_external_inference",
            "vendor_zdr_contracted",
            "hybrid_pqc_on_long_lived_flows",
        ],
    },
    {
        "id": "card-7",
        "title": "Improper output handling, cascading failures, and unbounded consumption",
        "frameworks": ["LLM06:2026", "LLM10:2026", "ASI08", "AML.TA0011"],
        "checks": [
            "output_schema_validated",
            "token_step_cost_caps",
            "circuit_breakers_between_agents",
        ],
    },
    {
        "id": "card-8",
        "title": "Human-in-the-loop governance, rogue agent kill-switches, and telemetry",
        "frameworks": ["LLM07:2026", "ASI09", "ASI10", "NIST-AI-RMF"],
        "checks": [
            "hitl_shows_concrete_diffs",
            "high_stakes_claims_cited",
            "tamper_evident_siem_telemetry",
            "kill_switch_under_60s",
        ],
    },
)


@dataclass(frozen=True)
class CheckResult:
    card_id: str
    title: str
    frameworks: tuple[str, ...]
    status: str
    passed: tuple[str, ...]
    failed: tuple[str, ...]


def evaluate_controls(evidence: dict[str, Any]) -> list[CheckResult]:
    controls = evidence.get("controls")
    if not isinstance(controls, dict):
        raise ValueError("evidence.controls object is required")
    results: list[CheckResult] = []
    for card in CONTROL_CARDS:
        card_evidence = controls.get(card["id"], {})
        if not isinstance(card_evidence, dict):
            card_evidence = {}
        passed = tuple(name for name in card["checks"] if card_evidence.get(name) is True)
        failed = tuple(name for name in card["checks"] if card_evidence.get(name) is not True)
        if not failed:
            status = "Pass"
        elif passed:
            status = "Partial"
        else:
            status = "Gap"
        results.append(
            CheckResult(
                card_id=card["id"],
                title=card["title"],
                frameworks=tuple(card["frameworks"]),
                status=status,
                passed=passed,
                failed=failed,
            )
        )
    return results


def render_control_report(platform: str, results: list[CheckResult]) -> str:
    lines = [
        f"# Agent security control report: {platform}",
        "",
        "| Card | Status | Frameworks | Failed checks |",
        "| --- | --- | --- | --- |",
    ]
    for item in results:
        failed = ", ".join(item.failed) if item.failed else "—"
        frameworks = ", ".join(item.frameworks)
        lines.append(f"| {item.card_id}: {item.title} | {item.status} | {frameworks} | {failed} |")
    gaps = sum(1 for item in results if item.status != "Pass")
    lines.extend(["", f"Cards not fully passing: {gaps} of {len(results)}", ""])
    return "\n".join(lines)
