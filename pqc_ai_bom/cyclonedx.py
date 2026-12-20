"""Emit a CycloneDX 1.7-aligned unified CBOM + AI/ML-BOM document."""

from __future__ import annotations

import uuid
from typing import Any

from pqc_ai_bom.classify import classify_algorithm
from pqc_ai_bom.models import Inventory
from pqc_ai_bom.prioritize import WorkloadPriority, prioritize_inventory

NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


def _serial(inventory: Inventory) -> str:
    return f"urn:uuid:{uuid.uuid5(NAMESPACE, inventory.name + '|' + inventory.as_of)}"


def _prop(name: str, value: Any) -> dict[str, str]:
    return {"name": name, "value": str(value)}


def _crypto_component(asset: Any) -> dict[str, Any]:
    classified = classify_algorithm(asset.named_group or asset.algorithm, asset.key_size)
    component: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": asset.bom_ref,
        "name": asset.name,
        "cryptoProperties": {
            "assetType": asset.asset_type,
        },
        "properties": [
            _prop("pqc:algorithm", asset.algorithm),
            _prop("pqc:family", classified.family),
            _prop("pqc:quantumVulnerable", classified.quantum_vulnerable),
            _prop("pqc:hybrid", classified.hybrid),
            _prop("pqc:notes", classified.notes),
        ],
    }
    crypto = component["cryptoProperties"]
    if asset.asset_type == "protocol":
        crypto["protocolProperties"] = {
            "type": (asset.protocol or "tls").lower(),
            "version": asset.protocol_version or "unknown",
            "cipherSuites": [
                {
                    "name": asset.named_group or asset.algorithm,
                    "algorithms": [asset.algorithm],
                }
            ],
        }
    else:
        crypto["algorithmProperties"] = {
            "primitive": (
                "kem" if classified.hybrid or "kem" in asset.algorithm.lower() else "other"
            ),
            "parameterSetIdentifier": asset.algorithm,
        }
    if asset.library:
        component["properties"].append(_prop("pqc:library", asset.library))
    if asset.library_version:
        component["properties"].append(_prop("pqc:libraryVersion", asset.library_version))
    if asset.location:
        component["properties"].append(_prop("pqc:location", asset.location))
    return component


def build_cyclonedx(
    inventory: Inventory, priorities: list[WorkloadPriority] | None = None
) -> dict[str, Any]:
    ranked = priorities if priorities is not None else prioritize_inventory(inventory)
    components: list[dict[str, Any]] = []

    for asset in inventory.crypto_assets:
        components.append(_crypto_component(asset))

    for model in inventory.models:
        components.append(
            {
                "type": "machine-learning-model",
                "bom-ref": model.bom_ref,
                "name": model.name,
                "version": model.version,
                "hashes": [{"alg": "SHA-256", "content": model.digest_sha256}],
                "properties": [
                    _prop("pqc:serialization", model.serialization),
                    _prop("pqc:signed", model.signed),
                    _prop("pqc:signatureAlgorithm", model.signature_algorithm or "none"),
                    _prop("pqc:supplier", model.supplier or "unspecified"),
                ],
            }
        )

    for server in inventory.mcp_servers:
        components.append(
            {
                "type": "application",
                "bom-ref": server.bom_ref,
                "name": server.name,
                "properties": [
                    _prop("pqc:assetKind", "mcp-server"),
                    _prop("pqc:endpoint", server.endpoint),
                    _prop("pqc:signedManifest", server.signed_manifest),
                    _prop("pqc:hashPinned", server.hash_pinned),
                    _prop("pqc:transport", server.transport),
                ],
            }
        )

    for tool in inventory.tools:
        components.append(
            {
                "type": "application",
                "bom-ref": tool.bom_ref,
                "name": tool.name,
                "properties": [
                    _prop("pqc:assetKind", "agent-tool"),
                    _prop("pqc:scope", tool.scope),
                    _prop("pqc:requiresApproval", tool.requires_approval),
                    _prop("pqc:sandboxed", tool.sandboxed),
                ],
            }
        )

    for corpus in inventory.rag_corpora:
        components.append(
            {
                "type": "data",
                "bom-ref": corpus.bom_ref,
                "name": corpus.name,
                "properties": [
                    _prop("pqc:assetKind", "rag-corpus"),
                    _prop("pqc:confidentialityYears", corpus.confidentiality_years),
                    _prop("pqc:tenantAcl", corpus.tenant_acl),
                    _prop("pqc:encryptedAtRest", corpus.encrypted_at_rest),
                    _prop("pqc:transportGroup", corpus.transport_group or "unspecified"),
                ],
            }
        )

    for agent in inventory.agents:
        components.append(
            {
                "type": "application",
                "bom-ref": agent.bom_ref,
                "name": agent.name,
                "properties": [
                    _prop("pqc:assetKind", "ai-agent"),
                    _prop("pqc:autonomy", agent.autonomy),
                    _prop("pqc:workloadIdentity", agent.workload_identity),
                    _prop("pqc:ambientSecrets", agent.ambient_secrets),
                    _prop("pqc:killSwitch", agent.kill_switch),
                ],
            }
        )

    dependencies = []
    for item in ranked:
        workload = item.workload
        depends = [
            *workload.crypto_refs,
            *workload.model_refs,
            *workload.mcp_refs,
            *workload.tool_refs,
            *workload.rag_refs,
            *workload.agent_refs,
        ]
        components.append(
            {
                "type": "application",
                "bom-ref": workload.bom_ref,
                "name": workload.name,
                "properties": [
                    _prop("pqc:assetKind", "ai-workload"),
                    _prop("pqc:dataLifetimeYears", workload.data_lifetime_years),
                    _prop("pqc:autonomy", item.autonomy),
                    _prop("pqc:lifetimeBand", item.lifetime_band),
                    _prop("pqc:priorityTier", item.tier),
                    _prop("pqc:hndlExposure", item.hndl_exposure),
                    _prop("pqc:crosses2030", item.crosses_2030),
                    _prop("pqc:crosses2035", item.crosses_2035),
                ],
            }
        )
        dependencies.append({"ref": workload.bom_ref, "dependsOn": depends})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": _serial(inventory),
        "version": 1,
        "metadata": {
            "timestamp": f"{inventory.as_of}T00:00:00Z",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqc-ai-bom",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": inventory.name,
                "bom-ref": "inventory-root",
            },
            "properties": [
                _prop("pqc:organization", inventory.organization),
                _prop("pqc:nistIr8547", "deprecate-after-2030;disallow-after-2035"),
                _prop("pqc:matrix", "data-lifetime-x-agent-autonomy"),
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }
