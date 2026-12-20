"""Typed inventory records for the unified CBOM + AI/ML-BOM toolkit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class InventoryError(ValueError):
    """Raised when an inventory document is missing required fields or is inconsistent."""


def _require(mapping: dict[str, Any], key: str, context: str) -> Any:
    if key not in mapping or mapping[key] in (None, ""):
        raise InventoryError(f"{context}: missing required field '{key}'")
    return mapping[key]


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise InventoryError("expected a list")
    return value


@dataclass(frozen=True)
class CryptoAsset:
    bom_ref: str
    name: str
    asset_type: str
    algorithm: str
    protocol: str | None = None
    protocol_version: str | None = None
    named_group: str | None = None
    key_size: int | None = None
    library: str | None = None
    library_version: str | None = None
    location: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CryptoAsset:
        ref = str(_require(raw, "bom_ref", "crypto_asset"))
        return cls(
            bom_ref=ref,
            name=str(_require(raw, "name", ref)),
            asset_type=str(raw.get("asset_type", "algorithm")),
            algorithm=str(_require(raw, "algorithm", ref)),
            protocol=raw.get("protocol"),
            protocol_version=raw.get("protocol_version"),
            named_group=raw.get("named_group"),
            key_size=raw.get("key_size"),
            library=raw.get("library"),
            library_version=raw.get("library_version"),
            location=raw.get("location"),
        )


@dataclass(frozen=True)
class ModelAsset:
    bom_ref: str
    name: str
    version: str
    digest_sha256: str
    serialization: str
    signed: bool
    signature_algorithm: str | None = None
    supplier: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ModelAsset:
        ref = str(_require(raw, "bom_ref", "model"))
        return cls(
            bom_ref=ref,
            name=str(_require(raw, "name", ref)),
            version=str(raw.get("version", "unspecified")),
            digest_sha256=str(_require(raw, "digest_sha256", ref)),
            serialization=str(raw.get("serialization", "unknown")),
            signed=bool(raw.get("signed", False)),
            signature_algorithm=raw.get("signature_algorithm"),
            supplier=raw.get("supplier"),
        )


@dataclass(frozen=True)
class McpServer:
    bom_ref: str
    name: str
    endpoint: str
    signed_manifest: bool
    hash_pinned: bool
    transport: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> McpServer:
        ref = str(_require(raw, "bom_ref", "mcp_server"))
        return cls(
            bom_ref=ref,
            name=str(_require(raw, "name", ref)),
            endpoint=str(raw.get("endpoint", "")),
            signed_manifest=bool(raw.get("signed_manifest", False)),
            hash_pinned=bool(raw.get("hash_pinned", False)),
            transport=str(raw.get("transport", "unknown")),
        )


@dataclass(frozen=True)
class ToolAsset:
    bom_ref: str
    name: str
    scope: str
    requires_approval: bool
    sandboxed: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ToolAsset:
        ref = str(_require(raw, "bom_ref", "tool"))
        return cls(
            bom_ref=ref,
            name=str(_require(raw, "name", ref)),
            scope=str(raw.get("scope", "unknown")),
            requires_approval=bool(raw.get("requires_approval", False)),
            sandboxed=bool(raw.get("sandboxed", False)),
        )


@dataclass(frozen=True)
class RagCorpus:
    bom_ref: str
    name: str
    confidentiality_years: float
    tenant_acl: bool
    encrypted_at_rest: bool
    transport_group: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RagCorpus:
        ref = str(_require(raw, "bom_ref", "rag_corpus"))
        years = raw.get("confidentiality_years")
        if years is None:
            raise InventoryError(f"{ref}: missing required field 'confidentiality_years'")
        return cls(
            bom_ref=ref,
            name=str(_require(raw, "name", ref)),
            confidentiality_years=float(years),
            tenant_acl=bool(raw.get("tenant_acl", False)),
            encrypted_at_rest=bool(raw.get("encrypted_at_rest", False)),
            transport_group=raw.get("transport_group"),
        )


@dataclass(frozen=True)
class AgentAsset:
    bom_ref: str
    name: str
    autonomy: str
    workload_identity: bool
    ambient_secrets: bool
    kill_switch: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AgentAsset:
        ref = str(_require(raw, "bom_ref", "agent"))
        return cls(
            bom_ref=ref,
            name=str(_require(raw, "name", ref)),
            autonomy=str(raw.get("autonomy", "low")),
            workload_identity=bool(raw.get("workload_identity", False)),
            ambient_secrets=bool(raw.get("ambient_secrets", True)),
            kill_switch=bool(raw.get("kill_switch", False)),
        )


@dataclass(frozen=True)
class Workload:
    bom_ref: str
    name: str
    data_lifetime_years: float
    autonomy: str
    crypto_refs: tuple[str, ...] = field(default_factory=tuple)
    model_refs: tuple[str, ...] = field(default_factory=tuple)
    mcp_refs: tuple[str, ...] = field(default_factory=tuple)
    tool_refs: tuple[str, ...] = field(default_factory=tuple)
    rag_refs: tuple[str, ...] = field(default_factory=tuple)
    agent_refs: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Workload:
        ref = str(_require(raw, "bom_ref", "workload"))
        years = raw.get("data_lifetime_years")
        if years is None:
            raise InventoryError(f"{ref}: missing required field 'data_lifetime_years'")
        return cls(
            bom_ref=ref,
            name=str(_require(raw, "name", ref)),
            data_lifetime_years=float(years),
            autonomy=str(_require(raw, "autonomy", ref)),
            crypto_refs=tuple(str(item) for item in _as_list(raw.get("crypto_refs"))),
            model_refs=tuple(str(item) for item in _as_list(raw.get("model_refs"))),
            mcp_refs=tuple(str(item) for item in _as_list(raw.get("mcp_refs"))),
            tool_refs=tuple(str(item) for item in _as_list(raw.get("tool_refs"))),
            rag_refs=tuple(str(item) for item in _as_list(raw.get("rag_refs"))),
            agent_refs=tuple(str(item) for item in _as_list(raw.get("agent_refs"))),
        )


@dataclass(frozen=True)
class Inventory:
    name: str
    as_of: str
    organization: str
    crypto_assets: tuple[CryptoAsset, ...]
    models: tuple[ModelAsset, ...]
    mcp_servers: tuple[McpServer, ...]
    tools: tuple[ToolAsset, ...]
    rag_corpora: tuple[RagCorpus, ...]
    agents: tuple[AgentAsset, ...]
    workloads: tuple[Workload, ...]

    def index(self) -> dict[str, Any]:
        records: dict[str, Any] = {}
        for collection in (
            self.crypto_assets,
            self.models,
            self.mcp_servers,
            self.tools,
            self.rag_corpora,
            self.agents,
            self.workloads,
        ):
            for item in collection:
                if item.bom_ref in records:
                    raise InventoryError(f"duplicate bom_ref '{item.bom_ref}'")
                records[item.bom_ref] = item
        return records
