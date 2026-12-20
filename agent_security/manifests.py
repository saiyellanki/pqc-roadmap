"""Signed tool and MCP manifest verification."""

from __future__ import annotations

from typing import Any

from agent_security.canonical import canonical_bytes
from agent_security.signing import SignatureEnvelope, SigningError, verify

REQUIRED_TOOL_FIELDS = ("manifest_version", "server_id", "tools")
REQUIRED_TOOL_ENTRY = ("name", "scope")


class ManifestError(ValueError):
    """Raised when a tool or MCP manifest is structurally invalid."""


def validate_tool_manifest(manifest: dict[str, Any]) -> None:
    for field in REQUIRED_TOOL_FIELDS:
        if field not in manifest:
            raise ManifestError(f"tool manifest missing '{field}'")
    tools = manifest["tools"]
    if not isinstance(tools, list) or not tools:
        raise ManifestError("tool manifest must list at least one tool")
    for tool in tools:
        if not isinstance(tool, dict):
            raise ManifestError("each tool entry must be an object")
        for field in REQUIRED_TOOL_ENTRY:
            if field not in tool:
                raise ManifestError(f"tool entry missing '{field}'")


def verify_signed_manifest(
    manifest: dict[str, Any],
    signature: dict[str, str],
    public_bundle: dict[str, str],
) -> bool:
    validate_tool_manifest(manifest)
    envelope = SignatureEnvelope.from_dict(signature)
    return verify(canonical_bytes(manifest), envelope, public_bundle)


def detect_tamper(
    original: dict[str, Any],
    tampered: dict[str, Any],
    signature: dict[str, str],
    public_bundle: dict[str, str],
) -> dict[str, bool]:
    original_ok = verify_signed_manifest(original, signature, public_bundle)
    tampered_ok = verify_signed_manifest(tampered, signature, public_bundle)
    return {
        "original_valid": original_ok,
        "tampered_valid": tampered_ok,
        "tamper_detected": original_ok and not tampered_ok,
    }


def sign_manifest(manifest: dict[str, Any], signer) -> dict[str, str]:
    validate_tool_manifest(manifest)
    envelope = signer(canonical_bytes(manifest))
    if not isinstance(envelope, SignatureEnvelope):
        raise SigningError("signer must return a SignatureEnvelope")
    return envelope.to_dict()
