"""Model artifact provenance verification."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from agent_security.canonical import canonical_bytes
from agent_security.signing import SignatureEnvelope, verify

REQUIRED_MODEL_FIELDS = ("manifest_version", "model_id", "weights_sha256", "serialization")
UNSAFE_SERIALIZATION = {"pickle", "pkl", "pytorch-pickle", "joblib"}


class ProvenanceError(ValueError):
    """Raised when a model manifest is incomplete or unsafe."""


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_model_manifest(manifest: dict[str, Any]) -> None:
    for field in REQUIRED_MODEL_FIELDS:
        if field not in manifest:
            raise ProvenanceError(f"model manifest missing '{field}'")
    serialization = str(manifest["serialization"]).lower()
    if serialization in UNSAFE_SERIALIZATION:
        raise ProvenanceError(f"unsafe model serialization '{serialization}'")
    digest = str(manifest["weights_sha256"])
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest.lower()):
        raise ProvenanceError("weights_sha256 must be a 64-character hex digest")


def verify_model_provenance(
    manifest: dict[str, Any],
    signature: dict[str, str],
    public_bundle: dict[str, str],
    weights_path: str | Path | None = None,
) -> dict[str, Any]:
    validate_model_manifest(manifest)
    envelope = SignatureEnvelope.from_dict(signature)
    signature_ok = verify(canonical_bytes(manifest), envelope, public_bundle)
    digest_ok = True
    observed = None
    if weights_path is not None:
        observed = sha256_file(weights_path)
        digest_ok = observed == str(manifest["weights_sha256"]).lower()
    return {
        "model_id": manifest["model_id"],
        "signature_valid": signature_ok,
        "digest_valid": digest_ok,
        "observed_sha256": observed,
        "serialization": manifest["serialization"],
        "accepted": signature_ok and digest_ok,
    }
