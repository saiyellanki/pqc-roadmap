import json
from pathlib import Path

from agent_security.canonical import canonical_bytes, load_json
from agent_security.cli import main
from agent_security.manifests import detect_tamper, verify_signed_manifest
from agent_security.provenance import ProvenanceError, verify_model_provenance
from agent_security.signing import keypair_from_seeds, sign

ROOT = Path(__file__).resolve().parent.parent
ED = bytes.fromhex("11" * 32)
PQ = bytes.fromhex("22" * 32)


def _hybrid():
    return keypair_from_seeds(
        "hybrid-ed25519-ml-dsa-65",
        ed25519_seed=ED,
        ml_dsa_seed=PQ,
    )


def test_signed_tool_manifest_and_tamper_detection():
    manifest = load_json(str(ROOT / "examples" / "manifests" / "mcp-tool-manifest.json"))
    keypair = _hybrid()
    signature = sign(canonical_bytes(manifest), keypair).to_dict()
    public = keypair.public_bundle()
    assert verify_signed_manifest(manifest, signature, public) is True

    tampered = json.loads(json.dumps(manifest))
    tampered["tools"][0]["scope"] = "read-write"
    result = detect_tamper(manifest, tampered, signature, public)
    assert result["tamper_detected"] is True


def test_model_provenance_accepts_matching_digest():
    manifest = load_json(str(ROOT / "examples" / "manifests" / "model-manifest.json"))
    weights = ROOT / "examples" / "manifests" / "model-weights.bin"
    keypair = _hybrid()
    signature = sign(canonical_bytes(manifest), keypair).to_dict()
    result = verify_model_provenance(manifest, signature, keypair.public_bundle(), weights)
    assert result["accepted"] is True


def test_model_provenance_rejects_digest_mismatch(tmp_path: Path):
    manifest = load_json(str(ROOT / "examples" / "manifests" / "model-manifest.json"))
    keypair = _hybrid()
    signature = sign(canonical_bytes(manifest), keypair).to_dict()
    other = tmp_path / "other.bin"
    other.write_bytes(b"tampered-weights")
    result = verify_model_provenance(manifest, signature, keypair.public_bundle(), other)
    assert result["digest_valid"] is False
    assert result["accepted"] is False


def test_pickle_serialization_is_rejected():
    manifest = {
        "manifest_version": "1.0",
        "model_id": "bad",
        "weights_sha256": "ab" * 32,
        "serialization": "pickle",
    }
    try:
        verify_model_provenance(manifest, {"algorithm": "ed25519"}, {"ed25519": "00"})
        raise AssertionError("expected ProvenanceError")
    except ProvenanceError as exc:
        assert "pickle" in str(exc)


def test_run_demo_succeeds():
    assert main(["run-demo"]) == 0
