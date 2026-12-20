import json
from pathlib import Path

from agent_security.canonical import canonical_bytes, load_json
from agent_security.signing import SignatureEnvelope, keypair_from_seeds, sign, verify

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "examples" / "vectors" / "signing-vectors.json"
MANIFEST = ROOT / "examples" / "manifests" / "mcp-tool-manifest.json"


def _vectors():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def test_ed25519_vector_is_deterministic_and_verifies():
    vectors = _vectors()
    message = canonical_bytes(load_json(str(MANIFEST)))
    seed = bytes.fromhex(vectors["ed25519"]["seed_hex"])
    keypair = keypair_from_seeds("ed25519", ed25519_seed=seed)
    fresh = sign(message, keypair)
    stored = SignatureEnvelope.from_dict(vectors["ed25519"]["signature"])
    assert fresh.ed25519 == stored.ed25519
    assert verify(message, stored, vectors["ed25519"]["public_key"]) is True


def test_ml_dsa_65_stored_vector_verifies():
    vectors = _vectors()
    message = canonical_bytes(load_json(str(MANIFEST)))
    stored = SignatureEnvelope.from_dict(vectors["ml_dsa_65"]["signature"])
    assert verify(message, stored, vectors["ml_dsa_65"]["public_key"]) is True
    tampered = message + b" "
    assert verify(tampered, stored, vectors["ml_dsa_65"]["public_key"]) is False


def test_hybrid_requires_both_signatures():
    vectors = _vectors()
    message = canonical_bytes(load_json(str(MANIFEST)))
    stored = SignatureEnvelope.from_dict(vectors["hybrid"]["tool_signature"])
    public = vectors["hybrid"]["public_key"]
    assert verify(message, stored, public) is True

    broken = SignatureEnvelope(
        algorithm="hybrid-ed25519-ml-dsa-65",
        context=stored.context,
        ed25519=stored.ed25519,
        ml_dsa_65="00" * 16,
    )
    assert verify(message, broken, public) is False


def test_wrong_context_fails_ml_dsa():
    vectors = _vectors()
    message = canonical_bytes(load_json(str(MANIFEST)))
    stored = SignatureEnvelope.from_dict(vectors["ml_dsa_65"]["signature"])
    wrong = SignatureEnvelope(
        algorithm="ml-dsa-65",
        context="other-context",
        ml_dsa_65=stored.ml_dsa_65,
    )
    assert verify(message, wrong, vectors["ml_dsa_65"]["public_key"]) is False
