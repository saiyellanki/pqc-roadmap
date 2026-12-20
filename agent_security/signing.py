"""Ed25519, ML-DSA-65, and hybrid signing abstraction."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

Algorithm = Literal["ed25519", "ml-dsa-65", "hybrid-ed25519-ml-dsa-65"]

DEFAULT_CONTEXT = b"pqc-ai-agent-manifest-v1"


class SigningError(RuntimeError):
    """Raised when a signing backend is unavailable or a key is malformed."""


def mldsa_available() -> bool:
    try:
        MLDSA65PrivateKey.from_seed_bytes(bytes(32))
        return True
    except (UnsupportedAlgorithm, ValueError):
        return False


@dataclass(frozen=True)
class SignatureEnvelope:
    algorithm: Algorithm
    context: str
    ed25519: str | None = None
    ml_dsa_65: str | None = None

    def to_dict(self) -> dict[str, str]:
        payload = {"algorithm": self.algorithm, "context": self.context}
        if self.ed25519:
            payload["ed25519"] = self.ed25519
        if self.ml_dsa_65:
            payload["ml_dsa_65"] = self.ml_dsa_65
        return payload

    @classmethod
    def from_dict(cls, raw: dict[str, str]) -> SignatureEnvelope:
        algorithm = raw.get("algorithm")
        if algorithm not in {"ed25519", "ml-dsa-65", "hybrid-ed25519-ml-dsa-65"}:
            raise SigningError(f"unsupported signature algorithm '{algorithm}'")
        return cls(
            algorithm=algorithm,  # type: ignore[arg-type]
            context=raw.get("context", DEFAULT_CONTEXT.decode("ascii")),
            ed25519=raw.get("ed25519"),
            ml_dsa_65=raw.get("ml_dsa_65"),
        )


@dataclass(frozen=True)
class KeyPair:
    algorithm: Algorithm
    ed25519_seed: bytes | None = None
    ml_dsa_seed: bytes | None = None

    def public_bundle(self) -> dict[str, str]:
        bundle: dict[str, str] = {"algorithm": self.algorithm}
        if self.ed25519_seed is not None:
            pub = Ed25519PrivateKey.from_private_bytes(self.ed25519_seed).public_key()
            bundle["ed25519"] = pub.public_bytes_raw().hex()
        if self.ml_dsa_seed is not None:
            if not mldsa_available():
                raise SigningError("ML-DSA-65 is not supported by the current cryptography backend")
            pub = MLDSA65PrivateKey.from_seed_bytes(self.ml_dsa_seed).public_key()
            bundle["ml_dsa_65"] = pub.public_bytes_raw().hex()
        return bundle


def keypair_from_seeds(
    algorithm: Algorithm,
    ed25519_seed: bytes | None = None,
    ml_dsa_seed: bytes | None = None,
) -> KeyPair:
    if algorithm in {"ed25519", "hybrid-ed25519-ml-dsa-65"}:
        if ed25519_seed is None or len(ed25519_seed) != 32:
            raise SigningError("Ed25519 seed must be 32 bytes")
    if algorithm in {"ml-dsa-65", "hybrid-ed25519-ml-dsa-65"}:
        if ml_dsa_seed is None or len(ml_dsa_seed) != 32:
            raise SigningError("ML-DSA-65 seed must be 32 bytes")
        if not mldsa_available():
            raise SigningError("ML-DSA-65 is not supported by the current cryptography backend")
    return KeyPair(algorithm=algorithm, ed25519_seed=ed25519_seed, ml_dsa_seed=ml_dsa_seed)


def sign(
    message: bytes,
    keypair: KeyPair,
    context: bytes = DEFAULT_CONTEXT,
) -> SignatureEnvelope:
    ed_sig = None
    pq_sig = None
    if keypair.algorithm in {"ed25519", "hybrid-ed25519-ml-dsa-65"}:
        assert keypair.ed25519_seed is not None
        private = Ed25519PrivateKey.from_private_bytes(keypair.ed25519_seed)
        ed_sig = private.sign(message).hex()
    if keypair.algorithm in {"ml-dsa-65", "hybrid-ed25519-ml-dsa-65"}:
        assert keypair.ml_dsa_seed is not None
        private = MLDSA65PrivateKey.from_seed_bytes(keypair.ml_dsa_seed)
        pq_sig = private.sign(message, context).hex()
    return SignatureEnvelope(
        algorithm=keypair.algorithm,
        context=context.decode("ascii"),
        ed25519=ed_sig,
        ml_dsa_65=pq_sig,
    )


def verify(
    message: bytes,
    envelope: SignatureEnvelope,
    public_bundle: dict[str, str],
) -> bool:
    context = envelope.context.encode("ascii")
    try:
        if envelope.algorithm in {"ed25519", "hybrid-ed25519-ml-dsa-65"}:
            if not envelope.ed25519 or "ed25519" not in public_bundle:
                return False
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_bundle["ed25519"])).verify(
                bytes.fromhex(envelope.ed25519), message
            )
        if envelope.algorithm in {"ml-dsa-65", "hybrid-ed25519-ml-dsa-65"}:
            if not envelope.ml_dsa_65 or "ml_dsa_65" not in public_bundle:
                return False
            MLDSA65PublicKey.from_public_bytes(bytes.fromhex(public_bundle["ml_dsa_65"])).verify(
                bytes.fromhex(envelope.ml_dsa_65), message, context
            )
    except (InvalidSignature, ValueError, UnsupportedAlgorithm):
        return False
    return True
