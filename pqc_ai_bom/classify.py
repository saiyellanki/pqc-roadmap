"""Algorithm classification against NIST PQC standards and IR 8547 timelines."""

from __future__ import annotations

from dataclasses import dataclass

QUANTUM_VULNERABLE = {
    "rsa",
    "rsa-1024",
    "rsa-2048",
    "rsa-3072",
    "rsa-4096",
    "dsa",
    "dh",
    "ecdsa",
    "ecdsa-p256",
    "ecdsa-p384",
    "ecdh",
    "ecdh-p256",
    "x25519",
    "x448",
    "ed25519",
    "ed448",
    "secp256r1",
    "prime256v1",
}

HYBRID_GROUPS = {
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "x25519kyber768",
}

PQC_ALGORITHMS = {
    "ml-kem",
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
    "mlkem768",
    "ml-dsa",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa",
    "slh-dsa-sha2-128s",
    "slh-dsa-shake-128s",
    "hqc",
}

SYMMETRIC_OK = {
    "aes-128-gcm",
    "aes-256-gcm",
    "aes-128",
    "aes-256",
    "chacha20-poly1305",
    "sha-256",
    "sha-384",
    "sha-512",
    "sha256",
    "sha384",
    "sha512",
}

DEPRECATED_NOW = {"rsa-1024", "sha-1", "sha1", "tls1.0", "tls1.1", "tls 1.0", "tls 1.1"}

NIST_IR_8547_DEPRECATE_YEAR = 2030
NIST_IR_8547_DISALLOW_YEAR = 2035


def normalize(name: str | None) -> str:
    if not name:
        return ""
    return name.strip().lower().replace("_", "-").replace(" ", "")


@dataclass(frozen=True)
class AlgorithmClass:
    family: str
    quantum_vulnerable: bool
    hybrid: bool
    pqc: bool
    retire_now: bool
    notes: str


def classify_algorithm(name: str, key_size: int | None = None) -> AlgorithmClass:
    token = normalize(name)
    if key_size is not None and token.startswith("rsa") and key_size <= 1024:
        token = "rsa-1024"
    if token in DEPRECATED_NOW or token in {"rsa1024"}:
        return AlgorithmClass(
            family="deprecated",
            quantum_vulnerable=True,
            hybrid=False,
            pqc=False,
            retire_now=True,
            notes="Retire immediately: broken or disallowed classical primitive.",
        )
    if token in HYBRID_GROUPS or "mlkem" in token and "x25519" in token:
        return AlgorithmClass(
            family="hybrid-pqc",
            quantum_vulnerable=False,
            hybrid=True,
            pqc=True,
            retire_now=False,
            notes="PQ/T hybrid. Preferred TLS 1.3 group is X25519MLKEM768 (RFC 10024).",
        )
    if token in PQC_ALGORITHMS or token.startswith("ml-kem") or token.startswith("ml-dsa"):
        return AlgorithmClass(
            family="pqc",
            quantum_vulnerable=False,
            hybrid=False,
            pqc=True,
            retire_now=False,
            notes="NIST FIPS 203/204/205 post-quantum algorithm.",
        )
    if token in SYMMETRIC_OK:
        return AlgorithmClass(
            family="symmetric",
            quantum_vulnerable=False,
            hybrid=False,
            pqc=False,
            retire_now=False,
            notes="Symmetric primitive. Prefer AES-256 for long-lived confidentiality.",
        )
    if token in QUANTUM_VULNERABLE or token.startswith("rsa") or token.startswith("ecdsa"):
        return AlgorithmClass(
            family="classical-public-key",
            quantum_vulnerable=True,
            hybrid=False,
            pqc=False,
            retire_now=False,
            notes=(
                "Quantum-vulnerable public-key algorithm. NIST IR 8547 Final "
                "deprecates these after 2030 and disallows them after 2035."
            ),
        )
    return AlgorithmClass(
        family="unknown",
        quantum_vulnerable=True,
        hybrid=False,
        pqc=False,
        retire_now=False,
        notes="Unrecognized algorithm; treat as quantum-vulnerable until classified.",
    )


def confidentiality_crosses_milestone(
    as_of_year: int, lifetime_years: float, milestone: int
) -> bool:
    return (as_of_year + lifetime_years) > milestone
