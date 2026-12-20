from pqc_ai_bom.classify import classify_algorithm, confidentiality_crosses_milestone


def test_hybrid_group_is_pqc_ready():
    result = classify_algorithm("X25519MLKEM768")
    assert result.hybrid is True
    assert result.quantum_vulnerable is False


def test_x25519_is_quantum_vulnerable():
    result = classify_algorithm("X25519")
    assert result.quantum_vulnerable is True
    assert result.family == "classical-public-key"


def test_rsa_1024_retire_now():
    result = classify_algorithm("RSA", key_size=1024)
    assert result.retire_now is True


def test_ml_dsa_65_is_pqc():
    result = classify_algorithm("ML-DSA-65")
    assert result.pqc is True
    assert result.quantum_vulnerable is False


def test_confidentiality_crosses_2030():
    assert confidentiality_crosses_milestone(2026, 25, 2030) is True
    assert confidentiality_crosses_milestone(2026, 1, 2030) is False
