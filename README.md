# pqc-roadmap

Open-source PQC + Agentic AI Security Roadmap, Unified CBOM + AI/ML-BOM Toolkit, and Agent Security Harness.

This repository is the planning, inventory, and assurance companion to the hands-on Docker/OQS lab:

**[https://github.com/saiyellanki/pqc-oqs-lab](https://github.com/saiyellanki/pqc-oqs-lab)**

It is paired with two independent Zenodo papers by Saikrishna (Sai) Yellanki:

1. **[Adopting Better Cryptography: A Practical Guide for Organizations](https://zenodo.org/records/24793498)** (v1.1) — DOI [10.5281/zenodo.24793498](https://doi.org/10.5281/zenodo.24793498)
2. **[Securing AI Agents in a Post-Quantum World](https://zenodo.org/records/25456772)** (v1.0) — DOI [10.5281/zenodo.25456772](https://doi.org/10.5281/zenodo.25456772)

## Architecture

```mermaid
flowchart LR
  subgraph inventory [Unified inventory]
    CBOM[Crypto assets]
    MODELS[Models]
    MCP[MCP servers and tools]
    RAG[RAG corpora]
    AGENTS[Agents and autonomy]
  end

  subgraph bom [pqc-ai-bom]
    INGEST[Validate inventory]
    MATRIX[Data Lifetime x Agent Autonomy]
    CDX[CycloneDX 1.7 JSON]
    MD[Markdown prioritization]
  end

  subgraph harness [agent_security]
    SIGN[Ed25519 / ML-DSA-65 / hybrid]
    PROV[Model provenance]
    CARDS[8 control cards]
  end

  CBOM --> INGEST
  MODELS --> INGEST
  MCP --> INGEST
  RAG --> INGEST
  AGENTS --> INGEST
  INGEST --> MATRIX --> CDX
  MATRIX --> MD
  MCP --> SIGN
  MODELS --> PROV
  AGENTS --> CARDS
```

The toolkit classifies quantum-vulnerable, hybrid, and NIST PQC algorithms, flags harvest-now-decrypt-later exposure, and ranks workloads with the 4-tier matrix from the companion paper. NIST IR 8547 Final deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035.

| Tier | Data lifetime | Agent autonomy | Immediate priority |
| --- | --- | --- | --- |
| 1 — Act first | Long-lived (7+ years; 2–7 years scored in the same column) | High | Hybrid PQC TLS, HSM-brokered secrets, signed manifests, HITL, BOM, kill-switch |
| 2 — Protect data | Long-lived | Low | Hybrid PQC TLS, DLP, vendor ZDR, retrieval ACLs, BOM |
| 3 — Contain blast radius | Short-lived (&lt; 2 years) | High | Sandboxes, scoped tokens, signed manifests, circuit breakers, kill-switch |
| 4 — Monitor | Short-lived | Low | Baseline TLS 1.3, logging, quotas, inventory review |

## Quickstart

Requires Python 3.11 or later.

```bash
python3 -m pip install -e ".[dev]"

# Unified CBOM + AI/ML-BOM
pqc-ai-bom generate examples/inventory-enterprise.json --format json -o /tmp/unified-bom.cdx.json
pqc-ai-bom generate examples/inventory-enterprise.json --format markdown -o /tmp/prioritization.md
pqc-ai-bom prioritize examples/inventory-enterprise.json

# Agent security harness
pqc-agent-harness run-demo
pqc-agent-harness check-controls examples/controls/tier1-platform.json
```

`pqc-agent-harness run-demo` signs the offline MCP tool manifest and model manifest with a hybrid Ed25519 + ML-DSA-65 envelope, verifies provenance against the pinned weights digest, confirms tamper detection, and evaluates the 8 control cards. Lab seeds are published in `agent_security/cli.py` and are for offline tests only.

## Companion lab

Use [pqc-oqs-lab](https://github.com/saiyellanki/pqc-oqs-lab) for the Docker/OQS exercises: hybrid TLS 1.3 `X25519MLKEM768`, ML-DSA and SLH-DSA certificates, crypto-agility drills, and the starter `pqc-cbom` scanner. This repository consumes the resulting inventory and extends it with AI/agent assets, autonomy tiers, and assurance templates.

## Downloadable Handbooks & Checklists (PDF)

Two verified companion PDFs are stored in this repository and published on Zenodo.

| Document | In this repository | Zenodo |
| --- | --- | --- |
| Operator's handbook | [docs/handbooks/pqc-oqs-lab-operators-handbook.pdf](docs/handbooks/pqc-oqs-lab-operators-handbook.pdf) | [Download](https://zenodo.org/records/25456772/files/pqc-oqs-lab-operators-handbook.pdf?download=1) |
| Audit readiness checklist | [docs/handbooks/pqc-ai-agent-audit-readiness-checklist.pdf](docs/handbooks/pqc-ai-agent-audit-readiness-checklist.pdf) | [Download](https://zenodo.org/records/25456772/files/pqc-ai-agent-audit-readiness-checklist.pdf?download=1) |

Permanent record: [https://zenodo.org/records/25456772](https://zenodo.org/records/25456772)

Verified MD5 checksums:

- `pqc-oqs-lab-operators-handbook.pdf`: `ed630e24848359c8b41f75392e7b3bdd`
- `pqc-ai-agent-audit-readiness-checklist.pdf`: `0a5da1acdb50b2a5f67776f45d3aa402`

## Zenodo White Papers — References, Highlights & Summary

### 1. Adopting Better Cryptography: A Practical Guide for Organizations (v1.1, Dec 3, 2026)

- Zenodo: [https://zenodo.org/records/24793498](https://zenodo.org/records/24793498)
- Version DOI: [10.5281/zenodo.24793498](https://doi.org/10.5281/zenodo.24793498)
- Concept DOI: [10.5281/zenodo.24792068](https://doi.org/10.5281/zenodo.24792068)
- License: CC BY 4.0
- Author: Saikrishna (Sai) Yellanki, Independent, ORCID [https://orcid.org/0009-0006-6933-6671](https://orcid.org/0009-0006-6933-6671)

Practical enterprise cryptography modernization guide covering NIST PQC standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA), NIST IR 8547 transition milestones (post-2030 deprecation and post-2035 disallowance), crypto-agility patterns, and CBOM-driven migration planning. The guide sets a default algorithm profile deployed as hybrids such as `X25519MLKEM768`, with a CNSA 2.0 sidebar, a decision tree, and a 30/90/365-day infrastructure roadmap across 15 system areas.

### 2. Securing AI Agents in a Post-Quantum World: A Practical Architecture, Lab, and Assurance Guide to Post-Quantum Cryptography and Agentic AI Security (v1.0, Dec 20, 2026)

- Zenodo: [https://zenodo.org/records/25456772](https://zenodo.org/records/25456772)
- Version DOI: [10.5281/zenodo.25456772](https://doi.org/10.5281/zenodo.25456772)
- Concept DOI: [10.5281/zenodo.25456771](https://doi.org/10.5281/zenodo.25456771)
- Supplement to: [10.5281/zenodo.24793498](https://doi.org/10.5281/zenodo.24793498)
- License: CC BY 4.0
- Author: Saikrishna (Sai) Yellanki, Independent, ORCID [https://orcid.org/0009-0006-6933-6671](https://orcid.org/0009-0006-6933-6671)

Bridges PQC migration and agentic AI security across 6 technical intersections: harvest-now, decrypt-later exposure on training and RAG corpora; inter-agent and MCP mTLS plus RFC 9964 ML-DSA JOSE/COSE; signed tool manifests; ML-DSA/SLH-DSA model provenance; hybrid TLS 1.3 `X25519MLKEM768` inference gateways; and HSM/KMS secret isolation. The paper also covers a reproducible OpenSSL 3.5+/OQS lab, 8 auditable control cards mapped to OWASP GenAI LLM Top 10 2026, OWASP Top 10 for Agentic Applications 2026, and MITRE ATLAS, a unified CycloneDX CBOM + AI/ML-BOM strategy, a Data Lifetime × Agent Autonomy prioritization matrix, a 30/90/365-day migration roadmap, an audit readiness checklist, and a 14-question third-party vendor due-diligence questionnaire.

## Repository layout

```
pqc_ai_bom/          Unified CBOM + AI/ML-BOM schema, classifier, and CLI
agent_security/      Signed manifests, model provenance, and control checks
examples/            Offline inventory, manifests, vectors, and control evidence
roadmap/             30/90/365-day migration roadmap
templates/           Control cards, vendor questionnaire, audit checklist
docs/handbooks/      Downloadable PDF handbook and audit checklist
tests/               pytest suite
```

## Assurance templates

- [roadmap/30-90-365-day-roadmap.md](roadmap/30-90-365-day-roadmap.md)
- [templates/control-cards.md](templates/control-cards.md)
- [templates/vendor-due-diligence-14q.md](templates/vendor-due-diligence-14q.md)
- [templates/audit-readiness-checklist.md](templates/audit-readiness-checklist.md)

## Tests

```bash
python3 -m pip install -e ".[dev]"
python3 -m ruff check pqc_ai_bom agent_security tests
python3 -m pytest
```

## Citation

If you use this repository, cite the software and both companion papers. Machine-readable metadata is in [CITATION.cff](CITATION.cff).

Yellanki, S. (2026). *Adopting Better Cryptography: A Practical Guide for Organizations* (Version 1.1). Zenodo. https://doi.org/10.5281/zenodo.24793498

Yellanki, S. (2026). *Securing AI Agents in a Post-Quantum World: A Practical Architecture, Lab, and Assurance Guide to Post-Quantum Cryptography and Agentic AI Security* (Version 1.0). Zenodo. https://doi.org/10.5281/zenodo.25456772

## License

Apache License 2.0. See [LICENSE](LICENSE).

The companion papers and PDF handbooks are licensed separately under CC BY 4.0.

## Safety

Fixtures, lab seeds, and example inventories are synthetic. Do not reuse the published signing seeds on production systems. ML-DSA signing in this harness uses the `cryptography` package and is intended for offline verification, CI, and lab exercises. Production admission controllers should use a supported platform implementation such as OpenSSL 3.5+ or an HSM-backed signer.
