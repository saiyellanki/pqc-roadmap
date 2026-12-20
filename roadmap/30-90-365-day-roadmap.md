# 30 / 90 / 365-day PQC + Agentic AI migration roadmap

This roadmap implements the combined execution plan in *Securing AI Agents in a Post-Quantum World* (v1.0, DOI [10.5281/zenodo.25456772](https://doi.org/10.5281/zenodo.25456772)). It sits on top of the infrastructure playbook in *Adopting Better Cryptography* (v1.1, DOI [10.5281/zenodo.24793498](https://doi.org/10.5281/zenodo.24793498)).

Hands-on hybrid TLS and ML-DSA exercises live in the companion lab: [https://github.com/saiyellanki/pqc-oqs-lab](https://github.com/saiyellanki/pqc-oqs-lab).

NIST IR 8547 Final deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035. Prioritize workloads with the Data Lifetime × Agent Autonomy matrix before expanding scope.

## Owners

| Role | Responsibility |
| --- | --- |
| Executive sponsor | Risk acceptance, budget, and Day 30 / 90 / 365 sign-off |
| Cryptography / PKI lead | CBOM, TLS groups, signing roots, HSM/KMS |
| AI platform lead | Agent runtimes, MCP brokers, model registries |
| Application security | Control cards, red-team findings, HITL policy |
| Data protection / privacy | Confidentiality lifetimes, DLP, vendor ZDR |
| Third-party risk | 14-question vendor questionnaire and contract addenda |
| Internal audit | Evidence sampling against `templates/audit-readiness-checklist.md` |

## Days 1–30: Discover, classify, and stop the bleeding

| Milestone | KPI | Owner |
| --- | --- | --- |
| Tier 1–4 register of every production and pilot AI application, agent runtime, MCP server, vector store, and external model API | 100% of known production AI workloads classified by confidentiality lifetime and autonomy | AI platform lead + data protection |
| Baseline CycloneDX CBOM + AI/ML-BOM for the top 5 Tier 1 / Tier 2 workloads | 5 current unified BOMs in the evidence repository | Cryptography lead |
| Eliminate ambient API keys and static shared secrets inside agent containers | 100% of Tier 1 and Tier 3 runtimes show zero ambient long-lived secrets | AI platform lead |
| Enforce TLS 1.3 and enable `X25519MLKEM768` on central AI gateways | Hybrid group negotiated on the primary AI gateway | Cryptography lead |
| Disable unsafe `pickle` model loading | Registry policy blocks pickle artifacts | AI platform lead |
| Enforce HITL approval on irreversible agent tools | 100% of Tier 1 state-changing tools gated | Application security |
| Stand up the OpenSSL 3.5+ / OQS lab | Lab scripts for hybrid TLS and ML-DSA signing succeed | Cryptography lead |

## Days 31–90: Harden identity, supply chain, and RAG boundaries

| Milestone | KPI | Owner |
| --- | --- | --- |
| Short-lived workload certificates, mTLS + `X25519MLKEM768`, and per-task scoped tokens on Tier 1 and Tier 3 meshes | Handshake captures prove mTLS and hybrid group | Cryptography lead + AI platform lead |
| ML-DSA-65 signing and admission-controller verification for internal model weights, adapters, and MCP tool manifests | Pilot registry rejects unsigned or tampered artifacts | AI platform lead |
| Document-level retrieval ACLs, per-tenant KMS keys, and memory provenance/TTL | Cross-tenant isolation test passes | Application security |
| Issue the 14-question vendor questionnaire to model, agent, and vector DB suppliers | Questionnaire issued to 100% of Tier 1–2 AI vendors | Third-party risk |
| MITRE ATLAS + OWASP LLM/Agentic red-team on one Tier 1 workflow | Findings logged with < 30 day SLA for Critical/High | Application security |
| First timed kill-switch drill | Measured revocation < 60 seconds | AI platform lead |

Day 90 targets from the companion paper:

- ≥ 75% of Tier 1–2 AI gateway traffic uses `X25519MLKEM768`
- Top 5 critical workloads have a current CycloneDX CBOM + AI/ML-BOM
- Signature verification piloted on the Tier 1 registry
- 100% of Tier 1 and Tier 3 agents have zero ambient long-lived secrets
- 100% of Tier 1 state-changing actions gated by policy or HITL
- Kill-switch revocation tested under 60 seconds

## Days 91–365: Scale, automate assurance, and prepare for post-2030 cutoffs

| Milestone | KPI | Owner |
| --- | --- | --- |
| Automated CycloneDX CBOM + AI/ML-BOM generation in CI/CD | 100% of production AI workloads emit a current BOM | AI platform lead |
| Offline SLH-DSA or ML-DSA-87 root signing for model registries and audit-log sealing | Root ceremony complete; verification procedure documented | Cryptography lead |
| Pilot RFC 9964 ML-DSA JOSE/COSE for agent capability tokens | Pilot token path verified in a non-production mesh | Cryptography lead |
| Map NIST IR 8547 2030 / 2035 milestones into architecture reviews and vendor renewals | 100% of Tier 1–2 AI vendors have contractual PQC dates | Third-party risk |
| Semi-annual converged PQC + agentic tabletop and red-team | Two exercises completed with retest proof | Application security + internal audit |

Day 365 targets:

- 100% of Tier 1–2 flows use hybrid PQC TLS
- 100% of production AI workloads have automated BOMs
- 100% of model checkpoints and MCP manifests verified at admission
- 100% of production agents have zero ambient long-lived secrets
- 100% of write-capable agents gate state-changing actions
- Kill-switch revocation < 30 seconds in the quarterly drill
- Critical/High red-team findings closed within SLA
- Tier 1–2 AI vendors contractually document ZDR and PQC milestones

## Sign-off

| Milestone | Date | Owner signature | Reviewer signature |
| --- | --- | --- | --- |
| Day 30 |  |  |  |
| Day 90 |  |  |  |
| Day 365 |  |  |  |
