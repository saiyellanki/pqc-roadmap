# Combined PQC and AI audit readiness checklist

Use this checklist for pre-deployment architecture reviews, ISO/IEC 27001 or SOC 2 scoping, and internal audit fieldwork on AI agent platforms.

For each item, record Owner, Evidence Artifact, and Status: Pass, Partial, Gap, or N/A.

| Field | Entry |
| --- | --- |
| System under review |  |
| Business owner |  |
| Reviewer(s) |  |
| Review date |  |
| Tier (Data Lifetime × Agent Autonomy) |  |
| Next review date |  |

## 1. Cryptography and transport (PQC readiness)

- [ ] Every AI inference API, RAG ingestion pipeline, and vector DB replication link carrying 7+ year sensitive data is inventoried with its confidentiality lifetime.
- [ ] External and internal AI gateways negotiate TLS 1.3 with hybrid `X25519MLKEM768` preferred (RFC 10024) and TLS 1.0/1.1 disabled.
- [ ] Cryptographic libraries (for example OpenSSL 3.5+) and cipher/group settings are managed centrally without hard-coded classical-only overrides.
- [ ] A CycloneDX CBOM is generated and refreshed in CI/CD for each production AI platform.
- [ ] Multi-year deprecation milestones from NIST IR 8547 (post-2030 deprecation, post-2035 disallowance) are mapped to vendor renewal dates.

## 2. Agent identity, secrets, and boundaries

- [ ] Each agent and MCP/tool server holds a distinct, short-lived cryptographic workload identity; no shared static service accounts exist across roles.
- [ ] Inter-agent and agent-to-tool communications enforce mTLS and narrowly scoped, short-lived capability tokens, with a migration path to RFC 9964 ML-DSA JOSE/COSE.
- [ ] Zero raw API keys, database passwords, or private signing keys reside inside agent prompts, container environment variables, or unencrypted disk volumes; secrets are brokered via HSM/KMS.
- [ ] All code-execution tools run in ephemeral, non-root, egress-restricted sandboxes (ASI05).

## 3. Model and tool supply chain

- [ ] Unsafe model serialization formats (for example raw `pickle`) are blocked in registries and CI/CD pipelines.
- [ ] Internal model weights, fine-tuned adapters, and MCP tool manifests are signed (ML-DSA / FIPS 204 or dual-signed during transition) and verified before load.
- [ ] Third-party MCP tool schemas are hash-pinned so silent remote description changes trigger an automatic block (ASI04).
- [ ] A current CycloneDX AI/ML-BOM lists all models, datasets, prompts, and connected tools.

## 4. Data, RAG, and memory integrity

- [ ] Document- and tenant-level ACLs are enforced deterministically at retrieval time before chunks enter the LLM context (LLM09:2026).
- [ ] Inline DLP redaction and contractual zero-data-retention protect regulated PII and intellectual property sent to external model APIs (LLM02:2026).
- [ ] Persistent agent memory entries carry provenance tags, trust levels, and TTLs, with write authentication enforced (ASI06).
- [ ] Hidden document metadata is sanitized during RAG ingestion (LLM08:2026).

## 5. Runtime governance, telemetry, and kill-switches

- [ ] A deterministic policy engine outside the LLM validates tool arguments and enforces HITL approval on irreversible or externally visible actions (LLM01:2026, ASI01, ASI02).
- [ ] Hard token, step, time, and cost circuit breakers prevent unbounded consumption and cascading failures (LLM06:2026, ASI08).
- [ ] Tamper-evident logs capture prompt hashes, tool calls, agent identities, and human approvals in the enterprise SIEM.
- [ ] A tested out-of-band kill-switch revokes an agent's identity and tool access in under 60 seconds (ASI10).

## Sign-off

| Role | Name | Date | Signature |
| --- | --- | --- | --- |
| System owner |  |  |  |
| Reviewer |  |  |  |
