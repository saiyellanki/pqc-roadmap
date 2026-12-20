# 14-question third-party AI and cryptography vendor due-diligence questionnaire

Send these questions in RFPs, security reviews, and annual assessments for LLM API providers, agent orchestration platforms, vector database vendors, and managed AI infrastructure suppliers.

Record the vendor, review date, and reviewer on the sign-off block. Mark each answer Pass or Gap and cite the evidence received.

| Field | Entry |
| --- | --- |
| Vendor / product |  |
| Reviewer(s) |  |
| Review date |  |
| Next review date |  |

| # | Question | Acceptable evidence | Pass / Gap | Evidence received |
| --- | --- | --- | --- | --- |
| 1 | Do your public API and management endpoints support TLS 1.3 with hybrid `X25519MLKEM768` (RFC 10024) today, or what is your committed GA date? | Live `openssl s_client` output or dated engineering roadmap |  |  |
| 2 | How do you protect internal east-west traffic between inference clusters, vector stores, and backup storage against harvest-now, decrypt-later interception? | Architecture diagram + encryption-in-transit attestation |  |  |
| 3 | What is your transition timeline for NIST FIPS 203, 204, and 205 and NIST IR 8547 (2030 deprecation / 2035 disallowance) across PKI, signing, and KMS? | Written PQC transition roadmap with milestone dates |  |  |
| 4 | Can you provide a CycloneDX v1.7 CBOM and AI/ML-BOM for your platform, hosted models, and integrated tool connectors? | Sample JSON/XML CycloneDX v1.7 export |  |  |
| 5 | Do you contractually commit to zero data retention (ZDR) and zero training on customer prompts, embeddings, tool payloads, and outputs? | Executed DPA / ZDR addendum |  |  |
| 6 | How are customer vector embeddings, fine-tuned weights, and persistent agent memories isolated across tenants, and do you support customer-managed KMS keys (CMEK)? | Multi-tenant isolation spec + CMEK documentation |  |  |
| 7 | How are foundation model weights, LoRA adapters, and platform tool definitions cryptographically signed and verified prior to serving? | Artifact signing policy (algorithm, root storage, verification gate) |  |  |
| 8 | Does your agent platform support per-agent short-lived workload identities, mTLS, and attenuated per-task delegation tokens rather than shared static API keys? | IAM/identity integration guide |  |  |
| 9 | How do you isolate third-party MCP servers, plugins, and agent code-execution environments from the host and from other tenants? | Sandbox architecture (microVM/container, egress controls) |  |  |
| 10 | Do you detect and block silent schema or description changes ("tool rug-pulls") on connected MCP or external tool servers? | Integrity-pinning control description |  |  |
| 11 | What deterministic controls (outside the LLM) enforce least-privilege tool scoping, parameter schema validation, and human approval gates? | Policy-engine architecture and configuration guide |  |  |
| 12 | What built-in circuit breakers exist for token consumption, recursive agent loops, spend caps, and instant rogue-agent revocation? | Quota configuration docs + measured revocation SLA |  |  |
| 13 | How often do you conduct independent red-team assessments mapped to OWASP LLM Top 10 2026, OWASP Agentic Top 10 2026, and MITRE ATLAS? | Most recent executive red-team summary and remediation status |  |  |
| 14 | What audit logs (prompt metadata, tool calls, identity claims, approval events) can be streamed in real time to our SIEM, and what is your incident notification SLA? | Log schema + contractual breach/incident SLA |  |  |

## Sign-off

| Role | Name | Date | Signature |
| --- | --- | --- | --- |
| Third-party risk owner |  |  |  |
| Security reviewer |  |  |  |
