# The 8 auditable PQC + AI agent control cards

Each card follows the audit format **Risk**, **Target Control**, **How to Implement**, and **Evidence for Auditors**. Mappings use OWASP GenAI LLM Top 10 2026, OWASP Top 10 for Agentic Applications 2026, and MITRE ATLAS v5.6.0 / v2026.11.

Runnable evidence checks for these cards are in `agent_security/controls.py`.

## Card 1: Prompt injection and agent goal hijack

- **Frameworks:** OWASP LLM01:2026, ASI01; MITRE ATLAS `AML.TA0004`, `AML.TA0005`.
- **Risk:** Direct or indirect prompt injection embedded in emails, web pages, PDFs, tickets, or database records overrides system instructions and redirects an agent's goals toward data exfiltration or unauthorized state changes.
- **Target Control:** Strict architectural separation between trusted control instructions and untrusted external data, backed by deterministic policy enforcement outside the LLM before any state-changing action executes.
- **How to Implement:**
  1. Treat retrieved documents, tool outputs, web content, and attachments as untrusted data. Encapsulate them in structured delimiters.
  2. Enforce a deterministic policy engine outside the model that validates every proposed tool call against user intent, parameter schemas, and domain allowlists.
  3. Require human-in-the-loop approval before irreversible or externally visible actions.
  4. Keep system prompts and goal definitions version-controlled and signed.
- **Evidence for Auditors:** Orchestrator policy ruleset in Git; signed system-prompt hash log; HITL approval audit trail; quarterly indirect prompt-injection red-team report.

## Card 2: Tool misuse, excessive agency, and sandboxed execution

- **Frameworks:** OWASP LLM03:2026, ASI02, ASI05; MITRE ATLAS `AML.TA0005`, `AML.TA0012`.
- **Risk:** Broad tool permissions or unsandboxed code execution let an agent misuse a legitimate tool or escalate generated code into remote code execution.
- **Target Control:** Least-privilege, schema-validated tool interfaces with read/write separation and ephemeral, non-root, egress-restricted sandboxes.
- **How to Implement:**
  1. Split tools into read-only and state-changing capabilities. Default to read-only.
  2. Validate tool arguments against strict JSON schemas.
  3. Run code execution in ephemeral rootless containers or microVMs with default-deny egress.
  4. Prohibit agents from modifying their own tool allowlists or sandbox settings.
- **Evidence for Auditors:** Tool capability inventory; runtime security profile; test logs showing rejection of malformed arguments.

## Card 3: Agent identity, privilege boundaries, and inter-agent authentication

- **Frameworks:** OWASP ASI03, ASI07; IETF RFC 10024, RFC 9964, RFC 9881, RFC 9935.
- **Risk:** Shared static API keys or unauthenticated message buses let a compromised sub-agent impersonate an orchestrator, replay instructions, or cross tenant boundaries.
- **Target Control:** Distinct short-lived cryptographic workload identities, mTLS 1.3 with `X25519MLKEM768`, and narrowly scoped signed delegation tokens.
- **How to Implement:**
  1. Assign every agent and MCP server a unique workload identity with lifetimes of 24 hours or less.
  2. Enforce mTLS 1.3 with `X25519MLKEM768` on agent-to-agent and agent-to-tool links.
  3. Issue per-task, audience-bound capability tokens that attenuate the calling user's permissions. Plan JOSE/COSE migration to ML-DSA per RFC 9964.
  4. Keep downstream API keys and signing keys in an HSM/KMS-backed broker.
- **Evidence for Auditors:** Identity issuance policy and TTL logs; TLS captures proving mTLS + `X25519MLKEM768`; broker logs showing zero ambient credentials.

## Card 4: AI supply chain, signed model weights, and tool manifest provenance

- **Frameworks:** OWASP LLM04:2026, ASI04; NIST FIPS 204, FIPS 205; MITRE ATLAS `AML.TA0003`, `AML.TA0006`.
- **Risk:** Tampered models, poisoned adapters, malicious MCP servers, or altered tool descriptions introduce backdoors or covert exfiltration.
- **Target Control:** Signature verification transitioning to ML-DSA / SLH-DSA, pinned SHA-256 digests, and a unified CycloneDX AI/ML-BOM.
- **How to Implement:**
  1. Pull models only from approved registries. Ban `pickle` checkpoints in favor of `safetensors`.
  2. Sign checkpoints, adapters, and MCP manifests with ML-DSA-65, or dual-sign with Ed25519 during transition. Use SLH-DSA for decade-scale offline roots.
  3. Hash-pin third-party MCP schemas and block silent description changes.
  4. Generate a CycloneDX AI/ML-BOM for every deployed model and agent package.
- **Evidence for Auditors:** Admission-controller policy; ML-DSA verification logs; registry ban on pickle; current CycloneDX export.

## Card 5: RAG, vector store, memory, and context poisoning

- **Frameworks:** OWASP LLM05:2026, LLM08:2026, LLM09:2026, ASI06; MITRE ATLAS `AML.TA0001`, `AML.TA0006`.
- **Risk:** Poisoned knowledge bases, vector stores, or persistent memory survive across sessions and leak cross-tenant context.
- **Target Control:** Tenant-isolated, ACL-enforced retrieval with provenance metadata, write authentication, and ingestion screening.
- **How to Implement:**
  1. Enforce document-level and tenant-level ACLs at retrieval time.
  2. Encrypt vector indices with per-tenant KMS keys and protect replication with `X25519MLKEM768`.
  3. Tag memory entries with provenance, trust level, writer identity, and TTL.
  4. Scan ingested corpora and hidden metadata for instruction-like payloads.
- **Evidence for Auditors:** Vector DB ACL configuration; KMS key-per-tenant mapping; memory schema; ingestion sanitization logs.

## Card 6: Sensitive information disclosure and post-quantum data protection

- **Frameworks:** OWASP LLM02:2026; NIST FIPS 203, NIST IR 8547; MITRE ATLAS `AML.TA0010`.
- **Risk:** Prompts, retrieved records, and outputs expose regulated data through memorization, logging, vendor retention, or HNDL interception.
- **Target Control:** Data minimization and DLP before inference, contractual zero-data-retention, and hybrid PQC encryption for multi-year records.
- **How to Implement:**
  1. Classify AI data flows by confidentiality lifetime: under 2 years, 2–7 years, 7+ years. Prioritize hybrid PQC on 7+ year flows.
  2. Deploy inline DLP / PII redaction ahead of external LLM endpoints.
  3. Contract zero-data-retention and no-training clauses. Scrub sensitive prompts from debug logs.
  4. Apply dataset curation before fine-tuning on sensitive corpora.
- **Evidence for Auditors:** Data-flow classification register; DLP block metrics; executed ZDR addenda; TLS scan confirming `X25519MLKEM768`.

## Card 7: Improper output handling, cascading failures, and unbounded consumption

- **Frameworks:** OWASP LLM06:2026, LLM10:2026, ASI08; MITRE ATLAS `AML.TA0011`.
- **Risk:** Unvalidated outputs trigger downstream injection, recursive loops exhaust quotas, and one fault cascades across coupled agents.
- **Target Control:** Output encoding and schema validation, per-task circuit breakers, and blast-radius isolation.
- **How to Implement:**
  1. Treat LLM output as untrusted input. Apply parameterized queries, encoding, and schema validation.
  2. Enforce hard limits on tokens, tool-call depth, duration, and spend.
  3. Insert circuit breakers, idempotency keys, and rate limits between cooperating agents.
- **Evidence for Auditors:** Output validation tests; configured caps; chaos-test evidence that breakers trip cleanly.

## Card 8: Human-in-the-loop governance, rogue agent kill-switches, and telemetry

- **Frameworks:** OWASP LLM07:2026, ASI09, ASI10; NIST AI RMF 1.0, NIST AI 600-1.
- **Risk:** Fluent outputs cause rubber-stamp approvals, and unmonitored agents drift outside scope without a fast containment path.
- **Target Control:** Approval interfaces that show concrete diffs, immutable telemetry, and an out-of-band kill-switch.
- **How to Implement:**
  1. Show exact parameters, target systems, and irreversible effects on HITL cards.
  2. Require source citations and deterministic checks for high-stakes factual claims.
  3. Stream tamper-evident telemetry to the SIEM/SOAR.
  4. Test a one-action kill-switch that revokes identity and blocks the broker route in under 60 seconds.
- **Evidence for Auditors:** SIEM schema and retention proof; HITL logs with reviewer identity; quarterly kill-switch drill with measured time-to-revocation.
