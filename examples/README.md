# Offline fixtures

These files are synthetic lab fixtures. They contain no production data and no live credentials.

| Path | Purpose |
| --- | --- |
| `inventory-enterprise.json` | Unified CBOM + AI/ML-BOM inventory covering all four Data Lifetime × Agent Autonomy tiers |
| `manifests/mcp-tool-manifest.json` | MCP tool manifest used by the signing harness |
| `manifests/model-manifest.json` | Model provenance manifest |
| `manifests/model-weights.bin` | Offline weights fixture whose SHA-256 is pinned in the model manifest |
| `controls/tier1-platform.json` | Passing evidence for the 8 control cards |
| `controls/gapped-platform.json` | Partial/gap evidence for negative tests |
| `vectors/signing-vectors.json` | Deterministic Ed25519 vector plus stored ML-DSA-65 and hybrid verification vectors |

Lab signing seeds used by `pqc-agent-harness run-demo` are published in `agent_security/cli.py`. They are for offline tests only.
