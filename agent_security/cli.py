"""CLI for signed manifests, model provenance, and control checks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agent_security.canonical import canonical_bytes, load_json
from agent_security.controls import evaluate_controls, render_control_report
from agent_security.manifests import ManifestError, detect_tamper, verify_signed_manifest
from agent_security.provenance import ProvenanceError, verify_model_provenance
from agent_security.signing import (
    SigningError,
    keypair_from_seeds,
    sign,
)

# Lab-only seeds. Do not reuse these keys outside offline fixtures.
ED25519_SEED = bytes.fromhex("11" * 32)
MLDSA_SEED = bytes.fromhex("22" * 32)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-agent-harness",
        description="Verify signed tool/MCP manifests, model provenance, and control cards.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    verify_manifest = sub.add_parser("verify-manifest", help="Verify a signed tool/MCP manifest")
    verify_manifest.add_argument("manifest")
    verify_manifest.add_argument("--signature", required=True)
    verify_manifest.add_argument("--pubkey", required=True)

    provenance = sub.add_parser("verify-provenance", help="Verify model provenance")
    provenance.add_argument("manifest")
    provenance.add_argument("--signature", required=True)
    provenance.add_argument("--pubkey", required=True)
    provenance.add_argument("--weights")

    controls = sub.add_parser("check-controls", help="Evaluate the 8 control cards")
    controls.add_argument("evidence")

    sub.add_parser("run-demo", help="Run the offline signing, tamper, and control demo")
    return parser


def _print_json(payload: object) -> None:
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")


def run_demo() -> int:
    tool_manifest = load_json(str(EXAMPLES / "manifests" / "mcp-tool-manifest.json"))
    model_manifest = load_json(str(EXAMPLES / "manifests" / "model-manifest.json"))
    weights = EXAMPLES / "manifests" / "model-weights.bin"
    evidence = load_json(str(EXAMPLES / "controls" / "tier1-platform.json"))

    hybrid = keypair_from_seeds(
        "hybrid-ed25519-ml-dsa-65",
        ed25519_seed=ED25519_SEED,
        ml_dsa_seed=MLDSA_SEED,
    )
    public_bundle = hybrid.public_bundle()
    tool_sig = sign(canonical_bytes(tool_manifest), hybrid).to_dict()
    model_sig = sign(canonical_bytes(model_manifest), hybrid).to_dict()

    tampered = json.loads(json.dumps(tool_manifest))
    tampered["tools"][0]["scope"] = "read-write"

    manifest_ok = verify_signed_manifest(tool_manifest, tool_sig, public_bundle)
    tamper = detect_tamper(tool_manifest, tampered, tool_sig, public_bundle)
    provenance = verify_model_provenance(model_manifest, model_sig, public_bundle, weights)
    controls = evaluate_controls(evidence)

    report = {
        "manifest_valid": manifest_ok,
        "tamper": tamper,
        "provenance": provenance,
        "controls": [
            {"card_id": item.card_id, "status": item.status, "failed": list(item.failed)}
            for item in controls
        ],
    }
    _print_json(report)
    if not (manifest_ok and tamper["tamper_detected"] and provenance["accepted"]):
        return 2
    if any(item.status != "Pass" for item in controls):
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run-demo":
            return run_demo()
        if args.command == "verify-manifest":
            manifest = load_json(args.manifest)
            signature = load_json(args.signature)
            pubkey = load_json(args.pubkey)
            ok = verify_signed_manifest(manifest, signature, pubkey)
            _print_json({"valid": ok})
            return 0 if ok else 2
        if args.command == "verify-provenance":
            manifest = load_json(args.manifest)
            signature = load_json(args.signature)
            pubkey = load_json(args.pubkey)
            result = verify_model_provenance(manifest, signature, pubkey, args.weights)
            _print_json(result)
            return 0 if result["accepted"] else 2
        if args.command == "check-controls":
            evidence = load_json(args.evidence)
            results = evaluate_controls(evidence)
            sys.stdout.write(render_control_report(evidence.get("platform", "unnamed"), results))
            return 0 if all(item.status == "Pass" for item in results) else 2
    except (ManifestError, ProvenanceError, SigningError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 1
