#!/usr/bin/env python3
"""Deterministic Go-aware `v1.4` REAL_CODE_BUGS_SCHEMA exporter for ArgoCDCodeCert.

Fail-closed: emits 0 rows whenever `artifacts/live_audit_report.json` has `auto_embargo_latched == true`
or `unpatched_defects_found != 0`.
Verifies 3-way LF SHA-256 parity between `patch` on disk, `patch_sha256`, and inline `patch_diff`,
and cross-checks `12/12 PASS_BUG_CAUGHT` against `artifacts/rc_cve_reintro_receipt.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def build_export(repo_root: Path) -> dict[str, Any]:
    live_audit = json.loads((repo_root / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    spec = json.loads((repo_root / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    rc_receipt = json.loads((repo_root / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))

    latched = bool(live_audit.get("auto_embargo_latched", True))
    if latched or live_audit.get("unpatched_defects_found", 1) != 0:
        return {
            "schema_version": "1.4.0",
            "repo": "argocd-codecert",
            "language": "go",
            "domain": "go_k8s_gitops_cd",
            "category": "historical_cve",
            "upstream_repo": "https://github.com/argoproj/argo-cd",
            "upstream_tag": "v3.6.7",
            "upstream_commit": "803c55c4f03d8800ec228b9c24dd302c23df2ec1",
            "auto_embargo_latched": True,
            "embargo_status": "auto_embargoed_coordinated_disclosure",
            "license": "MIT",
            "row_count": 0,
            "rows": [],
        }

    verdict_by_case = {c["case_id"]: c["verdict"] for c in rc_receipt.get("cases", [])}
    rows: list[dict[str, Any]] = []
    for c in spec["cases"]:
        case_id = c["case_id"]
        verdict = verdict_by_case.get(case_id, "MISSING")
        if verdict != "PASS_BUG_CAUGHT":
            raise RuntimeError(f"Refusing export: {case_id} has verdict {verdict!r} != 'PASS_BUG_CAUGHT'")
        patch_rel = c["patch"]
        patch_bytes = (repo_root / patch_rel).read_bytes()
        patch_sha = hashlib.sha256(patch_bytes).hexdigest()
        if patch_sha != c["patch_sha256"]:
            raise RuntimeError(f"Patch SHA mismatch for {case_id}: {patch_sha} != {c['patch_sha256']}")
        patch_diff = patch_bytes.decode("utf-8")
        assert "\r\n" not in patch_diff, f"CRLF detected in {patch_rel}"
        assert hashlib.sha256(patch_diff.encode("utf-8")).hexdigest() == patch_sha

        lean_file = c["lean_disproof_file"]
        assert (repo_root / lean_file).is_file(), f"Missing lean_file: {lean_file}"
        target_files_str = ",".join(c["target_files"])
        permalink = f"https://github.com/inSeas0n/argocd-codecert/blob/v1.0.0/{lean_file}"

        rows.append(
            {
                "bug_id": case_id,
                "case_id": case_id,
                "repo": "argocd-codecert",
                "language": "go",
                "domain": "go_k8s_gitops_cd",
                "category": "historical_cve",
                "advisory_id": c["advisory_id"],
                "cve_id": c.get("cve_id"),
                "companion_advisory_id": c.get("companion_advisory_id"),
                "companion_commit": c.get("companion_commit"),
                "severity": c["severity"],
                "cvss": c["cvss"],
                "cwe": c["cwe"],
                "pillar": c["pillar"],
                "first_fixed_tag": c["first_fixed_tag"],
                "upstream_repo": "https://github.com/argoproj/argo-cd",
                "upstream_tag": "v3.6.7",
                "upstream_commit": "803c55c4f03d8800ec228b9c24dd302c23df2ec1",
                "upstream_fix_commit": c["upstream_fix_commit"],
                "target_files": target_files_str,
                "patch": patch_rel,
                "patch_sha256": patch_sha,
                "patch_diff": patch_diff,
                "lean_disproof_theorem": c["lean_disproof_theorem"],
                "lean_file": lean_file,
                "github_permalink": permalink,
                "witness_token": c["expected_tokens"][0],
                "cve_reintro_status": verdict,
                "version_doi": "PENDING_MANUAL_ZENODO_MINT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
                "summary": c["summary"],
            }
        )

    return {
        "schema_version": "1.4.0",
        "repo": "argocd-codecert",
        "language": "go",
        "domain": "go_k8s_gitops_cd",
        "category": "historical_cve",
        "upstream_repo": "https://github.com/argoproj/argo-cd",
        "upstream_tag": "v3.6.7",
        "upstream_commit": "803c55c4f03d8800ec228b9c24dd302c23df2ec1",
        "auto_embargo_latched": False,
        "embargo_status": "clear_public_patched_upstream",
        "license": "MIT",
        "row_count": len(rows),
        "rows": rows,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Export ArgoCDCodeCert v1.4 Go HF bug-injection rows")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write", default="artifacts/hf_bug_injection_export.json")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv[1:])

    repo_root = Path(args.repo_root).resolve()
    out = build_export(repo_root)
    rendered = json.dumps(out, indent=2 if args.pretty else None) + "\n"
    if args.write:
        dst = Path(args.write)
        if not dst.is_absolute():
            dst = repo_root / dst
        dst.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
