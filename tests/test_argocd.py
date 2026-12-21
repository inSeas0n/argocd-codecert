#!/usr/bin/env python3
"""Comprehensive archival verification test suite for ArgoCDCodeCert (`argoproj/argo-cd v3.6.7`)."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.audit_live_argocd import run_audit
from scripts.export_hf_bugs import build_export
from scripts.trust_audit import compute_boundary, run_self_test

REPO_ROOT = Path(__file__).resolve().parents[1]
UPSTREAM_DIR = REPO_ROOT / "third_party" / "argo-cd"

# Strictly allowlisted public shipped CodeCert slugs (no unpublished/embargoed names anywhere)
ALLOWED_PUBLIC_CODECERT_SLUGS = {
    "argocd-codecert",
    "caddy-codecert",
    "libcrux-codecert",
    "nats-codecert",
    "traefik-codecert",
    "urllib3-codecert",
    "valkey-codecert",
    "wasmtime-codecert",
}

# Split-literal workstation path regex so this test file never self-matches leak greps
WORKSTATION_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:" + "Us" + "ers|" + "Anti" + r"gravity)|App" + r"Data[/\\]Local[/\\]Temp)",
    re.IGNORECASE,
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")
HOLDOUT_TOKEN_RE = re.compile(r"\bseed-(?:(?:go|c|py|rs|ts)-)?r[1-4]-")


def _read_json(rel: str) -> dict[str, Any]:
    return json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))


def test_constellation_core_v1_1_pin_exact() -> None:
    pin = _read_json("artifacts/constellation_core_pin.json")
    vendored = REPO_ROOT / "lean" / "Vendor" / "ConstellationCoreSingle.lean"
    assert vendored.is_file()
    raw = vendored.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == pin["sha256"]
    assert pin["sha256"] == "b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623"
    assert len(raw) == 121482
    assert len(raw.decode("utf-8").splitlines()) == 2466
    assert pin["excluded_from_project_owned_tier1_denominator"] is True


def test_upstream_pin_all_14_files_live() -> None:
    pin = _read_json("artifacts/upstream_pin.json")
    assert pin["repo"] == "argoproj/argo-cd"
    assert pin["tag"] == "v3.6.7"
    assert pin["commit"] == "803c55c4f03d8800ec228b9c24dd302c23df2ec1"
    assert pin["license"] == "Apache-2.0"
    core = pin["core_files_sha256"]
    assert len(core) == 14
    if not (UPSTREAM_DIR / "go.mod").is_file():
        pytest.skip("third_party/argo-cd not cloned in offline checkout")
    for rel, expected_sha in core.items():
        p = UPSTREAM_DIR / rel
        assert p.is_file(), f"Missing pinned upstream file: {rel}"
        lf = p.read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(lf).hexdigest() == expected_sha, f"LF SHA mismatch for {rel}"
        head_lines = lf.decode("utf-8").splitlines()[:20]
        assert not any(ln.strip().startswith("//go:build linux") for ln in head_lines), f"Linux-only file: {rel}"


def test_lean_axioms_strictly_le_propext_and_zero_choice() -> None:
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    ch_txt = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")

    va_info = [ln.strip() for ln in va_txt.splitlines() if ln.strip().startswith("info:")]
    ch_info = [ln.strip() for ln in ch_txt.splitlines() if ln.strip().startswith("info:")]

    assert len(va_info) == 112
    assert len(ch_info) == 26

    zero_ax = 0
    propext_only = 0
    for line in va_info:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line
        assert "Lean.ofReduceBool" not in line
        if "does not depend on any axioms" in line:
            zero_ax += 1
        elif line.endswith("depends on axioms: [propext]"):
            propext_only += 1
        else:
            pytest.fail(f"Unexpected axiom info line: {line}")

    assert zero_ax == 108
    assert propext_only == 4

    for line in ch_info:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line
        assert "Lean.ofReduceBool" not in line


def test_palomar_comparator_and_formalization_yaml_parity() -> None:
    comp = _read_json("comparator.json")
    dom = _read_json("comparator/argocd.json")
    assert comp == dom
    assert comp["solution_module"] == "ArgoCDCodeCert"
    assert comp["challenge_module"] == "Challenge"
    assert comp["lake_dir"] == "lean"
    assert comp["permitted_axioms"] == ["propext"]
    assert len(comp["theorems"]) == 26
    assert comp["paranoid_kernel_receipt"]["lean_check_level"] == "KERNEL_PARANOID"
    assert len(comp["paranoid_kernel_receipt"]["kernels_passed"]) == 5
    assert comp["paranoid_kernel_receipt"]["paranoid_theorems_checked"] == 26

    # Recompute canonical comparator_hash live
    h = hashlib.sha256()
    h.update(b"comparator-hash-v1\x00")
    for rel in sorted(comp["file_sha256"].keys()):
        raw = (REPO_ROOT / rel).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == comp["file_sha256"][rel]
        h.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
    assert h.hexdigest() == comp["comparator_hash"]

    fy = yaml.safe_load((REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8"))
    assert fy["version"] == "v0.4"
    assert fy["comparator"]["comparator_hash"] == comp["comparator_hash"]
    assert fy["status"]["sorry_count"] == 0
    assert fy["status"]["lean_pos_files"] == 52
    assert fy["status"]["lean_neg_files"] == 12
    assert fy["status"]["total_vectors"] == 2112
    decls = [r["declaration"] for r in fy["status"]["main_results"]]
    assert set(decls) == set(comp["theorems"])

    # NTFS case-safe negative control naming check
    neg_dir = REPO_ROOT / "lean" / "neg"
    neg_files = sorted(p.name for p in neg_dir.glob("*.lean"))
    assert len(neg_files) == 12
    assert [n for n in neg_files if n.startswith("Neg")] == []
    assert all(n.startswith("neg_") for n in neg_files)


def test_golden_vectors_count_and_cross_doc_lock() -> None:
    gv = _read_json("artifacts/golden_vectors.json")
    total = int(gv["total_vectors"])
    assert total == 2112
    assert total >= 2048
    assert len(gv["vectors"]) == total
    assert sum(gv["counts_by_advisory"].values()) == total
    assert set(gv["counts_by_advisory"].keys()) == {f"A{i}" for i in range(1, 13)}

    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert ("2,112" in txt) or ("2112" in txt), f"{doc_rel} missing locked golden vector count 2,112"


def test_trust_audit_self_test_and_dual_tcb_boundary() -> None:
    st = run_self_test()
    assert st["passed"] is True
    assert st["passed_checks"] == 8
    names = {c["name"] for c in st["checks"]}
    assert "anti_goodhart_vendor_excluded" in names
    assert "reject_unsafe_after_slash_star_string_literal" in names
    assert "reject_compact_go_unsafe_and_cgo_import" in names
    assert "FAIL_SILENT_PASS_MIRAGE" in names
    assert "reject_compile_error_mirage" in names

    live = compute_boundary(REPO_ROOT, max_tier1_ratio=0.05)
    assert live["passed"] is True
    assert live["anti_goodhart_vendor_excluded"] is True
    assert live["vendor_sha256_verified"] is True
    assert live["four_strata_project_owned"]["tier1_ratio"] <= 0.05
    assert live["four_strata_project_owned"]["strata_sum_matches_total"] is True
    assert live["lean_violations"] == []
    assert live["go_violations"] == []

    tracked = _read_json("artifacts/trust_boundary_report.json")
    assert live == tracked, "artifacts/trust_boundary_report.json drifted from live compute_boundary()"


def test_patches_lf_hygiene_and_cve_reintro_receipts() -> None:
    spec = _read_json("artifacts/cve_reintro_spec.json")
    go_rec = _read_json("artifacts/go_parity_reintro_receipt.json")
    rc_rec = _read_json("artifacts/rc_cve_reintro_receipt.json")

    assert len(spec["cases"]) == 12
    assert go_rec["passed"] is True
    assert go_rec["live_repo_unchanged"] is True
    assert go_rec["layer1b_whitebox_parity"]["checked_vectors"] == 2112
    assert go_rec["layer1b_whitebox_parity"]["mismatches"] == 0
    assert go_rec["layer1b_whitebox_parity"]["pearson_r"] >= 0.85
    assert go_rec["layer2_cve_reintro"]["passed_cases"] == 12
    assert go_rec["layer2_cve_reintro"]["surrogate_anchor_pearson_r"] >= 0.85

    rc_by_id = {c["case_id"]: c["verdict"] for c in rc_rec["cases"]}
    assert len(rc_by_id) == 12

    for c in spec["cases"]:
        cid = c["case_id"]
        assert rc_by_id[cid] == "PASS_BUG_CAUGHT"
        patch_path = REPO_ROOT / c["patch"]
        raw = patch_path.read_bytes()
        assert b"\r\n" not in raw, f"CRLF in {c['patch']}"
        assert hashlib.sha256(raw).hexdigest() == c["patch_sha256"]
        if (UPSTREAM_DIR / ".git").exists():
            chk = subprocess.run(
                ["git", "-C", str(UPSTREAM_DIR), "apply", "--check", str(patch_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert chk.returncode == 0, f"git apply --check failed for {c['patch']}: {chk.stderr}"


def test_defensive_live_audit_security_md_hf_export_and_harbor_seeds(tmp_path: Path) -> None:
    live_report = _read_json("artifacts/live_audit_report.json")
    assert live_report["auto_embargo_latched"] is False
    assert live_report["unpatched_defects_found"] == 0
    assert live_report["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert live_report["disclosure_url"] == "https://github.com/argoproj/argo-cd/security/advisories/new"

    if (UPSTREAM_DIR / "go.mod").is_file():
        fresh = run_audit(REPO_ROOT)
        assert fresh == live_report

    sec_md = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "https://github.com/argoproj/argo-cd/security/advisories/new" in sec_md
    assert "third_party/" not in sec_md

    hf = _read_json("artifacts/hf_bug_injection_export.json")
    assert hf["auto_embargo_latched"] is False
    assert hf["domain"] == "go_k8s_gitops_cd"
    assert hf["language"] == "go"
    assert hf["row_count"] == 12
    assert len(hf["rows"]) == 12
    key_set = set(hf["rows"][0].keys())
    for row in hf["rows"]:
        assert set(row.keys()) == key_set, "HF rows must be schema-homogeneous"
        assert row["language"] == "go"
        assert row["domain"] == "go_k8s_gitops_cd"
        assert row["category"] == "historical_cve"
        assert row["cve_reintro_status"] == "PASS_BUG_CAUGHT"
        assert row["embargo_status"] == "clear_public_patched_upstream"
        disk_bytes = (REPO_ROOT / row["patch"]).read_bytes()
        assert hashlib.sha256(disk_bytes).hexdigest() == row["patch_sha256"]
        assert hashlib.sha256(row["patch_diff"].encode("utf-8")).hexdigest() == row["patch_sha256"]
        assert not HOLDOUT_TOKEN_RE.search(json.dumps(row)), "Holdout seed token leaked into HF export!"

    # Fail-closed auto-embargo latch negative test (synthetic tmp_path)
    syn = tmp_path / "syn_repo"
    (syn / "artifacts").mkdir(parents=True)
    latched_audit = dict(live_report, auto_embargo_latched=True, unpatched_defects_found=1)
    (syn / "artifacts" / "live_audit_report.json").write_text(json.dumps(latched_audit), encoding="utf-8")
    (syn / "artifacts" / "cve_reintro_spec.json").write_text(
        (REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (syn / "artifacts" / "rc_cve_reintro_receipt.json").write_text(
        (REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    blocked = build_export(syn)
    assert blocked["auto_embargo_latched"] is True
    assert blocked["row_count"] == 0
    assert blocked["rows"] == []

    seeds = _read_json("artifacts/codecert_bench_seeds.json")
    assert seeds["schema_version"] == "1.3"
    assert seeds["language"] == "go"
    assert seeds["domain"] == "go_k8s_gitops_cd"
    assert seeds["isolated_from_public_hf_export"] is True
    assert seeds["seed_count"] == 4
    assert [s["tier"] for s in seeds["seeds"]] == ["R1", "R2", "R3", "R4"]


def test_zero_workstation_path_leaks_and_slug_allowlist() -> None:
    excluded_dirs = {".git", "third_party", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
    text_exts = {".lean", ".go", ".py", ".json", ".yaml", ".yml", ".toml", ".md", ".diff", ".svg", ".txt", ".cff"}
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(REPO_ROOT)
        if any(part in excluded_dirs for part in rel.parts):
            continue
        if p.suffix.lower() not in text_exts:
            continue
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {rel.as_posix()}"
        txt = raw.decode("utf-8", errors="replace")
        assert not WORKSTATION_PATH_RE.search(txt), f"Workstation path leak in {rel.as_posix()}"
        for m in CODECERT_SLUG_RE.finditer(txt):
            slug = m.group(0)
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Non-allowlisted slug {slug!r} in {rel.as_posix()}"
