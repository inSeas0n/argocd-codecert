#!/usr/bin/env python3
"""Run a single ArgoCDCodeCert targeted white-box Go witness test inside an isolated TempDir copy.

Invoked by `rc trust-audit cve-reintro` and `scripts/run_cve_reintro.py`.
Injects the disposable white-box test from `harness/whitebox/` into `<target>/<subpkg>/` inside a
`try ... finally` cleanup guard, compiles ONLY that subpackage under `CGO_ENABLED=0`, `GOTOOLCHAIN=local`,
`GOPROXY=off`, and fails closed on Go compile errors (`COMPILE_ERROR_NOT_WITNESS`).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

# Maps each targeted Argo CD Go subpackage to its white-box test source under `harness/whitebox/`.
SUBPKG_WHITEBOX_MAP: dict[str, str] = {
    "./util/git": "codecert_git_test.go",
    "./util/io/files": "codecert_files_test.go",
    "./reposerver/repository": "codecert_reposerver_test.go",
    "./util/helm": "codecert_helm_test.go",
    "./controller": "codecert_controller_test.go",
    "./server/repository": "codecert_server_repo_test.go",
    "./server/applicationset": "codecert_server_appset_test.go",
    "./applicationset/generators": "codecert_generators_test.go",
    "./server/extension": "codecert_extension_test.go",
    "./server/badge": "codecert_badge_test.go",
    "./util/session": "codecert_session_test.go",
}


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: run_go_witness.py <subpkg> <TestName> [expected_witness_token]", file=sys.stderr)
        return 2
    subpkg = argv[1]
    test_name = argv[2]
    expected_token = argv[3] if len(argv) >= 4 else ""

    if subpkg not in SUBPKG_WHITEBOX_MAP:
        print(f"UNKNOWN_SUBPKG: {subpkg}", file=sys.stderr)
        return 2

    repo_root = Path.cwd().resolve()
    wb_filename = SUBPKG_WHITEBOX_MAP[subpkg]
    wb_src = repo_root / "harness" / "whitebox" / wb_filename
    argocd_dir = repo_root / "third_party" / "argo-cd"
    subpkg_rel = subpkg.removeprefix("./")
    wb_dst = argocd_dir / subpkg_rel / wb_filename

    if not wb_src.is_file() or not (argocd_dir / "go.mod").is_file():
        print(f"MISSING_HARNESS_OR_UPSTREAM: wb={wb_src.exists()} argocd={argocd_dir.exists()}", file=sys.stderr)
        return 2

    shutil.copy2(wb_src, wb_dst)
    try:
        env = os.environ.copy()
        env["CGO_ENABLED"] = "0"
        env["GOTOOLCHAIN"] = "local"
        env["GOPROXY"] = "off"
        env["CUDA_VISIBLE_DEVICES"] = "-1"
        env["HIPPO_TELEMETRY"] = "0"
        env["CONNECTOME_DISABLE_LEDGER"] = "1"
        env["PYTHONUTF8"] = "1"
        env["ARGOCD_CODECERT_VECTORS_PATH"] = str(repo_root / "artifacts" / "golden_vectors.json")

        cmd = [
            "go",
            "test",
            "-tags",
            "argocd_codecert_whitebox",
            "-v",
            "-count=1",
            subpkg,
            "-run",
            f"^{test_name}$",
        ]
        proc = subprocess.run(
            cmd, cwd=str(argocd_dir), env=env, capture_output=True, text=True, timeout=600, check=False
        )
    finally:
        wb_dst.unlink(missing_ok=True)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")

    # Guard against compile-error mirage: a build failure must NEVER emit a WITNESS_* token.
    if "[build failed]" in combined or "[setup failed]" in combined:
        print("COMPILE_ERROR_NOT_WITNESS", file=sys.stderr)
        for line in combined.splitlines():
            if "WITNESS_" not in line:
                print(line, file=sys.stderr)
        return 1

    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)

    if proc.returncode == 0:
        return 0

    if expected_token and expected_token not in combined:
        print(f"MISSING_EXPECTED_TOKEN: {expected_token}", file=sys.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
