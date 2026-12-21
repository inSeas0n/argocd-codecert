# ArgoCDCodeCert

<!-- fleet:constellation:start -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg" />
  <img alt="ArgoCDCodeCert: Pure-Init Lean 4.37.0 Formal Verification of argoproj/argo-cd v3.6.7" src="assets/hero-light.svg" width="900" />
</picture>

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-7627BB.svg)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-137333.svg)](formalization.yaml)
[![Go Parity](https://img.shields.io/badge/Go%20Parity-2%2C112%2F2%2C112%20(r%3D1.0)-1A56DB.svg)](artifacts/go_parity_reintro_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/CVE--Reintro-12%2F12%20Caught-C5221F.svg)](artifacts/rc_cve_reintro_receipt.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-475467.svg)](LICENSE)
<!-- fleet:constellation:end -->

`ArgoCDCodeCert` is a Pure-`Init` Lean `4.37.0` real-code formal verification campaign targeting **`argoproj/argo-cd` tag `v3.6.7`** (`803c55c4f03d8800ec228b9c24dd302c23df2ec1`, Apache-2.0). It certifies **12 verified 2026 security advisories (`A1–A12`: `3` CRITICAL, `8` HIGH, `1` MEDIUM)** across Git/Jsonnet confinement, archive extraction and Helm release validation, multi-tenant AppProject/Repository/ApplicationSet RBAC, and extension headers, SVG badge escaping, and 256-stripe login rate limiting.

Every theorem depends strictly on `<= {propext}` (`108` zero-axiom `[]`, `4` `[propext]`-only, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`), replays across **5/5 independent Palomar kernels**, and binds directly to live `argo-cd v3.6.7` Go code (`CGO_ENABLED=0`) over **2,112 Lean-emitted golden vectors** (`1,210` accept + `902` reject across `11` Go subpackages, `0` mismatches, `r = 1.0`) and **12/12 isolated `TemporaryDirectory()` CVE-reintroduction diffs**.

## Verified 12-Advisory Four-Pillar Registry (`v3.6.7`)

| ID | Pillar | Advisory | Sev | Fix Commit | Target Go File(s) | Witness Token |
| :---: | :--- | :--- | :---: | :---: | :--- | :--- |
| `A1` | Git/SSH | `GHSA-32j2-vqvw-hj3m` | C 9.9 | `55f358ee2a34` | `util/git/client.go` | `WITNESS_A1_GIT_BARE_REPO_IMPLICIT_RCE` |
| `A2` | Git/SSH | `CVE-2026-113672` | C 9.9 | `d5dd7019ee65` | `reposerver/repository/repository.go`, `util/io/files/util.go` | `WITNESS_A2_JSONNET_UNCONFINED_IMPORT_ESCAPE` |
| `A3` | Git/SSH | `CVE-2026-55797` | H 8.8 | `d5dd7019ee65` | `util/git/creds.go` | `WITNESS_A3_SSH_PROXY_URL_CMD_INJECTION` |
| `A4` | Tar/Helm | `GHSA-rq7v-q562-vwcq` | H 8.5 | `f980990402ca` | `util/io/files/tar.go` | `WITNESS_A4_TAR_SYMLINK_ESCAPE` |
| `A5` | Tar/Helm | `GHSA-v2hj-322q-6cg4` | M 6.5 | `5b88885b40c1` | `util/helm/cmd.go`, `reposerver/repository/repository.go` | `WITNESS_A5_HELM_RELEASE_NAME_TEMPLATE_INJ` |
| `A6` | RBAC | `CVE-2026-77459` | C 9.9 | `d5dd7019ee65` | `controller/{hook,appcontroller}.go` | `WITNESS_A6_DELETE_HOOK_APPPROJECT_BYPASS` |
| `A7` | RBAC | `GHSA-mfgm-4p7x-3ccr` | H 7.7 | `5b88885b40c1` | `server/repository/repository.go` | `WITNESS_A7_REPO_UPSERT_UPDATE_RBAC_BYPASS` |
| `A8` | RBAC | `GHSA-rvmf-gjc9-wjgq` | H 7.1 | `5b88885b40c1` | `server/applicationset/applicationset.go` | `WITNESS_A8_APPSET_DELETE_DISALLOWED_NS` |
| `A9` | RBAC | `GHSA-hr74-g9pw-j38m` | H 7.7 | `3bc9cb6ce0cb` | `applicationset/generators/cluster.go` | `WITNESS_A9_CLUSTER_RESERVED_ANNOT_LEAK` |
| `A10` | API/Auth | `GHSA-fjhc-m6c2-3224`+`chrj` | H 8.2 | `c7cc01836f95` | `server/extension/extension.go` | `WITNESS_A10_EXTENSION_HEADER_SPOOF_OR_RBAC_COLLAPSE` |
| `A11` | API/Auth | `GHSA-88wr-8qw5-5gwv` | H 8.7 | `c0fb624ac358` | `server/badge/badge.go` | `WITNESS_A11_BADGE_SVG_UNESCAPED_XSS` |
| `A12` | API/Auth | `CVE-2025-61560` | H 7.5 | `d5dd7019ee65` | `util/session/sessionmanager.go` | `WITNESS_A12_LOGIN_STRIPE_RACE_BYPASS` |

## Anti-Goodhart Dual TCB & Proof Receipts

The Tier-1 security specification ([SecuritySpec.lean](lean/ArgoCDCodeCert/Spec/SecuritySpec.lean)) is audited strictly against the **4-strata project-owned denominator**, excluding verbatim vendored [ConstellationCoreSingle.lean](lean/Vendor/ConstellationCoreSingle.lean) v1.1.0 (`2,036` code LOC, `2,466` raw lines, `0` edits, SHA-256 `b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623`):

| Stratum | Scope | Code LOC | 4-Strata % | 5-Strata % |
| :--- | :--- | :---: | :---: | :---: |
| 1. Tier-1 Security Spec | `lean/ArgoCDCodeCert/Spec/SecuritySpec.lean` | `38` | **`0.6246%`** | `0.4680%` |
| 2. Tier-2 Executable Models | `GitConfinement`, `ArchiveHelm`, `RbacAppSet`, `ApiAuthBadge` | `563` | `9.2538%` | `6.9335%` |
| 3. Disjoint Lean Proofs | `Proofs/*`, `BugInjection/*`, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors` | `1,955` | `32.1335%` | `24.0764%` |
| 4. Safe Host (`0` Go `unsafe`) | `harness/*.go`, `harness/whitebox/*_test.go`, `scripts/*.py`, `tests/*.py` | `3,528` | `57.9882%` | `43.4483%` |
| **Project-Owned Total (4-Strata)** | **70 files (`<= 5.0%` Tier-1 gate PASS)** | **`6,084`** | **`100.00%`** | `74.9261%` |
| 5. Vendored Shared Canon | `lean/Vendor/ConstellationCoreSingle.lean` (`1c7e19f8`, v1.1.0) | `2,036` | *(excluded)* | `25.0739%` |
| **Full-Repo Total (5-Strata)** | **71 files (`0` Lean holes, `0` Go `unsafe`)** | **`8,120`** | — | **`100.00%`** |

- **Palomar 5/5 Kernels:** `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, and `con-ron` verify `26` headline theorems (`KERNEL_PARANOID`, `palomar_ready: true`).
- **Offline Defensive Audit:** `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`0` unpatched defects across `12` audited surfaces, `auto_embargo_latched: false`). See [TRUSTED_BASE.md](docs/TRUSTED_BASE.md), [REPORT.md](docs/REPORT.md), and [SECURITY.md](SECURITY.md).

## Reproducing From Source

```bash
# Run from the repository root (argocd-codecert/)
git clone --depth 1 --branch v3.6.7 https://github.com/argoproj/argo-cd.git third_party/argo-cd
(cd third_party/argo-cd && CGO_ENABLED=0 go mod download)

# 1. Pure-Init Lean 4.37.0 build, 112-theorem axiom lock, 2,112 golden vectors, and 12/12 neg controls
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean)

# 2. Dual-Layer Pure-Go parity (Layer 1A 1,433/1,433 + Layer 1B 2,112/2,112) & 12/12 TempDir CVE-reintro
CGO_ENABLED=0 GOTOOLCHAIN=local go test -C harness -v .
python -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty

# 3. Anti-Goodhart Dual-TCB self-test, offline audit, and Python suite
python -m scripts.trust_audit self-test --pretty
python -m scripts.trust_audit boundary . --pretty
python -m scripts.audit_live_argocd . --pretty
python -m pytest tests/ -v
```

## Attribution, AI Disclosure & Affiliation Disclaimer

- **Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X), [jordanendres.com](https://jordanendres.com)).
- **License & AI Disclosure:** Released under the [MIT License](LICENSE). Formalization, harness engineering, and verification workflows were authored with assistance from **Gemini 4 Neon (XHigh)**; every proof is independently checked by the Lean 4.37.0 kernel and four external Palomar verifiers, and every runtime claim executes against live `argo-cd v3.6.7` Go code.
- **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, the Cloud Native Computing Foundation (CNCF), or the Argo Project. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
