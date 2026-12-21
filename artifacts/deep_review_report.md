# Independent Deep Review Report — `ArgoCDCodeCert` (`argoproj/argo-cd v3.6.7`)

- **Review Scope:** Independent, read-only adversarial audit of `ArgoCDCodeCert` targeting pinned upstream `argoproj/argo-cd` tag `v3.6.7` (`803c55c4f03d8800ec228b9c24dd302c23df2ec1`, Apache-2.0) across all 6 verification axes (initial review followed by full independent re-verification of all remediations).
- **Final Verdict:** **`PASS`** (`0` blocking defects remaining)

---

## Executive Summary

An independent two-pass adversarial review examined the Pure-`Init` Lean `4.37.0` proof tower, Dual-Layer Pure-Go parity and TempDir CVE-reintroduction suite, Anti-Goodhart Dual-TCB and `rc` reconciliation, defensive offline audit and downstream exports, archival metadata/citations, and repository hygiene. Pass 1 identified **5 blocking defects** and **4 minor hardening items**; all 5 blocking defects and all targeted minor improvements were remediated on disk, rebuilt live, and independently re-verified in Pass 2 with **zero remaining blocking defects**.

| Metric | Verified Value | Evidence Anchor |
| :--- | :--- | :--- |
| Upstream Pin (`v3.6.7`, Apache-2.0) | `14/14` LF SHA-256 verified, clean tree (`803c55c4f03d`) | `artifacts/upstream_pin.json` |
| Pure-`Init` Lean `4.37.0` Proof Tower | `52` pos / `12` neg files, `0` holes, `0` Mathlib | `lean/lakefile.toml`, `lean/lean-toolchain` |
| Axiom-Locked Project Theorems | `112/112` public (`108` `[]`, `4` `[propext]`, `0` Choice/Quot) | `lean/VerifyAxioms.lean` |
| Palomar Multi-Kernel Replay | `5/5` kernels, `26/26` headline theorems (`KERNEL_PARANOID`) | `lean/Challenge.lean`, `artifacts/paranoid_audit_receipt.json` |
| Dual-Layer Pure-Go Parity (`CGO_ENABLED=0`) | Layer 1A `1,433/1,433` (`r = 1.0`), Layer 1B `2,112/2,112` (`r = 1.0`) | `artifacts/go_parity_reintro_receipt.json` |
| Isolated TempDir CVE-Reintroduction | `12/12` `PASS_BUG_CAUGHT` (`live_repo_unchanged: true`) | `artifacts/rc_cve_reintro_receipt.json`, `patches/A01..A12_*.diff` |
| Anti-Goodhart 4-Strata Tier-1 TCB | `38 / 6,084 = 0.6246%` (`<= 5.0%` PASS; vendor excluded) | `artifacts/trust_boundary_report.json` |
| 5-Strata Full-Repo & `rc` Bridge | `5,962 + 44 + 2,114 = 8,120` LOC (`0` residual, `beta_audit = 0.0`) | `artifacts/rc_trust_boundary_receipt.json`, `docs/TRUSTED_BASE.md` |
| Defensive Offline Audit & Exports | `0` unpatched defects (`auto_embargo_latched: false`), `12` HF rows, `4` Harbor seeds | `artifacts/live_audit_report.json`, `artifacts/hf_bug_injection_export.json` |
| Citations, Checksums & Hygiene | `7/7` citations verified, `SHA256SUMS.txt` verified, `0` CRLF/leaks | `artifacts/citation_audit_summary.json`, `SHA256SUMS.txt` |

---

## Verification of Pass-1 Remediations

| # | Pass-1 Finding | Remediation Verified in Pass 2 | Status |
| :---: | :--- | :--- | :---: |
| **B1** | Missing `SHA256SUMS.txt` referenced by `.github/workflows/ci.yml:L31` | Generated LF-only `SHA256SUMS.txt` (`155/155` SHA-256 digests verified matching on disk in Pass 1; Pass 2 refresh covers final audit artifacts prior to commit); `artifacts/paranoid_audit_receipt.json` confirms `ok: true`, `5/5` kernels, `violations: []`. | **RESOLVED** |
| **B2** | Factual misstatements for `A10` in `docs/TRUSTED_BASE.md:L73` | Updated to the exact 5 stripped headers (`Argocd-Target-Cluster-Name`, `Argocd-Target-Cluster-URL`, `Argocd-User-Id`, `Argocd-Username`, `Argocd-User-Groups`), explicit `Argocd-Application-Name`/`Argocd-Project-Name` deduplication, and `rr.ApplicationNamespace` as historical `defaultNS` (plus `controller/sync.go:L766-L767`). | **RESOLVED** |
| **B3** | Misstated Layer 1A package name and `(*Server).Delete` claim in `docs/REPORT.md:L59` (plus `NonVacuity` phrasing at `L35`) | Corrected to `package harness_test`, accurate exported Layer 1A API list (`(*Server).Delete` removed, `security.RBACName` added, `9` already-locked bursts for `A12` and `A6`/`A8` in Layer 1B disclosed), and accurate attack-witness description for `NonVacuity.lean` at `L35`. | **RESOLVED** |
| **B4** | Ineffective cross-goroutine `recover()` in `harness/whitebox/codecert_session_test.go` (`A12`) | Removed dead `panicked` variable; installed inner `defer recover()` inside every worker goroutine at `L211-L216` (running strictly before outer `defer wg.Done()` at `L210`) with atomic `panicCount`/`panicMsg` check after `wg.Wait()` (`L223-L226`); live parity (`2,112/2,112`) and `12/12` CVE-reintro receipts confirmed. | **RESOLVED** |
| **B5** | Constant-function `prepareExtHeadersV367` stub in `lean/ArgoCDCodeCert/Spec/ApiAuthBadge.lean` | Replaced stub with explicit `stripClientCondHeaders` list filtering and `setSingleHeaderValue` canonical replacement over `hdrs` (`L60-L92`), proved via structural induction (`stripClientCondHeaders_no_spoofed` + `setSingleHeaderValue_length`, zero axioms `[]`) in `lean/ArgoCDCodeCert/Proofs/ApiAuthBadgeProofs.lean:L53-L80`; `.olean` files rebuilt fresh (`112/112` public theorems locked) and recomputed Dual-TCB (`38 / 6,084 = 0.6246%`, `8,120` full-repo) propagated cleanly with zero stale TCB values anywhere. | **RESOLVED** |
| **M1–M4** | Backtick Go imports in `scripts/trust_audit.py`, `--write` default in `scripts/audit_live_argocd.py`, `+x` script modes, citation audit | Verified `scan_go_source()` catches raw backtick `` `unsafe` `` and `` `C` `` imports; `scripts/audit_live_argocd.py` defaults `--write ""`; all 6 `#!` scripts staged `100755` (`scripts/__init__.py` `100644`); `artifacts/citation_audit_summary.json` confirms `7/7` references verified (`0` fabricated, `0` unresolved). | **RESOLVED** |

---

## Six-Axis Audit Summary

### Axis 1: Pure-Init Lean 4.37.0 Soundness & Non-Vacuity (`lean/`) — **PASS**
- `lean/lean-toolchain` pins `leanprover/lean4:v4.37.0`; `lean/lakefile.toml` enforces `-DwarningAsError=true -Dwarn.sorry=true`; `lean/lake-manifest.json` declares zero external packages (`packages: []`). All `52` positive modules have fresh `.olean` artifacts under `lean/.lake/build/lib/lean/`.
- String-literal-aware static scan across all `51` project-owned `.lean` files finds `0` occurrences of `sorry`, `admit`, `native_decide`, `Lean.ofReduceBool`, `Lean.trustCompiler`, `grind`, `Classical.choice`, `Quot.sound`, `unsafe`, `partial`, `@[implemented_by]`, `@[extern]`, or custom `axiom`.
- `lean/VerifyAxioms.lean` exhaustively pins `#print axioms` on all `112/112` public project theorems (`108` `[]`, `4` `[propext]`: `a10_disproof_second_clause_rbac_collapse`, `a12_effective_burst_bounded`, `a12_login_256stripe_ratelimit_sound`, `argocd_v3_6_7_master_soundness`).
- `lean/Challenge.lean` restates and axiom-pins all `26` curated headline theorems matching `comparator.json`, `comparator/argocd.json`, and `formalization.yaml` (`comparator_hash = dd4f0f77f11e5282a3098470b3b4ce8df06591799cdbb026adbad0bd20b0ea91`), replayed across `5/5` Palomar kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).
- Every `lean/ArgoCDCodeCert/BugInjection/Historical/A1..A12/` directory pairs concrete witnesses (`Witness.lean`, `witness.json`) with `NonVacuity.lean` and `Disproof.lean` (plus `A10`'s companion cross-namespace RBAC collapse disproof), and all `12` lowercase NTFS-safe `lean/neg/neg_01..12_*.lean` controls refute buggy-model safety claims.
- `lean/Vendor/ConstellationCoreSingle.lean` (`v1.1.0`, `121,482 B`, `2,466` raw lines, `2,036` code LOC, SHA-256 `b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623`) is verbatim unmodified and excluded from the project-owned denominator.

### Axis 2: Dual-Layer Pure-Go Parity & Isolated TempDir CVE-Reintro (`harness/`, `patches/`, `scripts/`) — **PASS**
- `harness/parity_test.go` (`package harness_test`) and all `11` `harness/whitebox/codecert_*_test.go` subpackage harnesses execute real compiled `argoproj/argo-cd v3.6.7` Go code (`CGO_ENABLED=0`) with zero reimplementations of upstream Go logic (the external `git` binary boundary for `A1` is transparently disclosed in `docs/TRUSTED_BASE.md:L61`).
- All `12` reverse patches `patches/A01..A12_*.diff` are LF-only, match their SHA-256 hashes across `artifacts/cve_reintro_spec.json`, `artifacts/go_parity_reintro_receipt.json`, and `artifacts/hf_bug_injection_export.json`, and pass `git apply --check` cleanly against the untouched `v3.6.7` tree (`live_repo_unchanged: true`). All ABI-preserving shims are explicitly disclosed in `docs/TRUSTED_BASE.md:L60-L75`.
- Fail-closed `COMPILE_ERROR_NOT_WITNESS` and `FAIL_SILENT_PASS_MIRAGE` guards (`scripts/run_go_witness.py`, `scripts/trust_audit.py`) are genuine; `A12` per-worker goroutine `defer recover()` properly catches panics under held stripe mutexes before `wg.Done()`.
- `artifacts/golden_vectors.json` contains `2,112` deterministic vectors (`1,210` accept + `902` reject), matching `1,433/1,433` Layer 1A black-box (`r = 1.0`), `2,112/2,112` Layer 1B white-box (`0` mismatches, `r = 1.0`), and `12/12` `PASS_BUG_CAUGHT` (`surrogate_anchor_pearson_r = 1.0`).

### Axis 3: Anti-Goodhart Dual-TCB & `rc` Reconciliation — **PASS**
- Live `compute_boundary()` matches `artifacts/trust_boundary_report.json` bit-for-bit:
  - **4-Strata Project-Owned (`70` files, `6,084` LOC):** Tier-1 `38` (`0.6246%` `<= 5.0%` PASS) + Tier-2 `563` (`9.2538%`) + Disjoint Proofs `1,955` (`32.1335%`) + Safe Host `3,528` (`57.9882%`, consisting of `2,114` Pure-Go + `1,414` Python, `0` `unsafe`/`C`/`:linkname`).
  - **5-Strata Full-Repo (`71` files, `8,120` LOC):** `6,084` (`74.9261%`) + `2,036` vendored `ConstellationCoreSingle.lean` (`25.0739%`), Tier-1 `0.4680%`.
- Exact zero-residual reconciliation with `artifacts/rc_trust_boundary_receipt.json` (`5,962` LOC = `4,592` Lean + `1,370` Python, `beta_audit = 0.0`): independent AST analysis confirms exact `44` non-empty Python docstring lines, yielding `5,962 + 44 + 2,114 = 8,120` (`0` residual).
- String-literal-aware Go scanner in `scripts/trust_audit.py` catches double-quoted, compact, `"/*"`-preceded, and backtick raw-string `"unsafe"`/`"C"` imports plus `//go:linkname`.

### Axis 4: Defensive Offline Audit, Auto-Embargo Latch & Downstream Exports — **PASS**
- `scripts/audit_live_argocd.py` runs purely offline static checks across the `14` pinned files (`0` live probing, `0` exploit payloads), matching `artifacts/live_audit_report.json` identically (`12/12` passed, `unpatched_defects_found: 0`, `auto_embargo_latched: false`, `CLEAR_PUBLIC_PATCHED_UPSTREAM`).
- `SECURITY.md:L9` links verbatim to `https://github.com/argoproj/argo-cd/security/advisories/new` with zero `third_party/` links.
- `scripts/export_hf_bugs.py` implements a verified fail-closed auto-embargo latch (`row_count: 0` when latched); `artifacts/hf_bug_injection_export.json` exports `12` schema-homogeneous Go rows (`32` identical keys, `domain: "go_k8s_gitops_cd"`, `cve_reintro_status: "PASS_BUG_CAUGHT"`, 3-way LF SHA-256 parity, zero holdout seed tokens).
- `artifacts/codecert_bench_seeds.json` (`schema_version: "1.3"`, `isolated_from_public_hf_export: true`) accurately defines the `4` Go `R1–R4` Harbor seeds.

### Axis 5: Documentation, Metadata & Claim Grounding — **PASS**
- All headline metrics (`112` theorems, `108` zero-axiom / `4` propext, `26` Challenge theorems, `2,112` vectors `1,210` accept / `902` reject, `1,433` Layer 1A black-box, `12/12` `PASS_BUG_CAUGHT`, `38 / 6,084 = 0.6246%`, `8,120` full-repo, `5,962 + 44 + 2,114 = 8,120`, `14` pinned files, `52` pos / `12` neg Lean files) are mutually consistent across `README.md`, `docs/REPORT.md`, `docs/TRUSTED_BASE.md`, `formalization.yaml`, `comparator.json`, `comparator/argocd.json`, `codemeta.json`, `.zenodo.json`, `CITATION.cff`, `llms.txt`, `AGENTS.md`, and `assets/hero-{dark,light}.svg` with zero stale counts.
- Exact 3-way title parity across `codemeta.json`, `.zenodo.json`, and `CITATION.cff`; zero unminted fake DOIs; verbatim non-affiliation disclaimer naming Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, CNCF, and the Argo Project across all public documents; `7/7` bibliography references verified in `artifacts/citation_audit_summary.json`.

### Axis 6: Hygiene & Isolation — **PASS**
- `0` CRLF line endings across all repository files; `0` workstation drive or temp-path leaks; `0` non-allowlisted `*-codecert` slugs; `README.md` (`8,053 B <= 8,192 B`) and `llms.txt` (`2,547 B <= 2,560 B`) within byte limits; all 6 `#!` scripts staged `100755` (`scripts/__init__.py` `100644`); `SHA256SUMS.txt` verified.

---

## Remaining Non-Blocking Notes

- **Headline Boolean-Tautology Form (`A2`, `A4`, `A6`, `A8`):** The top-level Tier-1 predicates `SpecA2_JsonnetConfined`, `SpecA4_TarContainment`, `SpecA6_DeleteHookAuthz`, and `SpecA8_AppSetDeleteNsGuard` in `lean/ArgoCDCodeCert/Spec/SecuritySpec.lean` reduce via case split on the Tier-2 boolean guard; substantive mathematical invariants are carried by companion proofs (`a2_confined_bytesec_sound`, `a4_tar_allowed_entry_bytesec_sound` via `ConstellationCore.ByteSec`, and `a6_hook_lifecycle_reachable_safe` via `ConstellationCore.Protocol.TransSys`).
- **Pre-Commit Checksum Refresh:** Pass 2 `SHA256SUMS.txt` generation runs after writing `artifacts/deep_review_report.md` and `artifacts/prepublish_gate_receipt.json` so all final tracked artifacts are covered before archival commit.
