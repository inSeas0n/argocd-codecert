# Trusted Computing Base & Modeling Boundaries (`ArgoCDCodeCert`)

This document freezes the exact **Anti-Goodhart Dual-TCB** partition, kernel/axiom guarantees, independent `rc trust-audit boundary` reconciliation, and explicit modeling assumptions for `ArgoCDCodeCert` targeting **`argoproj/argo-cd` tag `v3.6.7`** (`803c55c4f03d8800ec228b9c24dd302c23df2ec1`, Apache-2.0).

All counts below are machine-generated from the frozen repository state (`artifacts/trust_boundary_report.json` and `artifacts/rc_trust_boundary_receipt.json`) and enforced continuously by `tests/test_argocd.py`.

## 1. Anti-Goodhart Dual-TCB Accounting (Frozen)

To prevent denominator inflation from vendored shared proof libraries, the Tier-1 specification budget (`<= 5.0%`) is evaluated strictly against the **4-strata project-owned denominator**, completely excluding `lean/Vendor/ConstellationCoreSingle.lean` (`0` edits, upstream `constellation-core` `v1.1.0` commit `1c7e19f886f8e27f9dbba0bedc019a4cb34bfdb6`, `121,482 B`, `2,466` raw lines, `2,036` code LOC, SHA-256 `b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623`). Both partitions are published transparently below:

| Stratum | Scope | Files | Code LOC | 4-Strata % (Project-Owned) | 5-Strata % (Full-Repo) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **1. Tier-1 Security Spec** | `lean/ArgoCDCodeCert/Spec/SecuritySpec.lean` | `1` | `38` | **`0.6246%`** (`<= 5.0%` PASS) | `0.4680%` |
| **2. Tier-2 Executable Models** | `Spec/{GitConfinement,ArchiveHelm,RbacAppSet,ApiAuthBadge}.lean` | `4` | `563` | `9.2538%` | `6.9335%` |
| **3. Disjoint Lean Proofs** | `Proofs/*`, `BugInjection/*`, `ArgoCDCodeCert.lean`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean` | `46` | `1,955` | `32.1335%` | `24.0764%` |
| **4. Safe Host (`0` Go `unsafe`)** | `harness/parity_test.go`, `harness/whitebox/codecert_*_test.go`, `scripts/*.py`, `tests/test_argocd.py` | `19` | `3,528` | `57.9882%` | `43.4483%` |
| **Project-Owned Total (4-Strata)** | **Authoritative Tier-1 Denominator (Vendor Excluded)** | **`70`** | **`6,084`** | **`100.0000%`** | `74.9261%` |
| **5. Vendored Shared Canon** | `lean/Vendor/ConstellationCoreSingle.lean` (`1c7e19f8`, v1.1.0 verbatim) | `1` | `2,036` | *(excluded)* | `25.0739%` |
| **Full-Repo Total (5-Strata)** | **All Verified Lean + Safe Host Source (`0` holes)** | **`71`** | **`8,120`** | — | **`100.0000%`** |

### Per-File Breakdown of Tier-1, Tier-2, Proofs, and Safe Host

| Group | File / Module | Code LOC |
| :--- | :--- | :---: |
| Tier-1 Security Spec | `lean/ArgoCDCodeCert/Spec/SecuritySpec.lean` | `38` |
| Tier-2 Model (Pillar I) | `lean/ArgoCDCodeCert/Spec/GitConfinement.lean` | `185` |
| Tier-2 Model (Pillar II) | `lean/ArgoCDCodeCert/Spec/ArchiveHelm.lean` | `91` |
| Tier-2 Model (Pillar III) | `lean/ArgoCDCodeCert/Spec/RbacAppSet.lean` | `144` |
| Tier-2 Model (Pillar IV) | `lean/ArgoCDCodeCert/Spec/ApiAuthBadge.lean` | `143` |
| Disjoint Proofs | `Proofs/*` (`650`), `BugInjection/*` (`527`), `ArgoCDCodeCert.lean` (`12`), `Challenge.lean` (`116`), `VerifyAxioms.lean` (`113`), `EmitGoldenVectors.lean` (`537`) | `1,955` |
| Safe Host (Pure-Go) | `harness/parity_test.go` (`585`) + `11` `harness/whitebox/codecert_*_test.go` (`1,529`), `0` `unsafe`, `0` CGO, `0` `go:linkname` | `2,114` |
| Safe Host (Python) | `scripts/{__init__,audit_live_argocd,export_hf_bugs,run_cve_reintro,run_go_witness,trust_audit}.py` (`1,165`) + `tests/test_argocd.py` (`249`) | `1,414` |
| Vendored Shared Canon | `lean/Vendor/ConstellationCoreSingle.lean` (`0` edits, SHA-256 verified) | `2,036` |

## 2. Exact Zero-Residual Bridge to `rc trust-audit boundary`

Running the independent Connectome scanner `rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty` (`artifacts/rc_trust_boundary_receipt.json`) yields `PASS_BOUNDARY_WITHIN_BUDGET` (`beta_audit = 0.0`, `sorry_count = 0`, `critical_lean_hole_count = 0`, `boundary_count = 0`). Its totals reconcile to our 5-strata audit with **zero residual**:

| Metric | `rc trust-audit boundary` | `scripts/trust_audit.py` | Reconciliation |
| :--- | :---: | :---: | :--- |
| Lean files scanned | `52` | `52` (`51` project + `1` vendored) | `0` file delta |
| Verified Lean LOC | `4,592` | `4,592` (`38 + 563 + 1,955 + 2,036`) | **`0` Lean LOC delta** |
| Python files / LOC | `7` / `1,370` | `7` / `1,414` | `+44` Python docstring lines counted in `trust_audit.py` |
| Pure-Go files / LOC | `0` *(excluded by `rc`)* | `12` / `2,114` | `+2,114` Pure-Go safe host LOC |
| **Total LOC** | **`5,962`** | **`8,120`** | **`5,962 + 44 + 2,114 = 8,120` (exact zero residual)** |

## 3. Kernel, Axiom, Negative-Control, and Self-Test Guarantees

- **Pure-`Init` Lean `4.37.0` Build:** `lean/lean-toolchain` pins `leanprover/lean4:v4.37.0`; `lean/lakefile.toml` sets `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`; zero Mathlib, zero `sorryAx`, zero `native_decide`, zero `grind`, zero custom `axiom`, zero `unsafe`/`partial`/`implemented_by`/`extern` (scanned by `scripts/trust_audit.py`). All `114/114` Lake build jobs pass with `0` warnings.
- **Exact `#guard_msgs` Axiom Lock:** `lean/VerifyAxioms.lean` pins `#print axioms` on all **`112` public project theorems**: **`108` zero-axiom (`[]`) + `4` `[propext]`-only**, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`.
- **Palomar `5/5` Independent Kernel Replay:** `lean/Challenge.lean` restates and axiom-pins **`26` headline theorems** (`12` per-advisory soundness theorems, `1` unified master soundness theorem, `12` primary bug-injection disproofs, and `1` companion `A10` cross-namespace RBAC collapse disproof). All `26` replay across **`5/5` independent Lean kernels** (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) under `KERNEL_PARANOID` (`comparator_hash = dd4f0f77f11e5282a3098470b3b4ce8df06591799cdbb026adbad0bd20b0ea91`).
- **Kernel-Failing Negative Controls (`12/12`):** `lean/neg/neg_01_*.lean` through `lean/neg/neg_12_*.lean` (lowercase NTFS-safe filenames) each assert a false security proposition for `A1`–`A12` and fail kernel elaboration with `rc = 1`.
- **Anti-Mirage Harness Self-Tests (`8/8`):** `python -m scripts.trust_audit self-test` verifies `8/8` hard-negative controls including `anti_goodhart_vendor_excluded`, string-literal-aware Go `"unsafe"`/`"C"`/`//go:linkname` scanning (`reject_unsafe_after_slash_star_string_literal`, `reject_compact_go_unsafe_and_cgo_import`), `FAIL_SILENT_PASS_MIRAGE`, `reject_compile_error_mirage` (`COMPILE_ERROR_NOT_WITNESS`), and `reject_corrupt_patch_apply`.

## 4. Modeling Boundaries & Explicit Assumptions

The Lean 4.37.0 models prove universal algebraic, byte-level (`ConstellationCore.ByteSec`), combinator (`ConstellationCore.CertComb`), and transition-system (`ConstellationCore.Protocol.TransSys`) invariants over structured abstractions of Argo CD's Go implementation, while Dual-Layer Pure-Go execution (`1,433/1,433` Layer 1A black-box + `2,112/2,112` Layer 1B white-box golden vectors + `12/12` isolated TempDir CVE-reintroduction diffs) binds those models directly to compiled `argoproj/argo-cd v3.6.7` Go packages (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `go1.27.4`). We explicitly document every modeling boundary and ABI-preserving revert choice:

1. **Trusted Execution Substrate & Platform Exclusions:** Go's standard library (`net/url`, `os.OpenRoot`, `path/filepath`, `html.EscapeString`, `hash/fnv`, `sync.Mutex`), upstream Kubernetes client-go/apimachinery serialization, `google/go-jsonnet` evaluation internals, and OS filesystem symlink syscalls are part of the trusted substrate. Upstream explicitly documents `util/kustomize/helmwrapper.go` and `util/kustomize/gitwrapper.go` as Linux-only POSIX shell wrappers (`//go:build linux` / POSIX exec); they are excluded from the cross-platform `14`-file pin in `artifacts/upstream_pin.json`.
2. **Pillar I (`A1`–`A3`, Git, Jsonnet & SSH Proxy Confinement):**
   - `A1` (`util/git/client.go`): Models Git's `safe.bareRepository=explicit` configuration invariant over finite key/value enums (`GitConfigKey`/`GitConfigVal`); actual `git` subprocess parsing of `GIT_CONFIG_PARAMETERS` / `GIT_CONFIG_KEY_*` is delegated to the external `git` binary.
   - `A2` (`reposerver/repository/repository.go`, `util/io/files/util.go`): Models `confinedImporter` regular-file stat-before-read and `files.ResolveInbound` symlink containment over bounded path/root predicates; `patches/A02_jsonnet_unconfined_import.diff` restores raw `jsonnet.FileImporter` in `makeJsonnetVM` and short-circuits `confinedImporter.validate` while preserving the `confinedImporter` type ABI so upstream `repository_test.go` continues to compile cleanly (`COMPILE_ERROR_NOT_WITNESS`).
   - `A3` (`util/git/creds.go`): Models scheme allowlisting (`http`/`https`/`socks5`/`socks5h`), ASCII hostname/IPv6 character validation (`validProxyHostRegexp`), and numeric TCP port bounds (`1..65535`); `patches/A03_ssh_proxy_url_injection.diff` preserves the `validateProxyURL` function ABI while relaxing scheme/host/port rejection for SSH proxy URLs.
3. **Pillar II (`A4`–`A5`, Archive & Helm Release Confinement):**
   - `A4` (`util/io/files/tar.go`): Models `untar` parent-directory symlink ancestor rejection (`rejectSymlinkAncestors`) and `os.OpenRoot` target containment; `patches/A04_tar_symlink_dst_escape.diff` disables ancestor and target symlink checks while keeping Go `dstRoot` compile-clean.
   - `A5` (`util/helm/cmd.go`, `reposerver/repository/repository.go`): Models strict DNS-1123 release-name validation (`1 <= len <= 53`, lowercase alphanumeric and interior hyphens only, zero template braces or leading hyphens) and positional Helm `NAME` argument passing; `patches/A05_helm_release_name_template_injection.diff` preserves `ValidateReleaseName`'s exported signature while returning `nil` and reverting to `--name-template`.
4. **Pillar III (`A6`–`A9`, Multi-Tenant AppProject, Repository & ApplicationSet RBAC):**
   - `A6` (`controller/hook.go`, `controller/appcontroller.go`): Models discovery-scoped `stateCache.IsNamespaced` + `validateSyncPermissions` on `PreDelete`/`PostDelete` hooks via `ConstellationCore.Protocol.TransSys`. Fidelity note: upstream `controller/sync.go:L766-L767` enforces `project.IsDestinationPermitted` strictly when `res.Namespaced == true`, while cluster-scoped resources (`!res.Namespaced`) are gated by `IsGroupKindNamePermitted` (`ClusterResourceWhitelist`/`Blacklist`); `hookResourceAuthorized` in `RbacAppSet.lean` matches this exact upstream branch (`128/128` parity). `patches/A06_delete_hook_appproject_bypass.diff` preserves `executeHooks`'s parameter list so upstream controller tests compile cleanly.
   - `A7` (`server/repository/repository.go`): Models `CreateRepository(Upsert=true)` routing existing repository overwrites through `repositories/update` RBAC enforcement (`UpdateRepository`) instead of directly mutating `s.db.UpdateRepository`.
   - `A8` (`server/applicationset/applicationset.go`): Models `isNamespaceEnabled` namespace-allowlist gating ahead of `Get`/`Delete` in `(*Server).Delete`.
   - `A9` (`applicationset/generators/cluster.go`): Models filtering all `7` reserved cluster Secret annotations (including `kubectl.kubernetes.io/last-applied-configuration` and refresh triggers); `patches/A09_cluster_generator_secret_annot_leak.diff` retains `_ = clusterAnnotationParams` to avoid unused-symbol compile errors.
5. **Pillar IV (`A10`–`A12`, Extension Proxy Headers, SVG Badge Escaping & Login Rate Limiting):**
   - `A10` (`server/extension/extension.go`): Models unconditional stripping of `5` client-spoofed conditional headers (`Argocd-Target-Cluster-Name`, `Argocd-Target-Cluster-URL`, `Argocd-User-Id`, `Argocd-Username`, `Argocd-User-Groups`) via list-filtering induction (`stripClientCondHeaders`), single-value deduplication of `Argocd-Application-Name` and `Argocd-Project-Name` (`setSingleHeaderValue`), and 3-segment cross-namespace `security.RBACName` preservation (`m.namespace` passed explicitly rather than `rr.ApplicationNamespace` as `defaultNS`).
   - `A11` (`server/badge/badge.go`): Models XML/HTML escaping of `&`, `<`, `>`, `"`, `'` across `replaceFirstGroupSubMatch` so substituted badge labels contain zero raw XML/SVG markup bytes.
   - `A12` (`util/session/sessionmanager.go`): Models 256-stripe FNV-1a 32-bit hashing (`xorNatFuel 32` modulo `2^32`, verified bit-for-bit identical against Go `hash/fnv.New32a()`) and serialized per-username login rate-limit enforcement; `patches/A12_login_ratelimit_race_bypass.diff` disables per-user stripe locking while retaining `_ = mgr.lockUser` for ABI compatibility, and each spawned worker goroutine in `codecert_session_test.go` installs its own `defer recover()` guard reporting any held-mutex panic atomically.

## 5. Attribution, AI Disclosure & Affiliation Disclaimer

- **Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID `0009-0007-1081-324X`, `https://jordanendres.com`).
- **AI Assistance Disclosure:** Formalization, harness engineering, and verification workflows were authored with assistance from **Gemini 4 Neon (XHigh)**; every proof is independently checked by the Lean 4.37.0 kernel and four external Palomar verifiers, and every runtime claim executes against live `argo-cd v3.6.7` Go code.
- **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, the Cloud Native Computing Foundation (CNCF), or the Argo Project. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
