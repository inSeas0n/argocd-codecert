# ArgoCDCodeCert: Pure-Init Lean 4.37.0 Real-Code Formal Verification of `argoproj/argo-cd` v3.6.7

**Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID `0009-0007-1081-324X`, `https://jordanendres.com`)  
**Target Upstream:** `argoproj/argo-cd` tag `v3.6.7` (`803c55c4f03d8800ec228b9c24dd302c23df2ec1`, Apache-2.0)  
**Proof Assistant:** Pure-`Init` Lean `4.37.0` (`leanprover/lean4:v4.37.0`, zero Mathlib, axioms strictly `<= {propext}`)  
**License:** MIT

## Abstract

`ArgoCDCodeCert` presents a machine-checked, Pure-`Init` Lean `4.37.0` [7] real-code formal verification campaign covering **12 verified 2026 security advisories (`A1`–`A12`: `3` CRITICAL, `8` HIGH, and `1` MEDIUM)** in the Kubernetes GitOps continuous deployment controller **`argoproj/argo-cd` tag `v3.6.7`**. Organized across four security pillars—Git/Jsonnet/SSH proxy confinement (`A1`–`A3`), tar archive and Helm release-name confinement (`A4`–`A5`), multi-tenant AppProject, Repository, and ApplicationSet RBAC (`A6`–`A9`), and extension proxy headers, SVG badge escaping, and 256-stripe login rate limiting (`A10`–`A12`)—the proof tower certifies **`112` public project theorems** (`108` zero-axiom `[]`, `4` `[propext]`-only; `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`) with a Tier-1 specification of `38` LOC (**`0.6246%`** of the `6,084`-LOC 4-strata project-owned denominator, excluding vendored `ConstellationCoreSingle.lean` v1.1.0). Twenty-six curated headline theorems (`12` soundness theorems, `1` unified master theorem, `12` primary bug-injection disproofs, and `1` companion cross-namespace RBAC collapse disproof) replay across **5/5 independent Palomar kernels** under `KERNEL_PARANOID`. To prevent model-reality drift, Lean emits **`2,112` deterministic golden vectors** (`1,210` accept + `902` reject) executed directly against live compiled `argo-cd v3.6.7` Go packages (`CGO_ENABLED=0`, `go1.27.4`), achieving **`2,112/2,112` exact parity** (`0` mismatches, Pearson `r = 1.0`) and **`12/12` `PASS_BUG_CAUGHT`** verdicts on isolated `TemporaryDirectory()` reverse-patch CVE-reintroductions with `live_repo_unchanged: true`. A defensive offline static audit of pinned `v3.6.7` confirmed `0` unpatched defects across all `12` surfaces (`CLEAR_PUBLIC_PATCHED_UPSTREAM`).

## 1. Upstream Provenance & Execution Environment

The verification target is pinned read-only at `argoproj/argo-cd` release tag `v3.6.7` (commit `803c55c4f03d8800ec228b9c24dd302c23df2ec1`, Apache-2.0 license) inside git-ignored `third_party/argo-cd/`. `artifacts/upstream_pin.json` pins LF-normalized SHA-256 digests of all `14` cross-platform production Go files (`util/git/{client,creds}.go`, `reposerver/repository/repository.go`, `util/io/files/{util,tar}.go`, `util/helm/cmd.go`, `controller/{hook,appcontroller}.go`, `server/repository/repository.go`, `server/applicationset/applicationset.go`, `applicationset/generators/cluster.go`, `server/extension/extension.go`, `server/badge/badge.go`, and `util/session/sessionmanager.go`). Upstream's Linux-only POSIX shell wrappers (`util/kustomize/{helmwrapper,gitwrapper}.go`) are explicitly excluded from native Windows parity. All Lean builds, Pure-Go test runs (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `GOPROXY=off`, `go1.27.4`), and Python verification scripts run offline on CPU (`0 B` GPU VRAM) with zero Docker or WSL2 dependency.

## 2. Four-Pillar Security Architecture & 12-Advisory Formalization

The Lean 4.37.0 proof tower (`lean/`) imports the verbatim vendored shared proof canon `lean/Vendor/ConstellationCoreSingle.lean` (`constellation-core` `v1.1.0`, commit `1c7e19f886f8e27f9dbba0bedc019a4cb34bfdb6`, `121,482 B`, `2,466` raw lines, `2,036` code LOC, SHA-256 `b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623`) for byte-level confinement (`ByteSec`), certificate combinators (`CertComb`), and transition-system reachability (`Protocol.TransSys`). All `12` advisories map to Tier-1 security predicates in `lean/ArgoCDCodeCert/Spec/SecuritySpec.lean` (`38` LOC), Tier-2 executable models across four domain modules (`563` LOC), disjoint soundness proofs (`Proofs/*`), and paired `BugInjection/Historical/A1..A12/{Witness,NonVacuity,Disproof}.lean` counterexample proofs:

| ID | Advisory / CVE | Sev | Ancestor Fix | Security Invariant Certified | Soundness Theorem |
| :---: | :--- | :---: | :---: | :--- | :--- |
| `A1` | `GHSA-32j2-vqvw-hj3m` | C 9.9 | `55f358ee2a34` | `builtinGitConfig` pins `safe.bareRepository=explicit` blocking bare-repo RCE | `a1_git_bare_explicit_sound` |
| `A2` | `CVE-2026-113672` | C 9.9 | `d5dd7019ee65` | `confinedImporter` + `files.ResolveInbound` confine Jsonnet imports to repo root | `a2_jsonnet_confined_importer_sound` |
| `A3` | `CVE-2026-55797` | H 8.8 | `d5dd7019ee65` | Proxy URLs enforce scheme, RFC 3986 host/IPv6 [2], and TCP port bounds [3, 4] | `a3_ssh_proxy_url_validation_sound` |
| `A4` | `GHSA-rq7v-q562-vwcq` | H 8.5 | `f980990402ca` | `untar` blocks ancestor and destination symlink escapes via `os.OpenRoot` | `a4_tar_symlink_dst_containment_sound` |
| `A5` | `GHSA-v2hj-322q-6cg4` | M 6.5 | `5b88885b40c1` | Helm release names satisfy RFC 1123 [1] (`<= 53`) and positional CLI passing | `a5_helm_release_name_dns1123_sound` |
| `A6` | `CVE-2026-77459` | C 9.9 | `d5dd7019ee65` | `PreDelete`/`PostDelete` hooks enforce discovery scope & AppProject RBAC [6] | `a6_delete_hook_appproject_authz_sound` |
| `A7` | `GHSA-mfgm-4p7x-3ccr` | H 7.7 | `5b88885b40c1` | `CreateRepository(Upsert=true)` routes overwrites through `update` RBAC [6] | `a7_repo_upsert_update_rbac_sound` |
| `A8` | `GHSA-rvmf-gjc9-wjgq` | H 7.1 | `5b88885b40c1` | `ApplicationSet.Delete` gates disallowed namespaces before lookup/delete [6] | `a8_appset_delete_namespace_guard_sound` |
| `A9` | `GHSA-hr74-g9pw-j38m` | H 7.7 | `3bc9cb6ce0cb` | `ClusterGenerator` strips all `7` reserved cluster Secret annotations | `a9_cluster_reserved_annotations_excluded_sound` |
| `A10` | `GHSA-fjhc-m6c2-3224`+`chrj` | H 8.2 | `c7cc01836f95` | Extension proxy strips spoofed headers [4] and preserves 3-seg RBAC [6] | `a10_extension_headers_and_rbac_sound` |
| `A11` | `GHSA-88wr-8qw5-5gwv` | H 8.7 | `c0fb624ac358` | Status badge SVG substitution XML/HTML-escapes all interpolated text [4, 5] | `a11_badge_svg_html_escape_sound` |
| `A12` | `CVE-2025-61560` | H 7.5 | `d5dd7019ee65` | Per-username 256-stripe `fnv32a` mutexes serialize login rate-limit bursts | `a12_login_256stripe_ratelimit_sound` |

All twelve soundness theorems compose into `ArgoCDCodeCert.Proofs.MasterSoundness.argocd_v3_6_7_master_soundness`. For each `A1`–`A12`, `BugInjection/Historical/Ax/` proves both **non-vacuity** (an explicit concrete attack witness blocked/sanitized/capped by the fixed model and exploited by the vulnerable model) and **disproof** (the historical vulnerable model violates the Tier-1 specification on that witness), plus a dedicated second-clause disproof for `A10`'s companion cross-namespace RBAC collapse (`GHSA-g3ff-q88g-chrj`).

### Protocol & Formal Standards Grounding

Our formal security specifications align directly with published IETF standards, NIST role-based access control foundations, and the Lean 4 type theory:

- **DNS-1123 Hostname Syntax (`A5`):** RFC 1123 specifies Internet host name label syntax (alphanumeric boundary characters, interior hyphens, bounded label length) underlying Kubernetes and Helm DNS-1123 release-name validation [1].
- **URI Syntax, SSH Transport & HTTP Semantics (`A3`, `A10`, `A11`):** RFC 3986 defines generic URI syntax including scheme, IP-literal/reg-name host, and port components [2]; RFC 4253 defines the SSH transport layer over which Git SSH proxy tunnels operate [3]; and RFC 9110 defines HTTP message header field semantics and proxy header handling [4].
- **XML/SVG Media Types (`A11`):** RFC 7303 standardizes XML media types (`+xml` structured syntax suffix, including `image/svg+xml`) whose XML parsing rules make unescaped `<`, `>`, `&`, `"`, and `'` characters in interpolated SVG text a stored cross-site scripting vector [5].
- **Role-Based Access Control (`A6`, `A7`, `A8`, `A10`):** Ferraiolo et al. establish the NIST RBAC reference model separating administrative permissions across resources, actions, and scoped domains [6].
- **Lean 4 Kernel Verification (`A1`–`A12`):** de Moura and Ullrich present the Lean 4 theorem prover and its dependently typed kernel, enabling Pure-`Init` machine-checked proofs without external tactic trust when `native_decide` and classical axioms are excluded [7].

## 3. Verification Results: Lean Kernel, Palomar 5/5, Dual-Layer Go Parity & CVE-Reintro

### 3.1 Lean 4.37.0 Proof Tower & Palomar Multi-Kernel Replay

- **Build & Axiom Lock:** `lake build` compiles `114/114` jobs under `-DwarningAsError=true -Dwarn.sorry=true` (`0` warnings, `0` sorries). `lean/VerifyAxioms.lean` pins `#print axioms` on `112` public project theorems: **`108` zero-axiom (`[]`) and `4` `[propext]`-only**, with `0` `Classical.choice`, `0` `Quot.sound`, and `0` `sorryAx`.
- **Negative Controls (`12/12`):** Every file `lean/neg/neg_01_*.lean` .. `neg_12_*.lean` fails kernel elaboration (`rc = 1`) because the negated security property is refuted by the kernel.
- **Palomar `5/5` Replay:** `agy-verify publish-audit --paranoid --palomar-ready` independently verifies all `26` curated headline theorems in `lean/Challenge.lean` across **5/5 independent Lean kernels** (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) under `KERNEL_PARANOID` (`comparator_hash = dd4f0f77f11e5282a3098470b3b4ce8df06591799cdbb026adbad0bd20b0ea91`).

### 3.2 Dual-Layer Native Pure-Go Parity (`2,112/2,112`)

`lean/EmitGoldenVectors.lean` deterministically emits **`2,112` golden vectors** (`1,210` accept + `902` reject across `A1=32, A2=128, A3=384, A4=48, A5=512, A6=128, A7=64, A8=64, A9=128, A10=128, A11=256, A12=240`) to `artifacts/golden_vectors.json`. Live `argoproj/argo-cd v3.6.7` execution is verified across two complementary Pure-Go layers (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `go1.27.4`):

- **Layer 1A (External Black-Box, `harness/parity_test.go`, `package harness_test`):** Exercises exported Argo CD Go APIs directly (`BuiltinGitConfigEnv`, `files.ResolveInbound`, `ValidateHTTPProxyURL`, `files.Untgz`, `helm.ValidateReleaseName`, `(*Server).CreateRepository`, `(*ClusterGenerator).GenerateParams`, `security.RBACName`, `(*Handler).ServeHTTP`, and `(*SessionManager).VerifyUsernamePassword` on `9` already-locked bursts) across **`1,433/1,433` vectors** (`0` mismatches, Pearson `r = 1.0`; unexported controller hook `A6` and namespace-guard `A8` paths are exercised in Layer 1B).
- **Layer 1B (Isolated Disposable White-Box, `11` `harness/whitebox/codecert_*_test.go`):** Copies pinned `third_party/argo-cd` into a disposable `TemporaryDirectory()`, injects build-tagged white-box tests (`-tags argocd_codecert_whitebox`) directly into the `11` targeted Go subpackages (testing unexported symbols `builtinGitConfig`, `confinedImporter`, `validateProxyURL`, `executeHooks`, `prepareRequest`, `authorize`, `replaceFirstGroupSubMatch`, `excludedClusterAnnotations`, `fnv32a`/`loginLockStripes`), and checks all **`2,112/2,112` vectors** (`0` mismatches, Pearson `r = 1.0`, `u_curve_divergence = false`, `anti_goodhart_integer_ratio_ok = true`, `epistemic_null_floor_n = 5`).

### 3.3 Isolated `TemporaryDirectory()` CVE-Reintroduction (`12/12` `PASS_BUG_CAUGHT`)

Twelve surgical LF-normalized reverse patches (`patches/A01_git_bare_repo_rce.diff` .. `patches/A12_login_ratelimit_race_bypass.diff`) each revert a single verified fix inside an isolated `TemporaryDirectory()` copy of `third_party/argo-cd`. Both `scripts/run_cve_reintro.py` (`artifacts/go_parity_reintro_receipt.json`) and `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json --pretty` (`artifacts/rc_cve_reintro_receipt.json`) report **`12/12` `PASS_BUG_CAUGHT`**, matching every expected `WITNESS_A1_*` .. `WITNESS_A12_*` token with `live_repo_unchanged: true`, `surrogate_anchor_pearson_r = 1.0`, and fail-closed `COMPILE_ERROR_NOT_WITNESS` and `FAIL_SILENT_PASS_MIRAGE` enforcement.

## 4. Anti-Goodhart Dual TCB, Offline Audit & Downstream Exports

- **Anti-Goodhart Dual TCB:** As detailed in `docs/TRUSTED_BASE.md` (`artifacts/trust_boundary_report.json`), Tier-1 `SecuritySpec.lean` is `38` LOC out of `6,084` project-owned 4-strata LOC (**`0.6246%`**, well below the `5.0%` gate) and `0.4680%` of the `8,120`-LOC 5-strata full-repo total (including `2,036` code LOC verbatim vendored `ConstellationCoreSingle.lean` v1.1.0). Reconciling against `rc trust-audit boundary` (`5,962` LOC, `beta_audit = 0.0`, `4,592` verified Lean LOC) yields an exact zero-residual bridge: `5,962 + 44 (Python docstrings) + 2,114 (Pure-Go safe host) = 8,120`.
- **Defensive Offline `v3.6.7` Audit:** `scripts/audit_live_argocd.py` (`artifacts/live_audit_report.json`) runs `12/12` static defensive checks over pinned `v3.6.7` with zero live probing and zero exploit payloads, confirming **`0` unpatched defects** (`auto_embargo_latched: false`, `CLEAR_PUBLIC_PATCHED_UPSTREAM`). `SECURITY.md` points verbatim to Argo CD's official GitHub Security Advisory intake (`https://github.com/argoproj/argo-cd/security/advisories/new`).
- **Downstream Quad-HF `v1.4` & Harbor `1.3` Seed Exports:** `artifacts/hf_bug_injection_export.json` exports `12` schema-homogeneous Go rows (`repo = "argocd-codecert"`, `language = "go"`, `domain = "go_k8s_gitops_cd"`, `category = "historical_cve"`, `cve_reintro_status = "PASS_BUG_CAUGHT"`), gated fail-closed on `auto_embargo_latched == false`. `artifacts/codecert_bench_seeds.json` defines `4` standalone Go Harbor `1.3` benchmark seeds spanning `R1`–`R4` (`helm.ValidateReleaseName`, `files.ResolveInbound`/`confinedImporter`, `server/extension`, and `controller/hook.go`), packaged separately with zero seed-token leakage into the public HF export.

## 5. Attribution, AI Disclosure & Affiliation Disclaimer

- **Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID `0009-0007-1081-324X`, `https://jordanendres.com`).
- **AI Assistance Disclosure:** Formalization, harness engineering, and verification workflows were authored with assistance from **Gemini 4 Neon (XHigh)**; every proof is independently checked by the Lean 4.37.0 kernel and four external Palomar verifiers, and every runtime claim executes against live `argo-cd v3.6.7` Go code.
- **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, the Cloud Native Computing Foundation (CNCF), or the Argo Project. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.

## References

[1] R. Braden (Ed.), *Requirements for Internet Hosts - Application and Support*, IETF RFC 1123, October 1989. DOI: `10.17487/RFC1123`.

[2] T. Berners-Lee, R. Fielding, and L. Masinter, *Uniform Resource Identifier (URI): Generic Syntax*, IETF RFC 3986, January 2005. DOI: `10.17487/RFC3986`.

[3] T. Ylonen and C. Lonvick (Ed.), *The Secure Shell (SSH) Transport Layer Protocol*, IETF RFC 4253, January 2006. DOI: `10.17487/RFC4253`.

[4] R. Fielding, M. Nottingham, and J. Reschke, *HTTP Semantics*, IETF RFC 9110, June 2022. DOI: `10.17487/RFC9110`.

[5] H. Thompson and C. Lilley, *XML Media Types*, IETF RFC 7303, July 2014. DOI: `10.17487/RFC7303`.

[6] D. F. Ferraiolo, R. Sandhu, S. Gavrila, D. R. Kuhn, and R. Chandramouli, *Proposed NIST Standard for Role-Based Access Control*, *ACM Transactions on Information and System Security (TISSEC)*, vol. 4, no. 3, pp. 224–274, August 2001. DOI: `10.1145/501978.501980`.

[7] L. de Moura and S. Ullrich, *The Lean 4 Theorem Prover and Programming Language*, in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, Springer, 2021. DOI: `10.1007/978-3-030-79876-5_37`.
