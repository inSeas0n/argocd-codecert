import ArgoCDCodeCert.Spec.GitConfinement
import ArgoCDCodeCert.Spec.ArchiveHelm
import ArgoCDCodeCert.Spec.RbacAppSet
import ArgoCDCodeCert.Spec.ApiAuthBadge

/-!
  ArgoCDCodeCert.Spec.SecuritySpec — Tier-1 Abstract Security Specification (`<= 5.0%` project-owned LOC)
  Declares the 12 core security invariants `SpecA1..SpecA12` for `argoproj/argo-cd v3.6.7`.
-/

namespace ArgoCDCodeCert.Spec.SecuritySpec

open ArgoCDCodeCert.Spec.GitConfinement
open ArgoCDCodeCert.Spec.ArchiveHelm
open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.Spec.ApiAuthBadge

/-- A1 (`GHSA-32j2-vqvw-hj3m`): Implicit bare-repo RCE is impossible and bare treatment requires explicit `GIT_DIR`. -/
def SpecA1_GitBareExplicit (req : GitBareReq) : Prop :=
  evalGitBareV367 req = false ∧
    (evalGitBareTreatedV367 req = true → req.explicitGitDir = true)

/-- A2 (`CVE-2026-113672`): `confinedImporter` forbids host reads outside `repoRoot` and non-regular virtual files. -/
def SpecA2_JsonnetConfined (req : JsonnetImportReq) : Prop :=
  jsonnetHostEscapeRead confinedImporterAllow req = false

/-- A3 (`CVE-2026-55797`): Proxy URL validation rejects shell metacharacters, bad ports, and disallowed schemes. -/
def SpecA3_ProxyUrlSafe (req : ProxyUrlReq) : Prop :=
  proxyCommandInjection validateProxyUrlV367 req = false

/-- A4 (`GHSA-rq7v-q562-vwcq`): `untar` prevents out-of-root extraction even when `dstPath` or ancestors are symlinks. -/
def SpecA4_TarContainment (req : TarExtractReq) : Prop :=
  tarEscapeWrite tarExtractAllowedV367 req = false

/-- A5 (`GHSA-v2hj-322q-6cg4`): Helm release validation + positional arg forbids templates, leading flags, and len > 53. -/
def SpecA5_HelmReleaseSafe (bs : List Nat) : Prop :=
  helmTemplateInjectionOrFlag validateHelmReleaseNameV367 helmCmdArgModeV367 bs = false

/-- A6 (`CVE-2026-77459`): `PreDelete`/`PostDelete` hooks obey AppProject discovery-scoped resource permissions. -/
def SpecA6_DeleteHookAuthz (req : HookAuthzReq) : Prop :=
  unauthorizedHookCreated executeHookAllowedV367 req = false

/-- A7 (`GHSA-mfgm-4p7x-3ccr`): `CreateRepository(Upsert)` never overwrites an existing repo without `update` RBAC. -/
def SpecA7_RepoUpsertRbac (req : RepoCreateReq) : Prop :=
  unauthorizedRepoOverwrite evalCreateRepoV367 req = false

/-- A8 (`GHSA-rvmf-gjc9-wjgq`): `ApplicationSet.Delete` blocks deletes targeting non-enabled namespaces. -/
def SpecA8_AppSetDeleteNsGuard (req : AppSetDeleteReq) : Prop :=
  crossNamespaceDeleteOccurred deleteAppSetAllowedV367 req = false

/-- A9 (`GHSA-hr74-g9pw-j38m`): `ClusterGenerator` strips all 7 reserved Argo CD / kubectl annotations. -/
def SpecA9_ClusterAnnotsFiltered (xs : List ClusterAnnotEntry) : Prop :=
  noReservedClusterAnnots (filterClusterAnnotationsV367 xs) = true

/-- A10 (`GHSA-fjhc-m6c2-3224` + `GHSA-g3ff-q88g-chrj`): Extension proxy strips spoofed headers & preserves 3-seg RBAC. -/
def SpecA10_ExtensionHeadersAndRbac (hdrs : ExtRequestHeaders) (auth : ExtAuthzReq) : Prop :=
  let out := prepareExtHeadersV367 hdrs
  out.appHeaderCount = 1 ∧ out.projHeaderCount = 1 ∧ out.spoofedCondForwarded = false ∧
    (auth.appNs ≠ [] → auth.appNs ≠ auth.controlPlaneNs → extRbacSegmentsV367 auth = 3)

/-- A11 (`GHSA-88wr-8qw5-5gwv`): Status badge SVG escaping eliminates raw `<`, `>`, `"`, `'` XML/HTML metacharacters. -/
def SpecA11_BadgeSvgEscaped (bs : List Nat) : Prop :=
  noRawXmlMarkupBytes (escapeHtmlBytes bs) = true

/-- A12 (`CVE-2025-61560`): 256-stripe `fnv32a` serialization keeps stripe index < 256 and caps bursts at `maxFails`. -/
def SpecA12_LoginStripeRateLimit (req : LoginBurstReq) : Prop :=
  stripeIndexV367 req.usernameBytes < loginLockStripes ∧
    (req.priorFails ≤ req.maxFails → req.priorFails + effectiveAllowedAttemptsV367 req ≤ req.maxFails)

end ArgoCDCodeCert.Spec.SecuritySpec
