import ArgoCDCodeCert.Proofs.GitConfinementProofs
import ArgoCDCodeCert.Proofs.ArchiveHelmProofs
import ArgoCDCodeCert.Proofs.RbacAppSetProofs
import ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs

/-!
  ArgoCDCodeCert.Proofs.MasterSoundness — Unified 12-Advisory Soundness Theorem (`argoproj/argo-cd v3.6.7`)
  Axiom ceiling: strictly <= {propext} (0 Classical.choice, 0 Quot.sound, 0 sorryAx).
-/

namespace ArgoCDCodeCert.Proofs.MasterSoundness

open ArgoCDCodeCert.Spec.GitConfinement
open ArgoCDCodeCert.Spec.ArchiveHelm
open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.Spec.ApiAuthBadge
open ArgoCDCodeCert.Spec.SecuritySpec
open ArgoCDCodeCert.Proofs.GitConfinementProofs
open ArgoCDCodeCert.Proofs.ArchiveHelmProofs
open ArgoCDCodeCert.Proofs.RbacAppSetProofs
open ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs

/-- Master soundness theorem unifying all 12 verified security advisories (`A1–A12`) across
    all 4 Pure-Go pillars of `argoproj/argo-cd v3.6.7`. -/
theorem argocd_v3_6_7_master_soundness
    (gitReq : GitBareReq)
    (jsonnetReq : JsonnetImportReq)
    (proxyReq : ProxyUrlReq)
    (tarReq : TarExtractReq)
    (helmBytes : List Nat)
    (hookReq : HookAuthzReq)
    (repoReq : RepoCreateReq)
    (appsetReq : AppSetDeleteReq)
    (clusterAnnots : List ClusterAnnotEntry)
    (extHdrs : ExtRequestHeaders) (extAuth : ExtAuthzReq)
    (badgeBytes : List Nat)
    (loginReq : LoginBurstReq) :
    SpecA1_GitBareExplicit gitReq ∧
    SpecA2_JsonnetConfined jsonnetReq ∧
    SpecA3_ProxyUrlSafe proxyReq ∧
    SpecA4_TarContainment tarReq ∧
    SpecA5_HelmReleaseSafe helmBytes ∧
    SpecA6_DeleteHookAuthz hookReq ∧
    SpecA7_RepoUpsertRbac repoReq ∧
    SpecA8_AppSetDeleteNsGuard appsetReq ∧
    SpecA9_ClusterAnnotsFiltered clusterAnnots ∧
    SpecA10_ExtensionHeadersAndRbac extHdrs extAuth ∧
    SpecA11_BadgeSvgEscaped badgeBytes ∧
    SpecA12_LoginStripeRateLimit loginReq :=
  ⟨ a1_git_bare_explicit_sound gitReq
  , a2_jsonnet_confined_importer_sound jsonnetReq
  , a3_ssh_proxy_url_validation_sound proxyReq
  , a4_tar_symlink_dst_containment_sound tarReq
  , a5_helm_release_name_dns1123_sound helmBytes
  , a6_delete_hook_appproject_authz_sound hookReq
  , a7_repo_upsert_update_rbac_sound repoReq
  , a8_appset_delete_namespace_guard_sound appsetReq
  , a9_cluster_reserved_annotations_excluded_sound clusterAnnots
  , a10_extension_headers_and_rbac_sound extHdrs extAuth
  , a11_badge_svg_html_escape_sound badgeBytes
  , a12_login_256stripe_ratelimit_sound loginReq
  ⟩

end ArgoCDCodeCert.Proofs.MasterSoundness
