import ArgoCDCodeCert

/-!
  Challenge.lean — Palomar 5-Kernel Challenge Umbrella for ArgoCDCodeCert (`argoproj/argo-cd v3.6.7`).
  Restates all 12 advisory soundness theorems, unified master soundness, and 12/12 BugInjection disproofs
  (plus the A10 companion RBAC disproof) as anonymous `example`s and pins fully-qualified `#print axioms`
  strictly `<= {propext}` (ZERO `Classical.choice`, ZERO `Quot.sound`, ZERO `sorryAx`).
-/

open ArgoCDCodeCert.Spec.GitConfinement
open ArgoCDCodeCert.Spec.ArchiveHelm
open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.Spec.ApiAuthBadge
open ArgoCDCodeCert.Spec.SecuritySpec

example (req : GitBareReq) : SpecA1_GitBareExplicit req :=
  ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_git_bare_explicit_sound req

example (req : JsonnetImportReq) : SpecA2_JsonnetConfined req :=
  ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_jsonnet_confined_importer_sound req

example (req : ProxyUrlReq) : SpecA3_ProxyUrlSafe req :=
  ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_ssh_proxy_url_validation_sound req

example (req : TarExtractReq) : SpecA4_TarContainment req :=
  ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_symlink_dst_containment_sound req

example (bs : List Nat) : SpecA5_HelmReleaseSafe bs :=
  ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_helm_release_name_dns1123_sound bs

example (req : HookAuthzReq) : SpecA6_DeleteHookAuthz req :=
  ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_delete_hook_appproject_authz_sound req

example (req : RepoCreateReq) : SpecA7_RepoUpsertRbac req :=
  ArgoCDCodeCert.Proofs.RbacAppSetProofs.a7_repo_upsert_update_rbac_sound req

example (req : AppSetDeleteReq) : SpecA8_AppSetDeleteNsGuard req :=
  ArgoCDCodeCert.Proofs.RbacAppSetProofs.a8_appset_delete_namespace_guard_sound req

example (xs : List ClusterAnnotEntry) : SpecA9_ClusterAnnotsFiltered xs :=
  ArgoCDCodeCert.Proofs.RbacAppSetProofs.a9_cluster_reserved_annotations_excluded_sound xs

example (hdrs : ExtRequestHeaders) (auth : ExtAuthzReq) : SpecA10_ExtensionHeadersAndRbac hdrs auth :=
  ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a10_extension_headers_and_rbac_sound hdrs auth

example (bs : List Nat) : SpecA11_BadgeSvgEscaped bs :=
  ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_badge_svg_html_escape_sound bs

example (req : LoginBurstReq) : SpecA12_LoginStripeRateLimit req :=
  ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_256stripe_ratelimit_sound req

example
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
  ArgoCDCodeCert.Proofs.MasterSoundness.argocd_v3_6_7_master_soundness
    gitReq jsonnetReq proxyReq tarReq helmBytes hookReq repoReq appsetReq
    clusterAnnots extHdrs extAuth badgeBytes loginReq

example : ¬ (∀ req : GitBareReq, evalGitBare_buggy_A1 req = false) :=
  ArgoCDCodeCert.BugInjection.Historical.A1.a1_disproof_buggy_violates_spec

example : ¬ (∀ req : JsonnetImportReq, jsonnetHostEscapeRead unconfinedImporterAllow_buggy_A2 req = false) :=
  ArgoCDCodeCert.BugInjection.Historical.A2.a2_disproof_buggy_violates_spec

example : ¬ (∀ req : ProxyUrlReq, proxyCommandInjection validateProxyUrl_buggy_A3 req = false) :=
  ArgoCDCodeCert.BugInjection.Historical.A3.a3_disproof_buggy_violates_spec

example : ¬ (∀ req : TarExtractReq, tarEscapeWrite tarExtractAllowed_buggy_A4 req = false) :=
  ArgoCDCodeCert.BugInjection.Historical.A4.a4_disproof_buggy_violates_spec

example : ¬ (∀ bs : List Nat, helmTemplateInjectionOrFlag validateHelmReleaseName_buggy_A5 helmCmdArgMode_buggy_A5 bs = false) :=
  ArgoCDCodeCert.BugInjection.Historical.A5.a5_disproof_buggy_violates_spec

example : ¬ (∀ req : HookAuthzReq, unauthorizedHookCreated executeHookAllowed_buggy_A6 req = false) :=
  ArgoCDCodeCert.BugInjection.Historical.A6.a6_disproof_buggy_violates_spec

example : ¬ (∀ req : RepoCreateReq, unauthorizedRepoOverwrite evalCreateRepo_buggy_A7 req = false) :=
  ArgoCDCodeCert.BugInjection.Historical.A7.a7_disproof_buggy_violates_spec

example : ¬ (∀ req : AppSetDeleteReq, crossNamespaceDeleteOccurred deleteAppSetAllowed_buggy_A8 req = false) :=
  ArgoCDCodeCert.BugInjection.Historical.A8.a8_disproof_buggy_violates_spec

example : ¬ (∀ xs : List ClusterAnnotEntry, noReservedClusterAnnots (filterClusterAnnotations_buggy_A9 xs) = true) :=
  ArgoCDCodeCert.BugInjection.Historical.A9.a9_disproof_buggy_violates_spec

example :
    ¬ (∀ hdrs : ExtRequestHeaders,
        (prepareExtHeaders_buggy_A10 hdrs).spoofedCondForwarded = false ∧
        (prepareExtHeaders_buggy_A10 hdrs).appHeaderCount = 1) :=
  ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_buggy_violates_spec

example :
    ¬ (∀ auth : ExtAuthzReq, auth.appNs ≠ [] → auth.appNs ≠ auth.controlPlaneNs → extRbacSegments_buggy_A10 auth = 3) :=
  ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_second_clause_rbac_collapse

example : ¬ (∀ bs : List Nat, noRawXmlMarkupBytes (badgeSubMatchRepl_buggy_A11 bs) = true) :=
  ArgoCDCodeCert.BugInjection.Historical.A11.a11_disproof_buggy_violates_spec

example :
    ¬ (∀ req : LoginBurstReq, req.priorFails ≤ req.maxFails →
        req.priorFails + effectiveAllowedAttempts_buggy_A12 req ≤ req.maxFails) :=
  ArgoCDCodeCert.BugInjection.Historical.A12.a12_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_git_bare_explicit_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_git_bare_explicit_sound

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_jsonnet_confined_importer_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_jsonnet_confined_importer_sound

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_ssh_proxy_url_validation_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_ssh_proxy_url_validation_sound

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_symlink_dst_containment_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_symlink_dst_containment_sound

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_helm_release_name_dns1123_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_helm_release_name_dns1123_sound

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_delete_hook_appproject_authz_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_delete_hook_appproject_authz_sound

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a7_repo_upsert_update_rbac_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a7_repo_upsert_update_rbac_sound

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a8_appset_delete_namespace_guard_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a8_appset_delete_namespace_guard_sound

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a9_cluster_reserved_annotations_excluded_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a9_cluster_reserved_annotations_excluded_sound

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a10_extension_headers_and_rbac_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a10_extension_headers_and_rbac_sound

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_badge_svg_html_escape_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_badge_svg_html_escape_sound

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_256stripe_ratelimit_sound' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_256stripe_ratelimit_sound

/--
info: 'ArgoCDCodeCert.Proofs.MasterSoundness.argocd_v3_6_7_master_soundness' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.MasterSoundness.argocd_v3_6_7_master_soundness

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A1.a1_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A1.a1_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A2.a2_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A2.a2_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A3.a3_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A3.a3_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A4.a4_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A4.a4_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A5.a5_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A5.a5_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A6.a6_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A6.a6_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A7.a7_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A7.a7_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A8.a8_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A8.a8_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A9.a9_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A9.a9_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_second_clause_rbac_collapse' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_second_clause_rbac_collapse

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A11.a11_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A11.a11_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A12.a12_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A12.a12_disproof_buggy_violates_spec
