import ArgoCDCodeCert.BugInjection.Historical.A6.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A6

open ArgoCDCodeCert.Spec.RbacAppSet

/-- Formal disproof: omitting discovery-scoped `validateSyncPermissions` in `executeHooks` bypasses AppProject RBAC. -/
theorem a6_disproof_buggy_violates_spec :
    ¬ (∀ req : HookAuthzReq, unauthorizedHookCreated executeHookAllowed_buggy_A6 req = false) := by
  intro h
  have h1 : unauthorizedHookCreated executeHookAllowed_buggy_A6 w_a6_predelete_cluster = false :=
    h w_a6_predelete_cluster
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A6
