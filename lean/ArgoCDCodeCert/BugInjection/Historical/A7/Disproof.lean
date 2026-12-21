import ArgoCDCodeCert.BugInjection.Historical.A7.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A7

open ArgoCDCodeCert.Spec.RbacAppSet

/-- Formal disproof: direct `s.db.UpdateRepository` on upsert bypasses `repositories, update` RBAC. -/
theorem a7_disproof_buggy_violates_spec :
    ¬ (∀ req : RepoCreateReq, unauthorizedRepoOverwrite evalCreateRepo_buggy_A7 req = false) := by
  intro h
  have h1 : unauthorizedRepoOverwrite evalCreateRepo_buggy_A7 w_a7_global_upsert = false :=
    h w_a7_global_upsert
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A7
