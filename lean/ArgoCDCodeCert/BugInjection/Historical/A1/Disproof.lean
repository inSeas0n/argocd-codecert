import ArgoCDCodeCert.BugInjection.Historical.A1.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A1

open ArgoCDCodeCert.Spec.GitConfinement

/-- Formal disproof: omitting `safe.bareRepository = explicit` from `builtinGitConfig` violates A1 safety. -/
theorem a1_disproof_buggy_violates_spec :
    ¬ (∀ req : GitBareReq, evalGitBare_buggy_A1 req = false) := by
  intro h
  have h1 : evalGitBare_buggy_A1 w_a1_fsmonitor = false := h w_a1_fsmonitor
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A1
