import ArgoCDCodeCert.BugInjection.Historical.A8.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A8

open ArgoCDCodeCert.Spec.RbacAppSet

/-- Formal disproof: omitting `isNamespaceEnabled` in `(*Server).Delete` permits cross-namespace ApplicationSet deletion. -/
theorem a8_disproof_buggy_violates_spec :
    ¬ (∀ req : AppSetDeleteReq, crossNamespaceDeleteOccurred deleteAppSetAllowed_buggy_A8 req = false) := by
  intro h
  have h1 : crossNamespaceDeleteOccurred deleteAppSetAllowed_buggy_A8 w_a8_explicit_disallowed = false :=
    h w_a8_explicit_disallowed
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A8
