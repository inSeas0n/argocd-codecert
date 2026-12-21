import ArgoCDCodeCert.BugInjection.Historical.A12.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A12

open ArgoCDCodeCert.Spec.ApiAuthBadge

/-- Formal disproof: omitting `mgr.lockUser(username)` permits concurrent bursts to bypass `defaultMaxLoginFailures = 5`. -/
theorem a12_disproof_buggy_violates_spec :
    ¬ (∀ req : LoginBurstReq, req.priorFails ≤ req.maxFails →
        req.priorFails + effectiveAllowedAttempts_buggy_A12 req ≤ req.maxFails) := by
  intro h
  have h1 := h w_a12_boundary_race (by decide)
  exact Nat.not_lt_of_ge h1 a12_witness_exceeds_on_buggy

end ArgoCDCodeCert.BugInjection.Historical.A12
