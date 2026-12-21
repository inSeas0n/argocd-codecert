import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.ApiAuthBadge
open ArgoCDCodeCert.BugInjection.Historical.A12

-- Negative control: must FAIL kernel checking because buggy A12 allows 4 + 4 > 5 concurrent login attempts.
theorem neg_12_false_claim :
    w_a12_boundary_race.priorFails + effectiveAllowedAttempts_buggy_A12 w_a12_boundary_race ≤ w_a12_boundary_race.maxFails := by
  decide
