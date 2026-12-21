import ArgoCDCodeCert.BugInjection.Historical.A12.Witness
import ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A12

open ArgoCDCodeCert.Spec.ApiAuthBadge

theorem a12_witness_capped_on_v367 :
    w_a12_boundary_race.priorFails + effectiveAllowedAttemptsV367 w_a12_boundary_race ≤ w_a12_boundary_race.maxFails := by
  decide
theorem a12_witness2_capped_on_v367 :
    w_a12_cold_burst.priorFails + effectiveAllowedAttemptsV367 w_a12_cold_burst ≤ w_a12_cold_burst.maxFails := by
  decide
theorem a12_witness_exceeds_on_buggy :
    w_a12_boundary_race.maxFails < w_a12_boundary_race.priorFails + effectiveAllowedAttempts_buggy_A12 w_a12_boundary_race := by
  decide
theorem a12_witness2_exceeds_on_buggy :
    w_a12_cold_burst.maxFails < w_a12_cold_burst.priorFails + effectiveAllowedAttempts_buggy_A12 w_a12_cold_burst := by
  decide

end ArgoCDCodeCert.BugInjection.Historical.A12
