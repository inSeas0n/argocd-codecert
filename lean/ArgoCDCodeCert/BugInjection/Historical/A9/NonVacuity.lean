import ArgoCDCodeCert.BugInjection.Historical.A9.Witness
import ArgoCDCodeCert.Proofs.RbacAppSetProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A9

open ArgoCDCodeCert.Spec.RbacAppSet

theorem a9_witness_filtered_on_v367 :
    noReservedClusterAnnots (filterClusterAnnotationsV367 w_a9_last_applied) = true := rfl
theorem a9_witness2_filtered_on_v367 :
    noReservedClusterAnnots (filterClusterAnnotationsV367 w_a9_refresh) = true := rfl
theorem a9_witness3_filtered_on_v367 :
    noReservedClusterAnnots (filterClusterAnnotationsV367 w_a9_tracking) = true := rfl
theorem a9_witness_leaks_on_buggy :
    noReservedClusterAnnots (filterClusterAnnotations_buggy_A9 w_a9_last_applied) = false := rfl
theorem a9_witness2_leaks_on_buggy :
    noReservedClusterAnnots (filterClusterAnnotations_buggy_A9 w_a9_refresh) = false := rfl

end ArgoCDCodeCert.BugInjection.Historical.A9
