import ArgoCDCodeCert.BugInjection.Historical.A6.Witness
import ArgoCDCodeCert.Proofs.RbacAppSetProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A6

open ArgoCDCodeCert.Spec.RbacAppSet

theorem a6_witness_blocked_on_v367 :
    unauthorizedHookCreated executeHookAllowedV367 w_a6_predelete_cluster = false := rfl
theorem a6_witness2_blocked_on_v367 :
    unauthorizedHookCreated executeHookAllowedV367 w_a6_postdelete_ns = false := rfl
theorem a6_witness3_blocked_on_v367 :
    unauthorizedHookCreated executeHookAllowedV367 w_a6_ns_spoof = false := rfl
theorem a6_witness_bypasses_on_buggy :
    unauthorizedHookCreated executeHookAllowed_buggy_A6 w_a6_predelete_cluster = true := rfl
theorem a6_witness2_bypasses_on_buggy :
    unauthorizedHookCreated executeHookAllowed_buggy_A6 w_a6_postdelete_ns = true := rfl
theorem a6_witness3_bypasses_on_buggy :
    unauthorizedHookCreated executeHookAllowed_buggy_A6 w_a6_ns_spoof = true := rfl

end ArgoCDCodeCert.BugInjection.Historical.A6
