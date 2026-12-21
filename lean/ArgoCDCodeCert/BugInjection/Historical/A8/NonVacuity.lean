import ArgoCDCodeCert.BugInjection.Historical.A8.Witness
import ArgoCDCodeCert.Proofs.RbacAppSetProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A8

open ArgoCDCodeCert.Spec.RbacAppSet

theorem a8_witness_blocked_on_v367 :
    crossNamespaceDeleteOccurred deleteAppSetAllowedV367 w_a8_explicit_disallowed = false := rfl
theorem a8_witness2_blocked_on_v367 :
    crossNamespaceDeleteOccurred deleteAppSetAllowedV367 w_a8_cross_tenant = false := rfl
theorem a8_witness_deletes_on_buggy :
    crossNamespaceDeleteOccurred deleteAppSetAllowed_buggy_A8 w_a8_explicit_disallowed = true := rfl
theorem a8_witness2_deletes_on_buggy :
    crossNamespaceDeleteOccurred deleteAppSetAllowed_buggy_A8 w_a8_cross_tenant = true := rfl

end ArgoCDCodeCert.BugInjection.Historical.A8
