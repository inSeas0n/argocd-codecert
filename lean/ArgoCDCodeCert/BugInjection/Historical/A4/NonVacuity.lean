import ArgoCDCodeCert.BugInjection.Historical.A4.Witness
import ArgoCDCodeCert.Proofs.ArchiveHelmProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A4

open ArgoCDCodeCert.Spec.ArchiveHelm

theorem a4_witness_blocked_on_v367 :
    tarEscapeWrite tarExtractAllowedV367 w_a4_symlink_dst = false := rfl
theorem a4_witness2_blocked_on_v367 :
    tarEscapeWrite tarExtractAllowedV367 w_a4_symlink_ancestor = false := rfl
theorem a4_witness_escapes_on_buggy :
    tarEscapeWrite tarExtractAllowed_buggy_A4 w_a4_symlink_dst = true := rfl
theorem a4_witness2_escapes_on_buggy :
    tarEscapeWrite tarExtractAllowed_buggy_A4 w_a4_symlink_ancestor = true := rfl

end ArgoCDCodeCert.BugInjection.Historical.A4
