import ArgoCDCodeCert.BugInjection.Historical.A2.Witness
import ArgoCDCodeCert.Proofs.GitConfinementProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A2

open ArgoCDCodeCert.Spec.GitConfinement

theorem a2_witness_blocked_on_v367 :
    jsonnetHostEscapeRead confinedImporterAllow w_a2_dotdot = false := rfl
theorem a2_witness2_blocked_on_v367 :
    jsonnetHostEscapeRead confinedImporterAllow w_a2_symlink = false := rfl
theorem a2_witness_escapes_on_buggy :
    jsonnetHostEscapeRead unconfinedImporterAllow_buggy_A2 w_a2_dotdot = true := rfl
theorem a2_witness2_escapes_on_buggy :
    jsonnetHostEscapeRead unconfinedImporterAllow_buggy_A2 w_a2_symlink = true := rfl

end ArgoCDCodeCert.BugInjection.Historical.A2
