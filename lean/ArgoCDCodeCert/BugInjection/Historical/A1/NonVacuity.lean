import ArgoCDCodeCert.BugInjection.Historical.A1.Witness
import ArgoCDCodeCert.Proofs.GitConfinementProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A1

open ArgoCDCodeCert.Spec.GitConfinement

theorem a1_witness_blocked_on_v367 : evalGitBareV367 w_a1_fsmonitor = false := rfl
theorem a1_witness2_blocked_on_v367 : evalGitBareV367 w_a1_sshcmd = false := rfl
theorem a1_witness_rce_on_buggy : evalGitBare_buggy_A1 w_a1_fsmonitor = true := rfl
theorem a1_witness2_rce_on_buggy : evalGitBare_buggy_A1 w_a1_sshcmd = true := rfl

end ArgoCDCodeCert.BugInjection.Historical.A1
