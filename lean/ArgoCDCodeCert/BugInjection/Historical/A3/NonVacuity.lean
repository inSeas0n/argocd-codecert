import ArgoCDCodeCert.BugInjection.Historical.A3.Witness
import ArgoCDCodeCert.Proofs.GitConfinementProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A3

open ArgoCDCodeCert.Spec.GitConfinement

theorem a3_witness_blocked_on_v367 :
    proxyCommandInjection validateProxyUrlV367 w_a3_shell_meta = false := rfl
theorem a3_witness2_blocked_on_v367 :
    proxyCommandInjection validateProxyUrlV367 w_a3_bad_scheme = false := rfl
theorem a3_witness3_blocked_on_v367 :
    proxyCommandInjection validateProxyUrlV367 w_a3_bad_port = false := rfl
theorem a3_witness_injects_on_buggy :
    proxyCommandInjection validateProxyUrl_buggy_A3 w_a3_shell_meta = true := rfl
theorem a3_witness2_injects_on_buggy :
    proxyCommandInjection validateProxyUrl_buggy_A3 w_a3_bad_scheme = true := rfl
theorem a3_witness3_injects_on_buggy :
    proxyCommandInjection validateProxyUrl_buggy_A3 w_a3_bad_port = true := rfl

end ArgoCDCodeCert.BugInjection.Historical.A3
