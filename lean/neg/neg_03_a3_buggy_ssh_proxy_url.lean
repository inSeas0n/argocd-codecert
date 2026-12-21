import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.GitConfinement
open ArgoCDCodeCert.BugInjection.Historical.A3

-- Negative control: must FAIL kernel checking because buggy A3 accepts shell metacharacters in proxy host.
theorem neg_03_false_claim :
    proxyCommandInjection validateProxyUrl_buggy_A3 w_a3_shell_meta = false := by
  decide
