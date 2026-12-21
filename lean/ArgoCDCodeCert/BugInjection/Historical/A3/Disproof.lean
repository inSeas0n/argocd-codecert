import ArgoCDCodeCert.BugInjection.Historical.A3.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A3

open ArgoCDCodeCert.Spec.GitConfinement

/-- Formal disproof: bypassing `validateProxyURL` permits shell metacharacter command injection. -/
theorem a3_disproof_buggy_violates_spec :
    ¬ (∀ req : ProxyUrlReq, proxyCommandInjection validateProxyUrl_buggy_A3 req = false) := by
  intro h
  have h1 : proxyCommandInjection validateProxyUrl_buggy_A3 w_a3_shell_meta = false := h w_a3_shell_meta
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A3
