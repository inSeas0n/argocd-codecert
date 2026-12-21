import ArgoCDCodeCert.BugInjection.Historical.A11.Witness
import ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A11

open ArgoCDCodeCert.Spec.ApiAuthBadge

theorem a11_witness_escaped_on_v367 :
    noRawXmlMarkupBytes (escapeHtmlBytes w_a11_script_tag) = true := rfl
theorem a11_witness2_escaped_on_v367 :
    noRawXmlMarkupBytes (escapeHtmlBytes w_a11_quote_breakout) = true := rfl
theorem a11_witness_xss_on_buggy :
    noRawXmlMarkupBytes (badgeSubMatchRepl_buggy_A11 w_a11_script_tag) = false := rfl
theorem a11_witness2_xss_on_buggy :
    noRawXmlMarkupBytes (badgeSubMatchRepl_buggy_A11 w_a11_quote_breakout) = false := rfl

end ArgoCDCodeCert.BugInjection.Historical.A11
