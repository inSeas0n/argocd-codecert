import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.ApiAuthBadge
open ArgoCDCodeCert.BugInjection.Historical.A11

-- Negative control: must FAIL kernel checking because buggy A11 leaves raw `<script>` unescaped in SVG.
theorem neg_11_false_claim :
    noRawXmlMarkupBytes (badgeSubMatchRepl_buggy_A11 w_a11_script_tag) = true := by
  decide
