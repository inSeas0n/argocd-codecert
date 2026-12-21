import ArgoCDCodeCert.BugInjection.Historical.A11.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A11

open ArgoCDCodeCert.Spec.ApiAuthBadge

/-- Formal disproof: omitting `html.EscapeString` in `replaceFirstGroupSubMatch` allows stored SVG XSS. -/
theorem a11_disproof_buggy_violates_spec :
    ¬ (∀ bs : List Nat, noRawXmlMarkupBytes (badgeSubMatchRepl_buggy_A11 bs) = true) := by
  intro h
  have h1 : noRawXmlMarkupBytes (badgeSubMatchRepl_buggy_A11 w_a11_script_tag) = true :=
    h w_a11_script_tag
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A11
