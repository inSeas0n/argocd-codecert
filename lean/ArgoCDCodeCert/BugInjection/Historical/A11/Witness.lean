import ArgoCDCodeCert.Spec.ApiAuthBadge

namespace ArgoCDCodeCert.BugInjection.Historical.A11

open ArgoCDCodeCert.Spec.ApiAuthBadge

/-- Concrete witness 1: `<script>` tag injection in SVG badge revision text. -/
def w_a11_script_tag : List Nat :=
  [0x3C, 0x73, 0x63, 0x72, 0x69, 0x70, 0x74, 0x3E]

/-- Concrete witness 2: double-quote attribute breakout `"` in SVG badge text. -/
def w_a11_quote_breakout : List Nat :=
  [0x22, 0x6F, 0x6E, 0x6C, 0x6F, 0x61, 0x64, 0x3D]

end ArgoCDCodeCert.BugInjection.Historical.A11
