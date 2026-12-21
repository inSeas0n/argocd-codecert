import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.ArchiveHelm
open ArgoCDCodeCert.BugInjection.Historical.A4

-- Negative control: must FAIL kernel checking because buggy A4 permits tar symlink escape.
theorem neg_04_false_claim :
    tarEscapeWrite tarExtractAllowed_buggy_A4 w_a4_symlink_ancestor = false := by
  decide
