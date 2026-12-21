import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.GitConfinement
open ArgoCDCodeCert.BugInjection.Historical.A2

-- Negative control: must FAIL kernel checking because buggy A2 allows Jsonnet host read escape.
theorem neg_02_false_claim :
    jsonnetHostEscapeRead unconfinedImporterAllow_buggy_A2 w_a2_symlink = false := by
  decide
