import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.GitConfinement
open ArgoCDCodeCert.BugInjection.Historical.A1

-- Negative control: must FAIL kernel checking because buggy A1 allows implicit bare-repo RCE.
theorem neg_01_false_claim : evalGitBare_buggy_A1 w_a1_fsmonitor = false := by
  decide
