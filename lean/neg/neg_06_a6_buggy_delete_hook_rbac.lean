import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.BugInjection.Historical.A6

-- Negative control: must FAIL kernel checking because buggy A6 bypasses AppProject restrictions on PreDelete hooks.
theorem neg_06_false_claim :
    unauthorizedHookCreated executeHookAllowed_buggy_A6 w_a6_predelete_cluster = false := by
  decide
