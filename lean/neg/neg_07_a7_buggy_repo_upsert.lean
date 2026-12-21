import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.BugInjection.Historical.A7

-- Negative control: must FAIL kernel checking because buggy A7 overwrites repositories without update RBAC.
theorem neg_07_false_claim :
    unauthorizedRepoOverwrite evalCreateRepo_buggy_A7 w_a7_global_upsert = false := by
  decide
