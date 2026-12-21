import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.BugInjection.Historical.A9

-- Negative control: must FAIL kernel checking because buggy A9 exposes last-applied-configuration Secret data.
theorem neg_09_false_claim :
    noReservedClusterAnnots (filterClusterAnnotations_buggy_A9 w_a9_last_applied) = true := by
  decide
