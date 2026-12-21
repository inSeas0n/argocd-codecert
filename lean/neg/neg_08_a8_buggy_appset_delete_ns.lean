import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.BugInjection.Historical.A8

-- Negative control: must FAIL kernel checking because buggy A8 deletes ApplicationSets in disallowed namespaces.
theorem neg_08_false_claim :
    crossNamespaceDeleteOccurred deleteAppSetAllowed_buggy_A8 w_a8_explicit_disallowed = false := by
  decide
