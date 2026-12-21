import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.ApiAuthBadge
open ArgoCDCodeCert.BugInjection.Historical.A10

-- Negative control: must FAIL kernel checking because buggy A10 forwards spoofed headers and collapses 3-seg RBAC.
theorem neg_10_false_claim :
    (prepareExtHeaders_buggy_A10 w_a10_spoofed_hdr).spoofedCondForwarded = false ∧
    extRbacSegments_buggy_A10 w_a10_cross_ns_rbac = 3 := by
  decide
