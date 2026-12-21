import ArgoCDCodeCert.BugInjection.Historical.A10.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A10

open ArgoCDCodeCert.Spec.ApiAuthBadge

/-- Formal disproof (Hunk 1 — `GHSA-fjhc-m6c2-3224`): omitting header strip/dedup forwards client-spoofed headers. -/
theorem a10_disproof_buggy_violates_spec :
    ¬ (∀ hdrs : ExtRequestHeaders,
        (prepareExtHeaders_buggy_A10 hdrs).spoofedCondForwarded = false ∧
        (prepareExtHeaders_buggy_A10 hdrs).appHeaderCount = 1) := by
  intro h
  have h1 := (h w_a10_spoofed_hdr).1
  exact Bool.noConfusion h1

/-- Formal disproof (Hunk 2 — `GHSA-g3ff-q88g-chrj`): passing `rr.ApplicationNamespace` as `defaultNS` collapses RBAC to 2 segments. -/
theorem a10_disproof_second_clause_rbac_collapse :
    ¬ (∀ auth : ExtAuthzReq, auth.appNs ≠ [] → auth.appNs ≠ auth.controlPlaneNs → extRbacSegments_buggy_A10 auth = 3) := by
  intro h
  have h1 : extRbacSegments_buggy_A10 w_a10_cross_ns_rbac = 3 :=
    h w_a10_cross_ns_rbac (fun heq => by cases heq) (fun heq => by cases heq)
  exact absurd h1 (by decide)

end ArgoCDCodeCert.BugInjection.Historical.A10
