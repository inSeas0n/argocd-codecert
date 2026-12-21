import ArgoCDCodeCert.BugInjection.Historical.A9.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A9

open ArgoCDCodeCert.Spec.RbacAppSet

/-- Formal disproof: exposing raw `cluster.Annotations` leaks `last-applied-configuration` & reserved annotations. -/
theorem a9_disproof_buggy_violates_spec :
    ¬ (∀ xs : List ClusterAnnotEntry, noReservedClusterAnnots (filterClusterAnnotations_buggy_A9 xs) = true) := by
  intro h
  have h1 : noReservedClusterAnnots (filterClusterAnnotations_buggy_A9 w_a9_last_applied) = true :=
    h w_a9_last_applied
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A9
