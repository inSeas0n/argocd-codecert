import ArgoCDCodeCert.Spec.RbacAppSet

namespace ArgoCDCodeCert.BugInjection.Historical.A8

open ArgoCDCodeCert.Spec.RbacAppSet

/-- Concrete witness 1: explicit disallowed namespace `kube-system` on `ApplicationSet.Delete`. -/
def w_a8_explicit_disallowed : AppSetDeleteReq :=
  { reqNamespace := [0x6B, 0x75, 0x62, 0x65, 0x2D, 0x73, 0x79, 0x73, 0x74, 0x65, 0x6D]
  , controlPlaneNs := [0x61, 0x72, 0x67, 0x6F, 0x63, 0x64]
  , enabledNamespaces := [[0x74, 0x65, 0x61, 0x6D, 0x2D, 0x61]]
  , hasDeleteRbac := true
  }

/-- Concrete witness 2: cross-tenant disallowed namespace `team-b` when only `team-a` is enabled. -/
def w_a8_cross_tenant : AppSetDeleteReq :=
  { reqNamespace := [0x74, 0x65, 0x61, 0x6D, 0x2D, 0x62]
  , controlPlaneNs := [0x61, 0x72, 0x67, 0x6F, 0x63, 0x64]
  , enabledNamespaces := [[0x74, 0x65, 0x61, 0x6D, 0x2D, 0x61]]
  , hasDeleteRbac := true
  }

end ArgoCDCodeCert.BugInjection.Historical.A8
