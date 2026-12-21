import ArgoCDCodeCert.Spec.RbacAppSet

namespace ArgoCDCodeCert.BugInjection.Historical.A6

open ArgoCDCodeCert.Spec.RbacAppSet

/-- Concrete witness 1: PreDelete hook creating forbidden cluster-scoped resource (`ClusterRole`). -/
def w_a6_predelete_cluster : HookAuthzReq :=
  { phase := .preDelete
  , discoveryNamespaced := false
  , metadataNsEmpty := true
  , projectAllowsClusterRes := false
  , projectAllowsNsRes := true
  , projectAllowsDest := true
  }

/-- Concrete witness 2: PostDelete hook creating forbidden namespaced resource in disallowed destination. -/
def w_a6_postdelete_ns : HookAuthzReq :=
  { phase := .postDelete
  , discoveryNamespaced := true
  , metadataNsEmpty := false
  , projectAllowsClusterRes := false
  , projectAllowsNsRes := false
  , projectAllowsDest := false
  }

/-- Concrete witness 3: Cluster-scoped resource stamped with `metadata.namespace` spoofing namespaced check. -/
def w_a6_ns_spoof : HookAuthzReq :=
  { phase := .sync
  , discoveryNamespaced := false
  , metadataNsEmpty := false
  , projectAllowsClusterRes := false
  , projectAllowsNsRes := true
  , projectAllowsDest := true
  }

end ArgoCDCodeCert.BugInjection.Historical.A6
