import ArgoCDCodeCert.Spec.RbacAppSet

namespace ArgoCDCodeCert.BugInjection.Historical.A9

open ArgoCDCodeCert.Spec.RbacAppSet

/-- Concrete witness 1: `kubectl.kubernetes.io/last-applied-configuration` leaking cluster Secret credentials. -/
def w_a9_last_applied : List ClusterAnnotEntry :=
  [{ kind := .userSafe, valId := 1 }, { kind := .lastAppliedConfig, valId := 99 }]

/-- Concrete witness 2: `argocd.argoproj.io/refresh` causing ApplicationSet reconciliation loop. -/
def w_a9_refresh : List ClusterAnnotEntry :=
  [{ kind := .refresh, valId := 2 }]

/-- Concrete witness 3: `argocd.argoproj.io/tracking-id` / `installation-id` state leak. -/
def w_a9_tracking : List ClusterAnnotEntry :=
  [{ kind := .appInstance, valId := 3 }, { kind := .installationId, valId := 4 }]

end ArgoCDCodeCert.BugInjection.Historical.A9
