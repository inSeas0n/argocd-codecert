import ArgoCDCodeCert.Spec.RbacAppSet

namespace ArgoCDCodeCert.BugInjection.Historical.A7

open ArgoCDCodeCert.Spec.RbacAppSet

/-- Concrete witness 1: global repo `CreateRepository(Upsert=true)` with `create` only (no `update`). -/
def w_a7_global_upsert : RepoCreateReq :=
  { existsInDb := true
  , specMatches := false
  , upsert := true
  , hasCreatePerm := true
  , hasUpdatePermSrc := false
  , hasUpdatePermDst := false
  , isProjectScoped := false
  }

/-- Concrete witness 2: project-scoped repo `CreateRepository(Upsert=true)` lacking `update` RBAC. -/
def w_a7_project_upsert : RepoCreateReq :=
  { existsInDb := true
  , specMatches := false
  , upsert := true
  , hasCreatePerm := true
  , hasUpdatePermSrc := true
  , hasUpdatePermDst := false
  , isProjectScoped := true
  }

end ArgoCDCodeCert.BugInjection.Historical.A7
