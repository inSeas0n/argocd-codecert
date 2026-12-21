import Vendor.ConstellationCoreSingle

/-!
  ArgoCDCodeCert.Spec.RbacAppSet — Tier-2 Pure-Init Lean 4.37.0 Model
  Pillar III: Multi-Tenant AppProject, Repository & ApplicationSet RBAC (`argoproj/argo-cd v3.6.7`)
    - A6: `CVE-2026-77459` / `GHSA-fmxq-cgp8-87wp` (`controller/hook.go`, `controller/appcontroller.go`: PreDelete/PostDelete discovery scope & `validateSyncPermissions`)
    - A7: `GHSA-mfgm-4p7x-3ccr` (`server/repository/repository.go`: `CreateRepository(Upsert)` -> `UpdateRepository` RBAC)
    - A8: `GHSA-rvmf-gjc9-wjgq` (`server/applicationset/applicationset.go`: `Delete` `isNamespaceEnabled` guard)
    - A9: `GHSA-hr74-g9pw-j38m` (`applicationset/generators/cluster.go`: `excludedClusterAnnotations`)
-/

namespace ArgoCDCodeCert.Spec.RbacAppSet

open ConstellationCore.Protocol
open ConstellationCore.CertComb

/-! ### A6: AppProject `PreDelete`/`PostDelete` Hook Authorization (`controller/hook.go`) -/

inductive HookPhase where
  | sync
  | preDelete
  | postDelete
  deriving DecidableEq, Repr

structure HookAuthzReq where
  phase : HookPhase
  discoveryNamespaced : Bool
  metadataNsEmpty : Bool
  projectAllowsClusterRes : Bool
  projectAllowsNsRes : Bool
  projectAllowsDest : Bool
  deriving DecidableEq, Repr

def hookResourceAuthorized (req : HookAuthzReq) : Bool :=
  match req.discoveryNamespaced with
  | true => req.projectAllowsNsRes && req.projectAllowsDest
  | false => req.projectAllowsClusterRes

def executeHookAllowedV367 (req : HookAuthzReq) : Bool :=
  hookResourceAuthorized req

def unauthorizedHookCreated (allow : HookAuthzReq → Bool) (req : HookAuthzReq) : Bool :=
  allow req && !hookResourceAuthorized req

def executeHookAllowed_buggy_A6 (req : HookAuthzReq) : Bool :=
  match req.phase with
  | .preDelete => true
  | .postDelete => true
  | .sync =>
    match req.metadataNsEmpty with
    | true => req.projectAllowsClusterRes
    | false => req.projectAllowsNsRes && req.projectAllowsDest

structure HookLifecycleState where
  createdUnauthorizedCount : Nat
  createdAuthorizedCount : Nat
  deriving DecidableEq, Repr

def hookLifecycleSysV367 : TransSys HookLifecycleState where
  init s := s.createdUnauthorizedCount = 0 ∧ s.createdAuthorizedCount = 0
  step s s' :=
    ∃ req : HookAuthzReq,
      if executeHookAllowedV367 req then
        s' = {
          createdUnauthorizedCount :=
            s.createdUnauthorizedCount + (if hookResourceAuthorized req then 0 else 1)
          createdAuthorizedCount := s.createdAuthorizedCount + 1
        }
      else
        s' = s

/-! ### A7: Repository `CreateRepository(Upsert)` Update RBAC (`server/repository/repository.go`) -/

inductive RepoOpOutcome where
  | created
  | idempotentNoop
  | updated
  | denied
  | conflictErr
  deriving DecidableEq, Repr

structure RepoCreateReq where
  existsInDb : Bool
  specMatches : Bool
  upsert : Bool
  hasCreatePerm : Bool
  hasUpdatePermSrc : Bool
  hasUpdatePermDst : Bool
  isProjectScoped : Bool
  deriving DecidableEq, Repr

def evalCreateRepoV367 (req : RepoCreateReq) : RepoOpOutcome :=
  if !req.hasCreatePerm then .denied
  else if !req.existsInDb then .created
  else if req.specMatches then .idempotentNoop
  else if req.upsert then
    if req.hasUpdatePermSrc && req.hasUpdatePermDst then .updated else .denied
  else .conflictErr

def repoOutcomeIsUpdated : RepoOpOutcome → Bool
  | .updated => true
  | .created => false
  | .idempotentNoop => false
  | .denied => false
  | .conflictErr => false

def unauthorizedRepoOverwrite (eval : RepoCreateReq → RepoOpOutcome) (req : RepoCreateReq) : Bool :=
  repoOutcomeIsUpdated (eval req) && !(req.hasUpdatePermSrc && req.hasUpdatePermDst)

def evalCreateRepo_buggy_A7 (req : RepoCreateReq) : RepoOpOutcome :=
  if !req.hasCreatePerm then .denied
  else if !req.existsInDb then .created
  else if req.specMatches then .idempotentNoop
  else if req.upsert then .updated
  else .conflictErr

/-! ### A8: ApplicationSet `Delete` Allowed-Namespace Guard (`server/applicationset/applicationset.go`) -/

def nsBytesEq : List Nat → List Nat → Bool
  | [], [] => true
  | x :: xs, y :: ys => decide (x = y) && nsBytesEq xs ys
  | [], _ :: _ => false
  | _ :: _, [] => false

structure AppSetDeleteReq where
  reqNamespace : List Nat
  controlPlaneNs : List Nat
  enabledNamespaces : List (List Nat)
  hasDeleteRbac : Bool
  deriving DecidableEq, Repr

def resolveAppSetNs (req : AppSetDeleteReq) : List Nat :=
  if req.reqNamespace.isEmpty then req.controlPlaneNs else req.reqNamespace

def listContainsNs (target : List Nat) : List (List Nat) → Bool
  | [] => false
  | x :: rest => nsBytesEq x target || listContainsNs target rest

def isNamespaceEnabledModel (ns controlPlaneNs : List Nat) (enabled : List (List Nat)) : Bool :=
  nsBytesEq ns controlPlaneNs || listContainsNs ns enabled

def deleteAppSetAllowedV367 (req : AppSetDeleteReq) : Bool :=
  let ns := resolveAppSetNs req
  isNamespaceEnabledModel ns req.controlPlaneNs req.enabledNamespaces && req.hasDeleteRbac

def crossNamespaceDeleteOccurred (allow : AppSetDeleteReq → Bool) (req : AppSetDeleteReq) : Bool :=
  let ns := resolveAppSetNs req
  allow req && !isNamespaceEnabledModel ns req.controlPlaneNs req.enabledNamespaces

def deleteAppSetAllowed_buggy_A8 (req : AppSetDeleteReq) : Bool :=
  req.hasDeleteRbac

/-! ### A9: ClusterGenerator `excludedClusterAnnotations` (`applicationset/generators/cluster.go`) -/

inductive ClusterAnnotKind where
  | userSafe
  | refresh
  | refreshTimestamp
  | hydrate
  | hydrateTimestamp
  | appInstance
  | installationId
  | lastAppliedConfig
  deriving DecidableEq, Repr

structure ClusterAnnotEntry where
  kind : ClusterAnnotKind
  valId : Nat
  deriving DecidableEq, Repr

def isReservedClusterAnnot : ClusterAnnotKind → Bool
  | .userSafe => false
  | .refresh => true
  | .refreshTimestamp => true
  | .hydrate => true
  | .hydrateTimestamp => true
  | .appInstance => true
  | .installationId => true
  | .lastAppliedConfig => true

def filterClusterAnnotationsV367 : List ClusterAnnotEntry → List ClusterAnnotEntry
  | [] => []
  | e :: rest =>
    if !isReservedClusterAnnot e.kind then e :: filterClusterAnnotationsV367 rest
    else filterClusterAnnotationsV367 rest

def noReservedClusterAnnots (xs : List ClusterAnnotEntry) : Bool :=
  checkAll (fun e => !isReservedClusterAnnot e.kind) xs

def filterClusterAnnotations_buggy_A9 (xs : List ClusterAnnotEntry) : List ClusterAnnotEntry := xs

end ArgoCDCodeCert.Spec.RbacAppSet
