import ArgoCDCodeCert.Spec.SecuritySpec

/-!
  ArgoCDCodeCert.Proofs.RbacAppSetProofs — Zero-Choice Pure-Init Lean 4.37.0 Proofs (Pillar III: A6–A9)
  Axiom ceiling: strictly <= {propext} (0 Classical.choice, 0 Quot.sound, 0 sorryAx).
-/

namespace ArgoCDCodeCert.Proofs.RbacAppSetProofs

open ConstellationCore.Protocol
open ConstellationCore.CertComb
open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.Spec.SecuritySpec

/-! ### A6 Proofs (`CVE-2026-77459`) -/

theorem a6_delete_hook_appproject_authz_sound (req : HookAuthzReq) :
    SpecA6_DeleteHookAuthz req := by
  unfold SpecA6_DeleteHookAuthz unauthorizedHookCreated executeHookAllowedV367
  cases hookResourceAuthorized req with
  | false => rfl
  | true => rfl

theorem a6_hook_lifecycle_inv_preserved :
    InvPreserved hookLifecycleSysV367 (fun s => s.createdUnauthorizedCount = 0) := by
  constructor
  · intro s hinit
    exact hinit.1
  · intro s s' hinv hstep
    rcases hstep with ⟨req, heq⟩
    cases hall : executeHookAllowedV367 req with
    | false =>
      rw [hall] at heq
      rw [heq]
      exact hinv
    | true =>
      rw [hall] at heq
      have hauth : hookResourceAuthorized req = true := hall
      rw [hauth] at heq
      rw [heq]
      exact Nat.add_zero _ ▸ hinv

theorem a6_hook_lifecycle_reachable_safe (s : HookLifecycleState)
    (hr : Reachable hookLifecycleSysV367 s) : s.createdUnauthorizedCount = 0 :=
  inv_holds_all_reachable hookLifecycleSysV367 (fun st => st.createdUnauthorizedCount = 0)
    a6_hook_lifecycle_inv_preserved s hr

/-! ### A7 Proofs (`GHSA-mfgm-4p7x-3ccr`) -/

theorem a7_repo_upsert_update_rbac_sound (req : RepoCreateReq) :
    SpecA7_RepoUpsertRbac req := by
  unfold SpecA7_RepoUpsertRbac unauthorizedRepoOverwrite evalCreateRepoV367
  cases req.hasCreatePerm with
  | false => rfl
  | true =>
    cases req.existsInDb with
    | false => rfl
    | true =>
      cases req.specMatches with
      | true => rfl
      | false =>
        cases req.upsert with
        | false => rfl
        | true =>
          cases req.hasUpdatePermSrc with
          | false => rfl
          | true =>
            cases req.hasUpdatePermDst with
            | false => rfl
            | true => rfl

/-! ### A8 Proofs (`GHSA-rvmf-gjc9-wjgq`) -/

theorem a8_appset_delete_namespace_guard_sound (req : AppSetDeleteReq) :
    SpecA8_AppSetDeleteNsGuard req := by
  unfold SpecA8_AppSetDeleteNsGuard crossNamespaceDeleteOccurred deleteAppSetAllowedV367
  dsimp only
  cases isNamespaceEnabledModel (resolveAppSetNs req) req.controlPlaneNs req.enabledNamespaces with
  | false => rfl
  | true =>
    cases req.hasDeleteRbac with
    | false => rfl
    | true => rfl

/-! ### A9 Proofs (`GHSA-hr74-g9pw-j38m`) -/

theorem a9_cluster_reserved_annotations_excluded_sound (xs : List ClusterAnnotEntry) :
    SpecA9_ClusterAnnotsFiltered xs := by
  unfold SpecA9_ClusterAnnotsFiltered noReservedClusterAnnots
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    unfold filterClusterAnnotationsV367
    cases hres : isReservedClusterAnnot hd.kind with
    | true => exact ih
    | false =>
      show ((!isReservedClusterAnnot hd.kind) && checkAll (fun e => !isReservedClusterAnnot e.kind) (filterClusterAnnotationsV367 tl)) = true
      rw [hres, ih]
      rfl

theorem a9_all_7_reserved_excluded (xs : List ClusterAnnotEntry) (e : ClusterAnnotEntry)
    (hmem : e ∈ filterClusterAnnotationsV367 xs) : isReservedClusterAnnot e.kind = false := by
  have hall : checkAll (fun x => !isReservedClusterAnnot x.kind) (filterClusterAnnotationsV367 xs) = true :=
    a9_cluster_reserved_annotations_excluded_sound xs
  have he : (!isReservedClusterAnnot e.kind) = true :=
    checkAll_sound (fun x => !isReservedClusterAnnot x.kind) (filterClusterAnnotationsV367 xs) hall e hmem
  cases hr : isReservedClusterAnnot e.kind with
  | false => rfl
  | true =>
    rw [hr] at he
    exact Bool.noConfusion he

end ArgoCDCodeCert.Proofs.RbacAppSetProofs
