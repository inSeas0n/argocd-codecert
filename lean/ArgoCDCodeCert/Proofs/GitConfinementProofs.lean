import ArgoCDCodeCert.Spec.SecuritySpec

/-!
  ArgoCDCodeCert.Proofs.GitConfinementProofs — Zero-Choice Pure-Init Lean 4.37.0 Proofs (Pillar I: A1–A3)
  Axiom ceiling: strictly <= {propext} (0 Classical.choice, 0 Quot.sound, 0 sorryAx).
-/

namespace ArgoCDCodeCert.Proofs.GitConfinementProofs

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ArgoCDCodeCert.Spec.GitConfinement
open ArgoCDCodeCert.Spec.SecuritySpec

/-! ### Helper Lemmas (Zero Choice) -/

private theorem bool_and_left {a b : Bool} (h : (a && b) = true) : a = true := by
  cases a with
  | true => rfl
  | false => exact Bool.noConfusion h

private theorem bool_and_right {a b : Bool} (h : (a && b) = true) : b = true := by
  cases a with
  | true => exact h
  | false => exact Bool.noConfusion h

/-! ### A1 Proofs (`GHSA-32j2-vqvw-hj3m`) -/

theorem a1_builtin_policy_explicit :
    lookupBarePolicy builtinGitConfigV367 = .explicit := rfl

theorem a1_explicit_bare_no_rce (req : GitBareReq) :
    evalGitBareV367 req = false := by
  unfold evalGitBareV367 gitImplicitBareRce gitTreatedBare
  rw [a1_builtin_policy_explicit]
  cases req.explicitGitDir with
  | true => rfl
  | false => rfl

theorem a1_bare_requires_explicit_git_dir (req : GitBareReq)
    (h : evalGitBareTreatedV367 req = true) : req.explicitGitDir = true := by
  unfold evalGitBareTreatedV367 gitTreatedBare at h
  rw [a1_builtin_policy_explicit] at h
  cases hx : req.explicitGitDir with
  | true => rfl
  | false =>
    rw [hx] at h
    exact Bool.noConfusion h

theorem a1_git_bare_explicit_sound (req : GitBareReq) :
    SpecA1_GitBareExplicit req :=
  ⟨a1_explicit_bare_no_rce req, a1_bare_requires_explicit_git_dir req⟩

/-! ### A2 Proofs (`CVE-2026-113672`) -/

theorem a2_confined_implies_inbound (req : JsonnetImportReq)
    (h : confinedImporterAllow req = true) : resolveInboundOk req = true :=
  bool_and_left h

theorem a2_confined_implies_regular (req : JsonnetImportReq)
    (h : confinedImporterAllow req = true) : fileModeIsRegular req.modeKind = true :=
  bool_and_right h

theorem a2_confined_no_symlink_escape (req : JsonnetImportReq)
    (h : confinedImporterAllow req = true) : req.symlinkEscapes = false := by
  have hi : resolveInboundOk req = true := a2_confined_implies_inbound req h
  unfold resolveInboundOk at hi
  have h1 : (!req.symlinkEscapes && !req.resolvedRel.isEmpty) = true := bool_and_left hi
  have h2 : (!req.symlinkEscapes) = true := bool_and_left h1
  cases hs : req.symlinkEscapes with
  | false => rfl
  | true =>
    rw [hs] at h2
    exact Bool.noConfusion h2

theorem a2_confined_bytesec_sound (req : JsonnetImportReq)
    (h : confinedImporterAllow req = true) :
    pathNormalizedSafe (joinPath req.repoRoot req.resolvedRel) = true ∧
      isPrefixOf req.repoRoot (joinPath req.repoRoot req.resolvedRel) = true ∧
      (∀ b : Nat, b ∈ joinPath req.repoRoot req.resolvedRel → b ≠ 0 ∧ b ≠ 92) ∧
      hasDotDotSeg (joinPath req.repoRoot req.resolvedRel) = false := by
  have hi : resolveInboundOk req = true := a2_confined_implies_inbound req h
  unfold resolveInboundOk at hi
  have hconf : confinedUnderRoot req.repoRoot req.resolvedRel = true := bool_and_right hi
  exact confinedUnderRoot_sound req.repoRoot req.resolvedRel hconf

theorem a2_jsonnet_confined_importer_sound (req : JsonnetImportReq) :
    SpecA2_JsonnetConfined req := by
  unfold SpecA2_JsonnetConfined jsonnetHostEscapeRead confinedImporterAllow
  cases resolveInboundOk req with
  | false => rfl
  | true =>
    cases fileModeIsRegular req.modeKind with
    | false => rfl
    | true => rfl

/-! ### A3 Proofs (`CVE-2026-55797`) -/

theorem a3_proxy_host_byte_not_shell_meta (b : Nat)
    (h : isProxyHostByte b = true) : isShellMetaByte b = false := by
  cases hmeta : isShellMetaByte b with
  | false => rfl
  | true =>
    unfold isShellMetaByte at hmeta
    have hcases :
        b = 0x20 ∨ b = 0x09 ∨ b = 0x0A ∨ b = 0x0D ∨
        b = 0x3B ∨ b = 0x26 ∨ b = 0x7C ∨ b = 0x24 ∨
        b = 0x60 ∨ b = 0x28 ∨ b = 0x29 ∨ b = 0x3C ∨
        b = 0x3E ∨ b = 0x22 ∨ b = 0x27 ∨ b = 0x5C ∨
        b = 0x2F ∨ b = 0x00 := by
      cases h1 : natEq b 0x20 with | true => exact Or.inl (of_decide_eq_true h1) | false =>
      cases h2 : natEq b 0x09 with | true => exact Or.inr (Or.inl (of_decide_eq_true h2)) | false =>
      cases h3 : natEq b 0x0A with | true => exact Or.inr (Or.inr (Or.inl (of_decide_eq_true h3))) | false =>
      cases h4 : natEq b 0x0D with | true => exact Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h4)))) | false =>
      cases h5 : natEq b 0x3B with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h5))))) | false =>
      cases h6 : natEq b 0x26 with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h6)))))) | false =>
      cases h7 : natEq b 0x7C with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h7))))))) | false =>
      cases h8 : natEq b 0x24 with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h8)))))))) | false =>
      cases h9 : natEq b 0x60 with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h9))))))))) | false =>
      cases h10 : natEq b 0x28 with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h10)))))))))) | false =>
      cases h11 : natEq b 0x29 with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h11))))))))))) | false =>
      cases h12 : natEq b 0x3C with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h12)))))))))))) | false =>
      cases h13 : natEq b 0x3E with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h13))))))))))))) | false =>
      cases h14 : natEq b 0x22 with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h14)))))))))))))) | false =>
      cases h15 : natEq b 0x27 with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h15))))))))))))))) | false =>
      cases h16 : natEq b 0x5C with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h16)))))))))))))))) | false =>
      cases h17 : natEq b 0x2F with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (of_decide_eq_true h17))))))))))))))))) | false =>
      cases h18 : natEq b 0x00 with | true => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (of_decide_eq_true h18))))))))))))))))) | false =>
      rw [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18] at hmeta
      exact Bool.noConfusion hmeta
    rcases hcases with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      exact Bool.noConfusion h

theorem a3_valid_host_no_shell_meta (bs : List Nat)
    (h : checkAll isProxyHostByte bs = true) : hasShellMetaBytes bs = false := by
  induction bs with
  | nil => rfl
  | cons hd tl ih =>
    have hhd : isProxyHostByte hd = true := bool_and_left h
    have htl : checkAll isProxyHostByte tl = true := bool_and_right h
    show (isShellMetaByte hd || hasShellMetaBytes tl) = false
    rw [a3_proxy_host_byte_not_shell_meta hd hhd, ih htl]
    rfl

theorem a3_ssh_proxy_url_validation_sound (req : ProxyUrlReq) :
    SpecA3_ProxyUrlSafe req := by
  unfold SpecA3_ProxyUrlSafe proxyCommandInjection validateProxyUrlV367
  cases his : req.isSsh with
  | true =>
    cases hsch : isSshAllowedScheme req.scheme with
    | false => rfl
    | true =>
      cases hip : req.isValidIpv6 with
      | true =>
        cases hemp : req.hostBytes.isEmpty with
        | true => rfl
        | false =>
          cases hmeta : hasShellMetaBytes req.hostBytes with
          | true => rfl
          | false =>
            cases hctl : noCtlHeader req.hostBytes with
            | false => rfl
            | true =>
              cases hhp : req.hasPort with
              | false => rfl
              | true =>
                cases hvp : validTcpPort req.port with
                | false => rfl
                | true => rfl
      | false =>
        unfold validProxyHostBytes
        cases hemp : req.hostBytes.isEmpty with
        | true => rfl
        | false =>
          cases hall : checkAll isProxyHostByte req.hostBytes with
          | false => rfl
          | true =>
            have hnm : hasShellMetaBytes req.hostBytes = false := a3_valid_host_no_shell_meta req.hostBytes hall
            rw [hnm]
            cases hhp : req.hasPort with
            | false => rfl
            | true =>
              cases hvp : validTcpPort req.port with
              | false => rfl
              | true => rfl
  | false =>
    cases hsch : isHttpAllowedScheme req.scheme with
    | false => rfl
    | true =>
      cases hip : req.isValidIpv6 with
      | true =>
        cases hemp : req.hostBytes.isEmpty with
        | true => rfl
        | false =>
          cases hmeta : hasShellMetaBytes req.hostBytes with
          | true => rfl
          | false =>
            cases hctl : noCtlHeader req.hostBytes with
            | false => rfl
            | true =>
              cases hhp : req.hasPort with
              | false => rfl
              | true =>
                cases hvp : validTcpPort req.port with
                | false => rfl
                | true => rfl
      | false =>
        unfold validProxyHostBytes
        cases hemp : req.hostBytes.isEmpty with
        | true => rfl
        | false =>
          cases hall : checkAll isProxyHostByte req.hostBytes with
          | false => rfl
          | true =>
            have hnm : hasShellMetaBytes req.hostBytes = false := a3_valid_host_no_shell_meta req.hostBytes hall
            rw [hnm]
            cases hhp : req.hasPort with
            | false => rfl
            | true =>
              cases hvp : validTcpPort req.port with
              | false => rfl
              | true => rfl

end ArgoCDCodeCert.Proofs.GitConfinementProofs
