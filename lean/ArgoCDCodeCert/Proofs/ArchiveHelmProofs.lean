import ArgoCDCodeCert.Spec.SecuritySpec

/-!
  ArgoCDCodeCert.Proofs.ArchiveHelmProofs — Zero-Choice Pure-Init Lean 4.37.0 Proofs (Pillar II: A4–A5)
  Axiom ceiling: strictly <= {propext} (0 Classical.choice, 0 Quot.sound, 0 sorryAx).
-/

namespace ArgoCDCodeCert.Proofs.ArchiveHelmProofs

open ConstellationCore.ByteSec
open ArgoCDCodeCert.Spec.ArchiveHelm
open ArgoCDCodeCert.Spec.SecuritySpec

private theorem bool_and_left {a b : Bool} (h : (a && b) = true) : a = true := by
  cases a with
  | true => rfl
  | false => exact Bool.noConfusion h

private theorem bool_and_right {a b : Bool} (h : (a && b) = true) : b = true := by
  cases a with
  | true => exact h
  | false => exact Bool.noConfusion h

/-! ### A4 Proofs (`GHSA-rq7v-q562-vwcq`) -/

theorem a4_tar_allowed_implies_abs (req : TarExtractReq)
    (h : tarExtractAllowedV367 req = true) : req.dstIsAbs = true :=
  bool_and_left h

theorem a4_tar_allowed_implies_in_real_root (req : TarExtractReq)
    (h : tarExtractAllowedV367 req = true) : tarTargetInRealRoot req = true :=
  bool_and_right h

theorem a4_tar_allowed_entry_bytesec_sound (req : TarExtractReq)
    (h : tarExtractAllowedV367 req = true) :
    pathNormalizedSafe (joinPath req.dstRootBytes req.entryRelBytes) = true ∧
      isPrefixOf req.dstRootBytes (joinPath req.dstRootBytes req.entryRelBytes) = true ∧
      (∀ b : Nat, b ∈ joinPath req.dstRootBytes req.entryRelBytes → b ≠ 0 ∧ b ≠ 92) ∧
      hasDotDotSeg (joinPath req.dstRootBytes req.entryRelBytes) = false := by
  have hin : tarTargetInRealRoot req = true := a4_tar_allowed_implies_in_real_root req h
  unfold tarTargetInRealRoot at hin
  have h1 : (!req.targetEscapesRealRoot && confinedUnderRoot req.dstRootBytes req.entryRelBytes) = true :=
    bool_and_left hin
  exact confinedUnderRoot_sound req.dstRootBytes req.entryRelBytes (bool_and_right h1)

theorem a4_tar_symlink_dst_containment_sound (req : TarExtractReq) :
    SpecA4_TarContainment req := by
  unfold SpecA4_TarContainment tarEscapeWrite tarExtractAllowedV367
  cases req.dstIsAbs with
  | false => rfl
  | true =>
    cases tarTargetInRealRoot req with
    | false => rfl
    | true => rfl

/-! ### A5 Proofs (`GHSA-v2hj-322q-6cg4`) -/

theorem a5_dns1123_invalid_absorbs (bs : List Nat) :
    dns1123Run .invalid bs = .invalid := by
  induction bs with
  | nil => rfl
  | cons _ tl ih => exact ih

private theorem a5_step_brace_invalid (st : Dns1123State) (b : Nat)
    (hb : b = 0x7B ∨ b = 0x7D) : dns1123Step st b = .invalid := by
  rcases hb with rfl | rfl
  · cases st <;> rfl
  · cases st <;> rfl

theorem a5_dns1123_run_brace_invalid (st : Dns1123State) (bs : List Nat)
    (hb : hasByte 0x7B bs = true ∨ hasByte 0x7D bs = true) :
    dns1123Run st bs = .invalid := by
  induction bs generalizing st with
  | nil =>
    rcases hb with h1 | h2
    · exact Bool.noConfusion h1
    · exact Bool.noConfusion h2
  | cons hd tl ih =>
    rcases hb with h1 | h2
    · cases hhd : decide (hd = 0x7B) with
      | true =>
        have heq : hd = 0x7B := of_decide_eq_true hhd
        show dns1123Run (dns1123Step st hd) tl = .invalid
        rw [a5_step_brace_invalid st hd (Or.inl heq)]
        exact a5_dns1123_invalid_absorbs tl
      | false =>
        show dns1123Run (dns1123Step st hd) tl = .invalid
        have htl : hasByte 0x7B tl = true := by
          unfold hasByte at h1
          rw [hhd] at h1
          exact h1
        exact ih (dns1123Step st hd) (Or.inl htl)
    · cases hhd : decide (hd = 0x7D) with
      | true =>
        have heq : hd = 0x7D := of_decide_eq_true hhd
        show dns1123Run (dns1123Step st hd) tl = .invalid
        rw [a5_step_brace_invalid st hd (Or.inr heq)]
        exact a5_dns1123_invalid_absorbs tl
      | false =>
        show dns1123Run (dns1123Step st hd) tl = .invalid
        have htl : hasByte 0x7D tl = true := by
          unfold hasByte at h2
          rw [hhd] at h2
          exact h2
        exact ih (dns1123Step st hd) (Or.inr htl)

theorem a5_regexp_rejects_template_brace (bs : List Nat)
    (h : matchesHelmReleaseRegexp bs = true) : hasTemplateBrace bs = false := by
  cases htb : hasTemplateBrace bs with
  | false => rfl
  | true =>
    unfold hasTemplateBrace at htb
    have hor : hasByte 0x7B bs = true ∨ hasByte 0x7D bs = true := by
      cases h1 : hasByte 0x7B bs with
      | true => exact Or.inl rfl
      | false =>
        rw [h1] at htb
        exact Or.inr htb
    have hinv : dns1123Run .startLabel bs = .invalid := a5_dns1123_run_brace_invalid .startLabel bs hor
    unfold matchesHelmReleaseRegexp at h
    rw [hinv] at h
    exact Bool.noConfusion h

theorem a5_regexp_rejects_leading_hyphen (bs : List Nat)
    (h : matchesHelmReleaseRegexp bs = true) : hasLeadingHyphen bs = false := by
  cases bs with
  | nil => rfl
  | cons hd tl =>
    cases hhy : decide (hd = 0x2D) with
    | false => exact hhy
    | true =>
      have heq : hd = 0x2D := of_decide_eq_true hhy
      unfold matchesHelmReleaseRegexp at h
      rw [heq] at h
      have hinv : dns1123Run .startLabel (0x2D :: tl) = .invalid := by
        show dns1123Run (dns1123Step .startLabel 0x2D) tl = .invalid
        exact a5_dns1123_invalid_absorbs tl
      rw [hinv] at h
      exact Bool.noConfusion h

theorem a5_valid_release_name_length_le_53 (bs : List Nat)
    (h : validateHelmReleaseNameV367 bs = true) : bs.length ≤ maxHelmReleaseNameLength := by
  unfold validateHelmReleaseNameV367 at h
  have h1 : (!bs.isEmpty && decide (bs.length ≤ maxHelmReleaseNameLength)) = true := bool_and_left h
  exact of_decide_eq_true (bool_and_right h1)

theorem a5_helm_release_name_dns1123_sound (bs : List Nat) :
    SpecA5_HelmReleaseSafe bs := by
  unfold SpecA5_HelmReleaseSafe helmTemplateInjectionOrFlag
  cases hval : validateHelmReleaseNameV367 bs with
  | false => rfl
  | true =>
    unfold validateHelmReleaseNameV367 at hval
    have h12 : (!bs.isEmpty && decide (bs.length ≤ maxHelmReleaseNameLength)) = true := bool_and_left hval
    have hreg : matchesHelmReleaseRegexp bs = true := bool_and_right hval
    have hne : bs.isEmpty = false := by
      have hne' : (!bs.isEmpty) = true := bool_and_left h12
      cases hemp : bs.isEmpty with
      | false => rfl
      | true => rw [hemp] at hne'; exact Bool.noConfusion hne'
    have hlen : bs.length ≤ maxHelmReleaseNameLength := of_decide_eq_true (bool_and_right h12)
    have hgt : decide (bs.length > maxHelmReleaseNameLength) = false := by
      cases hd : decide (bs.length > maxHelmReleaseNameLength) with
      | false => rfl
      | true => exact False.elim (Nat.not_lt_of_ge hlen (of_decide_eq_true hd))
    have htb : hasTemplateBrace bs = false := a5_regexp_rejects_template_brace bs hreg
    have hhy : hasLeadingHyphen bs = false := a5_regexp_rejects_leading_hyphen bs hreg
    rw [hne, hgt, htb, hhy]
    rfl

end ArgoCDCodeCert.Proofs.ArchiveHelmProofs
