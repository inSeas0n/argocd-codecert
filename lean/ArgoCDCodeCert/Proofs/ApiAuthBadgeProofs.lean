import ArgoCDCodeCert.Spec.SecuritySpec

/-!
  ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs — Zero-Choice Pure-Init Lean 4.37.0 Proofs (Pillar IV: A10–A12)
  Axiom ceiling: strictly <= {propext} (0 Classical.choice, 0 Quot.sound, 0 sorryAx).
-/

namespace ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs

open ConstellationCore.Protocol
open ConstellationCore.CertComb
open ArgoCDCodeCert.Spec.ApiAuthBadge
open ArgoCDCodeCert.Spec.SecuritySpec

/-! ### Constructive Byte-List Equality Soundness (Zero Choice) -/

private theorem bool_and_left {a b : Bool} (h : (a && b) = true) : a = true := by
  cases a with
  | true => rfl
  | false => exact Bool.noConfusion h

private theorem bool_and_right {a b : Bool} (h : (a && b) = true) : b = true := by
  cases a with
  | true => exact h
  | false => exact Bool.noConfusion h

theorem bytesEq_eq : ∀ {xs ys : List Nat}, bytesEq xs ys = true → xs = ys
  | [], [], _ => rfl
  | [], _ :: _, h => Bool.noConfusion h
  | _ :: _, [], h => Bool.noConfusion h
  | x :: xs, y :: ys, h => by
    have hxy : x = y := of_decide_eq_true (bool_and_left h)
    have htl : xs = ys := bytesEq_eq (bool_and_right h)
    rw [hxy, htl]

/-! ### A10 Proofs (`GHSA-fjhc-m6c2-3224` + `GHSA-g3ff-q88g-chrj`) -/

theorem a10_cross_ns_rbac_three_segments (auth : ExtAuthzReq)
    (hneEmpty : auth.appNs ≠ []) (hneCtrl : auth.appNs ≠ auth.controlPlaneNs) :
    extRbacSegmentsV367 auth = 3 := by
  unfold extRbacSegmentsV367 rbacNameSegmentCount
  have h1 : auth.appNs.isEmpty = false := by
    cases hxs : auth.appNs with
    | nil => exact False.elim (hneEmpty hxs)
    | cons _ _ => rfl
  have h2 : bytesEq auth.appNs auth.controlPlaneNs = false := by
    cases hb : bytesEq auth.appNs auth.controlPlaneNs with
    | false => rfl
    | true => exact False.elim (hneCtrl (bytesEq_eq hb))
  rw [h1, h2]
  rfl

private theorem stripClientCondHeaders_no_spoofed :
    ∀ xs : List ExtCondHeaderEntry, hasSpoofedCondHeader (stripClientCondHeaders xs) = false
  | [] => rfl
  | e :: rest => by
    cases hs : e.source with
    | clientSpoofed =>
      unfold stripClientCondHeaders
      rw [hs]
      exact stripClientCondHeaders_no_spoofed rest
    | authoritative =>
      unfold stripClientCondHeaders
      rw [hs]
      unfold hasSpoofedCondHeader
      rw [hs]
      exact stripClientCondHeaders_no_spoofed rest

private theorem setSingleHeaderValue_length (vals : List (List Nat)) (fb : List Nat) :
    (setSingleHeaderValue vals fb).length = 1 := by
  cases vals with
  | nil => rfl
  | cons _ _ => rfl

theorem a10_extension_headers_and_rbac_sound (hdrs : ExtRequestHeaders) (auth : ExtAuthzReq) :
    SpecA10_ExtensionHeadersAndRbac hdrs auth :=
  ⟨setSingleHeaderValue_length hdrs.appHeaderValues [],
   setSingleHeaderValue_length hdrs.projHeaderValues [],
   stripClientCondHeaders_no_spoofed (buildIncomingCondHeaders hdrs),
   fun h1 h2 => a10_cross_ns_rbac_three_segments auth h1 h2⟩

/-! ### A11 Proofs (`GHSA-88wr-8qw5-5gwv`) -/

theorem a11_checkAll_append {α : Type u} (p : α → Bool) (xs ys : List α)
    (hx : checkAll p xs = true) (hy : checkAll p ys = true) :
    checkAll p (xs ++ ys) = true := by
  induction xs with
  | nil => exact hy
  | cons hd tl ih =>
    show (p hd && checkAll p (tl ++ ys)) = true
    have hx' : (p hd && checkAll p tl) = true := hx
    cases hhd : p hd with
    | false =>
      rw [hhd] at hx'
      exact Bool.noConfusion hx'
    | true =>
      rw [hhd] at hx'
      have htl : checkAll p tl = true := hx'
      rw [ih htl]
      rfl

theorem a11_escape_byte_safe (b : Nat) :
    noRawXmlMarkupBytes (escapeHtmlByte b) = true := by
  unfold noRawXmlMarkupBytes escapeHtmlByte
  cases h26 : decide (b = 0x26) with
  | true => rfl
  | false =>
    cases h27 : decide (b = 0x27) with
    | true => rfl
    | false =>
      cases h3c : decide (b = 0x3C) with
      | true => rfl
      | false =>
        cases h3e : decide (b = 0x3E) with
        | true => rfl
        | false =>
          cases h22 : decide (b = 0x22) with
          | true => rfl
          | false =>
            show (!isRawHtmlUnsafeByte b && true) = true
            unfold isRawHtmlUnsafeByte
            rw [h3c, h3e, h22, h27]
            rfl

theorem a11_badge_svg_html_escape_sound (bs : List Nat) :
    SpecA11_BadgeSvgEscaped bs := by
  unfold SpecA11_BadgeSvgEscaped
  induction bs with
  | nil => rfl
  | cons hd tl ih =>
    unfold escapeHtmlBytes
    exact a11_checkAll_append (fun b => !isRawHtmlUnsafeByte b)
      (escapeHtmlByte hd) (escapeHtmlBytes tl) (a11_escape_byte_safe hd) ih

theorem a11_escaped_contains_no_unsafe_byte (bs : List Nat) (b : Nat)
    (hmem : b ∈ escapeHtmlBytes bs) : isRawHtmlUnsafeByte b = false := by
  have hall : noRawXmlMarkupBytes (escapeHtmlBytes bs) = true := a11_badge_svg_html_escape_sound bs
  have hb : (!isRawHtmlUnsafeByte b) = true :=
    checkAll_sound (fun x => !isRawHtmlUnsafeByte x) (escapeHtmlBytes bs) hall b hmem
  cases hu : isRawHtmlUnsafeByte b with
  | false => rfl
  | true =>
    rw [hu] at hb
    exact Bool.noConfusion hb

/-! ### A12 Proofs (`CVE-2025-61560`) -/

theorem a12_fnv32a_stripe_bounded (bs : List Nat) :
    stripeIndexV367 bs < loginLockStripes :=
  Nat.mod_lt (fnv32aBytes bs) (by decide : 0 < loginLockStripes)

theorem a12_effective_burst_bounded (req : LoginBurstReq)
    (hprior : req.priorFails ≤ req.maxFails) :
    req.priorFails + effectiveAllowedAttemptsV367 req ≤ req.maxFails := by
  unfold effectiveAllowedAttemptsV367
  cases hd : decide (req.maxFails ≤ req.priorFails) with
  | true =>
    show req.priorFails + 0 ≤ req.maxFails
    rw [Nat.add_zero]
    exact hprior
  | false =>
    dsimp only
    cases hle : decide (req.concurrentReqs ≤ req.maxFails - req.priorFails) with
    | true =>
      have hcr : req.concurrentReqs ≤ req.maxFails - req.priorFails := of_decide_eq_true hle
      have hadd := Nat.add_le_add_left hcr req.priorFails
      rw [Nat.add_sub_of_le hprior] at hadd
      exact hadd
    | false =>
      rw [Nat.add_sub_of_le hprior]
      exact Nat.le_refl req.maxFails

theorem a12_login_256stripe_ratelimit_sound (req : LoginBurstReq) :
    SpecA12_LoginStripeRateLimit req :=
  ⟨a12_fnv32a_stripe_bounded req.usernameBytes, a12_effective_burst_bounded req⟩

theorem a12_login_sys_inv_preserved (maxF : Nat) :
    InvPreserved (loginRateSysV367 maxF) (fun s => s.failCount ≤ s.maxFails) := by
  constructor
  · intro s hinit
    rw [hinit.1]
    exact Nat.zero_le s.maxFails
  · intro s s' hinv hstep
    rcases hstep with ⟨hlt, heq⟩ | ⟨_, heq⟩ | ⟨_, heq⟩
    · rw [heq]
      exact hlt
    · rw [heq]
      exact hinv
    · rw [heq]
      exact Nat.zero_le s.maxFails

theorem a12_login_sys_reachable_safe (maxF : Nat) (s : LoginRateState)
    (hr : Reachable (loginRateSysV367 maxF) s) : s.failCount ≤ s.maxFails :=
  inv_holds_all_reachable (loginRateSysV367 maxF) (fun st => st.failCount ≤ st.maxFails)
    (a12_login_sys_inv_preserved maxF) s hr

end ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs
