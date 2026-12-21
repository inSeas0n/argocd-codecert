import ArgoCDCodeCert

/-!
  VerifyAxioms.lean — Exhaustive `#guard_msgs` Axiom Audit for ArgoCDCodeCert (`argoproj/argo-cd v3.6.7`).
  Covers all 112 public project theorems (108 zero-axiom `[]`, 4 `[propext]`-only,
  ZERO `Classical.choice`, ZERO `Quot.sound`, ZERO `sorryAx`, ZERO `Lean.ofReduceBool`).
-/

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A1.a1_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A1.a1_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A1.a1_witness_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A1.a1_witness_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A1.a1_witness2_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A1.a1_witness2_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A1.a1_witness_rce_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A1.a1_witness_rce_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A1.a1_witness2_rce_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A1.a1_witness2_rce_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_second_clause_rbac_collapse' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_disproof_second_clause_rbac_collapse

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness1_sanitized_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness1_sanitized_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness2_deduped_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness2_deduped_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness3_3seg_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness3_3seg_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness1_spoofs_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness1_spoofs_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness2_dups_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness2_dups_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness3_collapses_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A10.a10_witness3_collapses_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A11.a11_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A11.a11_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A11.a11_witness_escaped_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A11.a11_witness_escaped_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A11.a11_witness2_escaped_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A11.a11_witness2_escaped_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A11.a11_witness_xss_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A11.a11_witness_xss_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A11.a11_witness2_xss_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A11.a11_witness2_xss_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A12.a12_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A12.a12_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A12.a12_witness_capped_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A12.a12_witness_capped_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A12.a12_witness2_capped_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A12.a12_witness2_capped_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A12.a12_witness_exceeds_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A12.a12_witness_exceeds_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A12.a12_witness2_exceeds_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A12.a12_witness2_exceeds_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A2.a2_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A2.a2_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A2.a2_witness_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A2.a2_witness_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A2.a2_witness2_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A2.a2_witness2_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A2.a2_witness_escapes_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A2.a2_witness_escapes_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A2.a2_witness2_escapes_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A2.a2_witness2_escapes_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A3.a3_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A3.a3_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness2_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness2_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness3_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness3_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness_injects_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness_injects_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness2_injects_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness2_injects_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness3_injects_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A3.a3_witness3_injects_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A4.a4_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A4.a4_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A4.a4_witness_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A4.a4_witness_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A4.a4_witness2_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A4.a4_witness2_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A4.a4_witness_escapes_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A4.a4_witness_escapes_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A4.a4_witness2_escapes_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A4.a4_witness2_escapes_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A5.a5_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A5.a5_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness2_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness2_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness3_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness3_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness_injects_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness_injects_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness2_injects_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness2_injects_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness3_injects_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A5.a5_witness3_injects_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A6.a6_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A6.a6_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness2_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness2_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness3_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness3_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness_bypasses_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness_bypasses_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness2_bypasses_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness2_bypasses_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness3_bypasses_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A6.a6_witness3_bypasses_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A7.a7_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A7.a7_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A7.a7_witness_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A7.a7_witness_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A7.a7_witness2_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A7.a7_witness2_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A7.a7_witness_overwrites_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A7.a7_witness_overwrites_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A7.a7_witness2_overwrites_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A7.a7_witness2_overwrites_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A8.a8_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A8.a8_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A8.a8_witness_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A8.a8_witness_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A8.a8_witness2_blocked_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A8.a8_witness2_blocked_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A8.a8_witness_deletes_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A8.a8_witness_deletes_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A8.a8_witness2_deletes_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A8.a8_witness2_deletes_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A9.a9_disproof_buggy_violates_spec' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A9.a9_disproof_buggy_violates_spec

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness_filtered_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness_filtered_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness2_filtered_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness2_filtered_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness3_filtered_on_v367' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness3_filtered_on_v367

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness_leaks_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness_leaks_on_buggy

/--
info: 'ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness2_leaks_on_buggy' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.BugInjection.Historical.A9.a9_witness2_leaks_on_buggy

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.bytesEq_eq' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.bytesEq_eq

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a10_cross_ns_rbac_three_segments' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a10_cross_ns_rbac_three_segments

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a10_extension_headers_and_rbac_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a10_extension_headers_and_rbac_sound

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_checkAll_append' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_checkAll_append

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_escape_byte_safe' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_escape_byte_safe

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_badge_svg_html_escape_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_badge_svg_html_escape_sound

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_escaped_contains_no_unsafe_byte' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a11_escaped_contains_no_unsafe_byte

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_fnv32a_stripe_bounded' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_fnv32a_stripe_bounded

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_effective_burst_bounded' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_effective_burst_bounded

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_256stripe_ratelimit_sound' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_256stripe_ratelimit_sound

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_sys_inv_preserved' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_sys_inv_preserved

/--
info: 'ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_sys_reachable_safe' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs.a12_login_sys_reachable_safe

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_allowed_implies_abs' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_allowed_implies_abs

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_allowed_implies_in_real_root' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_allowed_implies_in_real_root

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_allowed_entry_bytesec_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_allowed_entry_bytesec_sound

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_symlink_dst_containment_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a4_tar_symlink_dst_containment_sound

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_dns1123_invalid_absorbs' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_dns1123_invalid_absorbs

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_dns1123_run_brace_invalid' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_dns1123_run_brace_invalid

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_regexp_rejects_template_brace' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_regexp_rejects_template_brace

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_regexp_rejects_leading_hyphen' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_regexp_rejects_leading_hyphen

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_valid_release_name_length_le_53' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_valid_release_name_length_le_53

/--
info: 'ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_helm_release_name_dns1123_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.ArchiveHelmProofs.a5_helm_release_name_dns1123_sound

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_builtin_policy_explicit' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_builtin_policy_explicit

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_explicit_bare_no_rce' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_explicit_bare_no_rce

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_bare_requires_explicit_git_dir' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_bare_requires_explicit_git_dir

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_git_bare_explicit_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a1_git_bare_explicit_sound

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_confined_implies_inbound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_confined_implies_inbound

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_confined_implies_regular' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_confined_implies_regular

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_confined_no_symlink_escape' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_confined_no_symlink_escape

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_confined_bytesec_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_confined_bytesec_sound

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_jsonnet_confined_importer_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a2_jsonnet_confined_importer_sound

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_proxy_host_byte_not_shell_meta' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_proxy_host_byte_not_shell_meta

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_valid_host_no_shell_meta' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_valid_host_no_shell_meta

/--
info: 'ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_ssh_proxy_url_validation_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.GitConfinementProofs.a3_ssh_proxy_url_validation_sound

/--
info: 'ArgoCDCodeCert.Proofs.MasterSoundness.argocd_v3_6_7_master_soundness' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.MasterSoundness.argocd_v3_6_7_master_soundness

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_delete_hook_appproject_authz_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_delete_hook_appproject_authz_sound

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_hook_lifecycle_inv_preserved' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_hook_lifecycle_inv_preserved

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_hook_lifecycle_reachable_safe' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a6_hook_lifecycle_reachable_safe

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a7_repo_upsert_update_rbac_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a7_repo_upsert_update_rbac_sound

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a8_appset_delete_namespace_guard_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a8_appset_delete_namespace_guard_sound

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a9_cluster_reserved_annotations_excluded_sound' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a9_cluster_reserved_annotations_excluded_sound

/--
info: 'ArgoCDCodeCert.Proofs.RbacAppSetProofs.a9_all_7_reserved_excluded' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in #print axioms ArgoCDCodeCert.Proofs.RbacAppSetProofs.a9_all_7_reserved_excluded
