import ArgoCDCodeCert.BugInjection.Historical.A10.Witness
import ArgoCDCodeCert.Proofs.ApiAuthBadgeProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A10

open ArgoCDCodeCert.Spec.ApiAuthBadge

theorem a10_witness1_sanitized_on_v367 :
    (prepareExtHeadersV367 w_a10_spoofed_hdr).spoofedCondForwarded = false := rfl
theorem a10_witness2_deduped_on_v367 :
    (prepareExtHeadersV367 w_a10_dup_app_hdr).appHeaderCount = 1 := rfl
theorem a10_witness3_3seg_on_v367 :
    extRbacSegmentsV367 w_a10_cross_ns_rbac = 3 := rfl
theorem a10_witness1_spoofs_on_buggy :
    (prepareExtHeaders_buggy_A10 w_a10_spoofed_hdr).spoofedCondForwarded = true := rfl
theorem a10_witness2_dups_on_buggy :
    (prepareExtHeaders_buggy_A10 w_a10_dup_app_hdr).appHeaderCount = 2 := rfl
theorem a10_witness3_collapses_on_buggy :
    extRbacSegments_buggy_A10 w_a10_cross_ns_rbac = 2 := rfl

end ArgoCDCodeCert.BugInjection.Historical.A10
