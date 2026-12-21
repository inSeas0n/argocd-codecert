import ArgoCDCodeCert.BugInjection.Historical.A7.Witness
import ArgoCDCodeCert.Proofs.RbacAppSetProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A7

open ArgoCDCodeCert.Spec.RbacAppSet

theorem a7_witness_blocked_on_v367 :
    unauthorizedRepoOverwrite evalCreateRepoV367 w_a7_global_upsert = false := rfl
theorem a7_witness2_blocked_on_v367 :
    unauthorizedRepoOverwrite evalCreateRepoV367 w_a7_project_upsert = false := rfl
theorem a7_witness_overwrites_on_buggy :
    unauthorizedRepoOverwrite evalCreateRepo_buggy_A7 w_a7_global_upsert = true := rfl
theorem a7_witness2_overwrites_on_buggy :
    unauthorizedRepoOverwrite evalCreateRepo_buggy_A7 w_a7_project_upsert = true := rfl

end ArgoCDCodeCert.BugInjection.Historical.A7
