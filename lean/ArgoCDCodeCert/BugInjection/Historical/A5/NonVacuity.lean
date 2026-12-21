import ArgoCDCodeCert.BugInjection.Historical.A5.Witness
import ArgoCDCodeCert.Proofs.ArchiveHelmProofs

namespace ArgoCDCodeCert.BugInjection.Historical.A5

open ArgoCDCodeCert.Spec.ArchiveHelm

theorem a5_witness_blocked_on_v367 :
    helmTemplateInjectionOrFlag validateHelmReleaseNameV367 helmCmdArgModeV367 w_a5_template = false := rfl
theorem a5_witness2_blocked_on_v367 :
    helmTemplateInjectionOrFlag validateHelmReleaseNameV367 helmCmdArgModeV367 w_a5_flag = false := rfl
theorem a5_witness3_blocked_on_v367 :
    helmTemplateInjectionOrFlag validateHelmReleaseNameV367 helmCmdArgModeV367 w_a5_oversized = false := rfl
theorem a5_witness_injects_on_buggy :
    helmTemplateInjectionOrFlag validateHelmReleaseName_buggy_A5 helmCmdArgMode_buggy_A5 w_a5_template = true := rfl
theorem a5_witness2_injects_on_buggy :
    helmTemplateInjectionOrFlag validateHelmReleaseName_buggy_A5 helmCmdArgMode_buggy_A5 w_a5_flag = true := rfl
theorem a5_witness3_injects_on_buggy :
    helmTemplateInjectionOrFlag validateHelmReleaseName_buggy_A5 helmCmdArgMode_buggy_A5 w_a5_oversized = true := rfl

end ArgoCDCodeCert.BugInjection.Historical.A5
