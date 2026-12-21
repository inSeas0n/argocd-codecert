import ArgoCDCodeCert

open ArgoCDCodeCert.Spec.ArchiveHelm
open ArgoCDCodeCert.BugInjection.Historical.A5

-- Negative control: must FAIL kernel checking because buggy A5 accepts Go template injection in Helm releaseName.
theorem neg_05_false_claim :
    helmTemplateInjectionOrFlag validateHelmReleaseName_buggy_A5 helmCmdArgMode_buggy_A5 w_a5_template = false := by
  decide
