import ArgoCDCodeCert.BugInjection.Historical.A5.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A5

open ArgoCDCodeCert.Spec.ArchiveHelm

/-- Formal disproof: reverting `ValidateReleaseName` and positional arg permits Go template & flag injection. -/
theorem a5_disproof_buggy_violates_spec :
    ¬ (∀ bs : List Nat, helmTemplateInjectionOrFlag validateHelmReleaseName_buggy_A5 helmCmdArgMode_buggy_A5 bs = false) := by
  intro h
  have h1 : helmTemplateInjectionOrFlag validateHelmReleaseName_buggy_A5 helmCmdArgMode_buggy_A5 w_a5_template = false :=
    h w_a5_template
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A5
