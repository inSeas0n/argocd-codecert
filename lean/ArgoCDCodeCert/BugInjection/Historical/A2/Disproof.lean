import ArgoCDCodeCert.BugInjection.Historical.A2.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A2

open ArgoCDCodeCert.Spec.GitConfinement

/-- Formal disproof: replacing `confinedImporter` with raw `FileImporter` permits host reads outside `repoRoot`. -/
theorem a2_disproof_buggy_violates_spec :
    ¬ (∀ req : JsonnetImportReq, jsonnetHostEscapeRead unconfinedImporterAllow_buggy_A2 req = false) := by
  intro h
  have h1 : jsonnetHostEscapeRead unconfinedImporterAllow_buggy_A2 w_a2_dotdot = false := h w_a2_dotdot
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A2
