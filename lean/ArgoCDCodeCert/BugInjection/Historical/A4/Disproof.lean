import ArgoCDCodeCert.BugInjection.Historical.A4.NonVacuity

namespace ArgoCDCodeCert.BugInjection.Historical.A4

open ArgoCDCodeCert.Spec.ArchiveHelm

/-- Formal disproof: reverting `os.OpenRoot` & `rejectSymlinkAncestors` in `untar` allows out-of-root writes. -/
theorem a4_disproof_buggy_violates_spec :
    ¬ (∀ req : TarExtractReq, tarEscapeWrite tarExtractAllowed_buggy_A4 req = false) := by
  intro h
  have h1 : tarEscapeWrite tarExtractAllowed_buggy_A4 w_a4_symlink_dst = false := h w_a4_symlink_dst
  exact Bool.noConfusion h1

end ArgoCDCodeCert.BugInjection.Historical.A4
