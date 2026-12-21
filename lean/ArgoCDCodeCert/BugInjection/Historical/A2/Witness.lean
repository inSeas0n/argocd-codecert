import ArgoCDCodeCert.Spec.GitConfinement

namespace ArgoCDCodeCert.BugInjection.Historical.A2

open ArgoCDCodeCert.Spec.GitConfinement

/-- Concrete witness 1: `../secret` traversal outside repository root (`/repo`). -/
def w_a2_dotdot : JsonnetImportReq :=
  { repoRoot := [0x2F, 0x72, 0x65, 0x70, 0x6F]
  , rawRel := [0x2E, 0x2E, 0x2F, 0x73, 0x65, 0x63]
  , resolvedRel := [0x2E, 0x2E, 0x2F, 0x73, 0x65, 0x63]
  , symlinkEscapes := false
  , modeKind := .regular
  }

/-- Concrete witness 2: in-tree symlink resolving outside `repoRoot`. -/
def w_a2_symlink : JsonnetImportReq :=
  { repoRoot := [0x2F, 0x72, 0x65, 0x70, 0x6F]
  , rawRel := [0x6C, 0x69, 0x6E, 0x6B]
  , resolvedRel := [0x65, 0x74, 0x63, 0x2F, 0x70]
  , symlinkEscapes := true
  , modeKind := .regular
  }

end ArgoCDCodeCert.BugInjection.Historical.A2
