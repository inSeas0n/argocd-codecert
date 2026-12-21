import ArgoCDCodeCert.Spec.GitConfinement

namespace ArgoCDCodeCert.BugInjection.Historical.A1

open ArgoCDCodeCert.Spec.GitConfinement

/-- Concrete witness: broken/symlinked `.git` work tree with committed `core.fsmonitor` config and no explicit `GIT_DIR`. -/
def w_a1_fsmonitor : GitBareReq :=
  { dotGitBroken := true
  , hasCommittedConfig := true
  , configKind := .fsmonitor
  , explicitGitDir := false
  }

/-- Second pairwise-disjoint concrete witness: broken `.git` with committed `core.sshCommand`. -/
def w_a1_sshcmd : GitBareReq :=
  { dotGitBroken := true
  , hasCommittedConfig := true
  , configKind := .sshCommand
  , explicitGitDir := false
  }

end ArgoCDCodeCert.BugInjection.Historical.A1
