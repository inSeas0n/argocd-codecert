import ArgoCDCodeCert.Spec.ApiAuthBadge

namespace ArgoCDCodeCert.BugInjection.Historical.A12

open ArgoCDCodeCert.Spec.ApiAuthBadge

/-- Concrete witness 1: boundary TOCTOU race at `priorFails = 4` with `4` concurrent requests (`4 + 4 > 5`). -/
def w_a12_boundary_race : LoginBurstReq :=
  { priorFails := 4
  , concurrentReqs := 4
  , maxFails := 5
  , usernameBytes := [0x61, 0x64, 0x6D, 0x69, 0x6E]
  }

/-- Concrete witness 2: cold concurrent burst of `12` requests at `priorFails = 0` bypassing `maxFails = 5`. -/
def w_a12_cold_burst : LoginBurstReq :=
  { priorFails := 0
  , concurrentReqs := 12
  , maxFails := 5
  , usernameBytes := [0x61, 0x6C, 0x69, 0x63, 0x65]
  }

end ArgoCDCodeCert.BugInjection.Historical.A12
