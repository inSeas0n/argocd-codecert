import ArgoCDCodeCert.Spec.GitConfinement

namespace ArgoCDCodeCert.BugInjection.Historical.A3

open ArgoCDCodeCert.Spec.GitConfinement

/-- Concrete witness 1: shell metacharacter `;id` in SSH proxy hostname. -/
def w_a3_shell_meta : ProxyUrlReq :=
  { isSsh := true
  , scheme := .socks5
  , hostBytes := [0x70, 0x3B, 0x69, 0x64]
  , isValidIpv6 := false
  , hasPort := true
  , port := 1080
  }

/-- Concrete witness 2: disallowed `http` scheme on SSH proxy. -/
def w_a3_bad_scheme : ProxyUrlReq :=
  { isSsh := true
  , scheme := .http
  , hostBytes := [0x70, 0x72, 0x6F, 0x78, 0x79]
  , isValidIpv6 := false
  , hasPort := true
  , port := 8080
  }

/-- Concrete witness 3: invalid TCP port `0` on `socks5h`. -/
def w_a3_bad_port : ProxyUrlReq :=
  { isSsh := true
  , scheme := .socks5h
  , hostBytes := [0x70, 0x72, 0x6F, 0x78, 0x79]
  , isValidIpv6 := false
  , hasPort := true
  , port := 0
  }

end ArgoCDCodeCert.BugInjection.Historical.A3
