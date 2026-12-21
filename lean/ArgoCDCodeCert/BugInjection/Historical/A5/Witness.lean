import ArgoCDCodeCert.Spec.ArchiveHelm

namespace ArgoCDCodeCert.BugInjection.Historical.A5

open ArgoCDCodeCert.Spec.ArchiveHelm

/-- Concrete witness 1: Go template payload `{{env}}` disclosing repo-server env via `--name-template`. -/
def w_a5_template : List Nat :=
  [0x7B, 0x7B, 0x65, 0x6E, 0x76, 0x7D, 0x7D]

/-- Concrete witness 2: Leading hyphen CLI flag injection `--set`. -/
def w_a5_flag : List Nat :=
  [0x2D, 0x2D, 0x73, 0x65, 0x74]

/-- Concrete witness 3: Oversized 54-byte DNS-1123 release name exceeding 53-byte Helm limit. -/
def w_a5_oversized : List Nat :=
  List.replicate 54 0x61

end ArgoCDCodeCert.BugInjection.Historical.A5
