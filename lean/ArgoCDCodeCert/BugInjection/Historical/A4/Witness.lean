import ArgoCDCodeCert.Spec.ArchiveHelm

namespace ArgoCDCodeCert.BugInjection.Historical.A4

open ArgoCDCodeCert.Spec.ArchiveHelm

/-- Concrete witness 1: symlinked `dstPath` allowing tar extraction outside real root. -/
def w_a4_symlink_dst : TarExtractReq :=
  { dstIsAbs := true
  , dstIsSymlink := true
  , kind := .symlink
  , entryHasSymlinkAncestor := false
  , dstRootBytes := [0x2F, 0x64, 0x73, 0x74]
  , entryRelBytes := [0x6C, 0x6E, 0x6B]
  , resolvedLinkFromRootBytes := [0x2E, 0x2E, 0x2F, 0x6F, 0x75, 0x74]
  , targetEscapesRealRoot := true
  }

/-- Concrete witness 2: symlink ancestor (`dir/up -> ..`, `dir/up/escape -> ../secret`) bypassing lexical check. -/
def w_a4_symlink_ancestor : TarExtractReq :=
  { dstIsAbs := true
  , dstIsSymlink := false
  , kind := .symlink
  , entryHasSymlinkAncestor := true
  , dstRootBytes := [0x2F, 0x64, 0x73, 0x74]
  , entryRelBytes := [0x64, 0x2F, 0x75, 0x2F, 0x65]
  , resolvedLinkFromRootBytes := [0x64, 0x2F, 0x73]
  , targetEscapesRealRoot := true
  }

end ArgoCDCodeCert.BugInjection.Historical.A4
