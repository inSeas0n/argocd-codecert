import Vendor.ConstellationCoreSingle

/-!
  ArgoCDCodeCert.Spec.ArchiveHelm — Tier-2 Pure-Init Lean 4.37.0 Model
  Pillar II: Archive Extraction & Helm Release Confinement (`argoproj/argo-cd v3.6.7`)
    - A4: `GHSA-rq7v-q562-vwcq` (`util/io/files/tar.go`: `os.OpenRoot`, `rejectSymlinkAncestors`, `dstRoot.Stat`)
    - A5: `GHSA-v2hj-322q-6cg4` (`util/helm/cmd.go`, `reposerver/repository/repository.go`: `ValidateReleaseName` DNS-1123 <= 53 & positional NAME arg)
-/

namespace ArgoCDCodeCert.Spec.ArchiveHelm

open ConstellationCore.ByteSec
open ConstellationCore.CertComb

/-! ### A4: Tar Extraction Symlinked `dstPath` & Symlink-Ancestor Containment (`util/io/files/tar.go`) -/

inductive TarEntryKind where
  | dir
  | reg
  | symlink
  deriving DecidableEq, Repr

/-- Models `untar` in `util/io/files/tar.go:L100-L212` including:
    1) absolute `dstPath` check,
    2) `os.OpenRoot(dstPath)` canonical root handle (handles symlinked `dstPath`),
    3) `rejectSymlinkAncestors(dstRoot, header.Name)`,
    4) symlink target resolved relative to `baseDir = filepath.Dir(header.Name)` and verified inbound via `dstRoot.Stat`. -/
structure TarExtractReq where
  dstIsAbs : Bool
  dstIsSymlink : Bool
  kind : TarEntryKind
  entryHasSymlinkAncestor : Bool
  dstRootBytes : List Nat
  entryRelBytes : List Nat
  resolvedLinkFromRootBytes : List Nat
  targetEscapesRealRoot : Bool
  deriving DecidableEq, Repr

def tarTargetInRealRoot (req : TarExtractReq) : Bool :=
  !req.targetEscapesRealRoot &&
    confinedUnderRoot req.dstRootBytes req.entryRelBytes &&
    match req.kind with
    | .symlink => !req.entryHasSymlinkAncestor && confinedUnderRoot req.dstRootBytes req.resolvedLinkFromRootBytes
    | .dir => true
    | .reg => !req.entryHasSymlinkAncestor

/-- Production `untar` check (`v3.6.7`, commit `f980990402ca`). -/
def tarExtractAllowedV367 (req : TarExtractReq) : Bool :=
  req.dstIsAbs && tarTargetInRealRoot req

def tarEscapeWrite (allow : TarExtractReq → Bool) (req : TarExtractReq) : Bool :=
  allow req && !tarTargetInRealRoot req

/-- Historical buggy `untar` prior to commit `f980990402ca`. -/
def tarExtractAllowed_buggy_A4 (req : TarExtractReq) : Bool :=
  req.dstIsAbs &&
    (req.dstIsSymlink || req.entryHasSymlinkAncestor || tarTargetInRealRoot req)

/-! ### A5: Helm Release Name DNS-1123 `<= 53` & Positional Argument (`util/helm/cmd.go`) -/

def maxHelmReleaseNameLength : Nat := 53

def isLowerAlnum (b : Nat) : Bool :=
  (decide (0x61 ≤ b) && decide (b ≤ 0x7A)) || (decide (0x30 ≤ b) && decide (b ≤ 0x39))

/-- State machine for exact RFC 1123 subdomain regex `^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
    matching `helmReleaseNameRegexp` in `util/helm/cmd.go:L410`. -/
inductive Dns1123State where
  | startLabel
  | endAlnum
  | midHyphen
  | invalid
  deriving DecidableEq, Repr

def dns1123Step (st : Dns1123State) (b : Nat) : Dns1123State :=
  match st with
  | .startLabel =>
    if isLowerAlnum b then .endAlnum else .invalid
  | .endAlnum =>
    if isLowerAlnum b then .endAlnum
    else if decide (b = 0x2D) then .midHyphen
    else if decide (b = 0x2E) then .startLabel
    else .invalid
  | .midHyphen =>
    if isLowerAlnum b then .endAlnum
    else if decide (b = 0x2D) then .midHyphen
    else .invalid
  | .invalid => .invalid

def dns1123Run : Dns1123State → List Nat → Dns1123State
  | st, [] => st
  | st, b :: rest => dns1123Run (dns1123Step st b) rest

def isDns1123AcceptState : Dns1123State → Bool
  | .endAlnum => true
  | .startLabel => false
  | .midHyphen => false
  | .invalid => false

def matchesHelmReleaseRegexp (bs : List Nat) : Bool :=
  isDns1123AcceptState (dns1123Run .startLabel bs)

/-- Exact model of `helm.ValidateReleaseName` (`util/helm/cmd.go:L425-L436`). -/
def validateHelmReleaseNameV367 (bs : List Nat) : Bool :=
  !bs.isEmpty && decide (bs.length ≤ maxHelmReleaseNameLength) && matchesHelmReleaseRegexp bs

inductive HelmArgMode where
  | positional
  | nameTemplateFlag
  deriving DecidableEq, Repr

def helmArgModeIsPositional : HelmArgMode → Bool
  | .positional => true
  | .nameTemplateFlag => false

def hasByte (target : Nat) : List Nat → Bool
  | [] => false
  | b :: rest => decide (b = target) || hasByte target rest

def hasLeadingHyphen : List Nat → Bool
  | [] => false
  | b :: _ => decide (b = 0x2D)

def hasTemplateBrace (bs : List Nat) : Bool :=
  hasByte 0x7B bs || hasByte 0x7D bs

def helmCmdArgModeV367 : HelmArgMode := .positional

def helmTemplateInjectionOrFlag (val : List Nat → Bool) (mode : HelmArgMode) (bs : List Nat) : Bool :=
  val bs &&
    (bs.isEmpty || decide (bs.length > maxHelmReleaseNameLength) ||
      hasTemplateBrace bs || hasLeadingHyphen bs || !helmArgModeIsPositional mode)

/-- Historical buggy Helm template invocation prior to commit `5b88885b40c1`. -/
def validateHelmReleaseName_buggy_A5 (_bs : List Nat) : Bool := true
def helmCmdArgMode_buggy_A5 : HelmArgMode := .nameTemplateFlag

end ArgoCDCodeCert.Spec.ArchiveHelm
