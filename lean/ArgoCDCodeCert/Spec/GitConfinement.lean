import Vendor.ConstellationCoreSingle

/-!
  ArgoCDCodeCert.Spec.GitConfinement — Tier-2 Pure-Init Lean 4.37.0 Model
  Pillar I: Git & Jsonnet Repository Confinement (`argoproj/argo-cd v3.6.7`)
    - A1: `GHSA-32j2-vqvw-hj3m` (`util/git/client.go`: `builtinGitConfig["safe.bareRepository"] = "explicit"`)
    - A2: `CVE-2026-113672` / `GHSA-m3vr-7329-44ww` (`util/io/files/util.go`, `reposerver/repository/repository.go`: `ResolveInbound` & `confinedImporter`)
    - A3: `CVE-2026-55797` / `GHSA-j6cw-g6p4-7hch` (`util/git/creds.go`: `validateProxyURL` & `ValidateHTTPProxyURL`)
-/

namespace ArgoCDCodeCert.Spec.GitConfinement

open ConstellationCore.ByteSec
open ConstellationCore.CertComb

/-! ### Constructive Zero-Choice Byte-List Equality -/

def natEq (a b : Nat) : Bool := decide (a = b)

def listNatEq : List Nat → List Nat → Bool
  | [], [] => true
  | x :: xs, y :: ys => natEq x y && listNatEq xs ys
  | [], _ :: _ => false
  | _ :: _, [] => false

/-! ### A1: Implicit Bare-Repository `.git` Symlink RCE (`util/git/client.go`) -/

inductive BareRepoPolicy where
  | all
  | explicit
  deriving DecidableEq, Repr

inductive GitConfigKind where
  | none
  | fsmonitor
  | sshCommand
  deriving DecidableEq, Repr

inductive GitConfigKey where
  | maintenanceAutoDetach
  | gcAutoDetach
  | safeBareRepository
  | coreFsmonitor
  | coreSshCommand
  deriving DecidableEq, Repr

inductive GitConfigVal where
  | valFalse
  | valTrue
  | valExplicit
  | valAll
  | valCustom
  deriving DecidableEq, Repr

structure GitConfigEntry where
  key : GitConfigKey
  value : GitConfigVal
  deriving DecidableEq, Repr

/-- Exact production `builtinGitConfig` map from `util/git/client.go:L70-L77`. -/
def builtinGitConfigV367 : List GitConfigEntry :=
  [ { key := .maintenanceAutoDetach, value := .valFalse }
  , { key := .gcAutoDetach, value := .valFalse }
  , { key := .safeBareRepository, value := .valExplicit }
  ]

def isSafeBareKey : GitConfigKey → Bool
  | .maintenanceAutoDetach => false
  | .gcAutoDetach => false
  | .safeBareRepository => true
  | .coreFsmonitor => false
  | .coreSshCommand => false

def isExplicitVal : GitConfigVal → Bool
  | .valFalse => false
  | .valTrue => false
  | .valExplicit => true
  | .valAll => false
  | .valCustom => false

def lookupBarePolicy : List GitConfigEntry → BareRepoPolicy
  | [] => .all
  | e :: rest =>
    if isSafeBareKey e.key && isExplicitVal e.value then .explicit
    else lookupBarePolicy rest

structure GitBareReq where
  dotGitBroken : Bool
  hasCommittedConfig : Bool
  configKind : GitConfigKind
  explicitGitDir : Bool
  deriving DecidableEq, Repr

def gitTreatedBare (pol : BareRepoPolicy) (req : GitBareReq) : Bool :=
  match req.explicitGitDir with
  | true => true
  | false =>
    match pol with
    | .explicit => false
    | .all => req.dotGitBroken

def gitConfigKindExecutes : GitConfigKind → Bool
  | .none => false
  | .fsmonitor => true
  | .sshCommand => true

def gitImplicitBareRce (pol : BareRepoPolicy) (req : GitBareReq) : Bool :=
  gitTreatedBare pol req && !req.explicitGitDir && req.hasCommittedConfig &&
    gitConfigKindExecutes req.configKind

def evalGitBareV367 (req : GitBareReq) : Bool :=
  gitImplicitBareRce (lookupBarePolicy builtinGitConfigV367) req

def evalGitBareTreatedV367 (req : GitBareReq) : Bool :=
  gitTreatedBare (lookupBarePolicy builtinGitConfigV367) req

/-- Historical buggy `builtinGitConfig` prior to commit `55f358ee2a34` (missing `safe.bareRepository`). -/
def builtinGitConfig_buggy_A1 : List GitConfigEntry :=
  [ { key := .maintenanceAutoDetach, value := .valFalse }
  , { key := .gcAutoDetach, value := .valFalse }
  ]

def evalGitBare_buggy_A1 (req : GitBareReq) : Bool :=
  gitImplicitBareRce (lookupBarePolicy builtinGitConfig_buggy_A1) req

/-! ### A2: Jsonnet `confinedImporter` & `files.ResolveInbound` (`reposerver/repository/repository.go`, `util/io/files/util.go`) -/

inductive FileModeKind where
  | regular
  | directory
  | symlink
  | deviceOrFifo
  deriving DecidableEq, Repr

def fileModeIsRegular : FileModeKind → Bool
  | .regular => true
  | .directory => false
  | .symlink => false
  | .deviceOrFifo => false

/-- Models `files.Inbound` + `files.ResolveInbound` over canonical byte paths using `ConstellationCore.ByteSec`. -/
structure JsonnetImportReq where
  repoRoot : List Nat
  rawRel : List Nat
  resolvedRel : List Nat
  symlinkEscapes : Bool
  modeKind : FileModeKind
  deriving DecidableEq, Repr

/-- Exact `ResolveInbound` predicate: canonical symlink target must be non-empty,
    have no traversal/null/backslash, remain confined under `repoRoot`, and not escape via symlink. -/
def resolveInboundOk (req : JsonnetImportReq) : Bool :=
  !req.symlinkEscapes &&
    !req.resolvedRel.isEmpty &&
    confinedUnderRoot req.repoRoot req.resolvedRel

/-- Production `confinedImporter.validate`: stats before read, enforces `ResolveInbound` + regular file. -/
def confinedImporterAllow (req : JsonnetImportReq) : Bool :=
  resolveInboundOk req && fileModeIsRegular req.modeKind

/-- Host file read outside repository root (or non-regular virtual device like `/dev/zero`). -/
def jsonnetHostEscapeRead (allow : JsonnetImportReq → Bool) (req : JsonnetImportReq) : Bool :=
  allow req && (!resolveInboundOk req || !fileModeIsRegular req.modeKind)

/-- Historical buggy `jsonnet.FileImporter` prior to commit `d5dd7019ee65`: unconditionally opens any existing path. -/
def unconfinedImporterAllow_buggy_A2 (_req : JsonnetImportReq) : Bool :=
  true

/-! ### A3: SSH & HTTP Git Proxy URL Validation (`util/git/creds.go`) -/

inductive ProxyScheme where
  | http
  | https
  | socks5
  | socks5h
  | other
  deriving DecidableEq, Repr

def isSshAllowedScheme : ProxyScheme → Bool
  | .http => false
  | .https => false
  | .socks5 => true
  | .socks5h => true
  | .other => false

def isHttpAllowedScheme : ProxyScheme → Bool
  | .http => true
  | .https => true
  | .socks5 => true
  | .socks5h => true
  | .other => false

/-- Exact byte predicate for `validProxyHostRegexp = ^[a-zA-Z0-9.\-]+$` in `util/git/creds.go:L65`. -/
def isProxyHostByte (b : Nat) : Bool :=
  (decide (0x30 ≤ b) && decide (b ≤ 0x39)) ||
  (decide (0x41 ≤ b) && decide (b ≤ 0x5A)) ||
  (decide (0x61 ≤ b) && decide (b ≤ 0x7A)) ||
  natEq b 0x2E || natEq b 0x2D

/-- Shell metacharacters that enable command injection in `ProxyCommand` (`util/git/creds.go`). -/
def isShellMetaByte (b : Nat) : Bool :=
  natEq b 0x20 || natEq b 0x09 || natEq b 0x0A || natEq b 0x0D ||
  natEq b 0x3B || natEq b 0x26 || natEq b 0x7C || natEq b 0x24 ||
  natEq b 0x60 || natEq b 0x28 || natEq b 0x29 || natEq b 0x3C ||
  natEq b 0x3E || natEq b 0x22 || natEq b 0x27 || natEq b 0x5C ||
  natEq b 0x2F || natEq b 0x00

def validProxyHostBytes (bs : List Nat) : Bool :=
  !bs.isEmpty && checkAll isProxyHostByte bs

def hasShellMetaBytes : List Nat → Bool
  | [] => false
  | b :: rest => isShellMetaByte b || hasShellMetaBytes rest

def validTcpPort (port : Nat) : Bool :=
  decide (1 ≤ port) && decide (port ≤ 65535)

structure ProxyUrlReq where
  isSsh : Bool
  scheme : ProxyScheme
  hostBytes : List Nat
  isValidIpv6 : Bool
  hasPort : Bool
  port : Nat
  deriving DecidableEq, Repr

/-- Exact model of `validateProxyURLWithSchemes` (`util/git/creds.go:L117-L155`). -/
def validateProxyUrlV367 (req : ProxyUrlReq) : Bool :=
  let schemeOk :=
    match req.isSsh with
    | true => isSshAllowedScheme req.scheme
    | false => isHttpAllowedScheme req.scheme
  let hostOk :=
    if req.isValidIpv6 then
      !req.hostBytes.isEmpty && !hasShellMetaBytes req.hostBytes && noCtlHeader req.hostBytes
    else
      validProxyHostBytes req.hostBytes
  let portOk := req.hasPort && validTcpPort req.port
  schemeOk && hostOk && portOk

def proxyCommandInjection (validator : ProxyUrlReq → Bool) (req : ProxyUrlReq) : Bool :=
  validator req &&
    (hasShellMetaBytes req.hostBytes ||
      req.hostBytes.isEmpty ||
      !req.hasPort ||
      !validTcpPort req.port ||
      (req.isSsh && !isSshAllowedScheme req.scheme) ||
      (!req.isSsh && !isHttpAllowedScheme req.scheme))

/-- Historical buggy SSH proxy handling prior to commit `d5dd7019ee65`: accepted arbitrary URLs without validation. -/
def validateProxyUrl_buggy_A3 (_req : ProxyUrlReq) : Bool :=
  true

end ArgoCDCodeCert.Spec.GitConfinement
