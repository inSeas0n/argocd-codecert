import Vendor.ConstellationCoreSingle

/-!
  ArgoCDCodeCert.Spec.ApiAuthBadge — Tier-2 Pure-Init Lean 4.37.0 Model
  Pillar IV: API Extension Proxy, SVG Badge Escaping & Striped Login Rate-Limit (`argoproj/argo-cd v3.6.7`)
    - A10: `GHSA-fjhc-m6c2-3224` + `GHSA-g3ff-q88g-chrj` (`server/extension/extension.go`: `prepareRequest` & `(*Manager).authorize`)
    - A11: `GHSA-88wr-8qw5-5gwv` (`server/badge/badge.go`: `replaceFirstGroupSubMatch` `html.EscapeString`)
    - A12: `CVE-2025-61560` / `GHSA-4439-h7jw-5cjj` (`util/session/sessionmanager.go`: `loginLockStripes = 256`, `fnv32a`, `lockUser`)
-/

namespace ArgoCDCodeCert.Spec.ApiAuthBadge

open ConstellationCore.Protocol
open ConstellationCore.CertComb

/-! ### Constructive Byte-List Equality (Zero Choice / Zero Quot.sound) -/

def bytesEq : List Nat → List Nat → Bool
  | [], [] => true
  | x :: xs, y :: ys => decide (x = y) && bytesEq xs ys
  | [], _ :: _ => false
  | _ :: _, [] => false

/-! ### A10: Extension Proxy Header Sanitization & Apps-in-Any-Namespace RBAC (`server/extension/extension.go`) -/

inductive ExtCondHeaderKind where
  | targetClusterName
  | targetClusterUrl
  | userId
  | username
  | userGroups
  deriving DecidableEq, Repr

structure ExtRequestHeaders where
  appHeaderValues : List (List Nat)
  projHeaderValues : List (List Nat)
  clientSpoofedCondPresent : Bool
  authoritativeCondPresent : Bool
  deriving DecidableEq, Repr

structure ExtPreparedHeaders where
  appHeaderCount : Nat
  projHeaderCount : Nat
  spoofedCondForwarded : Bool
  deriving DecidableEq, Repr

inductive ExtHeaderSource where
  | clientSpoofed
  | authoritative
  deriving DecidableEq, Repr

structure ExtCondHeaderEntry where
  kind : ExtCondHeaderKind
  source : ExtHeaderSource
  deriving DecidableEq, Repr

/-- Models `req.Header.Del(...)` stripping every client-spoofed conditional header
    (`Argocd-Target-Cluster-Name`, `Argocd-Target-Cluster-URL`, `Argocd-User-Id`,
    `Argocd-Username`, `Argocd-User-Groups`) before authoritative re-population. -/
def stripClientCondHeaders : List ExtCondHeaderEntry → List ExtCondHeaderEntry
  | [] => []
  | e :: rest =>
    match e.source with
    | .clientSpoofed => stripClientCondHeaders rest
    | .authoritative => e :: stripClientCondHeaders rest

def hasSpoofedCondHeader : List ExtCondHeaderEntry → Bool
  | [] => false
  | e :: rest =>
    match e.source with
    | .clientSpoofed => true
    | .authoritative => hasSpoofedCondHeader rest

/-- Models `req.Header.Set(key, val)`: deletes all duplicate values and installs one canonical header. -/
def setSingleHeaderValue (vals : List (List Nat)) (fallback : List Nat) : List (List Nat) :=
  match vals with
  | [] => [fallback]
  | v :: _ => [v]

def buildIncomingCondHeaders (hdrs : ExtRequestHeaders) : List ExtCondHeaderEntry :=
  let base : List ExtCondHeaderEntry :=
    if hdrs.authoritativeCondPresent then [{ kind := .userGroups, source := .authoritative }] else []
  if hdrs.clientSpoofedCondPresent then { kind := .userGroups, source := .clientSpoofed } :: base else base

def prepareExtHeadersV367 (hdrs : ExtRequestHeaders) : ExtPreparedHeaders :=
  let dedupApp := setSingleHeaderValue hdrs.appHeaderValues []
  let dedupProj := setSingleHeaderValue hdrs.projHeaderValues []
  let cleanedCond := stripClientCondHeaders (buildIncomingCondHeaders hdrs)
  { appHeaderCount := dedupApp.length
  , projHeaderCount := dedupProj.length
  , spoofedCondForwarded := hasSpoofedCondHeader cleanedCond
  }

def prepareExtHeaders_buggy_A10 (hdrs : ExtRequestHeaders) : ExtPreparedHeaders :=
  { appHeaderCount := hdrs.appHeaderValues.length
  , projHeaderCount := hdrs.projHeaderValues.length
  , spoofedCondForwarded := hdrs.clientSpoofedCondPresent && !hdrs.authoritativeCondPresent
  }

/-- Models `security.RBACName(defaultNS, project, namespace, name)`:
    returns 2-segment `project/name` iff `namespace = [] ∨ namespace = defaultNS`,
    otherwise 3-segment `project/namespace/name`. -/
def rbacNameSegmentCount (defaultNs appNs : List Nat) : Nat :=
  if appNs.isEmpty || bytesEq appNs defaultNs then 2 else 3

structure ExtAuthzReq where
  controlPlaneNs : List Nat
  appNs : List Nat
  project : List Nat
  appName : List Nat
  deriving DecidableEq, Repr

def extRbacSegmentsV367 (req : ExtAuthzReq) : Nat :=
  rbacNameSegmentCount req.controlPlaneNs req.appNs

def extRbacSegments_buggy_A10 (req : ExtAuthzReq) : Nat :=
  rbacNameSegmentCount req.appNs req.appNs

/-! ### A11: Status Badge SVG `html.EscapeString` XSS Defense (`server/badge/badge.go`) -/

def isRawHtmlUnsafeByte (b : Nat) : Bool :=
  decide (b = 0x3C) || decide (b = 0x3E) || decide (b = 0x22) || decide (b = 0x27)

def escapeHtmlByte (b : Nat) : List Nat :=
  if decide (b = 0x26) then [0x26, 0x61, 0x6D, 0x70, 0x3B]         -- &amp;
  else if decide (b = 0x27) then [0x26, 0x23, 0x33, 0x39, 0x3B]    -- &#39;
  else if decide (b = 0x3C) then [0x26, 0x6C, 0x74, 0x3B]          -- &lt;
  else if decide (b = 0x3E) then [0x26, 0x67, 0x74, 0x3B]          -- &gt;
  else if decide (b = 0x22) then [0x26, 0x23, 0x33, 0x34, 0x3B]    -- &#34;
  else [b]

def escapeHtmlBytes : List Nat → List Nat
  | [] => []
  | b :: rest => escapeHtmlByte b ++ escapeHtmlBytes rest

def noRawXmlMarkupBytes (bs : List Nat) : Bool :=
  checkAll (fun b => !isRawHtmlUnsafeByte b) bs

def badgeSubMatchRepl_buggy_A11 (bs : List Nat) : List Nat := bs

/-! ### A12: 256-Stripe `fnv32a` Login Failure Rate-Limit Serialization (`util/session/sessionmanager.go`) -/

def loginLockStripes : Nat := 256
def defaultMaxLoginFailures : Nat := 5

def fnv32aMod : Nat := 4294967296
def fnv32aOffset : Nat := 2166136261
def fnv32aPrime : Nat := 16777619

def xorBit (a b : Nat) : Nat :=
  if decide (a % 2 = b % 2) then 0 else 1

def xorNatFuel : Nat → Nat → Nat → Nat
  | 0, _, _ => 0
  | n + 1, a, b => xorBit a b + 2 * xorNatFuel n (a / 2) (b / 2)

def fnv32aStep (h : Nat) (b : Nat) : Nat :=
  ((xorNatFuel 32 h (b % 256)) * fnv32aPrime) % fnv32aMod

def fnv32aFold : Nat → List Nat → Nat
  | h, [] => h
  | h, b :: rest => fnv32aFold (fnv32aStep h b) rest

/-- Exact bit-for-bit FNV-1a 32-bit hash in Pure-`Nat` arithmetic (zero `UInt32` / zero `Quot.sound`)
    matching Go's `hash/fnv.New32a()` in `util/session/sessionmanager.go:L113-L117`. -/
def fnv32aBytes (bs : List Nat) : Nat :=
  fnv32aFold fnv32aOffset bs

/-- Exact model of `(*SessionManager).stripeIndex` (`util/session/sessionmanager.go:L186-L188`). -/
def stripeIndexV367 (bs : List Nat) : Nat :=
  fnv32aBytes bs % loginLockStripes

structure LoginBurstReq where
  priorFails : Nat
  concurrentReqs : Nat
  maxFails : Nat
  usernameBytes : List Nat
  deriving DecidableEq, Repr

/-- Under `lockUser` stripe serialization (`v3.6.7`, commit `d5dd7019ee65`), concurrent requests serialize:
    at most `maxFails - priorFails` attempts can execute password verification before lockout. -/
def effectiveAllowedAttemptsV367 (req : LoginBurstReq) : Nat :=
  match decide (req.maxFails ≤ req.priorFails) with
  | true => 0
  | false =>
    let rem := req.maxFails - req.priorFails
    match decide (req.concurrentReqs ≤ rem) with
    | true => req.concurrentReqs
    | false => rem

def effectiveAllowedAttempts_buggy_A12 (req : LoginBurstReq) : Nat :=
  match decide (req.priorFails < req.maxFails) with
  | true => req.concurrentReqs
  | false => 0

structure LoginRateState where
  failCount : Nat
  maxFails : Nat
  deriving DecidableEq, Repr

def loginRateSysV367 (maxF : Nat) : TransSys LoginRateState where
  init s := s.failCount = 0 ∧ s.maxFails = maxF
  step s s' :=
    (s.failCount < s.maxFails ∧ s' = { failCount := s.failCount + 1, maxFails := s.maxFails }) ∨
    (s.failCount ≥ s.maxFails ∧ s' = s) ∨
    (s.failCount < s.maxFails ∧ s' = { failCount := 0, maxFails := s.maxFails })

end ArgoCDCodeCert.Spec.ApiAuthBadge
