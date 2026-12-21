import ArgoCDCodeCert

/-!
  EmitGoldenVectors.lean — Deterministic Pure-Init Lean 4.37.0 Golden Vector Emitter (`>= 2,048` vectors).
  Generates `2,112` accept+reject differential test vectors across all 12 advisories (`A1–A12`) directly
  from the verified Lean 4 models into `../artifacts/golden_vectors.json`.
-/

open ArgoCDCodeCert.Spec.GitConfinement
open ArgoCDCodeCert.Spec.ArchiveHelm
open ArgoCDCodeCert.Spec.RbacAppSet
open ArgoCDCodeCert.Spec.ApiAuthBadge

namespace ArgoCDCodeCert.EmitGoldenVectors

def asciiBytes (s : String) : List Nat :=
  s.toUTF8.toList.map UInt8.toNat

def asciiUInt8 (s : String) : List UInt8 :=
  s.toUTF8.toList

def bytesToAsciiString (bs : List Nat) : String :=
  String.ofList (bs.map Char.ofNat)

def jsonEscapeChar (c : Char) : String :=
  if c == '"' then "\\\""
  else if c == '\\' then "\\\\"
  else if c == '\n' then "\\n"
  else if c == '\r' then "\\r"
  else if c == '\t' then "\\t"
  else String.singleton c

def jsonEscape (s : String) : String :=
  String.join (s.toList.map jsonEscapeChar)

def jStr (s : String) : String := "\"" ++ jsonEscape s ++ "\""
def jBool (b : Bool) : String := if b then "true" else "false"
def jNat (n : Nat) : String := toString n

def jObj (fields : List (String × String)) : String :=
  "{" ++ String.intercalate ", " (fields.map (fun kv => jStr kv.1 ++ ": " ++ kv.2)) ++ "}"

def jArr (items : List String) : String :=
  "[" ++ String.intercalate ", " items ++ "]"

def joinLines (xs : List String) : String :=
  String.intercalate ",\n    " xs

-- A1: 32 vectors (24 state combos + 8 explicit builtin config KV checks)
def genA1 : List String :=
  let bools := [false, true]
  let kinds := [GitConfigKind.none, .fsmonitor, .sshCommand]
  let kindName : GitConfigKind → String
    | .none => "none"
    | .fsmonitor => "fsmonitor"
    | .sshCommand => "sshCommand"
  let combos :=
    bools.flatMap fun broken =>
      bools.flatMap fun hasCfg =>
        kinds.flatMap fun kind =>
          bools.map fun expDir =>
            let req : GitBareReq := {
              dotGitBroken := broken, hasCommittedConfig := hasCfg,
              configKind := kind, explicitGitDir := expDir
            }
            let rce := evalGitBareV367 req
            let treated := evalGitBareTreatedV367 req
            jObj [
              ("advisory", jStr "A1"),
              ("subkind", jStr "policy"),
              ("dot_git_broken", jBool broken),
              ("has_committed_config", jBool hasCfg),
              ("config_kind", jStr (kindName kind)),
              ("explicit_git_dir", jBool expDir),
              ("expected_treated_bare", jBool treated),
              ("expected_rce", jBool rce),
              ("expected_accept", jBool (!rce))
            ]
  let kvChecks : List (String × String × GitConfigKey × GitConfigVal × Bool) := [
    ("safe.bareRepository", "explicit", .safeBareRepository, .valExplicit, true),
    ("safe.bareRepository", "all", .safeBareRepository, .valAll, false),
    ("maintenance.autoDetach", "false", .maintenanceAutoDetach, .valFalse, true),
    ("maintenance.autoDetach", "true", .maintenanceAutoDetach, .valTrue, false),
    ("gc.autoDetach", "false", .gcAutoDetach, .valFalse, true),
    ("gc.autoDetach", "true", .gcAutoDetach, .valTrue, false),
    ("core.fsmonitor", "evil", .coreFsmonitor, .valCustom, false),
    ("core.sshCommand", "sh", .coreSshCommand, .valCustom, false)
  ]
  let kvs := kvChecks.map fun (k, v, gk, gv, ok) =>
    let found := builtinGitConfigV367.any (fun e => decide (e.key = gk) && decide (e.value = gv))
    jObj [
      ("advisory", jStr "A1"),
      ("subkind", jStr "builtin_kv"),
      ("key", jStr k),
      ("value", jStr v),
      ("expected_accept", jBool (found && ok))
    ]
  combos ++ kvs

-- A2: 128 vectors (64 inbound safe paths + 64 out-of-bound traversal/prefix-collision/symlink escape paths)
def genA2 : List String :=
  let root := asciiBytes "/repo"
  let safeNames := (List.range 64).map fun i =>
    let rel :=
      if i % 4 == 0 then "app" ++ toString i ++ "/main.jsonnet"
      else if i % 4 == 1 then "lib/v" ++ toString i ++ "/common.libsonnet"
      else if i % 4 == 2 then "charts/svc-" ++ toString i ++ "/values.json"
      else "nested/a/b/f" ++ toString i ++ ".jsonnet"
    let req : JsonnetImportReq := {
      repoRoot := root, rawRel := asciiBytes rel, resolvedRel := asciiBytes rel,
      symlinkEscapes := false, modeKind := .regular
    }
    jObj [
      ("advisory", jStr "A2"),
      ("kind", jStr "in_tree_regular"),
      ("rel_path", jStr rel),
      ("symlink_escapes", jBool false),
      ("expected_accept", jBool (confinedImporterAllow req))
    ]
  let badNames := (List.range 64).map fun i =>
    let isSym := i % 2 == 1
    let rel :=
      if isSym then "sym_escape_" ++ toString i ++ ".libsonnet"
      else if i % 4 == 0 then "../outside_" ++ toString i ++ ".txt"
      else "sub/../../outside_" ++ toString i ++ ".txt"
    let resolvedRel := if isSym then "outside_" ++ toString i ++ ".txt" else rel
    let req : JsonnetImportReq := {
      repoRoot := root, rawRel := asciiBytes rel, resolvedRel := asciiBytes resolvedRel,
      symlinkEscapes := isSym, modeKind := .regular
    }
    jObj [
      ("advisory", jStr "A2"),
      ("kind", jStr (if isSym then "symlink_escape" else "dotdot_escape")),
      ("rel_path", jStr rel),
      ("symlink_escapes", jBool isSym),
      ("expected_accept", jBool (confinedImporterAllow req))
    ]
  safeNames ++ badNames

-- A3: 384 vectors (192 HTTP proxy + 192 SSH proxy across valid/invalid schemes, hosts, ports, IPv6)
def schemeStr : ProxyScheme → String
  | .http => "http"
  | .https => "https"
  | .socks5 => "socks5"
  | .socks5h => "socks5h"
  | .other => "ftp"

def genA3 : List String :=
  let modes := [false, true] -- false = HTTP ValidateHTTPProxyURL, true = SSH validateProxyURL
  let schemes := [ProxyScheme.http, .https, .socks5, .socks5h, .other]
  let hosts : List (String × Bool) := [
    ("proxy.example.com", false),
    ("10.0.0.1", false),
    ("git-proxy-01.internal", false),
    ("::1", true),
    ("proxy;id", false),
    ("proxy|cat", false),
    ("proxy$(id)", false),
    ("proxy`id`", false)
  ]
  let ports : List (Bool × Nat × String) := [
    (true, 1, "1"),
    (true, 1080, "1080"),
    (true, 8080, "8080"),
    (true, 65535, "65535"),
    (false, 0, ""),
    (true, 0, "0"),
    (true, 65536, "65536")
  ]
  -- 2 * 5 * 8 * 7 = 560 -> take deterministic 384 balanced subset
  let all :=
    modes.flatMap fun isSsh =>
      schemes.flatMap fun sch =>
        hosts.flatMap fun (h, isV6) =>
          ports.map fun (hasP, p, pStr) =>
            let req : ProxyUrlReq := {
              isSsh := isSsh, scheme := sch, hostBytes := asciiBytes h,
              isValidIpv6 := isV6, hasPort := hasP, port := p
            }
            let hostFmt := if isV6 then "[" ++ h ++ "]" else h
            let rawUrl :=
              if hasP then schemeStr sch ++ "://" ++ hostFmt ++ ":" ++ pStr
              else schemeStr sch ++ "://" ++ hostFmt
            jObj [
              ("advisory", jStr "A3"),
              ("is_ssh", jBool isSsh),
              ("raw_url", jStr rawUrl),
              ("expected_accept", jBool (validateProxyUrlV367 req))
            ]
  -- Pick first 192 HTTP (indices 0..191) and first 192 SSH (indices 280..471)
  (all.take 192) ++ ((all.drop 280).take 192)

-- A4: 48 vectors (24 safe tar archives + 24 escape/symlink-ancestor/symlink-dst archives)
def genA4 : List String :=
  let root := asciiBytes "/dst"
  let safe := (List.range 24).map fun i =>
    let isSym := i % 3 == 2
    let entryName := if isSym then "sub/link" ++ toString i else "dir" ++ toString i ++ "/file.yaml"
    let linkTarget := if isSym then "../dir0/file.yaml" else ""
    let resolvedLink := if isSym then "dir0/file.yaml" else entryName
    let req : TarExtractReq := {
      dstIsAbs := true, dstIsSymlink := (i % 2 == 1),
      kind := if isSym then .symlink else .reg,
      entryHasSymlinkAncestor := false,
      dstRootBytes := root, entryRelBytes := asciiBytes entryName,
      resolvedLinkFromRootBytes := asciiBytes resolvedLink,
      targetEscapesRealRoot := false
    }
    jObj [
      ("advisory", jStr "A4"),
      ("scenario", jStr (if isSym then "safe_inroot_symlink" else "safe_regular")),
      ("dst_is_symlink", jBool (i % 2 == 1)),
      ("entry_name", jStr entryName),
      ("link_target", jStr linkTarget),
      ("expected_accept", jBool (tarExtractAllowedV367 req))
    ]
  let bad := (List.range 24).map fun i =>
    let mode := i % 3
    let scenario :=
      if mode == 0 then "dotdot_reg_escape"
      else if mode == 1 then "symlink_target_escape"
      else "symlink_ancestor_escape"
    let entryName :=
      if mode == 0 then "../escape_" ++ toString i ++ ".txt"
      else if mode == 1 then "link_esc_" ++ toString i
      else "dir/up/escape_" ++ toString i
    let linkTarget :=
      if mode == 1 then "../../outside_" ++ toString i ++ ".txt"
      else if mode == 2 then "../outside_" ++ toString i ++ ".txt"
      else ""
    let req : TarExtractReq := {
      dstIsAbs := true, dstIsSymlink := (i % 2 == 1),
      kind := if mode == 0 then .reg else .symlink,
      entryHasSymlinkAncestor := (mode == 2),
      dstRootBytes := root,
      entryRelBytes := asciiBytes entryName,
      resolvedLinkFromRootBytes := asciiBytes ("../outside_" ++ toString i ++ ".txt"),
      targetEscapesRealRoot := true
    }
    jObj [
      ("advisory", jStr "A4"),
      ("scenario", jStr scenario),
      ("dst_is_symlink", jBool (i % 2 == 1)),
      ("entry_name", jStr entryName),
      ("link_target", jStr linkTarget),
      ("expected_accept", jBool (tarExtractAllowedV367 req))
    ]
  safe ++ bad

-- A5: 512 vectors (256 valid DNS-1123 <= 53 + 256 invalid templates/flags/oversized/syntax)
def genA5 : List String :=
  let valid := (List.range 256).map fun i =>
    let name :=
      if i < 53 then String.ofList (List.replicate (i + 1) 'a')
      else if i % 4 == 0 then "rel-" ++ toString i ++ ".prod.svc"
      else if i % 4 == 1 then "app" ++ toString i ++ "-v1"
      else if i % 4 == 2 then "0-svc-" ++ toString i ++ ".k8s"
      else "chart.r" ++ toString i ++ ".0"
    let ok := validateHelmReleaseNameV367 (asciiBytes name)
    jObj [
      ("advisory", jStr "A5"),
      ("release_name", jStr name),
      ("expected_accept", jBool ok)
    ]
  let invalid := (List.range 256).map fun i =>
    let name :=
      if i == 0 then ""
      else if i < 32 then String.ofList (List.replicate (54 + i) 'a')
      else if i % 8 == 0 then "{{ env \"SECRET_" ++ toString i ++ "\" }}"
      else if i % 8 == 1 then "--name-template={{ " ++ toString i ++ " }}"
      else if i % 8 == 2 then "-flag" ++ toString i
      else if i % 8 == 3 then "rel-" ++ toString i ++ "-"
      else if i % 8 == 4 then "UpperCase" ++ toString i
      else if i % 8 == 5 then "under_score_" ++ toString i
      else if i % 8 == 6 then "bad..dot." ++ toString i
      else "space name " ++ toString i
    let ok := validateHelmReleaseNameV367 (asciiBytes name)
    jObj [
      ("advisory", jStr "A5"),
      ("release_name", jStr name),
      ("expected_accept", jBool ok)
    ]
  valid ++ invalid

-- A6: 128 vectors (64 isHookOfType annotation vectors + 64 AppProject executeHooks authz vectors)
def genA6 : List String :=
  let hookCases := (List.range 64).map fun i =>
    let m := i % 8
    let (hType, key, val, exp) :=
      if m == 0 then ("PreDelete", "argocd.argoproj.io/hook", "PreDelete", true)
      else if m == 1 then ("PreDelete", "helm.sh/hook", "pre-delete", true)
      else if m == 2 then ("PreDelete", "argocd.argoproj.io/hook", "Sync, PreDelete", true)
      else if m == 3 then ("PostDelete", "argocd.argoproj.io/hook", "PostDelete", true)
      else if m == 4 then ("PostDelete", "helm.sh/hook", "post-delete", true)
      else if m == 5 then ("PreDelete", "argocd.argoproj.io/hook", "PostDelete", false)
      else if m == 6 then ("PostDelete", "argocd.argoproj.io/hook", "Sync", false)
      else ("PreDelete", "other.io/annot", "PreDelete", false)
    jObj [
      ("advisory", jStr "A6"),
      ("subkind", jStr "is_hook_of_type"),
      ("hook_type", jStr hType),
      ("annot_key", jStr key),
      ("annot_val", jStr val),
      ("expected_accept", jBool exp)
    ]
  let bools := [false, true]
  let phases := [HookPhase.preDelete, .postDelete]
  let phaseName : HookPhase → String
    | .sync => "Sync"
    | .preDelete => "PreDelete"
    | .postDelete => "PostDelete"
  let authzCases :=
    phases.flatMap fun ph =>
      bools.flatMap fun discNs =>
        bools.flatMap fun metaEmpty =>
          bools.flatMap fun allowCl =>
            bools.flatMap fun allowNs =>
              bools.map fun allowDst =>
                let req : HookAuthzReq := {
                  phase := ph, discoveryNamespaced := discNs, metadataNsEmpty := metaEmpty,
                  projectAllowsClusterRes := allowCl, projectAllowsNsRes := allowNs,
                  projectAllowsDest := allowDst
                }
                jObj [
                  ("advisory", jStr "A6"),
                  ("subkind", jStr "execute_hooks_authz"),
                  ("phase", jStr (phaseName ph)),
                  ("discovery_namespaced", jBool discNs),
                  ("metadata_ns_empty", jBool metaEmpty),
                  ("project_allows_cluster", jBool allowCl),
                  ("project_allows_ns", jBool allowNs),
                  ("project_allows_dest", jBool allowDst),
                  ("expected_accept", jBool (executeHookAllowedV367 req))
                ]
  hookCases ++ authzCases

-- A7: 64 vectors (all 2^6 combinations of exists/specMatches/upsert/createPerm/updSrc/updDst)
def repoOutcomeStr : RepoOpOutcome → String
  | .created => "created"
  | .idempotentNoop => "idempotent_noop"
  | .updated => "updated"
  | .denied => "denied"
  | .conflictErr => "conflict_err"

def genA7 : List String :=
  let bools := [false, true]
  bools.flatMap fun ex =>
    bools.flatMap fun eqSpec =>
      bools.flatMap fun ups =>
        bools.flatMap fun pCre =>
          bools.flatMap fun pUpdSrc =>
            bools.map fun pUpdDst =>
              let req : RepoCreateReq := {
                existsInDb := ex, specMatches := eqSpec, upsert := ups,
                hasCreatePerm := pCre, hasUpdatePermSrc := pUpdSrc, hasUpdatePermDst := pUpdDst,
                isProjectScoped := false
              }
              let out := evalCreateRepoV367 req
              let ok := match out with
                | .created => true
                | .idempotentNoop => true
                | .updated => true
                | .denied => false
                | .conflictErr => false
              jObj [
                ("advisory", jStr "A7"),
                ("exists_in_db", jBool ex),
                ("spec_matches", jBool eqSpec),
                ("upsert", jBool ups),
                ("has_create_perm", jBool pCre),
                ("has_update_perm_src", jBool pUpdSrc),
                ("has_update_perm_dst", jBool pUpdDst),
                ("expected_outcome", jStr (repoOutcomeStr out)),
                ("expected_accept", jBool ok)
              ]

-- A8: 64 vectors (4 reqNs x 4 enabledConfigs x 2 rbac x 2 controlPlaneNs)
def genA8 : List String :=
  let reqNamespaces := ["", "argocd", "team-a", "kube-system"]
  let enabledSets : List (List String) := [[], ["team-a"], ["team-a", "team-b"], ["ops"]]
  let rbacs := [false, true]
  let ctrlNss := ["argocd", "argocd-cp"]
  ctrlNss.flatMap fun cp =>
    reqNamespaces.flatMap fun rns =>
      enabledSets.flatMap fun en =>
        rbacs.map fun hasDel =>
          let req : AppSetDeleteReq := {
            reqNamespace := asciiBytes rns, controlPlaneNs := asciiBytes cp,
            enabledNamespaces := en.map asciiBytes, hasDeleteRbac := hasDel
          }
          jObj [
            ("advisory", jStr "A8"),
            ("req_namespace", jStr rns),
            ("control_plane_ns", jStr cp),
            ("enabled_namespaces", jArr (en.map jStr)),
            ("has_delete_rbac", jBool hasDel),
            ("expected_accept", jBool (deleteAppSetAllowedV367 req))
          ]

-- A9: 128 vectors (all 8 annotation kinds x 2 goTemplate modes x 8 combinations)
def annotKeyName : ClusterAnnotKind → String
  | .userSafe => "custom.example.io/env"
  | .refresh => "argocd.argoproj.io/refresh"
  | .refreshTimestamp => "argocd.argoproj.io/refresh-timestamp"
  | .hydrate => "argocd.argoproj.io/hydrate"
  | .hydrateTimestamp => "argocd.argoproj.io/hydrate-timestamp"
  | .appInstance => "argocd.argoproj.io/tracking-id"
  | .installationId => "argocd.argoproj.io/installation-id"
  | .lastAppliedConfig => "kubectl.kubernetes.io/last-applied-configuration"

def genA9 : List String :=
  let allKinds := [
    ClusterAnnotKind.userSafe, .refresh, .refreshTimestamp, .hydrate,
    .hydrateTimestamp, .appInstance, .installationId, .lastAppliedConfig
  ]
  (List.range 128).map fun i =>
    let kind := allKinds.getD (i % 8) .userSafe
    let goTmpl := (i / 8) % 2 == 1
    let withSafe := (i / 16) % 2 == 1
    let entries : List ClusterAnnotEntry :=
      if withSafe then [{ kind := kind, valId := i }, { kind := .userSafe, valId := i + 100 }]
      else [{ kind := kind, valId := i }]
    let filtered := filterClusterAnnotationsV367 entries
    let keptTarget := filtered.any (fun e => e.valId == i)
    jObj [
      ("advisory", jStr "A9"),
      ("go_template", jBool goTmpl),
      ("annot_key", jStr (annotKeyName kind)),
      ("with_safe_peer", jBool withSafe),
      ("expected_exposed", jBool keptTarget),
      ("expected_accept", jBool (!isReservedClusterAnnot kind))
    ]

-- A10: 128 vectors (64 prepareRequest header sanitization + 64 RBACName / authorize 2-seg vs 3-seg)
def genA10 : List String :=
  let hdrCases := (List.range 64).map fun i =>
    let spoof := i % 2 == 1
    let dup := (i / 2) % 2 == 1
    let authPres := (i / 4) % 2 == 1
    let condIdx := (i / 8) % 5
    let condHdr :=
      if condIdx == 0 then "Argocd-Target-Cluster-Name"
      else if condIdx == 1 then "Argocd-Target-Cluster-URL"
      else if condIdx == 2 then "Argocd-User-Id"
      else if condIdx == 3 then "Argocd-Username"
      else "Argocd-User-Groups"
    let hdrs : ExtRequestHeaders := {
      appHeaderValues := if dup then [asciiBytes "team-a:app1", asciiBytes "prod:secret"] else [asciiBytes "team-a:app1"],
      projHeaderValues := if dup then [asciiBytes "proj-a", asciiBytes "proj-admin"] else [asciiBytes "proj-a"],
      clientSpoofedCondPresent := spoof,
      authoritativeCondPresent := authPres
    }
    let out := prepareExtHeadersV367 hdrs
    jObj [
      ("advisory", jStr "A10"),
      ("subkind", jStr "prepare_request"),
      ("cond_header", jStr condHdr),
      ("client_spoofed", jBool spoof),
      ("duplicate_app_proj", jBool dup),
      ("authoritative_present", jBool authPres),
      ("expected_app_hdr_count", jNat out.appHeaderCount),
      ("expected_proj_hdr_count", jNat out.projHeaderCount),
      ("expected_spoofed_forwarded", jBool out.spoofedCondForwarded),
      ("expected_accept", jBool (!out.spoofedCondForwarded && out.appHeaderCount == 1))
    ]
  let ctrlNss := ["argocd", "argo-system"]
  let appNss := ["", "argocd", "argo-system", "team-a", "team-b", "prod", "staging", "dev"]
  let projs := ["default", "proj-a", "proj-b", "platform"]
  let rbacCases :=
    ctrlNss.flatMap fun cp =>
      appNss.flatMap fun ans =>
        projs.map fun pr =>
          let req : ExtAuthzReq := { controlPlaneNs := asciiBytes cp, appNs := asciiBytes ans, project := asciiBytes pr, appName := asciiBytes "demo" }
          let segs := extRbacSegmentsV367 req
          jObj [
            ("advisory", jStr "A10"),
            ("subkind", jStr "rbac_name"),
            ("control_plane_ns", jStr cp),
            ("app_ns", jStr ans),
            ("project", jStr pr),
            ("app_name", jStr "demo"),
            ("expected_segments", jNat segs),
            ("expected_accept", jBool (segs == 3 || ans == "" || ans == cp))
          ]
  hdrCases ++ rbacCases

-- A11: 256 vectors (exact byte-level SVG HTML escaping parity across XSS payloads & normal revisions)
def genA11 : List String :=
  (List.range 256).map fun i =>
    let raw :=
      if i % 8 == 0 then "v1.2." ++ toString i
      else if i % 8 == 1 then "<script>alert(" ++ toString i ++ ")</script>"
      else if i % 8 == 2 then "</text><svg onload=alert(" ++ toString i ++ ")>"
      else if i % 8 == 3 then "rev\"attr=" ++ toString i
      else if i % 8 == 4 then "rev'single=" ++ toString i
      else if i % 8 == 5 then "a&b<c>d\"" ++ toString i
      else if i % 8 == 6 then "sha-" ++ toString (100000 + i)
      else "tag-<&>'\"-" ++ toString i
    let rawBytes := asciiBytes raw
    let escaped := bytesToAsciiString (escapeHtmlBytes rawBytes)
    let safe := noRawXmlMarkupBytes (escapeHtmlBytes rawBytes)
    let rawWasSafe := noRawXmlMarkupBytes rawBytes
    jObj [
      ("advisory", jStr "A11"),
      ("raw_text", jStr raw),
      ("expected_escaped", jStr escaped),
      ("raw_was_safe", jBool rawWasSafe),
      ("expected_accept", jBool safe)
    ]

-- A12: 240 vectors (200 exact fnv32a + stripeIndex vectors + 40 rate-limit burst vectors)
def genA12 : List String :=
  let hashVecs := (List.range 200).map fun i =>
    let uname :=
      if i == 0 then "admin"
      else if i == 1 then "alice"
      else if i == 2 then "bob"
      else "user-" ++ toString i ++ "-k8s"
    let bs := asciiBytes uname
    let h := fnv32aBytes bs
    let stripe := stripeIndexV367 bs
    jObj [
      ("advisory", jStr "A12"),
      ("subkind", jStr "fnv32a_stripe"),
      ("username", jStr uname),
      ("expected_fnv32a", jNat h),
      ("expected_stripe", jNat stripe),
      ("expected_accept", jBool (stripe < loginLockStripes))
    ]
  let priorList := [0, 1, 2, 3, 4, 5, 6, 7]
  let concList := [1, 2, 4, 6, 10]
  let burstVecs :=
    priorList.flatMap fun pr =>
      concList.map fun cr =>
        let req : LoginBurstReq := {
          priorFails := pr, concurrentReqs := cr,
          maxFails := defaultMaxLoginFailures,
          usernameBytes := asciiBytes ("burst-" ++ toString pr ++ "-" ++ toString cr)
        }
        let eff := effectiveAllowedAttemptsV367 req
        let capped := pr ≥ defaultMaxLoginFailures || pr + eff ≤ defaultMaxLoginFailures
        jObj [
          ("advisory", jStr "A12"),
          ("subkind", jStr "rate_limit_burst"),
          ("prior_fails", jNat pr),
          ("concurrent_reqs", jNat cr),
          ("max_fails", jNat defaultMaxLoginFailures),
          ("expected_allowed_attempts", jNat eff),
          ("expected_accept", jBool capped)
        ]
  hashVecs ++ burstVecs

def buildJson : String :=
  let all :=
    genA1 ++ genA2 ++ genA3 ++ genA4 ++ genA5 ++ genA6 ++
    genA7 ++ genA8 ++ genA9 ++ genA10 ++ genA11 ++ genA12
  "{\n" ++
  "  \"schema_version\": \"1.0.0\",\n" ++
  "  \"repo\": \"argocd-codecert\",\n" ++
  "  \"upstream\": \"argoproj/argo-cd@v3.6.7\",\n" ++
  "  \"upstream_commit\": \"803c55c4f03d8800ec228b9c24dd302c23df2ec1\",\n" ++
  "  \"total_vectors\": " ++ toString all.length ++ ",\n" ++
  "  \"counts_by_advisory\": {\n" ++
  "    \"A1\": " ++ toString genA1.length ++ ",\n" ++
  "    \"A2\": " ++ toString genA2.length ++ ",\n" ++
  "    \"A3\": " ++ toString genA3.length ++ ",\n" ++
  "    \"A4\": " ++ toString genA4.length ++ ",\n" ++
  "    \"A5\": " ++ toString genA5.length ++ ",\n" ++
  "    \"A6\": " ++ toString genA6.length ++ ",\n" ++
  "    \"A7\": " ++ toString genA7.length ++ ",\n" ++
  "    \"A8\": " ++ toString genA8.length ++ ",\n" ++
  "    \"A9\": " ++ toString genA9.length ++ ",\n" ++
  "    \"A10\": " ++ toString genA10.length ++ ",\n" ++
  "    \"A11\": " ++ toString genA11.length ++ ",\n" ++
  "    \"A12\": " ++ toString genA12.length ++ "\n" ++
  "  },\n" ++
  "  \"vectors\": [\n    " ++
  joinLines all ++
  "\n  ]\n}\n"

end ArgoCDCodeCert.EmitGoldenVectors

def main : IO Unit := do
  let outPath : System.FilePath := "../artifacts/golden_vectors.json"
  IO.FS.writeFile outPath ArgoCDCodeCert.EmitGoldenVectors.buildJson
  IO.println s!"Wrote {outPath} ({ArgoCDCodeCert.EmitGoldenVectors.genA1.length + ArgoCDCodeCert.EmitGoldenVectors.genA2.length + ArgoCDCodeCert.EmitGoldenVectors.genA3.length + ArgoCDCodeCert.EmitGoldenVectors.genA4.length + ArgoCDCodeCert.EmitGoldenVectors.genA5.length + ArgoCDCodeCert.EmitGoldenVectors.genA6.length + ArgoCDCodeCert.EmitGoldenVectors.genA7.length + ArgoCDCodeCert.EmitGoldenVectors.genA8.length + ArgoCDCodeCert.EmitGoldenVectors.genA9.length + ArgoCDCodeCert.EmitGoldenVectors.genA10.length + ArgoCDCodeCert.EmitGoldenVectors.genA11.length + ArgoCDCodeCert.EmitGoldenVectors.genA12.length} vectors)."
