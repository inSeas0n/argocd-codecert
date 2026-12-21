import ArgoCDCodeCert.Spec.ApiAuthBadge

namespace ArgoCDCodeCert.BugInjection.Historical.A10

open ArgoCDCodeCert.Spec.ApiAuthBadge

/-- Concrete witness 1 (`GHSA-fjhc-m6c2-3224`): client-spoofed `Argocd-User-Groups` when authoritative groups are empty. -/
def w_a10_spoofed_hdr : ExtRequestHeaders :=
  { appHeaderValues := [[0x74, 0x3A, 0x61]]
  , projHeaderValues := [[0x70, 0x31]]
  , clientSpoofedCondPresent := true
  , authoritativeCondPresent := false
  }

/-- Concrete witness 2 (`GHSA-fjhc-m6c2-3224`): duplicate `Argocd-Application-Name` smuggling a second unauthorized app. -/
def w_a10_dup_app_hdr : ExtRequestHeaders :=
  { appHeaderValues := [[0x74, 0x3A, 0x61], [0x70, 0x3A, 0x62]]
  , projHeaderValues := [[0x70, 0x31]]
  , clientSpoofedCondPresent := false
  , authoritativeCondPresent := true
  }

/-- Concrete witness 3 (`GHSA-g3ff-q88g-chrj`): cross-namespace app (`team-b` vs `argocd`) collapsing to 2-segment RBAC. -/
def w_a10_cross_ns_rbac : ExtAuthzReq :=
  { controlPlaneNs := [0x61, 0x72, 0x67, 0x6F, 0x63, 0x64]
  , appNs := [0x74, 0x65, 0x61, 0x6D, 0x2D, 0x62]
  , project := [0x64, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74]
  , appName := [0x70, 0x61, 0x79, 0x6D, 0x65, 0x6E, 0x74, 0x73]
  }

end ArgoCDCodeCert.BugInjection.Historical.A10
