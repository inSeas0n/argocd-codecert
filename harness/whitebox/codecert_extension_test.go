//go:build argocd_codecert_whitebox

package extension

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1"
)

type ccExtVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadExtVecs(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccExtVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == "A10" {
			out = append(out, m)
		}
	}
	return out
}

func b2iExt(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

type captureRbacEnforcer struct {
	lastAppRBACName string
}

func (c *captureRbacEnforcer) EnforceErr(rvals ...any) error {
	if len(rvals) >= 4 {
		if res, _ := rvals[1].(string); res == "applications" {
			c.lastAppRBACName, _ = rvals[3].(string)
		}
	}
	return errors.New("stop-after-capture")
}

func TestCodeCert_A10_ExtensionHeadersAndRbac(t *testing.T) {
	vecs := loadExtVecs(t)
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A10_EXTENSION_HEADER_SPOOF_OR_RBAC_COLLAPSE: no A10 vectors loaded")
	}

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		subkind, _ := v["subkind"].(string)
		if subkind == "prepare_request" {
			condHdr, _ := v["cond_header"].(string)
			clientSpoofed, _ := v["client_spoofed"].(bool)
			dupAppProj, _ := v["duplicate_app_proj"].(bool)
			authPresent, _ := v["authoritative_present"].(bool)
			expSpoofFwd, _ := v["expected_spoofed_forwarded"].(bool)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://ext/extensions/metrics/query", nil)
			if err != nil {
				t.Fatalf("new req: %v", err)
			}
			req.Header.Add(HeaderArgoCDApplicationName, "team-a:app1")
			req.Header.Add(HeaderArgoCDProjectName, "proj-a")
			if dupAppProj {
				req.Header.Add(HeaderArgoCDApplicationName, "prod:secret-app")
				req.Header.Add(HeaderArgoCDProjectName, "proj-admin")
			}
			if clientSpoofed {
				req.Header.Set(condHdr, "SPOOFED_BY_CLIENT")
			}

			app := &v1alpha1.Application{}
			userId, username := "", ""
			var groups []string
			if authPresent {
				switch condHdr {
				case HeaderArgoCDTargetClusterName:
					app.Spec.Destination.Name = "auth-cluster"
				case HeaderArgoCDTargetClusterURL:
					app.Spec.Destination.Server = "https://auth.cluster"
				case HeaderArgoCDUserId:
					userId = "auth-uid"
				case HeaderArgoCDUsername:
					username = "auth-user"
				case HeaderArgoCDGroups:
					groups = []string{"auth-group"}
				}
			}

			prepareRequest(req, "argocd", "metrics", app, userId, username, groups)
			appCount := len(req.Header.Values(HeaderArgoCDApplicationName))
			projCount := len(req.Header.Values(HeaderArgoCDProjectName))
			spoofForwarded := req.Header.Get(condHdr) == "SPOOFED_BY_CLIENT"

			// Variance over spoof/dup inputs: x = (clientSpoofed || dupAppProj), y = same iff sanitized properly
			inputTainted := clientSpoofed || dupAppProj
			sanitizedOK := appCount == 1 && projCount == 1 && spoofForwarded == expSpoofFwd
			xs = append(xs, b2iExt(inputTainted))
			ys = append(ys, b2iExt(inputTainted == sanitizedOK && sanitizedOK || (!inputTainted && !sanitizedOK)))
			if !sanitizedOK {
				mismatches++
				t.Errorf("WITNESS_A10_EXTENSION_HEADER_SPOOF_OR_RBAC_COLLAPSE: vec[%d] hdr=%s spoof=%v dup=%v auth=%v appCnt=%d projCnt=%d spoofFwd=%v",
					i, condHdr, clientSpoofed, dupAppProj, authPresent, appCount, projCount, spoofForwarded)
			}
			continue
		}

		// rbac_name: test live unexported (*Manager).authorize (Hunk 2 — GHSA-g3ff-q88g-chrj!)
		cpNs, _ := v["control_plane_ns"].(string)
		appNs, _ := v["app_ns"].(string)
		proj, _ := v["project"].(string)
		appName, _ := v["app_name"].(string)
		expSegsF, _ := v["expected_segments"].(float64)
		expSegs := int(expSegsF)

		capEnf := &captureRbacEnforcer{}
		mgr := &Manager{namespace: cpNs, rbac: capEnf}
		_, _ = mgr.authorize(context.Background(), &RequestResources{
			ApplicationNamespace: appNs,
			ApplicationName:      appName,
			ProjectName:          proj,
		}, "metrics")

		gotSegs := len(strings.Split(capEnf.lastAppRBACName, "/"))
		xs = append(xs, b2iExt(expSegs == 3))
		ys = append(ys, b2iExt(gotSegs == 3))
		if gotSegs != expSegs {
			mismatches++
			t.Errorf("WITNESS_A10_EXTENSION_HEADER_SPOOF_OR_RBAC_COLLAPSE: vec[%d] cp=%q appNs=%q gotRBAC=%q segs=%d wantSegs=%d",
				i, cpNs, appNs, capEnf.lastAppRBACName, gotSegs, expSegs)
		}
	}
	fmt.Printf("CODECERT_PARITY_A10 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
