//go:build argocd_codecert_whitebox

package badge

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/argoproj/argo-cd/gitops-engine/v3/pkg/health"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	appv1 "github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1"
	appclientset "github.com/argoproj/argo-cd/v3/pkg/client/clientset/versioned/fake"
	"github.com/argoproj/argo-cd/v3/util/settings"
)

type ccBadgeVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadBadgeVecs(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccBadgeVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == "A11" {
			out = append(out, m)
		}
	}
	return out
}

func b2iBadge(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func TestCodeCert_A11_BadgeSvgHtmlEscape(t *testing.T) {
	vecs := loadBadgeVecs(t)
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A11_BADGE_SVG_UNESCAPED_XSS: no A11 vectors loaded")
	}

	var xs, ys []string
	mismatches := 0
	tpl := `<text id="revisionText" x="10"></text>`
	for i, v := range vecs {
		rawText, _ := v["raw_text"].(string)
		expEscaped, _ := v["expected_escaped"].(string)
		rawWasSafe, _ := v["raw_was_safe"].(bool)

		gotSVG := replaceFirstGroupSubMatch(revisionTextPattern, tpl, rawText)
		wantSVG := `<text id="revisionText" x="10">` + expEscaped + `</text>`
		exactMatch := gotSVG == wantSVG
		// Also measure whether live output contains raw unsafe markup vs clean escaped text
		inner := strings.TrimSuffix(strings.TrimPrefix(gotSVG, `<text id="revisionText" x="10">`), `</text>`)
		gotRawUnescaped := strings.ContainsAny(inner, `<>'"`)

		// For Pearson variance across both safe & XSS inputs: x = !rawWasSafe (1=XSS input), y = (!rawWasSafe && !gotRawUnescaped && exactMatch)
		xs = append(xs, b2iBadge(!rawWasSafe))
		ys = append(ys, b2iBadge(!rawWasSafe && !gotRawUnescaped && exactMatch))
		if !exactMatch || gotRawUnescaped {
			mismatches++
			t.Errorf("WITNESS_A11_BADGE_SVG_UNESCAPED_XSS: vec[%d] raw=%q want=%q got=%q", i, rawText, wantSVG, gotSVG)
		}
	}

	// End-to-end live ServeHTTP test with XSS payload in Application SyncResult.Revision
	kubeClient := fake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "argocd-cm",
				Namespace: "default",
				Labels:    map[string]string{"app.kubernetes.io/part-of": "argocd"},
			},
			Data: map[string]string{"statusbadge.enabled": "true"},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "argocd-secret", Namespace: "default"},
			Data: map[string][]byte{
				"admin.password":   []byte("test"),
				"server.secretkey": []byte("test"),
			},
		},
	)
	settingsMgr := settings.NewSettingsManager(t.Context(), kubeClient, "default")
	app := &appv1.Application{
		ObjectMeta: metav1.ObjectMeta{Name: "xss-app", Namespace: "default"},
		Status: appv1.ApplicationStatus{
			Sync:   appv1.SyncStatus{Status: appv1.SyncStatusCodeSynced},
			Health: appv1.AppHealthStatus{Status: health.HealthStatusHealthy},
			OperationState: &appv1.OperationState{
				SyncResult: &appv1.SyncOperationResult{
					Revision: `</text><script>alert(1)</script>`,
				},
			},
		},
	}
	h := NewHandler(appclientset.NewSimpleClientset(app), settingsMgr, "default", nil)
	req := httptest.NewRequest(http.MethodGet, "/api/badge?name=xss-app&revision=true&keepFullRevision=true", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("WITNESS_A11_BADGE_SVG_UNESCAPED_XSS: ServeHTTP rendered unescaped <script> tag in SVG body")
	}

	fmt.Printf("CODECERT_PARITY_A11 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
