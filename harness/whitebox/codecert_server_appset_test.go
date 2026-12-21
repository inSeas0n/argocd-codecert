//go:build argocd_codecert_whitebox

package applicationset

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	argosync "github.com/argoproj/pkg/v2/sync"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/argoproj/argo-cd/v3/common"
	appsetapi "github.com/argoproj/argo-cd/v3/pkg/apiclient/applicationset"
	appsv1 "github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1"
	fakeapps "github.com/argoproj/argo-cd/v3/pkg/client/clientset/versioned/fake"
	"github.com/argoproj/argo-cd/v3/util/argo"
	"github.com/argoproj/argo-cd/v3/util/rbac"
)

type ccAppSetVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadAppSetVecs(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccAppSetVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == "A8" {
			out = append(out, m)
		}
	}
	return out
}

func b2iAppSet(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func TestCodeCert_A8_AppSetDeleteNamespaceGuard(t *testing.T) {
	vecs := loadAppSetVecs(t)
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A8_APPSET_DELETE_DISALLOWED_NS: no A8 vectors loaded")
	}

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		reqNs, _ := v["req_namespace"].(string)
		cpNs, _ := v["control_plane_ns"].(string)
		hasDel, _ := v["has_delete_rbac"].(bool)
		expAcc, _ := v["expected_accept"].(bool)

		var enabledNss []string
		if rawList, ok := v["enabled_namespaces"].([]any); ok {
			for _, item := range rawList {
				if s, ok := item.(string); ok {
					enabledNss = append(enabledNss, s)
				}
			}
		}

		targetNs := reqNs
		if targetNs == "" {
			targetNs = cpNs
		}
		appSetObj := &appsv1.ApplicationSet{
			ObjectMeta: metav1.ObjectMeta{Name: "target-as", Namespace: targetNs},
			Spec: appsv1.ApplicationSetSpec{
				Template: appsv1.ApplicationSetTemplate{
					Spec: appsv1.ApplicationSpec{Project: "default"},
				},
			},
		}

		kubeClient := fake.NewClientset(&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: common.ArgoCDRBACConfigMapName, Namespace: cpNs},
		})
		enf := rbac.NewEnforcer(kubeClient, cpNs, common.ArgoCDRBACConfigMapName, nil)
		if hasDel {
			_ = enf.SetBuiltinPolicy("p, role:tester, applicationsets, delete, *, allow\n")
		} else {
			_ = enf.SetBuiltinPolicy("")
		}
		enf.SetDefaultRole("role:tester")

		srv := &Server{
			ns:                cpNs,
			enabledNamespaces: enabledNss,
			appclientset:      fakeapps.NewSimpleClientset(appSetObj),
			enf:               enf,
			projectLock:       argosync.NewKeyLock(),
			auditLogger:       argo.NewAuditLogger(kubeClient, cpNs, "argocd-server", nil),
		}

		ctx := context.WithValue(t.Context(), "claims", "role:tester")
		_, err := srv.Delete(ctx, &appsetapi.ApplicationSetDeleteRequest{
			Name:            "target-as",
			AppsetNamespace: reqNs,
		})
		gotAcc := err == nil

		xs = append(xs, b2iAppSet(expAcc))
		ys = append(ys, b2iAppSet(gotAcc))
		if gotAcc != expAcc {
			mismatches++
			t.Errorf("WITNESS_A8_APPSET_DELETE_DISALLOWED_NS: vec[%d] cp=%q reqNs=%q en=%v rbac=%v exp=%v got=%v err=%v",
				i, cpNs, reqNs, enabledNss, hasDel, expAcc, gotAcc, err)
		}
	}
	fmt.Printf("CODECERT_PARITY_A8 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
