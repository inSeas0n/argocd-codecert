//go:build argocd_codecert_whitebox

package generators

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	argoprojiov1alpha1 "github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1"
)

type ccGenVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadGenVecs(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccGenVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == "A9" {
			out = append(out, m)
		}
	}
	return out
}

func b2iGen(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func TestCodeCert_A9_ClusterReservedAnnotations(t *testing.T) {
	vecs := loadGenVecs(t)
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A9_CLUSTER_RESERVED_ANNOT_LEAK: no A9 vectors loaded")
	}

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 scheme: %v", err)
	}
	if err := argoprojiov1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add argoproj scheme: %v", err)
	}

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		goTmpl, _ := v["go_template"].(bool)
		annotKey, _ := v["annot_key"].(string)
		withSafePeer, _ := v["with_safe_peer"].(bool)
		expExposed, _ := v["expected_exposed"].(bool)

		annots := map[string]string{annotKey: "SENSITIVE_OR_TRIGGER_VAL"}
		if withSafePeer {
			annots["peer.example.io/region"] = "us-central1"
		}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "cluster-test",
				Namespace: "argocd",
				Labels: map[string]string{
					"argocd.argoproj.io/secret-type": "cluster",
					"env":                            "prod",
				},
				Annotations: annots,
			},
			Data: map[string][]byte{
				"name":   []byte("prod-east"),
				"server": []byte("https://prod-east.example.com"),
				"config": []byte("{}"),
			},
		}
		cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sec).Build()
		gen := NewClusterGenerator(cl, "argocd")
		appSetGen := &argoprojiov1alpha1.ApplicationSetGenerator{
			Clusters: &argoprojiov1alpha1.ClusterGenerator{
				Selector: metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
			},
		}
		appSet := &argoprojiov1alpha1.ApplicationSet{
			ObjectMeta: metav1.ObjectMeta{Name: "test-appset", Namespace: "argocd"},
			Spec:       argoprojiov1alpha1.ApplicationSetSpec{GoTemplate: goTmpl},
		}
		paramsList, err := gen.GenerateParams(appSetGen, appSet, cl)
		if err != nil || len(paramsList) != 1 {
			t.Fatalf("WITNESS_A9_CLUSTER_RESERVED_ANNOT_LEAK: vec[%d] GenerateParams failed: len=%d err=%v", i, len(paramsList), err)
		}
		p := paramsList[0]
		gotExposed := false
		if goTmpl {
			if meta, ok := p["metadata"].(map[string]any); ok {
				if am, ok := meta["annotations"].(map[string]string); ok {
					_, gotExposed = am[annotKey]
				}
			}
		} else {
			_, gotExposed = p["metadata.annotations."+annotKey]
		}
		xs = append(xs, b2iGen(expExposed))
		ys = append(ys, b2iGen(gotExposed))
		if gotExposed != expExposed {
			mismatches++
			t.Errorf("WITNESS_A9_CLUSTER_RESERVED_ANNOT_LEAK: vec[%d] goTmpl=%v key=%q expExposed=%v gotExposed=%v",
				i, goTmpl, annotKey, expExposed, gotExposed)
		}
	}
	if len(excludedClusterAnnotations) != 7 {
		t.Fatalf("WITNESS_A9_CLUSTER_RESERVED_ANNOT_LEAK: expected 7 excludedClusterAnnotations, got %d", len(excludedClusterAnnotations))
	}
	fmt.Printf("CODECERT_PARITY_A9 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
