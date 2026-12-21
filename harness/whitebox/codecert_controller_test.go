//go:build argocd_codecert_whitebox

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/argoproj/argo-cd/gitops-engine/v3/pkg/utils/kube"
	log "github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	statecache "github.com/argoproj/argo-cd/v3/controller/cache"
	appv1 "github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1"
	"github.com/argoproj/argo-cd/v3/reposerver/apiclient"
	"github.com/argoproj/argo-cd/v3/util/db"
	"github.com/argoproj/argo-cd/v3/util/settings"
)

type ccCtrlVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadCtrlVecs(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccCtrlVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == "A6" {
			out = append(out, m)
		}
	}
	return out
}

func b2iCtrl(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

type stubAppStateMgr struct {
	AppStateManager
	objs []*unstructured.Unstructured
}

func (s *stubAppStateMgr) GetRepoObjs(_ context.Context, _ *appv1.Application, _ []appv1.ApplicationSource, _ string, _ []string, _, _ bool, _ *appv1.SourceIntegrity, _ *appv1.AppProject, _ bool) ([]*unstructured.Unstructured, []*apiclient.ManifestResponse, bool, error) {
	return s.objs, nil, false, nil
}

type stubLiveStateCache struct {
	statecache.LiveStateCache
	namespaced bool
}

func (s *stubLiveStateCache) IsNamespaced(_ *appv1.Cluster, _ schema.GroupKind) (bool, error) {
	return s.namespaced, nil
}

type stubHookDB struct {
	db.ArgoDB
	clusters []*appv1.Cluster
}

func (s *stubHookDB) GetProjectClusters(_ context.Context, _ string) ([]*appv1.Cluster, error) {
	return s.clusters, nil
}

type stubHookKubectl struct {
	kube.Kubectl
	created int
}

func (s *stubHookKubectl) CreateResource(_ context.Context, _ *rest.Config, _ schema.GroupVersionKind, _, _ string, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	s.created++
	return obj, nil
}

func TestCodeCert_A6_DeleteHookAppProjectAuthz(t *testing.T) {
	vecs := loadCtrlVecs(t)
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A6_DELETE_HOOK_APPPROJECT_BYPASS: no A6 vectors loaded")
	}

	kubeClient := fake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "argocd-cm",
				Namespace: "argocd",
				Labels:    map[string]string{"app.kubernetes.io/part-of": "argocd"},
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "argocd-secret", Namespace: "argocd"},
			Data:       map[string][]byte{"server.secretkey": []byte("test")},
		},
	)
	settingsMgr := settings.NewSettingsManager(t.Context(), kubeClient, "argocd")
	destCluster := &appv1.Cluster{Server: "https://dest.example.com", Name: "dest"}

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		subkind, _ := v["subkind"].(string)
		expAcc, _ := v["expected_accept"].(bool)

		if subkind == "is_hook_of_type" {
			htStr, _ := v["hook_type"].(string)
			ak, _ := v["annot_key"].(string)
			av, _ := v["annot_val"].(string)
			obj := &unstructured.Unstructured{}
			obj.SetAnnotations(map[string]string{ak: av})
			gotAcc := isHookOfType(obj, HookType(htStr))
			xs = append(xs, b2iCtrl(expAcc))
			ys = append(ys, b2iCtrl(gotAcc))
			if gotAcc != expAcc {
				mismatches++
				t.Errorf("WITNESS_A6_DELETE_HOOK_APPPROJECT_BYPASS: vec[%d] isHookOfType exp=%v got=%v", i, expAcc, gotAcc)
			}
			continue
		}

		// execute_hooks_authz: live (*ApplicationController).executeHooks
		phaseStr, _ := v["phase"].(string)
		discNs, _ := v["discovery_namespaced"].(bool)
		metaNsEmpty, _ := v["metadata_ns_empty"].(bool)
		allowCluster, _ := v["project_allows_cluster"].(bool)
		allowNs, _ := v["project_allows_ns"].(bool)
		allowDest, _ := v["project_allows_dest"].(bool)

		hookType := PreDeleteHookType
		if phaseStr == "PostDelete" {
			hookType = PostDeleteHookType
		}

		hookObj := &unstructured.Unstructured{}
		if discNs {
			hookObj.SetGroupVersionKind(schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"})
		} else {
			hookObj.SetGroupVersionKind(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"})
		}
		hookObj.SetName(fmt.Sprintf("hook-%d", i))
		if !metaNsEmpty {
			hookObj.SetNamespace("team-a")
		}
		hookObj.SetAnnotations(map[string]string{"argocd.argoproj.io/hook": string(hookType)})

		proj := &appv1.AppProject{
			ObjectMeta: metav1.ObjectMeta{Name: "restricted", Namespace: "argocd"},
			Spec:       appv1.AppProjectSpec{},
		}
		if allowDest {
			proj.Spec.Destinations = []appv1.ApplicationDestination{{Server: destCluster.Server, Namespace: "team-a"}}
		} else {
			proj.Spec.Destinations = []appv1.ApplicationDestination{{Server: "https://other.example.com", Namespace: "other"}}
		}
		if allowCluster {
			proj.Spec.ClusterResourceWhitelist = []appv1.ClusterResourceRestrictionItem{{Group: "*", Kind: "*"}}
		}
		if allowNs {
			proj.Spec.NamespaceResourceWhitelist = []metav1.GroupKind{{Group: "*", Kind: "*"}}
		} else {
			proj.Spec.NamespaceResourceBlacklist = []metav1.GroupKind{{Group: "*", Kind: "*"}}
		}

		app := &appv1.Application{
			ObjectMeta: metav1.ObjectMeta{Name: "demo-app", Namespace: "argocd"},
			Spec: appv1.ApplicationSpec{
				Project:     "restricted",
				Source:      &appv1.ApplicationSource{RepoURL: "https://example.com/repo.git", TargetRevision: "HEAD"},
				Destination: appv1.ApplicationDestination{Server: destCluster.Server, Namespace: "team-a"},
			},
		}

		kctl := &stubHookKubectl{}
		ctrl := &ApplicationController{
			namespace:       "argocd",
			settingsMgr:     settingsMgr,
			appStateManager: &stubAppStateMgr{objs: []*unstructured.Unstructured{hookObj}},
			stateCache:      &stubLiveStateCache{namespaced: discNs},
			db:              &stubHookDB{clusters: []*appv1.Cluster{destCluster}},
			kubectl:         kctl,
		}

		_, err := ctrl.executeHooks(t.Context(), hookType, app, proj, destCluster, map[kube.ResourceKey]*unstructured.Unstructured{}, &rest.Config{}, log.NewEntry(log.New()))
		// When authorized, executeHooks passes permission checks and invokes kubectl.CreateResource (kctl.created == 1, err == nil).
		// When unauthorized, v3.6.7 returns non-nil permission error and kctl.created == 0.
		gotAcc := err == nil && kctl.created > 0
		xs = append(xs, b2iCtrl(expAcc))
		ys = append(ys, b2iCtrl(gotAcc))
		if gotAcc != expAcc {
			mismatches++
			t.Errorf("WITNESS_A6_DELETE_HOOK_APPPROJECT_BYPASS: vec[%d] phase=%s discNs=%v metaEmpty=%v cl=%v ns=%v dst=%v exp=%v got=%v created=%d err=%v",
				i, phaseStr, discNs, metaNsEmpty, allowCluster, allowNs, allowDest, expAcc, gotAcc, kctl.created, err)
		}
	}
	fmt.Printf("CODECERT_PARITY_A6 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
