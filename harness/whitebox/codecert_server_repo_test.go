//go:build argocd_codecert_whitebox

package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/argoproj/argo-cd/v3/common"
	repositorypkg "github.com/argoproj/argo-cd/v3/pkg/apiclient/repository"
	"github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1"
	"github.com/argoproj/argo-cd/v3/util/db"
	"github.com/argoproj/argo-cd/v3/util/rbac"
)

type ccSrvRepoVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadSrvRepoVecs(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccSrvRepoVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == "A7" {
			out = append(out, m)
		}
	}
	return out
}

func b2iSrvRepo(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

type stubRepoDB struct {
	db.ArgoDB
	existing *v1alpha1.Repository
	updated  bool
}

func (s *stubRepoDB) CreateRepository(_ context.Context, r *v1alpha1.Repository) (*v1alpha1.Repository, error) {
	if s.existing != nil {
		return nil, status.Errorf(codes.AlreadyExists, "repository %s already exists", r.Repo)
	}
	cp := r.DeepCopy()
	s.existing = cp
	return cp, nil
}

func (s *stubRepoDB) GetRepository(_ context.Context, _ string, _ string) (*v1alpha1.Repository, error) {
	if s.existing == nil {
		return nil, status.Errorf(codes.NotFound, "not found")
	}
	return s.existing.DeepCopy(), nil
}

func (s *stubRepoDB) UpdateRepository(_ context.Context, r *v1alpha1.Repository) (*v1alpha1.Repository, error) {
	s.updated = true
	s.existing = r.DeepCopy()
	return r, nil
}

func TestCodeCert_A7_RepoUpsertUpdateRbac(t *testing.T) {
	vecs := loadSrvRepoVecs(t)
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A7_REPO_UPSERT_UPDATE_RBAC_BYPASS: no A7 vectors loaded")
	}

	kubeClient := fake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: common.ArgoCDRBACConfigMapName, Namespace: "argocd"},
		},
	)

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		existsInDb, _ := v["exists_in_db"].(bool)
		specMatches, _ := v["spec_matches"].(bool)
		upsert, _ := v["upsert"].(bool)
		hasCreate, _ := v["has_create_perm"].(bool)
		hasUpdSrc, _ := v["has_update_perm_src"].(bool)
		hasUpdDst, _ := v["has_update_perm_dst"].(bool)
		expAcc, _ := v["expected_accept"].(bool)

		enf := rbac.NewEnforcer(kubeClient, "argocd", common.ArgoCDRBACConfigMapName, nil)
		var pol strings.Builder
		if hasCreate {
			pol.WriteString("p, role:tester, repositories, create, *, allow\n")
		}
		if hasUpdSrc {
			pol.WriteString("p, role:tester, repositories, update, proj-src/*, allow\n")
		}
		if hasUpdDst {
			pol.WriteString("p, role:tester, repositories, update, proj-dst/*, allow\n")
		}
		_ = enf.SetBuiltinPolicy(pol.String())
		enf.SetDefaultRole("role:tester")

		repoURL := fmt.Sprintf("https://git.example.com/org/repo-%d.git", i)
		reqProj := "proj-dst"
		existProj := "proj-src"
		if specMatches {
			// When specMatches is true, existing and incoming specs must match identically
			existProj = reqProj
		}

		stDB := &stubRepoDB{}
		if existsInDb {
			stDB.existing = &v1alpha1.Repository{
				Repo:    repoURL,
				Type:    "git",
				Project: existProj,
				Name:    "orig-name",
			}
		}

		// Project-scoped repo bypasses network s.testRepo cleanly (server/repository/repository.go:L449)!
		incoming := &v1alpha1.Repository{
			Repo:    repoURL,
			Type:    "git",
			Project: reqProj,
			Name:    "orig-name",
		}
		if !specMatches {
			incoming.Name = "overwritten-name"
		}

		srv := &Server{db: stDB, enf: enf, namespace: "argocd"}
		ctx := context.WithValue(t.Context(), "claims", "role:tester")
		_, err := srv.CreateRepository(ctx, &repositorypkg.RepoCreateRequest{
			Repo:   incoming,
			Upsert: upsert,
		})
		gotAcc := err == nil

		xs = append(xs, b2iSrvRepo(expAcc))
		ys = append(ys, b2iSrvRepo(gotAcc))
		if gotAcc != expAcc {
			mismatches++
			t.Errorf("WITNESS_A7_REPO_UPSERT_UPDATE_RBAC_BYPASS: vec[%d] ex=%v eq=%v up=%v cre=%v us=%v ud=%v exp=%v got=%v updated=%v err=%v",
				i, existsInDb, specMatches, upsert, hasCreate, hasUpdSrc, hasUpdDst, expAcc, gotAcc, stDB.updated, err)
		}
	}
	fmt.Printf("CODECERT_PARITY_A7 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
