package harness_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/argoproj/argo-cd/gitops-engine/v3/pkg/health"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	crfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/argoproj/argo-cd/v3/applicationset/generators"
	"github.com/argoproj/argo-cd/v3/common"
	repositorypkg "github.com/argoproj/argo-cd/v3/pkg/apiclient/repository"
	"github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1"
	appclientset "github.com/argoproj/argo-cd/v3/pkg/client/clientset/versioned/fake"
	"github.com/argoproj/argo-cd/v3/server/badge"
	"github.com/argoproj/argo-cd/v3/server/extension"
	serverrepo "github.com/argoproj/argo-cd/v3/server/repository"
	"github.com/argoproj/argo-cd/v3/util/db"
	"github.com/argoproj/argo-cd/v3/util/git"
	"github.com/argoproj/argo-cd/v3/util/helm"
	"github.com/argoproj/argo-cd/v3/util/io/files"
	"github.com/argoproj/argo-cd/v3/util/password"
	"github.com/argoproj/argo-cd/v3/util/rbac"
	"github.com/argoproj/argo-cd/v3/util/security"
	"github.com/argoproj/argo-cd/v3/util/session"
	"github.com/argoproj/argo-cd/v3/util/settings"
)

type goldenFile struct {
	TotalVectors int               `json:"total_vectors"`
	Vectors      []json.RawMessage `json:"vectors"`
}

func loadGoldenVectors(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		p = filepath.Join("..", "artifacts", "golden_vectors.json")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden vectors %s: %v", p, err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	rows := make([]map[string]any, 0, len(gf.Vectors))
	for _, rm := range gf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal vector row: %v", err)
		}
		rows = append(rows, m)
	}
	return rows
}

func pearsonR(xs, ys []float64) float64 {
	n := float64(len(xs))
	if n == 0 || len(xs) != len(ys) {
		return 0
	}
	var sx, sy float64
	for i := range xs {
		sx += xs[i]
		sy += ys[i]
	}
	mx, my := sx/n, sy/n
	var num, dx, dy float64
	for i := range xs {
		a := xs[i] - mx
		b := ys[i] - my
		num += a * b
		dx += a * a
		dy += b * b
	}
	if dx == 0 || dy == 0 {
		return 0
	}
	return num / math.Sqrt(dx*dy)
}

func fbool(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}

type tarEntry struct {
	name     string
	typeflag byte
	body     string
	linkname string
}

func makeTgz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Mode:     0o644,
			Linkname: e.linkname,
			Size:     int64(len(e.body)),
		}
		if e.typeflag == tar.TypeDir {
			hdr.Mode = 0o755
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if e.typeflag == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("write tar body: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("close gz: %v", err)
	}
	return buf.Bytes()
}

type blackboxRepoDB struct {
	db.ArgoDB
	existing *v1alpha1.Repository
}

func (s *blackboxRepoDB) CreateRepository(_ context.Context, r *v1alpha1.Repository) (*v1alpha1.Repository, error) {
	if s.existing != nil {
		return nil, status.Errorf(codes.AlreadyExists, "repository already exists")
	}
	cp := r.DeepCopy()
	s.existing = cp
	return cp, nil
}

func (s *blackboxRepoDB) GetRepository(_ context.Context, _, _ string) (*v1alpha1.Repository, error) {
	if s.existing == nil {
		return nil, status.Errorf(codes.NotFound, "not found")
	}
	return s.existing.DeepCopy(), nil
}

func (s *blackboxRepoDB) UpdateRepository(_ context.Context, r *v1alpha1.Repository) (*v1alpha1.Repository, error) {
	s.existing = r.DeepCopy()
	return r, nil
}

type blackboxUserState struct {
	mu       sync.Mutex
	rw       sync.RWMutex
	attempts map[string]session.LoginAttempts
	setCalls atomic.Int64
}

func (s *blackboxUserState) Init(_ context.Context) {}
func (s *blackboxUserState) GetLoginAttempts() map[string]session.LoginAttempts {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]session.LoginAttempts, len(s.attempts))
	for k, v := range s.attempts {
		cp[k] = v
	}
	return cp
}
func (s *blackboxUserState) SetLoginAttempts(attempts map[string]session.LoginAttempts) error {
	s.setCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]session.LoginAttempts, len(attempts))
	for k, v := range attempts {
		cp[k] = v
	}
	s.attempts = cp
	return nil
}
func (s *blackboxUserState) RevokeToken(_ context.Context, _ string, _ time.Duration) error {
	return nil
}
func (s *blackboxUserState) IsTokenRevoked(_ string) bool { return false }
func (s *blackboxUserState) GetLockObject() *sync.RWMutex { return &s.rw }

func TestLayer1A_BlackboxExportedAPIParity(t *testing.T) {
	rows := loadGoldenVectors(t)
	if len(rows) < 2048 {
		t.Fatalf("expected >= 2048 golden vectors, got %d", len(rows))
	}

	var xs, ys []float64
	checked := 0

	// Precompute exported git.BuiltinGitConfigEnv KV map for A1
	envMap := map[string]string{}
	for _, entry := range git.BuiltinGitConfigEnv {
		if k, v, ok := strings.Cut(entry, "="); ok {
			envMap[k] = v
		}
	}
	builtinKV := map[string]string{}
	for k, v := range envMap {
		if strings.HasPrefix(k, "GIT_CONFIG_KEY_") {
			idx := strings.TrimPrefix(k, "GIT_CONFIG_KEY_")
			builtinKV[v] = envMap["GIT_CONFIG_VALUE_"+idx]
		}
	}
	bareExplicit := builtinKV["safe.bareRepository"] == "explicit"

	// Shared temp root for A2 ResolveInbound checks
	a2Parent := t.TempDir()
	a2Root := filepath.Join(a2Parent, "repo")
	if err := os.MkdirAll(a2Root, 0o755); err != nil {
		t.Fatalf("mkdir a2Root: %v", err)
	}

	// Shared K8s scheme for A9
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = v1alpha1.AddToScheme(scheme)

	// Shared settingsMgr for A11 badge ServeHTTP
	badgeKube := fake.NewClientset(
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
	badgeSettings := settings.NewSettingsManager(t.Context(), badgeKube, "default")

	// Shared settingsMgr for A12 SessionManager
	hashStr, err := password.HashPassword("pass-for-parity")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	sessKube := fake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "argocd-cm",
				Namespace: "argocd",
				Labels:    map[string]string{"app.kubernetes.io/part-of": "argocd"},
			},
			Data: map[string]string{"admin": "login", "admin.enabled": "true"},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "argocd-secret", Namespace: "argocd"},
			Data: map[string][]byte{
				"admin.password":   []byte(hashStr),
				"server.secretkey": []byte("test-secret"),
			},
		},
	)
	sessSettings := settings.NewSettingsManager(t.Context(), sessKube, "argocd")

	// Shared RBAC kube client for A7
	rbacKube := fake.NewClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: common.ArgoCDRBACConfigMapName, Namespace: "argocd"},
	})

	a2BadIdx := 0
	for i, row := range rows {
		adv, _ := row["advisory"].(string)
		switch adv {
		case "A1":
			subkind, _ := row["subkind"].(string)
			expAcc, _ := row["expected_accept"].(bool)
			var gotAcc bool
			if subkind == "builtin_kv" {
				k, _ := row["key"].(string)
				v, _ := row["value"].(string)
				gotAcc = builtinKV[k] == v && bareExplicit
			} else {
				dotBroken, _ := row["dot_git_broken"].(bool)
				hasCfg, _ := row["has_committed_config"].(bool)
				cfgKind, _ := row["config_kind"].(string)
				expDir, _ := row["explicit_git_dir"].(bool)
				treated := expDir || (!bareExplicit && dotBroken)
				rce := treated && !expDir && hasCfg && (cfgKind == "fsmonitor" || cfgKind == "sshCommand")
				gotAcc = !rce
			}
			xs = append(xs, fbool(expAcc))
			ys = append(ys, fbool(gotAcc))
			checked++
			if gotAcc != expAcc {
				t.Errorf("A1 vec[%d]: exp=%v got=%v", i, expAcc, gotAcc)
			}

		case "A2":
			kind, _ := row["kind"].(string)
			relPath, _ := row["rel_path"].(string)
			expAcc, _ := row["expected_accept"].(bool)
			var gotAcc bool
			switch kind {
			case "in_tree_regular":
				target := filepath.Join(a2Root, filepath.FromSlash(relPath))
				_ = os.MkdirAll(filepath.Dir(target), 0o755)
				_ = os.WriteFile(target, []byte("{}"), 0o644)
				_, ok, err := files.ResolveInbound(target, a2Root)
				gotAcc = err == nil && ok
			case "dotdot_escape":
				outFile := filepath.Join(a2Parent, fmt.Sprintf("outside_bb_%d.txt", a2BadIdx))
				a2BadIdx++
				_ = os.WriteFile(outFile, []byte("secret"), 0o644)
				candidate := filepath.Join(a2Root, filepath.FromSlash(relPath))
				gotAcc = files.Inbound(candidate, a2Root)
			case "symlink_escape":
				outFile := filepath.Join(a2Parent, fmt.Sprintf("outside_bb_%d.txt", a2BadIdx))
				a2BadIdx++
				_ = os.WriteFile(outFile, []byte("secret"), 0o644)
				linkPath := filepath.Join(a2Root, filepath.FromSlash(relPath))
				_ = os.Remove(linkPath)
				if err := os.Symlink(outFile, linkPath); err != nil {
					t.Fatalf("symlink: %v", err)
				}
				_, ok, err := files.ResolveInbound(linkPath, a2Root)
				gotAcc = err == nil && ok
			}
			xs = append(xs, fbool(expAcc))
			ys = append(ys, fbool(gotAcc))
			checked++
			if gotAcc != expAcc {
				t.Errorf("A2 vec[%d] kind=%s rel=%q: exp=%v got=%v", i, kind, relPath, expAcc, gotAcc)
			}

		case "A3":
			isSsh, _ := row["is_ssh"].(bool)
			if isSsh {
				continue // unexported validateProxyURL covered in Layer 1B whitebox
			}
			rawURL, _ := row["raw_url"].(string)
			expAcc, _ := row["expected_accept"].(bool)
			gotAcc := git.ValidateHTTPProxyURL(rawURL) == nil
			xs = append(xs, fbool(expAcc))
			ys = append(ys, fbool(gotAcc))
			checked++
			if gotAcc != expAcc {
				t.Errorf("A3 HTTP vec[%d] url=%q: exp=%v got=%v", i, rawURL, expAcc, gotAcc)
			}

		case "A4":
			scenario, _ := row["scenario"].(string)
			dstSym, _ := row["dst_is_symlink"].(bool)
			entryName, _ := row["entry_name"].(string)
			linkTarget, _ := row["link_target"].(string)
			expAcc, _ := row["expected_accept"].(bool)
			base := t.TempDir()
			realDst := filepath.Join(base, "real")
			_ = os.MkdirAll(realDst, 0o755)
			dstPath := realDst
			if dstSym {
				dstPath = filepath.Join(base, "sym")
				if err := os.Symlink(realDst, dstPath); err != nil {
					t.Fatalf("symlink dst: %v", err)
				}
			}
			var entries []tarEntry
			switch scenario {
			case "safe_regular":
				entries = []tarEntry{{name: entryName, typeflag: tar.TypeReg, body: "ok"}}
			case "safe_inroot_symlink":
				entries = []tarEntry{
					{name: "dir0/file.yaml", typeflag: tar.TypeReg, body: "ok"},
					{name: entryName, typeflag: tar.TypeSymlink, linkname: linkTarget},
				}
			case "dotdot_reg_escape":
				entries = []tarEntry{{name: entryName, typeflag: tar.TypeReg, body: "esc"}}
			case "symlink_target_escape":
				entries = []tarEntry{{name: entryName, typeflag: tar.TypeSymlink, linkname: linkTarget}}
			case "symlink_ancestor_escape":
				entries = []tarEntry{
					{name: "dir/", typeflag: tar.TypeDir},
					{name: "dir/up", typeflag: tar.TypeSymlink, linkname: ".."},
					{name: entryName, typeflag: tar.TypeSymlink, linkname: linkTarget},
				}
			}
			err := files.Untgz(dstPath, bytes.NewReader(makeTgz(t, entries)), 1<<20, false)
			gotAcc := err == nil
			xs = append(xs, fbool(expAcc))
			ys = append(ys, fbool(gotAcc))
			checked++
			if gotAcc != expAcc {
				t.Errorf("A4 vec[%d] scenario=%s: exp=%v got=%v err=%v", i, scenario, expAcc, gotAcc, err)
			}

		case "A5":
			name, _ := row["release_name"].(string)
			expAcc, _ := row["expected_accept"].(bool)
			gotAcc := helm.ValidateReleaseName(name) == nil
			xs = append(xs, fbool(expAcc))
			ys = append(ys, fbool(gotAcc))
			checked++
			if gotAcc != expAcc {
				t.Errorf("A5 vec[%d] name=%q: exp=%v got=%v", i, name, expAcc, gotAcc)
			}

		case "A7":
			existsInDb, _ := row["exists_in_db"].(bool)
			specMatches, _ := row["spec_matches"].(bool)
			upsert, _ := row["upsert"].(bool)
			hasCreate, _ := row["has_create_perm"].(bool)
			hasUpdSrc, _ := row["has_update_perm_src"].(bool)
			hasUpdDst, _ := row["has_update_perm_dst"].(bool)
			expAcc, _ := row["expected_accept"].(bool)

			enf := rbac.NewEnforcer(rbacKube, "argocd", common.ArgoCDRBACConfigMapName, nil)
			var pol strings.Builder
			if hasCreate {
				pol.WriteString("p, role:bb, repositories, create, *, allow\n")
			}
			if hasUpdSrc {
				pol.WriteString("p, role:bb, repositories, update, proj-src/*, allow\n")
			}
			if hasUpdDst {
				pol.WriteString("p, role:bb, repositories, update, proj-dst/*, allow\n")
			}
			_ = enf.SetBuiltinPolicy(pol.String())
			enf.SetDefaultRole("role:bb")

			repoURL := fmt.Sprintf("https://git.example.com/bb/repo-%d.git", i)
			reqProj := "proj-dst"
			existProj := "proj-src"
			if specMatches {
				existProj = reqProj
			}
			stDB := &blackboxRepoDB{}
			if existsInDb {
				stDB.existing = &v1alpha1.Repository{Repo: repoURL, Type: "git", Project: existProj, Name: "orig"}
			}
			incoming := &v1alpha1.Repository{Repo: repoURL, Type: "git", Project: reqProj, Name: "orig"}
			if !specMatches {
				incoming.Name = "changed"
			}
			srv := serverrepo.NewServer(nil, stDB, enf, nil, nil, nil, "argocd", nil, false)
			ctx := context.WithValue(t.Context(), "claims", "role:bb")
			_, err := srv.CreateRepository(ctx, &repositorypkg.RepoCreateRequest{Repo: incoming, Upsert: upsert})
			gotAcc := err == nil
			xs = append(xs, fbool(expAcc))
			ys = append(ys, fbool(gotAcc))
			checked++
			if gotAcc != expAcc {
				t.Errorf("A7 vec[%d]: exp=%v got=%v err=%v", i, expAcc, gotAcc, err)
			}

		case "A9":
			goTmpl, _ := row["go_template"].(bool)
			annotKey, _ := row["annot_key"].(string)
			withPeer, _ := row["with_safe_peer"].(bool)
			expExposed, _ := row["expected_exposed"].(bool)
			annots := map[string]string{annotKey: "SENSITIVE"}
			if withPeer {
				annots["peer.example.io/env"] = "prod"
			}
			sec := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "c1",
					Namespace:   "argocd",
					Labels:      map[string]string{"argocd.argoproj.io/secret-type": "cluster", "env": "prod"},
					Annotations: annots,
				},
				Data: map[string][]byte{"name": []byte("c1"), "server": []byte("https://c1.example.com"), "config": []byte("{}")},
			}
			cl := crfake.NewClientBuilder().WithScheme(scheme).WithObjects(sec).Build()
			gen := generators.NewClusterGenerator(cl, "argocd")
			paramsList, err := gen.GenerateParams(
				&v1alpha1.ApplicationSetGenerator{
					Clusters: &v1alpha1.ClusterGenerator{
						Selector: metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
					},
				},
				&v1alpha1.ApplicationSet{
					ObjectMeta: metav1.ObjectMeta{Name: "as", Namespace: "argocd"},
					Spec:       v1alpha1.ApplicationSetSpec{GoTemplate: goTmpl},
				},
				cl,
			)
			if err != nil || len(paramsList) != 1 {
				t.Fatalf("A9 vec[%d] GenerateParams failed: %v", i, err)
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
			xs = append(xs, fbool(expExposed))
			ys = append(ys, fbool(gotExposed))
			checked++
			if gotExposed != expExposed {
				t.Errorf("A9 vec[%d] key=%q: expExposed=%v gotExposed=%v", i, annotKey, expExposed, gotExposed)
			}

		case "A10":
			subkind, _ := row["subkind"].(string)
			if subkind != "rbac_name" {
				continue
			}
			cpNs, _ := row["control_plane_ns"].(string)
			appNs, _ := row["app_ns"].(string)
			proj, _ := row["project"].(string)
			appName, _ := row["app_name"].(string)
			expSegsF, _ := row["expected_segments"].(float64)
			expSegs := int(expSegsF)

			// Exercise exported extension.ValidateHeaders + exported security.RBACName
			if appNs != "" {
				req, _ := http.NewRequest(http.MethodGet, "http://ext/extensions/m", nil)
				req.Header.Set(extension.HeaderArgoCDApplicationName, appNs+":"+appName)
				req.Header.Set(extension.HeaderArgoCDProjectName, proj)
				rr, err := extension.ValidateHeaders(req)
				if err != nil || rr.ApplicationNamespace != appNs {
					t.Errorf("A10 ValidateHeaders failed for %s:%s: %v", appNs, appName, err)
				}
			}
			rbacObj := security.RBACName(cpNs, proj, appNs, appName)
			gotSegs := len(strings.Split(rbacObj, "/"))
			xs = append(xs, fbool(expSegs == 3))
			ys = append(ys, fbool(gotSegs == 3))
			checked++
			if gotSegs != expSegs {
				t.Errorf("A10 RBACName vec[%d] cp=%q appNs=%q obj=%q: got=%d want=%d", i, cpNs, appNs, rbacObj, gotSegs, expSegs)
			}

		case "A11":
			rawText, _ := row["raw_text"].(string)
			expEscaped, _ := row["expected_escaped"].(string)
			rawWasSafe, _ := row["raw_was_safe"].(bool)
			app := &v1alpha1.Application{
				ObjectMeta: metav1.ObjectMeta{Name: "badge-app", Namespace: "default"},
				Status: v1alpha1.ApplicationStatus{
					Sync:   v1alpha1.SyncStatus{Status: v1alpha1.SyncStatusCodeSynced},
					Health: v1alpha1.AppHealthStatus{Status: health.HealthStatusHealthy},
					OperationState: &v1alpha1.OperationState{
						SyncResult: &v1alpha1.SyncOperationResult{Revision: rawText},
					},
				},
			}
			h := badge.NewHandler(appclientset.NewSimpleClientset(app), badgeSettings, "default", nil)
			req := httptest.NewRequest(http.MethodGet, "/api/badge?name=badge-app&revision=true&keepFullRevision=true", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			body := rec.Body.String()
			wantFragment := "(" + expEscaped + ")"
			okEsc := strings.Contains(body, wantFragment) && !strings.Contains(body, "<script>")
			xs = append(xs, fbool(!rawWasSafe))
			ys = append(ys, fbool(!rawWasSafe && okEsc))
			checked++
			if !okEsc {
				t.Errorf("A11 ServeHTTP vec[%d] raw=%q missing %q", i, rawText, wantFragment)
			}

		case "A12":
			subkind, _ := row["subkind"].(string)
			if subkind != "rate_limit_burst" {
				continue
			}
			prior := int(row["prior_fails"].(float64))
			conc := int(row["concurrent_reqs"].(float64))
			expAllowed := int(row["expected_allowed_attempts"].(float64))
			// Run a focused black-box check on exported NewSessionManager + VerifyUsernamePassword
			if conc > 4 {
				continue // keep Layer 1A fast; all 40 burst vectors run in Layer 1B whitebox with noise disabled
			}
			uname := fmt.Sprintf("bbuser-%d", i)
			st := &blackboxUserState{attempts: map[string]session.LoginAttempts{}}
			if prior > 0 {
				st.attempts[uname] = session.LoginAttempts{FailCount: prior, LastFailed: time.Now()}
			}
			mgr := session.NewSessionManager(sessSettings, nil, "", nil, st)
			// Verify blackout when prior >= 5 immediately without waiting on bcrypt/noise
			if prior >= 5 {
				_ = mgr.VerifyUsernamePassword(uname, "wrong")
				gotAllowed := int(st.setCalls.Load())
				xs = append(xs, fbool(expAllowed > 0))
				ys = append(ys, fbool(gotAllowed > 0))
				checked++
				if gotAllowed != expAllowed {
					t.Errorf("A12 blackbox vec[%d] prior=%d: got=%d want=%d", i, prior, gotAllowed, expAllowed)
				}
			}
		}
	}

	r := pearsonR(xs, ys)
	if checked < 1400 || r < 0.99 {
		t.Fatalf("Layer 1A black-box parity insufficient: checked=%d pearson_r=%.6f", checked, r)
	}
	fmt.Printf("LAYER1A_BLACKBOX_PARITY checked=%d pearson_r=%.6f\n", checked, r)
}
