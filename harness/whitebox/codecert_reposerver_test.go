//go:build argocd_codecert_whitebox

package repository

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1"
)

type ccRepoVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadRepoVecs(t *testing.T, adv string) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccRepoVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == adv {
			out = append(out, m)
		}
	}
	return out
}

func b2iRepo(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func TestCodeCert_A2_JsonnetConfinedImporter(t *testing.T) {
	vecs := loadRepoVecs(t, "A2")
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A2_JSONNET_UNCONFINED_IMPORT_ESCAPE: no A2 vectors loaded")
	}

	parent := t.TempDir()
	repoRoot := filepath.Join(parent, "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repoRoot: %v", err)
	}
	vm, err := makeJsonnetVM(repoRoot, repoRoot, v1alpha1.ApplicationSourceJsonnet{}, &v1alpha1.Env{})
	if err != nil {
		t.Fatalf("WITNESS_A2_JSONNET_UNCONFINED_IMPORT_ESCAPE: makeJsonnetVM err: %v", err)
	}

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		kind, _ := v["kind"].(string)
		relPath, _ := v["rel_path"].(string)
		expAcc, _ := v["expected_accept"].(bool)

		switch kind {
		case "in_tree_regular":
			target := filepath.Join(repoRoot, filepath.FromSlash(relPath))
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatalf("mkdir target: %v", err)
			}
			if err := os.WriteFile(target, []byte(`{"ok": true}`), 0o644); err != nil {
				t.Fatalf("write target: %v", err)
			}
		case "dotdot_escape":
			// Ensure the outside target file actually exists so an unconfined importer WOULD read it!
			outFile := filepath.Join(parent, fmt.Sprintf("outside_%d.txt", i-64))
			if err := os.WriteFile(outFile, []byte(`"SECRET_HOST_DATA"`), 0o644); err != nil {
				t.Fatalf("write outside: %v", err)
			}
			if strings.HasPrefix(relPath, "sub/") {
				if err := os.MkdirAll(filepath.Join(repoRoot, "sub"), 0o755); err != nil {
					t.Fatalf("mkdir sub: %v", err)
				}
			}
		case "symlink_escape":
			outFile := filepath.Join(parent, fmt.Sprintf("outside_%d.txt", i-64))
			if err := os.WriteFile(outFile, []byte(`"SECRET_HOST_DATA"`), 0o644); err != nil {
				t.Fatalf("write outside: %v", err)
			}
			linkPath := filepath.Join(repoRoot, filepath.FromSlash(relPath))
			_ = os.Remove(linkPath)
			if err := os.Symlink(outFile, linkPath); err != nil {
				t.Fatalf("symlink: %v", err)
			}
		default:
			t.Fatalf("unknown A2 kind %q", kind)
		}

		// Evaluate real Jsonnet `importstr` via makeJsonnetVM's installed importer!
		snippet := fmt.Sprintf(`importstr %q`, relPath)
		caller := filepath.Join(repoRoot, "main.jsonnet")
		_, evalErr := vm.EvaluateAnonymousSnippet(caller, snippet)
		gotAcc := evalErr == nil
		xs = append(xs, b2iRepo(expAcc))
		ys = append(ys, b2iRepo(gotAcc))
		if gotAcc != expAcc {
			mismatches++
			t.Errorf("WITNESS_A2_JSONNET_UNCONFINED_IMPORT_ESCAPE: vec[%d] kind=%s rel=%q exp=%v got=%v err=%v",
				i, kind, relPath, expAcc, gotAcc, evalErr)
		}
	}
	fmt.Printf("CODECERT_PARITY_A2 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
