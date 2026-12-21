//go:build argocd_codecert_whitebox

package helm

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type ccHelmVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadHelmVecs(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccHelmVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == "A5" {
			out = append(out, m)
		}
	}
	return out
}

func b2iHelm(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func TestCodeCert_A5_HelmReleaseNameValidation(t *testing.T) {
	vecs := loadHelmVecs(t)
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A5_HELM_RELEASE_NAME_TEMPLATE_INJ: no A5 vectors loaded")
	}

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		name, _ := v["release_name"].(string)
		expAcc, _ := v["expected_accept"].(bool)
		err := ValidateReleaseName(name)
		gotAcc := err == nil
		xs = append(xs, b2iHelm(expAcc))
		ys = append(ys, b2iHelm(gotAcc))
		if gotAcc != expAcc {
			mismatches++
			t.Errorf("WITNESS_A5_HELM_RELEASE_NAME_TEMPLATE_INJ: vec[%d] name=%q exp=%v got=%v err=%v",
				i, name, expAcc, gotAcc, err)
		}
	}

	// Verify template() rejects invalid release name BEFORE invoking external helm binary
	chartDir := t.TempDir()
	cmd := &Cmd{WorkDir: chartDir, helmHome: t.TempDir()}
	_, cmdStr, err := cmd.template(chartDir, &TemplateOpts{Name: `{{ env "SECRET" }}`})
	if err == nil || strings.Contains(cmdStr, "--name-template") {
		t.Fatalf("WITNESS_A5_HELM_RELEASE_NAME_TEMPLATE_INJ: template() allowed --name-template or skipped ValidateReleaseName (cmd=%q err=%v)", cmdStr, err)
	}

	fmt.Printf("CODECERT_PARITY_A5 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
