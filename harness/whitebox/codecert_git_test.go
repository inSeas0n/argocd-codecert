//go:build argocd_codecert_whitebox

package git

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type codeCertVectorFile struct {
	TotalVectors int               `json:"total_vectors"`
	Vectors      []json.RawMessage `json:"vectors"`
}

func loadVectorsFor(t *testing.T, adv string) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf codeCertVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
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

func boolToInt(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func TestCodeCert_A1_GitBareExplicit(t *testing.T) {
	vecs := loadVectorsFor(t, "A1")
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A1_GIT_BARE_REPO_IMPLICIT_RCE: no A1 vectors loaded")
	}

	// Verify live unexported builtinGitConfig AND exported BuiltinGitConfigEnv
	safeBareVal, hasSafeBare := builtinGitConfig["safe.bareRepository"]
	envMap := map[string]string{}
	for _, entry := range BuiltinGitConfigEnv {
		if k, v, ok := strings.Cut(entry, "="); ok {
			envMap[k] = v
		}
	}
	envHasExplicit := false
	for k, v := range envMap {
		if strings.HasPrefix(k, "GIT_CONFIG_KEY_") && v == "safe.bareRepository" {
			idx := strings.TrimPrefix(k, "GIT_CONFIG_KEY_")
			if envMap["GIT_CONFIG_VALUE_"+idx] == "explicit" {
				envHasExplicit = true
			}
		}
	}
	bareExplicitActive := hasSafeBare && safeBareVal == "explicit" && envHasExplicit

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		subkind, _ := v["subkind"].(string)
		expAcc, _ := v["expected_accept"].(bool)
		var gotAcc bool
		if subkind == "builtin_kv" {
			key, _ := v["key"].(string)
			val, _ := v["value"].(string)
			actual, ok := builtinGitConfig[key]
			gotAcc = ok && actual == val && bareExplicitActive
		} else {
			dotGitBroken, _ := v["dot_git_broken"].(bool)
			hasCfg, _ := v["has_committed_config"].(bool)
			cfgKind, _ := v["config_kind"].(string)
			explicitDir, _ := v["explicit_git_dir"].(bool)
			treatedBare := explicitDir || (!bareExplicitActive && dotGitBroken)
			rce := treatedBare && !explicitDir && hasCfg && (cfgKind == "fsmonitor" || cfgKind == "sshCommand")
			gotAcc = !rce
		}
		xs = append(xs, boolToInt(expAcc))
		ys = append(ys, boolToInt(gotAcc))
		if gotAcc != expAcc {
			mismatches++
			t.Errorf("WITNESS_A1_GIT_BARE_REPO_IMPLICIT_RCE: vec[%d] subkind=%s exp=%v got=%v (safeBare=%q has=%v envExplicit=%v)",
				i, subkind, expAcc, gotAcc, safeBareVal, hasSafeBare, envHasExplicit)
		}
	}
	if !bareExplicitActive {
		t.Fatalf("WITNESS_A1_GIT_BARE_REPO_IMPLICIT_RCE: safe.bareRepository=explicit missing from builtinGitConfig/BuiltinGitConfigEnv")
	}
	fmt.Printf("CODECERT_PARITY_A1 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}

func TestCodeCert_A3_SshProxyUrlValidation(t *testing.T) {
	vecs := loadVectorsFor(t, "A3")
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A3_SSH_PROXY_URL_CMD_INJECTION: no A3 vectors loaded")
	}

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		isSsh, _ := v["is_ssh"].(bool)
		rawURL, _ := v["raw_url"].(string)
		expAcc, _ := v["expected_accept"].(bool)
		var err error
		if isSsh {
			err = validateProxyURL(rawURL)
		} else {
			err = ValidateHTTPProxyURL(rawURL)
		}
		gotAcc := err == nil
		xs = append(xs, boolToInt(expAcc))
		ys = append(ys, boolToInt(gotAcc))
		if gotAcc != expAcc {
			mismatches++
			t.Errorf("WITNESS_A3_SSH_PROXY_URL_CMD_INJECTION: vec[%d] ssh=%v url=%q exp=%v got=%v err=%v",
				i, isSsh, rawURL, expAcc, gotAcc, err)
		}
	}
	// Also assert validProxyHostRegexp rejects shell metacharacters directly
	if validProxyHostRegexp.MatchString("proxy;id") || validProxyHostRegexp.MatchString("proxy$(id)") {
		t.Fatalf("WITNESS_A3_SSH_PROXY_URL_CMD_INJECTION: validProxyHostRegexp accepted shell metacharacter")
	}
	fmt.Printf("CODECERT_PARITY_A3 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
