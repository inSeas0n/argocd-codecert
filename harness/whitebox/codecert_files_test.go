//go:build argocd_codecert_whitebox

package files

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ccFileVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadFilesVecs(t *testing.T, adv string) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccFileVecs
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

func b2i(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

type tarSpec struct {
	name     string
	typeflag byte
	body     string
	linkname string
}

func buildTgz(t *testing.T, entries []tarSpec) []byte {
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

func TestCodeCert_A4_TarSymlinkContainment(t *testing.T) {
	vecs := loadFilesVecs(t, "A4")
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A4_TAR_SYMLINK_ESCAPE: no A4 vectors loaded")
	}

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		scenario, _ := v["scenario"].(string)
		dstIsSymlink, _ := v["dst_is_symlink"].(bool)
		entryName, _ := v["entry_name"].(string)
		linkTarget, _ := v["link_target"].(string)
		expAcc, _ := v["expected_accept"].(bool)

		base := t.TempDir()
		realDst := filepath.Join(base, "real_dst")
		if err := os.MkdirAll(realDst, 0o755); err != nil {
			t.Fatalf("mkdir realDst: %v", err)
		}
		dstPath := realDst
		if dstIsSymlink {
			dstPath = filepath.Join(base, "sym_dst")
			if err := os.Symlink(realDst, dstPath); err != nil {
				t.Fatalf("symlink dstPath: %v", err)
			}
		}

		var entries []tarSpec
		switch scenario {
		case "safe_regular":
			entries = []tarSpec{{name: entryName, typeflag: tar.TypeReg, body: "ok"}}
		case "safe_inroot_symlink":
			entries = []tarSpec{
				{name: "dir0/file.yaml", typeflag: tar.TypeReg, body: "ok"},
				{name: entryName, typeflag: tar.TypeSymlink, linkname: linkTarget},
			}
		case "dotdot_reg_escape":
			entries = []tarSpec{{name: entryName, typeflag: tar.TypeReg, body: "escape"}}
		case "symlink_target_escape":
			entries = []tarSpec{{name: entryName, typeflag: tar.TypeSymlink, linkname: linkTarget}}
		case "symlink_ancestor_escape":
			entries = []tarSpec{
				{name: "dir/", typeflag: tar.TypeDir},
				{name: "dir/up", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: entryName, typeflag: tar.TypeSymlink, linkname: linkTarget},
			}
		default:
			t.Fatalf("unknown scenario %q", scenario)
		}

		tgz := buildTgz(t, entries)
		err := Untgz(dstPath, bytes.NewReader(tgz), 1<<20, false)
		gotAcc := err == nil
		xs = append(xs, b2i(expAcc))
		ys = append(ys, b2i(gotAcc))
		if gotAcc != expAcc {
			mismatches++
			t.Errorf("WITNESS_A4_TAR_SYMLINK_ESCAPE: vec[%d] scenario=%s dstSym=%v entry=%q link=%q exp=%v got=%v err=%v",
				i, scenario, dstIsSymlink, entryName, linkTarget, expAcc, gotAcc, err)
		}
	}
	fmt.Printf("CODECERT_PARITY_A4 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
