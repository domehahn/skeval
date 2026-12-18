package treedigest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// goldenTree is the cross-repo test vector for the tree digest (S-18). skil (internal/artifact/treedigest_test.go) pins the SAME file set and the
// SAME digest; this side produced it with Directory. If either implementation changes its framing, one of the two vectors fails.
var goldenTree = map[string]string{
	"SKILL.md":       "# skill\n",
	"scripts/run.sh": "#!/bin/sh\necho hi\n",
	"a/b/c.txt":      "deep\n",
	"empty.txt":      "",
	"B.md":           "upper",
	"Ünï.txt":        "unicode name",
	"bin.dat":        "\x00\x01\x02\xff\r\n",
}

// goldenTreeDigest is the digest Directory produces for goldenTree.
const goldenTreeDigest = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, data := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoldenTreeDigestVector(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, goldenTree)
	got, err := Directory(d)
	if err != nil {
		t.Fatal(err)
	}
	if got != goldenTreeDigest {
		t.Fatalf("Directory changed: %s (skillspec, skil and skrun pin %s)", got, goldenTreeDigest)
	}
}

// The golden tree as archives: flat .tgz, .tgz with a packaging root, a NUL-typeflag (V7, typeflag '\x00') member, and .zip. All give the
// golden digest. A packaging root with a lowercase skill.md is NOT stripped (§4.6, exact case), and non-clean names are cleaned (§4.2.5).
func TestGoldenTreeArchiveForms(t *testing.T) {
	d := t.TempDir()
	type member struct {
		name     string
		data     string
		typeflag byte
	}
	var flat []member
	for k, v := range goldenTree {
		flat = append(flat, member{k, v, tar.TypeReg})
	}
	writeTGZ := func(name string, ms []member) string {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, m := range ms {
			h := &tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: m.typeflag, Format: tar.FormatGNU}
			if m.typeflag == tar.TypeDir {
				h.Size = 0
			}
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			_, _ = tw.Write([]byte(m.data))
		}
		_ = tw.Close()
		_ = gz.Close()
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	check := func(p, want string) {
		t.Helper()
		got, err := Archive(p)
		if err != nil || got != want {
			t.Fatalf("%s: want %s, got %s err=%v", filepath.Base(p), want, got, err)
		}
	}
	check(writeTGZ("flat.tgz", flat), goldenTreeDigest)
	var rooted []member
	rooted = append(rooted, member{"pkg/", "", tar.TypeDir})
	for _, m := range flat {
		rooted = append(rooted, member{"./pkg//" + m.name, m.data, 0})
	}
	check(writeTGZ("rooted.tar.gz", rooted), goldenTreeDigest)

	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for _, m := range flat {
		w, err := zw.Create("root/" + m.name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(m.data))
	}
	_ = zw.Close()
	zp := filepath.Join(d, "golden.ZIP")
	_ = os.WriteFile(zp, zbuf.Bytes(), 0o600)
	check(zp, goldenTreeDigest)

	// lowercase skill.md: the root is kept (skeval stripped it case-insensitively before, a different digest than skil/skrun)
	lower := writeTGZ("lower.tgz", []member{{"p/skill.md", "x", tar.TypeReg}, {"p/a.txt", "y", tar.TypeReg}})
	want := frameMap(t, map[string]string{"p/skill.md": "x", "p/a.txt": "y"})
	check(lower, want)
	dest := filepath.Join(d, "lower")
	_ = os.Mkdir(dest, 0o755)
	if got, err := Unpack(lower, dest); err != nil || got != want {
		t.Fatalf("Unpack lower: %s %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "p", "skill.md")); err != nil {
		t.Fatalf("the root was stripped: %v", err)
	}
	// Unpack refuses a non-empty destination and an unsupported suffix
	if _, err := Unpack(lower, dest); err == nil {
		t.Fatal("Unpack into a non-empty destination")
	}
	tarOnly := filepath.Join(d, "pkg.tar")
	_ = os.WriteFile(tarOnly, []byte("x"), 0o600)
	empty := filepath.Join(d, "empty")
	_ = os.Mkdir(empty, 0o755)
	if _, err := Unpack(tarOnly, empty); RefusalCode(err) != RefusalUnsupportedFormat {
		t.Fatalf(".tar: %v", err)
	}
	// an empty directory is refused (§4.5): its zero-file framing is never a tree digest
	if got, err := Directory(empty); RefusalCode(err) != RefusalEmptyTree {
		t.Fatalf("empty directory: %s %v", got, err)
	}
}

// frameMap is an independent restatement of the §2 framing for the tests (not the package's code path).
func frameMap(t *testing.T, files map[string]string) string {
	t.Helper()
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte("path\x00" + k + "\x00" + files[k] + "\x00end\x00"))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
