package treedigest

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The skillspec tree-digest vectors (docs/tree-digest.md §8), vendored from skillspec commit 6713047 (testdata/skillspec/PIN). Every vector is
// run: a digest must match exactly, a refusal must be a refusal. The expected values are never regenerated from this code.
const (
	vectorsFile     = "testdata/skillspec/tree-digest.json"
	vectorsSHA256   = "b6a0ff827805c4dcb8f6cfec53a2b9c9c2ceed95d1ae77a1a3802b4e893e21b3"
	skillspecCommit = "6713047df41222b6620512c28211b56ab9844d00"
)

// Refusal codes are informative (§7). These vectors are refused by Go's archive/tar before this package sees the member, so the code differs.
var codeDeviations = map[string]string{
	"tgz-pax-nul": RefusalInvalidArchive, // archive/tar rejects a pax path record containing NUL as a malformed header
}

type vectorLimits struct {
	MaxArchiveBytes *int64 `json:"max_archive_bytes"`
	MaxFileBytes    *int64 `json:"max_file_bytes"`
	MaxTotalBytes   *int64 `json:"max_total_bytes"`
	MaxEntries      *int   `json:"max_entries"`
	MaxHeaderBytes  *int64 `json:"max_header_bytes"`
}

type vectorFile struct {
	GoldenDigest  string       `json:"golden_digest"`
	DefaultLimits vectorLimits `json:"default_limits"`
	SpecVersion   int          `json:"spec_version"`
	Vectors       []struct {
		ID         string        `json:"id"`
		Form       string        `json:"form"`
		ArchiveB64 string        `json:"archive_b64"`
		Limits     *vectorLimits `json:"limits"`
		Requires   []string      `json:"requires"`
		Tree       []struct {
			Path    string `json:"path"`
			Type    string `json:"type"`
			DataB64 string `json:"data_b64"`
			Target  string `json:"target"`
		} `json:"tree"`
		Expect struct {
			Digest  string `json:"digest"`
			Refusal string `json:"refusal"`
		} `json:"expect"`
	} `json:"vectors"`
}

func (l *vectorLimits) apply(to *Limits) {
	if l == nil {
		return
	}
	if l.MaxArchiveBytes != nil {
		to.MaxArchiveBytes = *l.MaxArchiveBytes
	}
	if l.MaxFileBytes != nil {
		to.MaxFileBytes = *l.MaxFileBytes
	}
	if l.MaxTotalBytes != nil {
		to.MaxTotalBytes = *l.MaxTotalBytes
	}
	if l.MaxEntries != nil {
		to.MaxEntries = *l.MaxEntries
	}
	if l.MaxHeaderBytes != nil {
		to.MaxHeaderBytes = *l.MaxHeaderBytes
	}
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	b, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTreeDigestVectorsPinned(t *testing.T) {
	b, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != vectorsSHA256 {
		t.Fatalf("vendored vectors changed (sha256 %s); re-copy them from skillspec and update the pin (was commit %s)", got, skillspecCommit)
	}
	v := loadVectors(t)
	if v.SpecVersion != 1 || v.GoldenDigest != goldenTreeDigest {
		t.Fatalf("spec_version %d golden %s", v.SpecVersion, v.GoldenDigest)
	}
	d := DefaultLimits()
	if *v.DefaultLimits.MaxArchiveBytes != d.MaxArchiveBytes || *v.DefaultLimits.MaxFileBytes != d.MaxFileBytes || *v.DefaultLimits.MaxTotalBytes != d.MaxTotalBytes ||
		*v.DefaultLimits.MaxEntries != d.MaxEntries || *v.DefaultLimits.MaxHeaderBytes != d.MaxHeaderBytes {
		t.Fatalf("default limits differ from the spec: %+v", v.DefaultLimits)
	}
}

func TestTreeDigestConformance(t *testing.T) {
	v := loadVectors(t)
	if len(v.Vectors) != 86 {
		t.Fatalf("%d vectors, the pinned file has 86", len(v.Vectors))
	}
	ran, skipped := 0, 0
	for _, vec := range v.Vectors {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			var got string
			var err error
			switch vec.Form {
			case "tgz", "zip":
				data, derr := base64.StdEncoding.DecodeString(vec.ArchiveB64)
				if derr != nil {
					t.Fatal(derr)
				}
				p := filepath.Join(t.TempDir(), "package."+vec.Form)
				if err := os.WriteFile(p, data, 0o600); err != nil {
					t.Fatal(err)
				}
				lim := DefaultLimits()
				vec.Limits.apply(&lim)
				got, err = ArchiveLimits(p, lim)
			case "tree":
				root := filepath.Join(t.TempDir(), "tree")
				if err := os.Mkdir(root, 0o755); err != nil {
					t.Fatal(err)
				}
				for _, e := range vec.Tree {
					p := filepath.Join(root, filepath.FromSlash(e.Path))
					_ = os.MkdirAll(filepath.Dir(p), 0o755)
					var cerr error
					switch e.Type {
					case "file":
						data, _ := base64.StdEncoding.DecodeString(e.DataB64)
						var f *os.File
						if f, cerr = os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644); cerr == nil {
							_, cerr = f.Write(data)
							_ = f.Close()
						}
					case "dir":
						cerr = os.MkdirAll(p, 0o755)
					case "symlink":
						cerr = os.Symlink(e.Target, p)
					}
					if cerr != nil {
						if len(vec.Requires) > 0 {
							skipped++
							t.Skipf("SKIPPED: this file system cannot hold the vector (%v): %v", vec.Requires, cerr)
						}
						t.Fatal(cerr)
					}
				}
				got, err = Directory(root)
			default:
				t.Fatalf("unknown form %q", vec.Form)
			}
			ran++
			switch {
			case vec.Expect.Digest != "":
				if err != nil || got != vec.Expect.Digest {
					t.Fatalf("want digest %s, got %s err=%v", vec.Expect.Digest, got, err)
				}
			default:
				if err == nil {
					t.Fatalf("want refusal %s, got digest %s", vec.Expect.Refusal, got)
				}
				want := vec.Expect.Refusal
				if dev, ok := codeDeviations[vec.ID]; ok {
					want = dev
				}
				if code := RefusalCode(err); code != want {
					t.Errorf("refused as %q (%v), the spec code is %q", code, err, vec.Expect.Refusal)
				}
			}
		})
	}
	t.Logf("tree-digest vectors (skillspec %s): %d run, %d skipped on %s", skillspecCommit[:7], ran, skipped, runtime.GOOS)
}

// §4.5/§5.3 refusals that have no vector of their own: a symlink as the root of a directory digest (a walker that walks nothing would otherwise
// produce the zero-file digest), and an unsupported suffix.
func TestTreeDigestSymlinkRootAndUnsupportedFormat(t *testing.T) {
	d := t.TempDir()
	real := filepath.Join(d, "real")
	writeTree(t, real, goldenTree)
	link := filepath.Join(d, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	if got, err := Directory(link); RefusalCode(err) != RefusalNonRegular {
		t.Fatalf("symlink root: %s %v", got, err)
	}
	if got, err := Directory(real); err != nil || got != goldenTreeDigest {
		t.Fatalf("golden directory: %s %v", got, err)
	}
	p := filepath.Join(d, "package.tar")
	_ = os.WriteFile(p, []byte("x"), 0o600)
	if _, err := Archive(p); RefusalCode(err) != RefusalUnsupportedFormat {
		t.Fatalf(".tar: %v", err)
	}
	// a drive-letter-like name below the top level is an ordinary name (the rule applies to the start of the path only)
	sub := filepath.Join(d, "sub")
	writeTree(t, sub, map[string]string{"SKILL.md": "x", "dir/c:name": "y"})
	if _, err := Directory(sub); err != nil {
		t.Fatalf("nested 'c:name': %v", err)
	}
	top := filepath.Join(d, "top")
	writeTree(t, top, map[string]string{"SKILL.md": "x", "c:name": "y"})
	if _, err := Directory(top); RefusalCode(err) != RefusalUnsafePath {
		t.Fatalf("top-level drive letter: %v", err)
	}
}

// Unpack must agree with Archive on every archive vector: an accepted vector unpacks to a tree whose directory digest is the expected digest, and
// a refused vector writes nothing at all (the archive is checked completely before the first file is written).
func TestTreeDigestVectorsUnpack(t *testing.T) {
	v := loadVectors(t)
	n := 0
	for _, vec := range v.Vectors {
		vec := vec
		if vec.Form != "tgz" && vec.Form != "zip" {
			continue
		}
		t.Run(vec.ID, func(t *testing.T) {
			data, err := base64.StdEncoding.DecodeString(vec.ArchiveB64)
			if err != nil {
				t.Fatal(err)
			}
			d := t.TempDir()
			p := filepath.Join(d, "package."+vec.Form)
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(d, "tree")
			if err := os.Mkdir(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			lim := DefaultLimits()
			vec.Limits.apply(&lim)
			got, err := UnpackLimits(p, dest, lim)
			if vec.Expect.Digest == "" {
				if err == nil {
					t.Fatalf("want refusal %s, Unpack gave %s", vec.Expect.Refusal, got)
				}
				if ents, _ := os.ReadDir(dest); len(ents) != 0 {
					t.Fatalf("a refused archive wrote %d entries", len(ents))
				}
				return
			}
			if err != nil || got != vec.Expect.Digest {
				t.Fatalf("Unpack: want %s, got %s err=%v", vec.Expect.Digest, got, err)
			}
			if dd, err := Directory(dest); err != nil || dd != vec.Expect.Digest {
				t.Fatalf("Directory of the unpacked tree: want %s, got %s err=%v", vec.Expect.Digest, dd, err)
			}
			n++
		})
	}
	t.Logf("%d accepted archive vectors unpacked to their expected digest", n)
}
