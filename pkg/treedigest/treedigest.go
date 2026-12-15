// Package treedigest computes the digest of an unpacked artifact tree with the same algorithm as skrun internal/artifact.DigestDirectory and
// skil internal/artifact/treedigest.go, and unpacks skil packages safely.
package treedigest

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Directory hashes "path\0<rel>\0" + bytes + "\0end\0" for every regular file sorted by relative slash path. Symlinks and non-regular files
// are rejected, never skipped.
func Directory(root string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	var files []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink rejected: %s", p)
		}
		if d.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular file rejected: %s", p)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(files)
	h := sha256.New()
	for _, rel := range files {
		_, _ = io.WriteString(h, "path\x00"+rel+"\x00")
		f, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return "", err
		}
		if _, err := io.Copy(h, f); err != nil {
			_ = f.Close()
			return "", err
		}
		_ = f.Close()
		_, _ = io.WriteString(h, "\x00end\x00")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// FileDigest returns sha256:<hex> of a file.
func FileDigest(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

const (
	maxFiles = 20000
	maxBytes = 512 << 20
)

// Unpack extracts a skil .tgz into dest (which must exist and be empty). Links, devices, absolute or escaping paths and case-colliding names
// refuse the package. A single shared top-level directory that contains SKILL.md is stripped, like skil does when loading an archive.
func Unpack(archive, dest string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("package is not gzip: %w", err)
	}
	tr := tar.NewReader(gz)
	type entry struct {
		name string
		data []byte
	}
	var entries []entry
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(entries) >= maxFiles {
			return errors.New("package has too many files")
		}
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return fmt.Errorf("package entry %q has unsupported type %q", h.Name, h.Typeflag)
		}
		name := h.Name
		if strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "\x00") {
			return fmt.Errorf("unsafe path %q", name)
		}
		name = strings.TrimPrefix(name, "./")
		clean := path.Clean(name)
		if clean != name || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return fmt.Errorf("unsafe path %q", h.Name)
		}
		total += h.Size
		if total > maxBytes {
			return errors.New("package too large")
		}
		b, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if err != nil || int64(len(b)) != h.Size {
			return fmt.Errorf("package entry %q is truncated", h.Name)
		}
		entries = append(entries, entry{clean, b})
	}
	if len(entries) == 0 {
		return errors.New("package is empty")
	}
	seen := map[string]string{}
	for _, e := range entries {
		k := strings.ToLower(e.name)
		if o, dup := seen[k]; dup {
			return fmt.Errorf("package paths %q and %q collide", o, e.name)
		}
		seen[k] = e.name
	}
	prefix := ""
	first := strings.SplitN(entries[0].name, "/", 2)
	if len(first) == 2 {
		all := true
		for _, e := range entries {
			if !strings.HasPrefix(e.name, first[0]+"/") {
				all = false
				break
			}
		}
		if all {
			if _, ok := seen[strings.ToLower(first[0]+"/SKILL.md")]; ok {
				prefix = first[0] + "/"
			}
		}
	}
	for _, e := range entries {
		rel := strings.TrimPrefix(e.name, prefix)
		out := filepath.Join(dest, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(out, e.data, 0o444); err != nil {
			return err
		}
	}
	return nil
}
