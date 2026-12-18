package treedigest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Archive returns the tree digest (skillspec docs/tree-digest.md) of what unpacking the .tgz/.tar.gz/.zip would produce, without writing
// anything to disk, under the default limits. Every input the spec refuses is refused (a *RefusalError), never skipped or cleaned up.
func Archive(archive string) (string, error) {
	return ArchiveLimits(archive, DefaultLimits())
}

// ArchiveLimits is Archive with explicit limits.
func ArchiveLimits(archive string, lim Limits) (string, error) {
	files, err := readArchive(archive, lim)
	if err != nil {
		return "", err
	}
	return frame(files, nil)
}

// Unpack extracts a .tgz/.tar.gz/.zip skill package into dest, which must exist and be empty, and returns the tree digest of what it wrote.
// The archive is read and checked completely (§4, §5) before anything is written: every refused input writes nothing. The packaging root is
// removed by §4.6 (exact-case SKILL.md only), so Directory(dest) equals the returned digest. Files are written read-only (0444), created
// exclusively; the directories they need are created 0755.
func Unpack(archive, dest string) (string, error) {
	return UnpackLimits(archive, dest, DefaultLimits())
}

// UnpackLimits is Unpack with explicit limits.
func UnpackLimits(archive, dest string, lim Limits) (string, error) {
	st, err := os.Lstat(dest)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("unpack destination %s is not a directory", dest)
	}
	if ents, err := os.ReadDir(dest); err != nil {
		return "", err
	} else if len(ents) > 0 {
		return "", fmt.Errorf("unpack destination %s is not empty", dest)
	}
	files, err := readArchive(archive, lim)
	if err != nil {
		return "", err
	}
	for _, f := range files {
		out := filepath.Join(dest, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return "", err
		}
		w, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
		if err != nil {
			return "", err
		}
		_, err = w.Write(f.data)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return "", err
		}
	}
	return frame(files, nil)
}

// readArchive selects the form by suffix (§5: case-insensitive, never by content), reads every member and returns the sorted tree.
func readArchive(archive string, lim Limits) ([]treeFile, error) {
	lower := strings.ToLower(archive)
	var tgz bool
	switch {
	case strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		tgz = true
	case strings.HasSuffix(lower, ".zip"):
	default:
		return nil, refuse(RefusalUnsupportedFormat, "package must be a .tgz, .tar.gz or .zip archive")
	}
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, refuse(RefusalInvalidArchive, "the archive is not a regular file")
	}
	if st.Size() > lim.MaxArchiveBytes {
		return nil, refuse(RefusalLimitExceeded, "archive exceeds %d bytes", lim.MaxArchiveBytes)
	}
	b := newTreeBuilder(lim)
	if tgz {
		err = readTGZ(f, b)
	} else {
		err = readZIP(f, st.Size(), b)
	}
	if err != nil {
		return nil, err
	}
	return b.finish(true)
}

// readTGZ reads a (multistream) gzip tar stream (§5.1). Go's archive/tar verifies header checksums, refuses a zero block followed by data,
// applies pax path/size records, GNU long names and the ustar prefix, maps the V7 NUL typeflag to a regular file (or a directory for a name
// ending in '/'), and stops reading at the end-of-archive marker, so trailing data is never read.
func readTGZ(r io.Reader, b *treeBuilder) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return refuse(RefusalInvalidArchive, "not a gzip stream: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return refuse(RefusalInvalidArchive, "tar: %v", err)
		}
		switch h.Typeflag {
		case tar.TypeXGlobalHeader:
			return refuse(RefusalPaxGlobalHeader, "pax global header")
		case tar.TypeDir:
			if h.Size != 0 {
				return refuse(RefusalUnsafePath, "directory member %q declares data", h.Name)
			}
			if err := b.addDir(h.Name); err != nil {
				return err
			}
		case tar.TypeReg:
			for k := range h.PAXRecords {
				if strings.HasPrefix(k, "GNU.sparse.") {
					return refuse(RefusalNonRegular, "sparse member %q", h.Name)
				}
			}
			p, err := b.addFile(h.Name, h.Size)
			if err != nil {
				return err
			}
			data, err := b.readMember(p, h.Size, tr)
			if err != nil {
				return err
			}
			b.files = append(b.files, treeFile{path: p, data: data})
		default:
			return refuse(RefusalNonRegular, "member %q has typeflag %q", h.Name, h.Typeflag)
		}
	}
}

// zip constants
const (
	zipCentralSig = 0x02014b50
	zipLocalSig   = 0x04034b50
	zipEndSig     = 0x06054b50
	zipEnd64Sig   = 0x06064b50
	zipLoc64Sig   = 0x07064b50
)

type zipCentral struct {
	name     []byte
	creator  uint16 // high byte of "version made by"
	flags    uint16
	method   uint16
	extAttr  uint32
	usize    uint64
	localOff uint64
}

// readZIP reads a zip archive (§5.2). The central directory is parsed here as well as by archive/zip: Go does not expose the local header
// offsets, and the local header name must equal the central one byte for byte.
func readZIP(f io.ReaderAt, size int64, b *treeBuilder) error {
	cd, base, err := parseCentralDirectory(f, size, b.lim.MaxEntries)
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(f, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return refuse(RefusalInvalidArchive, "zip: %v", err)
	}
	if len(zr.File) != len(cd) {
		return refuse(RefusalInvalidArchive, "zip: central directory has %d entries, the reader found %d", len(cd), len(zr.File))
	}
	for i, e := range cd {
		zf := zr.File[i]
		if zf.Name != string(e.name) {
			return refuse(RefusalInvalidArchive, "zip: central directory entry %d is ambiguous", i)
		}
		var lh [30]byte
		if _, err := f.ReadAt(lh[:], base+int64(e.localOff)); err != nil || binary.LittleEndian.Uint32(lh[0:]) != zipLocalSig {
			return refuse(RefusalInvalidArchive, "zip: no local header for %q", e.name)
		}
		ln := make([]byte, binary.LittleEndian.Uint16(lh[26:]))
		if _, err := f.ReadAt(ln, base+int64(e.localOff)+30); err != nil || !bytes.Equal(ln, e.name) {
			return refuse(RefusalZipNameMismatch, "zip: local header name %q differs from central directory name %q", ln, e.name)
		}
		if e.flags&0x1 != 0 {
			return refuse(RefusalZipEncrypted, "zip: entry %q is encrypted", e.name)
		}
		name := string(e.name)
		if e.flags&0x800 != 0 {
			if !utf8.ValidString(name) {
				return refuse(RefusalInvalidNameEncoding, "zip: entry name %q is flagged UTF-8 but is not", name)
			}
		} else {
			for _, c := range e.name {
				if c >= 0x80 {
					return refuse(RefusalInvalidNameEncoding, "zip: non-ASCII entry name %q without the UTF-8 flag", name)
				}
			}
		}
		unixCreator := e.creator == 3 || e.creator == 19
		dosCreator := e.creator == 0 || e.creator == 11 || e.creator == 14
		unixType := (e.extAttr >> 16) & 0xF000
		if strings.HasSuffix(name, "/") {
			if (unixCreator && unixType != 0 && unixType != 0x4000) || e.usize != 0 {
				return refuse(RefusalUnsafePath, "zip: directory entry %q has data or a non-directory type", name)
			}
			if err := b.addDir(name); err != nil {
				return err
			}
			continue
		}
		if unixCreator && unixType != 0 && unixType != 0x8000 {
			return refuse(RefusalNonRegular, "zip: entry %q has a non-regular Unix type", name)
		}
		if dosCreator && e.extAttr&0x10 != 0 {
			return refuse(RefusalNonRegular, "zip: entry %q has the MS-DOS directory attribute", name)
		}
		if e.method != zip.Store && e.method != zip.Deflate {
			return refuse(RefusalZipUnsupportedMethod, "zip: entry %q uses compression method %d", name, e.method)
		}
		if e.usize > uint64(1<<62) {
			return refuse(RefusalLimitExceeded, "zip: entry %q is too large", name)
		}
		p, err := b.addFile(name, int64(e.usize))
		if err != nil {
			return err
		}
		rc, err := zf.Open()
		if err != nil {
			return refuse(RefusalInvalidArchive, "zip: %q: %v", name, err)
		}
		data, err := b.readMember(p, int64(e.usize), rc) // reading to EOF makes archive/zip check the CRC
		_ = rc.Close()
		if err != nil {
			return err
		}
		b.files = append(b.files, treeFile{path: p, data: data})
	}
	return nil
}

// parseCentralDirectory finds the end record (zip64 included) and parses every central directory header. It mirrors archive/zip's choice of
// base offset (data prepended to the archive) so both parsers read the same entries.
func parseCentralDirectory(f io.ReaderAt, size int64, maxEntries int) ([]zipCentral, int64, error) {
	bad := func(what string) ([]zipCentral, int64, error) {
		return nil, 0, refuse(RefusalInvalidArchive, "zip: %s", what)
	}
	tailLen := int64(22 + 65535)
	if tailLen > size {
		tailLen = size
	}
	tail := make([]byte, tailLen)
	if _, err := f.ReadAt(tail, size-tailLen); err != nil && !errors.Is(err, io.EOF) {
		return bad("cannot read the end of the archive")
	}
	end := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:]) == zipEndSig && i+22+int(binary.LittleEndian.Uint16(tail[i+20:])) <= len(tail) {
			end = i
			break
		}
	}
	if end < 0 {
		return bad("no end of central directory record")
	}
	endOff := size - tailLen + int64(end)
	rec := tail[end:]
	records := uint64(binary.LittleEndian.Uint16(rec[10:]))
	dirSize := uint64(binary.LittleEndian.Uint32(rec[12:]))
	dirOff := uint64(binary.LittleEndian.Uint32(rec[16:]))
	if records == 0xffff || dirSize == 0xffffffff || dirOff == 0xffffffff {
		var loc [20]byte
		if endOff >= 20 {
			if _, err := f.ReadAt(loc[:], endOff-20); err == nil && binary.LittleEndian.Uint32(loc[:]) == zipLoc64Sig {
				off64 := int64(binary.LittleEndian.Uint64(loc[8:]))
				var e64 [56]byte
				if off64 < 0 || off64 > size-56 {
					return bad("bad zip64 end record offset")
				}
				if _, err := f.ReadAt(e64[:], off64); err != nil || binary.LittleEndian.Uint32(e64[:]) != zipEnd64Sig {
					return bad("bad zip64 end record")
				}
				records = binary.LittleEndian.Uint64(e64[32:])
				dirSize = binary.LittleEndian.Uint64(e64[40:])
				dirOff = binary.LittleEndian.Uint64(e64[48:])
				endOff = off64
			}
		}
	}
	if records > uint64(maxEntries) {
		return nil, 0, refuse(RefusalLimitExceeded, "zip: more than %d entries", maxEntries)
	}
	if dirSize > uint64(size) || dirOff > uint64(size) {
		return bad("central directory out of range")
	}
	base := endOff - int64(dirSize) - int64(dirOff)
	if o := base + int64(dirOff); o < 0 || o >= size {
		if !(records == 0 && o == endOff) {
			return bad("central directory out of range")
		}
	}
	if base > 0 { // archive/zip: prefer base 0 when a central header is found there
		var sig [4]byte
		if _, err := f.ReadAt(sig[:], int64(dirOff)); err == nil && binary.LittleEndian.Uint32(sig[:]) == zipCentralSig {
			base = 0
		}
	}
	off := base + int64(dirOff)
	out := make([]zipCentral, 0, records)
	for i := uint64(0); i < records; i++ {
		var h [46]byte
		if _, err := f.ReadAt(h[:], off); err != nil || binary.LittleEndian.Uint32(h[:]) != zipCentralSig {
			return bad("malformed central directory header")
		}
		nl, el, cl := int64(binary.LittleEndian.Uint16(h[28:])), int64(binary.LittleEndian.Uint16(h[30:])), int64(binary.LittleEndian.Uint16(h[32:]))
		var e zipCentral
		e.creator = binary.LittleEndian.Uint16(h[4:]) >> 8
		e.flags = binary.LittleEndian.Uint16(h[8:])
		e.method = binary.LittleEndian.Uint16(h[10:])
		usize32 := binary.LittleEndian.Uint32(h[24:])
		csize32 := binary.LittleEndian.Uint32(h[20:])
		e.usize = uint64(usize32)
		e.extAttr = binary.LittleEndian.Uint32(h[38:])
		e.localOff = uint64(binary.LittleEndian.Uint32(h[42:]))
		buf := make([]byte, nl+el)
		if _, err := f.ReadAt(buf, off+46); err != nil {
			return bad("truncated central directory")
		}
		e.name = buf[:nl]
		extra := buf[nl:]
		for len(extra) >= 4 {
			id, sz := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
			if 4+sz > len(extra) {
				break
			}
			if id == 0x0001 {
				d := extra[4 : 4+sz]
				take := func() (uint64, bool) {
					if len(d) < 8 {
						return 0, false
					}
					v := binary.LittleEndian.Uint64(d)
					d = d[8:]
					return v, true
				}
				var ok bool
				if usize32 == 0xffffffff {
					if e.usize, ok = take(); !ok {
						return bad("malformed zip64 extra field")
					}
				}
				if csize32 == 0xffffffff {
					if _, ok = take(); !ok {
						return bad("malformed zip64 extra field")
					}
				}
				if e.localOff == 0xffffffff {
					if e.localOff, ok = take(); !ok {
						return bad("malformed zip64 extra field")
					}
				}
			}
			extra = extra[4+sz:]
		}
		if e.localOff > uint64(size) {
			return bad("local header offset out of range")
		}
		out = append(out, e)
		off += 46 + nl + el + cl
	}
	return out, base, nil
}
