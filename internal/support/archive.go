// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"regexp"
	"strings"
)

// The content of a bundle is a gzip stream of records: type (1 byte) | length (4 bytes, big endian) | payload. It holds plain files with a name and nothing else:
// no links, no devices, no owners and no modes, so that a reader has none of them to refuse. (A tar needs the size of a file before the file, which here would mean
// the unprotected text on the disk of the SBC first.)
const (
	recFile = 'F' // a file begins: its name
	recData = 'D' // a part of it
	recEnd  = 'E' // it ends: FileInfo
	recDone = 'Z' // the archive ends

	chunkSize  = 64 << 10
	maxRecord  = 1 << 20
	maxFiles   = 1000
	maxContent = 4 << 30
)

// FileInfo is what is known of a file at its end.
type FileInfo struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

var fileName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63}){0,3}$`)

// deviceName are the names that are no files on Windows, with any extension.
var deviceName = regexp.MustCompile(`^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)`)

// ValidFileName says whether a file of a bundle may have this name: it stays below the folder it is written to, on every system.
func ValidFileName(n string) bool {
	if !fileName.MatchString(n) {
		return false
	}
	for _, s := range strings.Split(n, "/") {
		if deviceName.MatchString(s) || strings.HasSuffix(s, ".") {
			return false
		}
	}
	return true
}

// Archive writes the files of a bundle one after the other.
type Archive struct {
	z    *gzip.Writer
	seen map[string]bool
	cur  *archiveFile
	err  error
}

// NewArchive starts an archive on w.
func NewArchive(w io.Writer) *Archive {
	return &Archive{z: gzip.NewWriter(w), seen: map[string]bool{}}
}

func (a *Archive) record(kind byte, p []byte) error {
	if a.err != nil {
		return a.err
	}
	h := append([]byte{kind}, binary.BigEndian.AppendUint32(nil, uint32(len(p)))...) //nolint:gosec // at most chunkSize or a name
	if _, a.err = a.z.Write(h); a.err == nil {
		_, a.err = a.z.Write(p)
	}
	return a.err
}

type archiveFile struct {
	a    *Archive
	name string
	n    int64
	h    hash.Hash
}

// Create begins a file; the one before it must be closed.
func (a *Archive) Create(name string) (io.WriteCloser, error) {
	switch {
	case a.cur != nil:
		return nil, errors.New("support: a file is open")
	case !ValidFileName(name) || a.seen[name] || len(a.seen) >= maxFiles:
		return nil, fmt.Errorf("support: %q cannot be the name of a file here", name)
	}
	if err := a.record(recFile, []byte(name)); err != nil {
		return nil, err
	}
	a.seen[name] = true
	a.cur = &archiveFile{a: a, name: name, h: sha256.New()}
	return a.cur, nil
}

func (f *archiveFile) Write(p []byte) (int, error) {
	if f.a.cur != f {
		return 0, errors.New("support: the file is closed")
	}
	done := 0
	for len(p) > 0 {
		n := min(len(p), chunkSize)
		if err := f.a.record(recData, p[:n]); err != nil {
			return done, err
		}
		_, _ = f.h.Write(p[:n])
		p, done, f.n = p[n:], done+n, f.n+int64(n)
	}
	return done, nil
}

func (f *archiveFile) Close() error {
	if f.a.cur != f {
		return nil
	}
	f.a.cur = nil
	b, err := json.Marshal(FileInfo{Name: f.name, Bytes: f.n, SHA256: hex.EncodeToString(f.h.Sum(nil))})
	if err != nil {
		return err
	}
	return f.a.record(recEnd, b)
}

// Close writes the end of the archive.
func (a *Archive) Close() error {
	if a.cur != nil {
		if err := a.cur.Close(); err != nil {
			return err
		}
	}
	if err := a.record(recDone, nil); err != nil {
		return err
	}
	return a.z.Close()
}

// ErrContent is a content that is not what an SBC writes. Whoever has the public key can seal anything, so this is not only damage.
var ErrContent = errors.New("support: the content is not one that this product writes")

// ReadLimits bound what is taken from a content: it is untrusted.
type ReadLimits struct {
	Files int
	Bytes int64 // of all files together
}

// DefaultReadLimits is more than an SBC puts into a bundle.
func DefaultReadLimits() ReadLimits { return ReadLimits{Files: maxFiles, Bytes: maxContent} }

// ReadArchive reads a content to its end. create gives the place for each file, whose name was checked; what it gives is closed when the file ended and its length and
// sum were right. An error of the bundle below (a changed or cut file) comes through as it is.
func ReadArchive(r io.Reader, lim ReadLimits, create func(name string) (io.WriteCloser, error)) ([]FileInfo, error) {
	src := bufio.NewReader(r) // gzip takes a reader of bytes as it is, and so leaves in it what stands behind its end
	z, err := gzip.NewReader(src)
	if err != nil {
		return nil, contentError(err)
	}
	z.Multistream(false)
	b := bufio.NewReaderSize(z, chunkSize)
	var out []FileInfo
	seen, dirs := map[string]bool{}, map[string]bool{}
	left := lim.Bytes
	buf := make([]byte, maxRecord)
	next := func() (byte, []byte, error) {
		var h [5]byte
		if _, err := io.ReadFull(b, h[:]); err != nil {
			return 0, nil, contentError(err)
		}
		n := binary.BigEndian.Uint32(h[1:])
		if n > maxRecord {
			return 0, nil, ErrContent
		}
		if _, err := io.ReadFull(b, buf[:n]); err != nil {
			return 0, nil, contentError(err)
		}
		return h[0], buf[:n], nil
	}
	for {
		kind, p, err := next()
		if err != nil {
			return out, err
		}
		if kind == recDone {
			if len(p) != 0 {
				return out, ErrContent
			}
			if _, err := b.ReadByte(); !errors.Is(err, io.EOF) {
				return out, contentError(err)
			}
			if _, err := src.ReadByte(); !errors.Is(err, io.EOF) { // to the end mark of the bundle, with nothing before it
				return out, contentError(err)
			}
			return out, nil
		}
		name := string(p)
		if kind != recFile || !ValidFileName(name) || seen[name] || dirs[name] || len(out) >= lim.Files {
			return out, ErrContent
		}
		for i, c := range name {
			if c == '/' {
				if seen[name[:i]] { // a file and a folder of one name
					return out, ErrContent
				}
				dirs[name[:i]] = true
			}
		}
		seen[name] = true
		info, n, err := readFile(next, name, left, create)
		if err != nil {
			return out, err
		}
		left -= n
		out = append(out, info)
	}
}

func readFile(next func() (byte, []byte, error), name string, left int64, create func(string) (io.WriteCloser, error)) (info FileInfo, n int64, err error) {
	w, err := create(name)
	if err != nil {
		return info, 0, err
	}
	defer func() {
		if cerr := w.Close(); err == nil {
			err = cerr
		}
	}()
	sum := sha256.New()
	for {
		kind, p, err := next()
		if err != nil {
			return info, n, err
		}
		switch kind {
		case recData:
			if len(p) == 0 { // one is never written, and as many as there are would count for nothing
				return info, n, ErrContent
			}
			if n += int64(len(p)); n > left {
				return info, n, fmt.Errorf("%w: it is larger than any bundle", ErrContent)
			}
			_, _ = sum.Write(p)
			if _, err := w.Write(p); err != nil {
				return info, n, err
			}
		case recEnd:
			if json.Unmarshal(p, &info) != nil || info.Name != name || info.Bytes != n || info.SHA256 != hex.EncodeToString(sum.Sum(nil)) {
				return info, n, ErrContent
			}
			return info, n, nil
		default:
			return info, n, ErrContent
		}
	}
}

// contentError keeps what the bundle said and turns what gzip and the records said into ErrContent.
func contentError(err error) error {
	if errors.Is(err, ErrDamaged) || errors.Is(err, ErrCut) {
		return err
	}
	return ErrContent
}
