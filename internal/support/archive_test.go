// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
)

type buffer struct{ bytes.Buffer }

func (*buffer) Close() error { return nil }

func readAll(b []byte, lim ReadLimits) (map[string]string, []FileInfo, error) {
	got := map[string]*buffer{}
	infos, err := ReadArchive(bytes.NewReader(b), lim, func(n string) (io.WriteCloser, error) {
		got[n] = &buffer{}
		return got[n], nil
	})
	out := map[string]string{}
	for n, g := range got {
		out[n] = g.String()
	}
	return out, infos, err
}

func TestAnArchiveGivesItsFilesBack(t *testing.T) {
	want := map[string]string{"about.json": "{}", "journal/osbc.txt": strings.Repeat("a line\n", 50000), "empty": ""}
	var b bytes.Buffer
	a := NewArchive(&b)
	for n, s := range want {
		w, err := a.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Create("another"); err == nil {
			t.Fatal("two files open")
		}
		if _, err := io.WriteString(w, s); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("x")); err == nil {
			t.Fatal("written to a closed file")
		}
	}
	for _, n := range []string{"about.json", "", "../x", "/x", "a/../b", "A", "a b", "a/b/c/d/e", "nul", "a/con.txt", "x.", "a//b", "a\\b", ".x", "a\nb"} {
		if _, err := a.Create(n); err == nil {
			t.Errorf("%q was taken as a name", n)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	got, infos, err := readAll(b.Bytes(), DefaultReadLimits())
	if err != nil || len(infos) != len(want) {
		t.Fatalf("%v %v", infos, err)
	}
	for n, s := range want {
		if got[n] != s {
			t.Errorf("%s: %d bytes", n, len(got[n]))
		}
	}
	if _, _, err := readAll(b.Bytes(), ReadLimits{Files: 2, Bytes: 1 << 20}); !errors.Is(err, ErrContent) {
		t.Errorf("too many files: %v", err)
	}
	if _, _, err := readAll(b.Bytes(), ReadLimits{Files: 9, Bytes: 1000}); !errors.Is(err, ErrContent) {
		t.Errorf("too many bytes: %v", err)
	}
}

// Whoever has the public key can seal what they like: the content is checked as if its writer wanted to harm the reader.
func TestAContentThatNoSBCWritesIsRefused(t *testing.T) {
	rec := func(k byte, p string) string {
		return string(binary.BigEndian.AppendUint32([]byte{k}, uint32(len(p)))) + p //nolint:gosec // short
	}
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	file := func(n string) string {
		return rec('F', n) + rec('E', `{"name":"`+n+`","bytes":0,"sha256":"`+empty+`"}`)
	}
	zip := func(s string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = io.WriteString(z, s)
		_ = z.Close()
		return b.Bytes()
	}
	if _, _, err := readAll(zip(file("a/b")+file("a/c/d")+file("b")+rec('Z', "")), DefaultReadLimits()); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"a path out of the folder":            zip(file("../../.ssh/authorized_keys") + rec('Z', "")),
		"an absolute path":                    zip(file("/etc/passwd") + rec('Z', "")),
		"a name twice":                        zip(file("a") + file("a") + rec('Z', "")),
		"a folder that is a file":             zip(file("a") + file("a/b") + rec('Z', "")),
		"a file that is a folder":             zip(file("a/b/c") + file("a/b") + rec('Z', "")),
		"no end":                              zip(file("a")),
		"something behind the end":            zip(file("a") + rec('Z', "") + "x"),
		"another stream behind it":            append(zip(file("a")+rec('Z', "")), zip("x")...),
		"a sum that is not right":             zip(rec('F', "a") + rec('D', "x") + rec('E', `{"name":"a","bytes":1,"sha256":"`+empty+`"}`) + rec('Z', "")),
		"a size that is not right":            zip(rec('F', "a") + rec('E', `{"name":"a","bytes":5,"sha256":"`+empty+`"}`) + rec('Z', "")),
		"a record longer than any":            zip("F\xff\xff\xff\xff"),
		"a record of data with nothing in it": zip(rec('F', "a") + rec('D', "") + rec('E', `{"name":"a","bytes":0,"sha256":"`+empty+`"}`) + rec('Z', "")),
		"an unknown record":                   zip(rec('L', "link") + rec('Z', "")),
		"data without a file":                 zip(rec('D', "x") + rec('Z', "")),
		"a file in a file":                    zip(rec('F', "a") + rec('F', "b") + rec('Z', "")),
		"not compressed":                      []byte("hello"),
		"nothing":                             nil,
		"a compressed stream cut short":       zip(file("a") + rec('Z', ""))[:20],
	} {
		if _, _, err := readAll(b, DefaultReadLimits()); !errors.Is(err, ErrContent) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDamageOfTheBundleComesThrough(t *testing.T) {
	k, u := testKey(t)
	var b bytes.Buffer
	s, err := Seal(&b, k, "1", now)
	if err != nil {
		t.Fatal(err)
	}
	a := NewArchive(s)
	w, _ := a.Create("a")
	noise := make([]byte, 300000)
	rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // only hard to compress
	for i := range noise {
		noise[i] = byte(rnd.Uint32()) //nolint:gosec // any bytes
	}
	_, _ = w.Write(noise)
	_ = w.Close()
	if a.Close() != nil || s.Close() != nil {
		t.Fatal("close")
	}
	read := func(b []byte) error {
		r, err := Open(bytes.NewReader(b), u)
		if err != nil {
			return err
		}
		_, err = ReadArchive(r, DefaultReadLimits(), func(string) (io.WriteCloser, error) { return &buffer{}, nil })
		return err
	}
	if err := read(b.Bytes()); err != nil {
		t.Fatal(err)
	}
	head, ps := pieces(t, b.Bytes())
	if len(ps) < 2 {
		t.Fatalf("%d pieces", len(ps))
	}
	if err := read(join(head, ps[0])); !errors.Is(err, ErrCut) {
		t.Errorf("cut: %v", err)
	}
	if err := read(append(b.Bytes(), 1)); !errors.Is(err, ErrDamaged) { // the content is whole; what is behind the end mark is seen all the same
		t.Errorf("longer: %v", err)
	}
}
