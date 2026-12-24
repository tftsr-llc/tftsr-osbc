// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func testKey(t *testing.T) (PublicKey, Unwrap) {
	t.Helper()
	k, err := ParseKey(testPub(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("testdata/support-test.key")
	if err != nil {
		t.Fatal(err)
	}
	u, err := PrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return k, u
}

func sealed(t *testing.T, text []byte) []byte {
	t.Helper()
	k, _ := testKey(t)
	var b bytes.Buffer
	w, err := Seal(&b, k, "1.2.3", now)
	if err != nil {
		t.Fatal(err)
	}
	for p := text; len(p) > 0; { // in uneven writes
		n := min(len(p), 7001)
		if _, err := w.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func open(t *testing.T, b []byte) ([]byte, error) {
	t.Helper()
	_, u := testKey(t)
	r, err := Open(bytes.NewReader(b), u)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func opens(t *testing.T, k PublicKey, private []byte) bool {
	t.Helper()
	u, err := PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if _, err := Seal(&b, k, "1", now); err != nil {
		t.Fatal(err)
	}
	_, err = Open(&b, u)
	return err == nil
}

func content(n int) []byte { return bytes.Repeat([]byte("0123456789abcdef"), n/16+1)[:n] }

// pieces splits a bundle into its head and its pieces.
func pieces(t *testing.T, b []byte) (head []byte, ps [][]byte) {
	t.Helper()
	n := len(magic) + 4 + int(binary.BigEndian.Uint32(b[len(magic):]))
	head, b = b[:n], b[n:]
	for len(b) > 0 {
		l := 4 + int(binary.BigEndian.Uint32(b)&^lastPiece) + 16
		ps = append(ps, b[:l])
		b = b[l:]
	}
	return head, ps
}

func join(head []byte, ps ...[]byte) []byte {
	return append(bytes.Clone(head), bytes.Join(ps, nil)...)
}

func TestABundleOpensToWhatWasSealed(t *testing.T) {
	for _, n := range []int{0, 1, pieceSize - 1, pieceSize, pieceSize + 1, 3 * pieceSize, 3*pieceSize + 5} {
		b := sealed(t, content(n))
		if got, err := open(t, b); err != nil || !bytes.Equal(got, content(n)) {
			t.Fatalf("%d bytes: %d back, %v", n, len(got), err)
		}
		if n > 100 && bytes.Contains(b, content(48)) {
			t.Fatalf("%d bytes: the content can be read in the file", n)
		}
	}
}

func TestTheHeaderTellsNothingOfTheCustomer(t *testing.T) {
	h, _, err := ReadHeader(bytes.NewReader(sealed(t, content(10))))
	if err != nil || h.KeyID != "test-v1" || h.Version != "1.2.3" || h.Created != "2026-12-23T10:00:00Z" || h.Format != 1 {
		t.Fatalf("%+v %v", h, err)
	}
	k, _ := testKey(t)
	for _, v := range []string{"", "1.2 for example.org", "a/b", strings.Repeat("1", 65)} {
		if _, err := Seal(io.Discard, k, v, now); err == nil {
			t.Errorf("version %q was taken", v)
		}
	}
}

func TestEveryChangeOfABundleIsNoticed(t *testing.T) {
	text := content(3*pieceSize + 100)
	b := sealed(t, text)
	head, ps := pieces(t, b)
	if len(ps) != 4 {
		t.Fatalf("%d pieces", len(ps))
	}
	_, other := pieces(t, sealed(t, text))
	asLast := bytes.Clone(ps[2])
	asLast[0] |= 0x80
	notLast := bytes.Clone(ps[3])
	notLast[0] &^= 0x80
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"the last piece is missing":       {join(head, ps[0], ps[1], ps[2]), ErrCut},
		"cut inside a piece":              {b[:len(b)-1], ErrCut},
		"only the head":                   {head, ErrCut},
		"a piece left out":                {join(head, ps[0], ps[2], ps[3]), ErrDamaged},
		"two pieces changed over":         {join(head, ps[1], ps[0], ps[2], ps[3]), ErrDamaged},
		"a piece twice":                   {join(head, ps[0], ps[0], ps[1], ps[2], ps[3]), ErrDamaged},
		"a piece of another bundle":       {join(head, ps[0], other[1], ps[2], ps[3]), ErrDamaged},
		"the end of another bundle":       {join(head, ps[0], ps[1], ps[2], other[3]), ErrDamaged},
		"a middle piece as the last":      {join(head, ps[0], ps[1], asLast), ErrDamaged},
		"the last piece as a middle one":  {join(head, ps[0], ps[1], ps[2], notLast), ErrDamaged},
		"something behind the end":        {append(bytes.Clone(b), 0), ErrDamaged},
		"a whole bundle behind the end":   {append(bytes.Clone(b), b...), ErrDamaged},
		"nothing":                         {nil, ErrNotBundle},
		"another file":                    {[]byte("PK\x03\x04 something else entirely"), ErrNotBundle},
		"a header longer than any header": {append([]byte(magic), 0xff, 0xff, 0xff, 0xff), ErrNotBundle},
	} {
		if _, err := open(t, c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, not %v", name, err, c.want)
		}
	}
	for i := 0; i < len(b); i += 997 { // a bit anywhere
		x := bytes.Clone(b)
		x[i] ^= 1
		if _, err := open(t, x); err == nil {
			t.Fatalf("a bit changed at %d was not noticed", i)
		}
	}
}

// The version and the time are in clear; changed, the bundle does not open.
func TestTheHeaderIsAuthenticated(t *testing.T) {
	b := sealed(t, content(100))
	for from, to := range map[string]string{`"version":"1.2.3"`: `"version":"1.2.4"`, "2026-12-23": "2026-12-22", "test-v1": "test-v2"} {
		x := bytes.Replace(b, []byte(from), []byte(to), 1)
		if bytes.Equal(x, b) {
			t.Fatalf("%s is not in the header", from)
		}
		if _, err := open(t, x); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s changed: %v", from, err)
		}
	}
}

func TestAnotherKeyDoesNotOpenIt(t *testing.T) {
	b := sealed(t, content(100))
	if _, err := Open(bytes.NewReader(b), func(Header) ([]byte, error) { return make([]byte, 32), nil }); err != nil {
		t.Fatal(err) // the key is found wrong at the first piece
	}
	r, _ := Open(bytes.NewReader(b), func(Header) ([]byte, error) { return make([]byte, 32), nil })
	if got, err := io.ReadAll(r); !errors.Is(err, ErrDamaged) || len(got) != 0 {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	if _, err := Open(bytes.NewReader(b), func(Header) ([]byte, error) { return make([]byte, 16), nil }); err == nil {
		t.Fatal("a short key was taken")
	}
}

type pulse struct{ n int }

func (p *pulse) Write(b []byte) (int, error) { p.n = max(p.n, len(b)); return len(b), nil }

func TestSealingKeepsLittleInMemory(t *testing.T) {
	k, _ := testKey(t)
	var out pulse
	w, err := Seal(&out, k, "1", now)
	if err != nil {
		t.Fatal(err)
	}
	buf := content(1 << 20)
	if n := testing.AllocsPerRun(5, func() {
		if _, err := w.Write(buf); err != nil {
			t.Fatal(err)
		}
	}); n > 200 {
		t.Errorf("%v allocations for 1 MiB", n)
	}
	if out.n > pieceSize+16 {
		t.Errorf("a write of %d bytes", out.n)
	}
}

func testPub(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/support-test.pub")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTheKeyFile(t *testing.T) {
	if _, err := Key(); err != nil {
		t.Fatalf("the key built in: %v", err)
	}
	good := testPub(t)
	k, err := ParseKey(good)
	if err != nil || !k.Test() || VaultVersion(k.ID) != 1 {
		t.Fatalf("%+v %v", k, err)
	}
	pemPart := good[strings.Index(good, "-----BEGIN"):]
	for name, s := range map[string]string{
		"no id": pemPart, "two ids": "Key-Id: a-v1\nKey-Id: b-v1\n" + pemPart, "an id with no version": "Key-Id: support\n" + pemPart,
		"no key": "Key-Id: a-v1\n", "two keys": good + pemPart, "not a key": "Key-Id: a-v1\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
	} {
		if _, err := ParseKey(s); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for id, want := range map[string]int{"support-v12": 12, "support-v0": 0, "x": 0, "a-v2-v3": 3} {
		if got := VaultVersion(id); got != want {
			t.Errorf("%s: version %d", id, got)
		}
	}
	b, err := os.ReadFile("testdata/support-test.key")
	if err != nil {
		t.Fatal(err)
	}
	if !opens(t, k, b) {
		t.Fatal("the test key does not open what is sealed for it")
	}
}
