// SPDX-License-Identifier: AGPL-3.0-only

// Package sshkey reads one SSH public key and writes it again from what was read. A line of authorized_keys can hold options that run a command, and a comment can hold anything:
// so nothing of a line that was typed or uploaded is ever written to a file sshd reads. Certificates, DSA and short RSA keys are refused.
package sshkey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"strings"
)

// MaxLine is the longest key that is taken (an RSA key of 16384 bits has about 2800 characters).
const MaxLine = 8192

const (
	minRSA     = 3072
	maxRSA     = 16384
	maxComment = 64
)

// Errors.
var (
	// ErrPrivate is the answer to a private key. The caller must neither log nor keep what was given.
	ErrPrivate = errors.New("this is a private key: never paste that here. Give the public key, the file that ends in .pub")
	ErrForm    = errors.New("this is not one SSH public key: give one line that starts with, for example, ssh-ed25519")
	ErrOptions = errors.New("a key is given without options: the line must start with the type of the key")
	ErrType    = errors.New("this type of key is not taken: use ed25519, ECDSA (P-256, P-384, P-521), RSA from 3072 bits, or a security key (sk-)")
	ErrWeak    = errors.New("an RSA key must have 3072 to 16384 bits")
)

// Key is a public key that was read.
type Key struct {
	Type    string
	Blob    []byte // the key as SSH writes it, made again from its numbers
	Comment string // printable, for people only
}

// Line is the key as authorized_keys has it, without options and comment.
func (k Key) Line() string { return k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob) }

// Fingerprint is the SHA256 fingerprint as ssh-keygen shows it.
func (k Key) Fingerprint() string {
	h := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// ValidFingerprint says whether s has the form of a fingerprint.
func ValidFingerprint(s string) bool {
	b, ok := strings.CutPrefix(s, "SHA256:")
	if !ok || len(b) != 43 {
		return false
	}
	h, err := base64.RawStdEncoding.Strict().DecodeString(b)
	return err == nil && len(h) == sha256.Size
}

var curves = map[string]struct {
	name  string
	curve ecdh.Curve
}{
	"ecdsa-sha2-nistp256":                {"nistp256", ecdh.P256()},
	"ecdsa-sha2-nistp384":                {"nistp384", ecdh.P384()},
	"ecdsa-sha2-nistp521":                {"nistp521", ecdh.P521()},
	"sk-ecdsa-sha2-nistp256@openssh.com": {"nistp256", ecdh.P256()},
}

// Parse reads one public key. A final line end is allowed, a second line is not.
func Parse(text string) (Key, error) {
	up := strings.ToUpper(text)
	if strings.Contains(up, "PRIVATE KEY") || strings.Contains(up, "PUTTY-USER-KEY-FILE") {
		return Key{}, ErrPrivate
	}
	text = strings.TrimRight(text, "\r\n")
	if len(text) == 0 || len(text) > MaxLine || strings.ContainsAny(text, "\r\n\x00") {
		return Key{}, ErrForm
	}
	f := strings.Fields(text)
	if len(f) < 2 {
		return Key{}, ErrForm
	}
	_, ec := curves[f[0]]
	if !ec && f[0] != "ssh-ed25519" && f[0] != "ssh-rsa" && f[0] != "sk-ssh-ed25519@openssh.com" {
		switch {
		case f[0] == "ssh-dss" || strings.Contains(f[0], "-cert-v"):
			return Key{}, ErrType
		case strings.Contains(text, " ssh-") || strings.Contains(text, " ecdsa-") || strings.Contains(text, " sk-"):
			return Key{}, ErrOptions
		}
		return Key{}, ErrForm
	}
	in, err := base64.StdEncoding.Strict().DecodeString(f[1])
	if err != nil {
		return Key{}, ErrForm
	}
	blob, err := rewrite(f[0], in)
	if err != nil {
		return Key{}, err
	}
	return Key{Type: f[0], Blob: blob, Comment: CleanComment(strings.Join(f[2:], " "))}, nil
}

// CleanComment keeps of a comment what is safe wherever it is shown: letters, digits, spaces and a few signs.
func CleanComment(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" @._-+", r):
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= maxComment {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) next() []byte {
	if len(r.b) < 4 {
		r.bad = true
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(len(r.b)-4) { //nolint:gosec // at least 4, see above
		r.bad = true
		return nil
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v
}

func put(b *bytes.Buffer, v []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(v))) //nolint:gosec // at most MaxLine bytes
	b.Write(n[:])
	b.Write(v)
}

func putInt(b *bytes.Buffer, n *big.Int) {
	v := n.Bytes()
	if len(v) > 0 && v[0]&0x80 != 0 {
		v = append([]byte{0}, v...)
	}
	put(b, v)
}

func rewrite(typ string, in []byte) ([]byte, error) {
	r := &reader{b: in}
	if string(r.next()) != typ {
		return nil, ErrForm
	}
	var out bytes.Buffer
	put(&out, []byte(typ))
	switch c, ec := curves[typ]; {
	case ec:
		name, point := r.next(), r.next()
		if string(name) != c.name {
			return nil, ErrForm
		}
		k, err := c.curve.NewPublicKey(point) // refuses a point that is not on the curve
		if err != nil {
			return nil, ErrForm
		}
		put(&out, []byte(c.name))
		put(&out, k.Bytes())
	case typ == "ssh-rsa":
		e, n := r.next(), r.next()
		if r.bad || len(e) > 8 || len(e) == 0 || e[0]&0x80 != 0 || len(n) == 0 || n[0]&0x80 != 0 {
			return nil, ErrForm
		}
		ei, ni := new(big.Int).SetBytes(e), new(big.Int).SetBytes(n)
		if ei.Bit(0) == 0 || ei.Cmp(big.NewInt(3)) < 0 || ni.Bit(0) == 0 {
			return nil, ErrForm
		}
		if ni.BitLen() < minRSA || ni.BitLen() > maxRSA {
			return nil, ErrWeak
		}
		putInt(&out, ei)
		putInt(&out, ni)
	default: // the two kinds of ed25519
		p := r.next()
		if len(p) != 32 {
			return nil, ErrForm
		}
		put(&out, p)
	}
	if strings.HasPrefix(typ, "sk-") {
		app := r.next()
		if len(app) == 0 || len(app) > 255 || strings.ContainsFunc(string(app), func(c rune) bool { return c < '!' || c > '~' }) {
			return nil, ErrForm
		}
		put(&out, app)
	}
	if r.bad || len(r.b) != 0 {
		return nil, ErrForm
	}
	return out.Bytes(), nil
}
