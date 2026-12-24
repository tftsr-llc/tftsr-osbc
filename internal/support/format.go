// SPDX-License-Identifier: AGPL-3.0-only

// Package support is the encrypted support bundle (docs/SUPPORT-BUNDLE.md): one file with what support needs to find a fault, sealed on the SBC with a public key
// so that only the holder of the private key (it stays in Vault) can open it. This file is the format, for the SBC (Seal) and for support's tool (Open).
package support

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

// The file is:
//
//	magic (8 bytes) | length of the header (4 bytes, big endian) | header (JSON) | piece | piece | ... | last piece
//	a piece is: length of its text (4 bytes, big endian; the top bit is set on the last piece) | AES-256-GCM of the text (text and 16 bytes of tag)
//
// The nonce of a piece is its number (11 bytes) and 1 for the last piece, else 0: pieces cannot be left out, repeated, put in another order or taken for the last
// one. The additional data is the SHA-256 of everything before the first piece, so the header cannot be changed. The key is new for each bundle, so a nonce is
// never used twice with a key and a piece of one bundle is none of another.
const (
	magic      = "OSBCSUP1"
	Format     = 1
	pieceSize  = 64 << 10
	lastPiece  = uint32(1) << 31
	maxHeader  = 4 << 10
	contentKey = 32
	// maxPieces keeps the number of pieces inside its nonce and a bundle below any size this product makes (4 TiB).
	maxPieces = 1 << 26
)

// Errors of Open. What is wrong with a piece is not told apart: it was changed, or it is of another bundle.
var (
	ErrNotBundle = errors.New("support: this is not a support bundle")
	ErrDamaged   = errors.New("support: the bundle is damaged or was changed")
	ErrCut       = errors.New("support: the bundle is cut short: its end is missing")
)

// Header is what everybody can read of a bundle: enough to choose the key and to know how old the file is, and nothing about the customer.
type Header struct {
	Format  int    `json:"format"`
	KeyID   string `json:"key_id"`
	Version string `json:"version"`
	Created string `json:"created"`
	// WrappedKey is the key of the content under RSA-OAEP with SHA-256 and no label, which is what the decrypt of Vault's transit undoes.
	WrappedKey []byte `json:"wrapped_key"`
}

// Unwrap gives back the key of the content: with a private key, or by asking Vault.
type Unwrap func(h Header) ([]byte, error)

var (
	keyIDRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}-v[1-9][0-9]{0,4}$`)
	versionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$`)
)

func (h Header) check() error {
	if h.Format != Format {
		return fmt.Errorf("support: the bundle has format %d, this tool reads format %d", h.Format, Format)
	}
	if _, err := time.Parse(time.RFC3339, h.Created); err != nil || !keyIDRE.MatchString(h.KeyID) || !versionRE.MatchString(h.Version) || len(h.WrappedKey) < 256 || len(h.WrappedKey) > 1024 {
		return ErrNotBundle
	}
	return nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != contentKey {
		return nil, errors.New("support: the key of the content does not have the length of one")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func nonce(n uint64, last bool) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[3:11], n)
	if last {
		b[11] = 1
	}
	return b
}

// Writer seals what is written to it. Close writes the end mark: a bundle without it does not open.
type Writer struct {
	w    io.Writer
	aead cipher.AEAD
	ad   []byte
	buf  []byte
	n    uint64
	err  error
}

// Seal starts a bundle on w for the holder of the key.
func Seal(w io.Writer, k PublicKey, version string, now time.Time) (*Writer, error) {
	key := make([]byte, contentKey)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	defer clear(key)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, k.Key, key, nil)
	if err != nil {
		return nil, fmt.Errorf("support: %w", err)
	}
	h := Header{Format: Format, KeyID: k.ID, Version: version, Created: now.UTC().Format(time.RFC3339), WrappedKey: wrapped}
	if err := h.check(); err != nil {
		return nil, errors.New("support: the version or the id of the key cannot stand in a header")
	}
	hb, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if len(hb) > maxHeader {
		return nil, errors.New("support: the header is too long")
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	head := append([]byte(magic), binary.BigEndian.AppendUint32(nil, uint32(len(hb)))...) //nolint:gosec // at most maxHeader
	head = append(head, hb...)
	if _, err := w.Write(head); err != nil {
		return nil, err
	}
	ad := sha256.Sum256(head)
	return &Writer{w: w, aead: aead, ad: ad[:], buf: make([]byte, 0, pieceSize+aead.Overhead())}, nil
}

func (s *Writer) piece(last bool) error {
	if s.n >= maxPieces {
		return errors.New("support: the bundle is too long")
	}
	l := uint32(len(s.buf)) //nolint:gosec // at most pieceSize
	if last {
		l |= lastPiece
	}
	sealed := s.aead.Seal(s.buf[:0], nonce(s.n, last), s.buf, s.ad)
	if _, err := s.w.Write(binary.BigEndian.AppendUint32(nil, l)); err != nil {
		return err
	}
	if _, err := s.w.Write(sealed); err != nil {
		return err
	}
	s.n++
	s.buf = s.buf[:0]
	return nil
}

func (s *Writer) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	done := 0
	for len(p) > 0 {
		if len(s.buf) == pieceSize { // written only when more follows: the last piece is written by Close
			if s.err = s.piece(false); s.err != nil {
				return done, s.err
			}
		}
		n := min(len(p), pieceSize-len(s.buf))
		s.buf = append(s.buf, p[:n]...)
		p = p[n:]
		done += n
	}
	return done, nil
}

// Close writes the last piece. It does not close what is written to.
func (s *Writer) Close() error {
	if s.err != nil {
		return s.err
	}
	if s.err = s.piece(true); s.err != nil {
		return s.err
	}
	s.err = errors.New("support: the bundle is closed")
	return nil
}

// ReadHeader reads the clear part of a bundle. Nothing vouches for it until the first piece was opened with it.
func ReadHeader(r io.Reader) (Header, []byte, error) {
	fixed := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(r, fixed); err != nil || string(fixed[:len(magic)]) != magic {
		return Header{}, nil, ErrNotBundle
	}
	n := binary.BigEndian.Uint32(fixed[len(magic):])
	if n == 0 || n > maxHeader {
		return Header{}, nil, ErrNotBundle
	}
	hb := make([]byte, n)
	if _, err := io.ReadFull(r, hb); err != nil {
		return Header{}, nil, ErrCut
	}
	var h Header
	d := json.NewDecoder(bytes.NewReader(hb))
	d.DisallowUnknownFields()
	if err := d.Decode(&h); err != nil {
		return Header{}, nil, ErrNotBundle
	}
	if err := h.check(); err != nil {
		return Header{}, nil, err
	}
	return h, append(fixed, hb...), nil
}

// Reader gives the content of a bundle. Each piece is checked before any of it is given out; io.EOF comes only after the end mark, with nothing behind it.
type Reader struct {
	Header Header
	r      io.Reader
	aead   cipher.AEAD
	ad     []byte
	n      uint64
	text   []byte
	last   bool
	err    error
}

// Open starts to read a bundle, asking unwrap for its key.
func Open(r io.Reader, unwrap Unwrap) (*Reader, error) {
	h, head, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	key, err := unwrap(h)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	ad := sha256.Sum256(head)
	return &Reader{Header: h, r: r, aead: aead, ad: ad[:]}, nil
}

func (o *Reader) next() error {
	if o.last {
		if n, err := io.ReadFull(o.r, make([]byte, 1)); n != 0 {
			return ErrDamaged
		} else if !errors.Is(err, io.EOF) {
			return err
		}
		return io.EOF
	}
	var lb [4]byte
	if _, err := io.ReadFull(o.r, lb[:]); err != nil {
		return cutOr(err)
	}
	l := binary.BigEndian.Uint32(lb[:])
	last := l&lastPiece != 0
	l &^= lastPiece
	// every piece but the last is full, and only the only piece of an empty bundle is empty
	if l > pieceSize || (!last && l != pieceSize) || (l == 0 && o.n > 0) || o.n >= maxPieces {
		return ErrDamaged
	}
	sealed := make([]byte, int(l)+o.aead.Overhead())
	if _, err := io.ReadFull(o.r, sealed); err != nil {
		return cutOr(err)
	}
	text, err := o.aead.Open(sealed[:0], nonce(o.n, last), sealed, o.ad)
	if err != nil {
		return ErrDamaged
	}
	o.text, o.last = text, last
	o.n++
	return nil
}

func cutOr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrCut
	}
	return err
}

func (o *Reader) Read(p []byte) (int, error) {
	for len(o.text) == 0 {
		if o.err == nil {
			o.err = o.next()
		}
		if o.err != nil {
			return 0, o.err
		}
	}
	n := copy(p, o.text)
	o.text = o.text[n:]
	return n, nil
}
