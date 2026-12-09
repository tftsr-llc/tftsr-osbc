// SPDX-License-Identifier: AGPL-3.0-only

package main

// SRTP for RTP only (RFC 3711): AES-128 in counter mode with an HMAC-SHA1 tag, keys by SDES (RFC 4568). The generator
// sends no RTCP, and there is no MKI, key lifetime or key derivation rate. Everything a packet needs is held in the
// context, so that protecting and checking a packet allocates nothing.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // HMAC-SHA1 is what the SRTP suite is made of
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"hash"
	"strconv"
	"strings"
)

type srtpSuite struct {
	name   string
	tagLen int
}

// The two suites differ only in how much of the same tag is sent.
var (
	suiteSHA1_80 = &srtpSuite{"AES_CM_128_HMAC_SHA1_80", 10}
	suiteSHA1_32 = &srtpSuite{"AES_CM_128_HMAC_SHA1_32", 4}
)

func suiteNamed(name string) *srtpSuite {
	for _, s := range []*srtpSuite{suiteSHA1_80, suiteSHA1_32} {
		if s.name == name {
			return s
		}
	}
	return nil
}

const (
	maxTag     = 10
	masterKey  = 16
	masterSalt = 14
)

// srtpKey is a master key followed by its master salt, as SDES carries them.
type srtpKey [masterKey + masterSalt]byte

func newSRTPKey() (k srtpKey) {
	_, _ = rand.Read(k[:]) // never returns an error
	return k
}

// deriveSessionKeys is the key derivation of RFC 3711 4.3 with a derivation rate of 0.
func deriveSessionKeys(k srtpKey) (enc [16]byte, auth [sha1.Size]byte, salt [masterSalt]byte) {
	block, err := aes.NewCipher(k[:masterKey])
	if err != nil {
		panic(err) // the length is fixed
	}
	derive := func(label byte, out []byte) {
		var iv [aes.BlockSize]byte
		copy(iv[:], k[masterKey:])
		iv[7] ^= label
		cipher.NewCTR(block, iv[:]).XORKeyStream(out, out)
	}
	derive(0, enc[:])
	derive(1, auth[:])
	derive(2, salt[:])
	return enc, auth, salt
}

// srtpContext is one direction of one stream. It is not safe for use by more than one goroutine.
type srtpContext struct {
	block  cipher.Block
	mac    hash.Hash
	salt   [masterSalt]byte
	tagLen int

	// the packet index is the rollover counter and the sequence number (RFC 3711 3.3.1)
	roc  uint32
	last uint16
	seen bool

	counter, keystream [aes.BlockSize]byte
	rocBytes           [4]byte
	sum                [sha1.Size]byte
}

func newSRTPContext(k srtpKey, s *srtpSuite) *srtpContext {
	enc, auth, salt := deriveSessionKeys(k)
	block, err := aes.NewCipher(enc[:])
	if err != nil {
		panic(err) // the length is fixed
	}
	return &srtpContext{block: block, mac: hmac.New(sha1.New, auth[:]), salt: salt, tagLen: s.tagLen}
}

// rtpHeaderLength is the length of the part that is not encrypted: header, CSRCs and extension.
func rtpHeaderLength(p []byte) (int, bool) {
	if len(p) < 12 {
		return 0, false
	}
	n := 12 + 4*int(p[0]&0x0f)
	if p[0]&0x10 != 0 {
		if len(p) < n+4 {
			return 0, false
		}
		n += 4 + 4*int(binary.BigEndian.Uint16(p[n+2:]))
	}
	return n, n <= len(p)
}

// guess is the rollover counter a packet with this sequence number most likely belongs to.
func (c *srtpContext) guess(seq uint16) uint32 {
	switch {
	case !c.seen:
		return c.roc
	case c.last < 0x8000 && int(seq)-int(c.last) > 0x8000:
		return c.roc - 1
	case c.last >= 0x8000 && int(c.last)-0x8000 > int(seq):
		return c.roc + 1
	}
	return c.roc
}

// advance notes a packet that was sent, or received and authentic.
func (c *srtpContext) advance(seq uint16, roc uint32) {
	switch {
	case !c.seen, roc == c.roc+1:
		c.seen, c.last, c.roc = true, seq, roc
	case roc == c.roc && seq > c.last:
		c.last = seq
	}
}

// crypt encrypts or decrypts the payload in place (RFC 3711 4.1.1).
func (c *srtpContext) crypt(payload, ssrc []byte, roc uint32, seq uint16) {
	c.counter = [aes.BlockSize]byte{}
	copy(c.counter[:], c.salt[:])
	subtle.XORBytes(c.counter[4:8], c.counter[4:8], ssrc)
	var index [6]byte
	binary.BigEndian.PutUint32(index[:], roc)
	binary.BigEndian.PutUint16(index[4:], seq)
	for i, b := range index {
		c.counter[8+i] ^= b
	}
	for block := 0; len(payload) > 0; block++ {
		binary.BigEndian.PutUint16(c.counter[14:], uint16(block)) //nolint:gosec // a datagram has fewer blocks
		c.block.Encrypt(c.keystream[:], c.counter[:])
		payload = payload[subtle.XORBytes(payload, payload, c.keystream[:]):]
	}
}

// tag authenticates the packet and its rollover counter. The result is only good until the next call.
func (c *srtpContext) tag(packet []byte, roc uint32) []byte {
	c.mac.Reset()
	c.mac.Write(packet)
	binary.BigEndian.PutUint32(c.rocBytes[:], roc)
	c.mac.Write(c.rocBytes[:])
	return c.mac.Sum(c.sum[:0])[:c.tagLen]
}

// seal turns the RTP packet buf[:n] into an SRTP packet in place and returns its length. n is at least the header,
// and buf has room for the tag.
func (c *srtpContext) seal(buf []byte, n int) int {
	header, ok := rtpHeaderLength(buf[:n])
	if !ok {
		return 0
	}
	seq := binary.BigEndian.Uint16(buf[2:])
	roc := c.guess(seq)
	c.crypt(buf[header:n], buf[8:12], roc, seq)
	c.advance(seq, roc)
	return n + copy(buf[n:n+c.tagLen], c.tag(buf[:n], roc))
}

// open checks an SRTP packet and decrypts it in place. It returns the length of the RTP packet; a packet that is not
// authentic is left as it was and changes nothing.
func (c *srtpContext) open(packet []byte) (int, bool) {
	n := len(packet) - c.tagLen
	if n < 0 {
		return 0, false
	}
	header, ok := rtpHeaderLength(packet[:n])
	if !ok {
		return 0, false
	}
	seq := binary.BigEndian.Uint16(packet[2:])
	roc := c.guess(seq)
	if !hmac.Equal(c.tag(packet[:n], roc), packet[n:]) {
		return 0, false
	}
	c.crypt(packet[header:n], packet[8:12], roc, seq)
	c.advance(seq, roc)
	return n, true
}

// sdpCrypto is one a=crypto line of a suite the generator knows.
type sdpCrypto struct {
	tag   int
	suite *srtpSuite
	key   srtpKey
}

func (c sdpCrypto) line() string {
	return "a=crypto:" + strconv.Itoa(c.tag) + " " + c.suite.name + " inline:" + base64.StdEncoding.EncodeToString(c.key[:]) + "\r\n"
}

// parseCrypto reads the value of an a=crypto line. A line the generator cannot honour is not used: another suite, an
// MKI, or any session parameter (some of them switch protection off).
func parseCrypto(v string) (c sdpCrypto, ok bool) {
	f := strings.Fields(v)
	if len(f) != 3 {
		return c, false
	}
	tag, err := strconv.Atoi(f[0])
	c.tag, c.suite = tag, suiteNamed(f[1])
	inline, found := strings.CutPrefix(f[2], "inline:")
	if err != nil || tag < 0 || c.suite == nil || !found {
		return c, false
	}
	parts := strings.Split(inline, "|")
	if len(parts) > 2 || len(parts) == 2 && strings.Contains(parts[1], ":") {
		return c, false
	}
	key, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil || len(key) != len(c.key) {
		return c, false
	}
	copy(c.key[:], key)
	return c, true
}

// audioCrypto says whether the first audio stream of an SDP is SRTP, and returns the keys it carries that can be used.
func audioCrypto(sdp []byte) (savp bool, keys []sdpCrypto) {
	inAudio := false
	for _, l := range strings.Split(string(sdp), "\n") {
		l = strings.TrimRight(l, "\r")
		if rest, ok := strings.CutPrefix(l, "m="); ok {
			if inAudio {
				break
			}
			f := strings.Fields(rest)
			if len(f) >= 3 && f[0] == "audio" {
				inAudio = true
				savp = f[2] == "RTP/SAVP" || f[2] == "RTP/SAVPF"
			}
		} else if rest, ok := strings.CutPrefix(l, "a=crypto:"); ok && inAudio {
			if c, ok := parseCrypto(rest); ok {
				keys = append(keys, c)
			}
		}
	}
	return savp, keys
}
