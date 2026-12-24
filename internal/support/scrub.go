// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// What must never be in a bundle: passwords, private keys, tokens, the secrets of the pair and of the trunks, the keys of a session (SDES, DTLS). The parts are made
// so that none is read in the first place; this is the last check over every byte of every part, for what a program wrote into a log. It works in two ways: the values
// of the secrets of this very node are looked for, in the forms they can be written in, and what looks like a secret by its name or its form is cut.

// Removed stands where something was cut.
const Removed = "[removed]"

const (
	minSecret = 4         // a shorter one cannot be looked for: it would be found everywhere
	MaxLine   = 256 << 10 // a longer line is cut
	MaxKeyGap = 400       // in how many lines after the beginning of a private key its text is looked for, when its end does not come
)

// Secrets are the values that are looked for.
type Secrets struct {
	seen  map[string]bool
	weak  map[string]bool // the secrets that are cut only where a name says that one follows
	by4   map[[4]byte][][]byte
	first [1 << 16]bool // the first two bytes: most places in a text are settled with it
	Weak  int           // how many are too short or too ordinary to look for everywhere
	// Exists says whether a file or a folder is there (nil: nobody can tell). What a name calls a secret and what looks like a place is a place only when it is there.
	Exists func(path string) bool
	n      int
}

// Len is how many values are looked for, each in several forms.
func (s *Secrets) Len() int { return s.n }

// Add adds a value that is known to be a secret by where it stands, and the forms it can be written in. A short one, a small number and an ordinary word would be found
// everywhere: such a one is cut only where a name says that a secret follows.
func (s *Secrets) Add(v []byte) { s.add(bytes.TrimSpace(v)) }

// ordinary are words that a person can have for a password, and that stand in every log.
var ordinary = map[string]bool{"true": true, "false": true, "yes": true, "no": true, "on": true, "off": true, "none": true, "null": true, "nil": true, "auto": true, "default": true, "enabled": true, "disabled": true,
	"enable": true, "disable": true, "required": true, "optional": true, "allowed": true, "denied": true, "unknown": true, "active": true, "standby": true, "password": true, "passwd": true, "secret": true, "token": true, "admin": true,
	"root": true, "user": true, "test": true, "public": true, "private": true, "osbc": true, "kamailio": true, "rtpengine": true, "valkey": true, "redis": true}

func digits(v []byte) bool {
	return len(bytes.Trim(v, "0123456789.,:-")) == 0
}

func isOrdinary(v []byte) bool {
	return len(v) < minSecret || len(v) < 6 && digits(v) || ordinary[strings.ToLower(string(v))]
}

// place is how the path of a file begins. (About one of 64 secrets in base64 begins with a slash.)
var place = regexp.MustCompile(`^/(?:etc|run|var|usr|proc|sys|dev|tmp|opt|home|root|srv|lib|lib64|bin|sbin)(?:/|$)`)

func (s *Secrets) isPlace(v []byte) bool {
	return place.Match(v) && (s.Exists == nil || s.Exists(string(v)))
}

// guess adds a value that stands behind a name in the settings of a program, without quotes. It can be a word of the settings themselves: it is looked for everywhere only
// when it looks like a secret.
func (s *Secrets) guess(v []byte) {
	if v = bytes.TrimSpace(v); len(v) == 0 || s.isPlace(v) {
		return
	}
	if len(v) < 6 || digits(v) || !random(v) && !bytes.ContainsAny(v, "-.!%&#@$*~") {
		s.addWeak(v)
		return
	}
	s.add(v)
}

func (s *Secrets) addWeak(v []byte) {
	if s.weak == nil {
		s.weak = map[string]bool{}
	}
	if !s.weak[string(v)] {
		s.weak[string(v)] = true
		s.Weak++
	}
}

// isWeak says that a value is a secret of this node, however ordinary it looks.
func (s *Secrets) isWeak(v []byte) bool { return s != nil && s.weak[string(v)] }

func (s *Secrets) add(v []byte) {
	if len(v) == 0 {
		return
	}
	if s.seen == nil {
		s.seen, s.by4 = map[string]bool{}, map[[4]byte][][]byte{}
	}
	if s.seen[string(v)] {
		return
	}
	if isOrdinary(v) {
		s.addWeak(v)
		return
	}
	s.n++
	forms := []string{hex.EncodeToString(v), strings.ToUpper(hex.EncodeToString(v)), strings.TrimRight(base64.StdEncoding.EncodeToString(v), "="), base64.RawURLEncoding.EncodeToString(v), string(v)}
	if utf8.Valid(v) {
		q := func(html bool) string {
			var b bytes.Buffer
			e := json.NewEncoder(&b)
			e.SetEscapeHTML(html)
			_ = e.Encode(string(v))
			t := strings.TrimSpace(b.String())
			return t[1 : len(t)-1]
		}
		forms = append(forms, q(true), q(false), ascii(q(true)), ascii(q(false)))
		for _, f := range []string{url.QueryEscape(string(v)), url.PathEscape(string(v))} {
			forms = append(forms, f, percent.ReplaceAllStringFunc(f, strings.ToLower))
		}
	}
	for _, f := range forms {
		if len(f) < minSecret || s.seen[f] {
			continue
		}
		s.seen[f] = true
		k := [4]byte([]byte(f[:4]))
		s.by4[k] = append(s.by4[k], []byte(f))
		slices.SortFunc(s.by4[k], func(a, b []byte) int { return len(b) - len(a) }) // the longest first
		s.first[uint16(f[0])<<8|uint16(f[1])] = true
	}
}

var percent = regexp.MustCompile(`%[0-9A-F]{2}`)

// ascii is a JSON text as programs write it that keep to ASCII.
func ascii(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < utf8.RuneSelf {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return b.String()
}

// AddFile adds what is secret in a file: the lines of a private key; in a file that holds a secret and nothing else (whole) each of its lines, and in any other the
// values that a name calls a secret. Certificates are public.
func (s *Secrets) AddFile(b []byte, whole bool) {
	for rest := b; ; {
		p, r := pem.Decode(rest)
		if p == nil {
			break
		}
		if strings.Contains(p.Type, "PRIVATE KEY") {
			for _, l := range bytes.Split(pem.EncodeToMemory(p), []byte("\n")) {
				if !bytes.HasPrefix(l, []byte("-----")) && len(l) >= 16 {
					s.Add(l)
				}
			}
		}
		rest = r
	}
	if whole && !bytes.Contains(b, []byte("-----BEGIN")) {
		if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			s.Add(b)
			s.add(b) // a key of bytes: white space at its ends is part of it
			return
		}
		for _, l := range bytes.Split(b, []byte("\n")) {
			s.Add(l)
		}
	}
	for _, l := range bytes.Split(b, []byte("\n")) {
		if !whole {
			l = uncommented(l)
		}
		from := 0
		for _, m := range named.FindAllSubmatchIndex(l, -1) {
			if notSecretName(l[m[2]:m[3]]) {
				continue
			}
			end := m[7]
			if m[6] >= from { // one inside the value before is not looked at further: the time would grow with the square of the line
				end = valueEnd(l, m)
				from = end
			}
			raw := l[m[6]:end]
			switch v := unquote(raw); {
			case bytes.IndexByte([]byte(`"'\\`), raw[0]) >= 0: // a text: it is what the name says
				if len(bytes.TrimSpace(v)) > 0 && !s.isPlace(v) {
					s.Add(v)
				}
			case !plainValue(v):
				s.guess(v)
			}
		}
		for _, f := range directive.FindAllSubmatch(l, -1) {
			if passwordSetting.Match(f[1]) {
				s.Add(f[2])
			} else if !plainValue(f[2]) {
				s.guess(f[2])
			}
		}
		for _, f := range redisAddress.FindAllSubmatch(l, -1) {
			s.Add(f[2])
		}
	}
}

// uncommented is a line of settings without its comment. (#! begins a directive of the signalling service.)
func uncommented(l []byte) []byte {
	t := bytes.TrimSpace(l)
	if bytes.HasPrefix(t, []byte("#")) && !bytes.HasPrefix(t, []byte("#!")) || bytes.HasPrefix(t, []byte("//")) || bytes.HasPrefix(t, []byte(";")) {
		return nil
	}
	quoted := false
	for i, c := range l {
		if c == '"' && (i == 0 || l[i-1] != '\\') {
			quoted = !quoted
		}
		if c == '#' && !quoted && i > 0 && (l[i-1] == ' ' || l[i-1] == '\t') && i+1 < len(l) && l[i+1] == ' ' {
			return l[:i]
		}
	}
	return l
}

// AddAddress adds what is secret in the address of a webhook: whoever knows its path or its query can write to it.
func (s *Secrets) AddAddress(address string) {
	u, err := url.Parse(address)
	if err != nil {
		s.Add([]byte(address))
		return
	}
	if p := u.EscapedPath(); len(p) >= 8 {
		s.Add([]byte(p))
	}
	parts := strings.Split(strings.TrimRight(u.Path, "/"), "/")
	if last := parts[len(parts)-1]; len(last) >= 8 { // the token, in most of them
		s.Add([]byte(last))
	}
	for _, q := range u.Query() {
		parts = append(parts, q...)
	}
	for _, p := range parts {
		if len(p) >= 8 && random([]byte(p)) {
			s.Add([]byte(p))
		}
	}
	if pw, ok := u.User.Password(); ok {
		s.Add([]byte(pw))
	}
}

// random says that a word is none of a language: it has a digit or a sign in it, or a capital letter that is not its first.
func random(v []byte) bool {
	for i, c := range v {
		if c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' || i > 0 && c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}

// find is the length of the secret that begins at the start of b (0: none).
func (s *Secrets) find(b []byte) int {
	if !s.first[uint16(b[0])<<8|uint16(b[1])] {
		return 0
	}
	for _, f := range s.by4[[4]byte(b[:4])] {
		if bytes.HasPrefix(b, f) {
			return len(f)
		}
	}
	return 0
}

// cut takes the known secrets out of a line.
func (s *Secrets) cut(l []byte) ([]byte, int) {
	if s == nil || s.n == 0 {
		return l, 0
	}
	var out []byte
	n, from := 0, 0
	for i := 0; i+minSecret <= len(l); {
		k := s.find(l[i:])
		if k == 0 {
			i++
			continue
		}
		out = append(append(out, l[from:i]...), Removed...)
		i += k
		from = i
		n++
	}
	if n == 0 {
		return l, 0
	}
	return append(out, l[from:]...), n
}

const (
	secretWords = `passw(?:or)?d|passwort|passphrase|pwd|secret|token|api[_-]?key|private[_-]?key|auth[_-]?key|access[_-]?key|mask[_-]?key|session[_-]?key|master[_-]?key|master[_-]?salt|pair[_-]?key|shared[_-]?key|credentials?|psk|community` //nolint:gosec // names, no secrets
	// a value is a quoted text (also one inside a quoted text), or what comes up to a space or a separator
	valueForm = `("(?:[^"\\]|\\.)*"?|'[^']*'?|\\"(?:[^"\\]|\\[^"])*(?:\\")?|[^\s,;&"'}\]\\]+)`
)

// nameWords are the gate of named and directive, as the words of the patterns are theirs. "key" alone is in too many lines: every name with it in secretWords is here
// (a test compares them).
var nameWords = []string{"passw", "passphrase", "pwd", "secret", "token", "_key", "-key", "apikey", "privatekey", "authkey", "accesskey", "maskkey", "sessionkey", "masterkey", "pairkey", "sharedkey",
	"_salt", "-salt", "mastersalt", "credential", "psk", "community", "requirepass", "masterauth"}

var (
	keyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----`)
	keyEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----`)

	keyLine = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	keyRun  = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

	secretName = regexp.MustCompile(`(?i)(?:` + secretWords + `)`)
	named      = regexp.MustCompile(`(?i)([\w.-]*(?:` + secretWords + `)[\w.-]*)(\\?["']?\s*(?:=>|[:=])\s*\[?\s*|["']\s*,\s*)` + valueForm)
	// what programs write without a sign between the name and the value
	directive = regexp.MustCompile(`(?i)(\b(?:requirepass|masterauth)\s+|--?(?:[a-z0-9]+-)*(?:password|passwd|passphrase|token|secret|api-key)[= ]+|\bsnmp(?:v[123]c?)?\s+community\s+|\b(?:password|passphrase|secret|token)\s+(?:of|for)(?:\s+[^\s:=]+){1,4}\s*(?::\s+|=\s*)|\bpassword\s+(?:is|was)\s+)([^\s@]+)`)
	// the ones of these that name a password in the settings of the store, whatever it looks like
	passwordSetting = regexp.MustCompile(`(?i)^(?:requirepass|masterauth)\s`)
	// the address of the store in the settings of the media relay: PASSWORD@HOST:PORT/DB. (no-redis-required = true has none.)
	redisAddress = regexp.MustCompile(`(?i)((?:^|[\s"'])(?:subscribe-)?redis(?:-write|-subscribe)?\s*=\s*)(\S+)@`)

	patterns = []form{
		{[]string{"redis"}, redisAddress, nil},
		{[]string{"inline"}, regexp.MustCompile(`(?i)(\binline(?::|%3a|\\u003a))([A-Za-z0-9+/=_%-]+(?:\|[^\s"\\]*)?)`), nil},                                                 // SDES
		{[]string{"k="}, regexp.MustCompile(`(?i)(\bk=(?:base64|clear|uri):)([^\s"\\]+)`), nil},                                                                              // the key line of an SDP
		{[]string{"key-mgmt"}, regexp.MustCompile(`(?i)(\bkey-mgmt:\s*\S+\s+)([^\s"\\]+)`), nil},                                                                             // MIKEY
		{[]string{"client_random", "secret"}, regexp.MustCompile(`(\b(?:CLIENT_RANDOM|[A-Z_]+_TRAFFIC_SECRET(?:_\d+)?|EXPORTER_SECRET)\s+[0-9a-fA-F]+\s+)([^\s"\\]+)`), nil}, // a TLS key log
		// the media relay at its most talkative: "master key: ..., session auth key: ...", also byte by byte
		{[]string{"key", "salt", "secret"}, regexp.MustCompile(`(?i)(\b(?:master|session|srtcp?|encryption|decryption|dtls)[ _-]*(?:(?:srtp|srtcp|auth|authentication|enc|encryption|cipher)[ _-]*){0,2}(?:key|salt|secret)\b[^A-Za-z0-9+/]{0,12})((?:[0-9a-f]{2}[ :]){7,}[0-9a-f]{2}\b|[A-Za-z0-9+/=]{16,})`), nil},
		// and "AES_CM_128_HMAC_SHA1_80 key ... salt ..."
		{[]string{"aes_", "aead_", "f8_128", "null_hmac", "srtp"}, regexp.MustCompile(`(?i)(\b(?:key|salt)\b[^A-Za-z0-9+/]{1,12})([A-Za-z0-9+/=]{16,})`), nil},
		{[]string{"key"}, regexp.MustCompile(`(?i)(\b(?:auth|api|access|mask|pair|shared|private|pre-shared)[ ]key\s*[:=]\s*"?)([A-Za-z0-9+/=_-]{8,})`), random},
		{[]string{"authorization"}, regexp.MustCompile(`(?i)(\bauthorization\\?["']?\s*[:=]\s*\\?["']?(?:bearer|basic|negotiate|token)\s+)([A-Za-z0-9._~+/=-]+)`), nil},
		{[]string{"bearer", "basic", "negotiate"}, regexp.MustCompile(`(?i)(\b(?:bearer|basic|negotiate)\s+)([A-Za-z0-9._~+/=-]{16,})`), nil},
		{[]string{"bearer", "basic", "negotiate"}, regexp.MustCompile(`(?i)(\b(?:bearer|basic|negotiate)\s+)([A-Za-z0-9._~+/=-]{8,})`), random},
		{[]string{"response", "nonce", "rspauth"}, regexp.MustCompile(`(?i)(\b(?:response|cnonce|nextnonce|rspauth)\s*=\s*\\?"?)([A-Za-z0-9+/=._-]{8,})`), nil}, // a digest: a password can be guessed with it
		{[]string{"cookie"}, regexp.MustCompile(`(?i)(\b(?:set-)?cookie\\?["']?\s*[:=]\s*)([^\r\n]+)`), nil},
		{[]string{"s.", "hvb.", "hvr."}, regexp.MustCompile(`()\b((?:hv[sbr]|s)\.[A-Za-z0-9_-]{20,})`), nil},                                              // Vault
		{[]string{"eyj"}, regexp.MustCompile(`()\b(eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?)`), nil},                                  // a JWT
		{[]string{"gh", "glpat-", "xox", "akia", "aiza"}, regexp.MustCompile(`()\b((?:gh[pousr]_|glpat-|xox[abprs]-|AKIA|AIza)[A-Za-z0-9_-]{12,})`), nil}, // tokens of other services
		{[]string{"$"}, regexp.MustCompile(`()(\$(?:argon2[a-z]*|pbkdf2[a-z0-9-]*|scrypt|2[aby]|y|gy|[156])\$[^\s"':\\]+)`), nil},                         // the hash of a password
		{[]string{"://"}, regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@"']*:)([^\s/@"']+)@`), nil},                                               // a password in an address
		// the address of a webhook, and a signature in one: whoever has it can use it
		{[]string{"://"}, regexp.MustCompile(`(?i)(\bhttps?://[^\s"'<>\\]*?/(?:services|webhooks?|webhookb2|hooks?|workflows|triggers|integrations?|incoming)/)([^\s"'<>\\]{8,})`), nil},
		{[]string{"/bot"}, regexp.MustCompile(`(?i)(/bot)([0-9]+:[a-z0-9_-]{16,})`), nil},
		{[]string{"sig", "x-amz-", "x-goog-", "key=", "auth=", "code="}, regexp.MustCompile(`(?i)([?&](?:sig|signature|x-(?:amz|goog)-(?:signature|credential|security-token)|key|auth|code)=)([^\s&"'\\]+)`), nil},
		{[]string{"@"}, regexp.MustCompile(`(?i)(\bsips?:[^\s:@<>"';]+:)([^\s@<>"']+)@`), nil}, // and in a SIP address
	}
)

// form is a way a secret is written: the first group of the expression stays, the second is cut when ok (nil: always) says that it is one. words are what a line must
// have (in small letters) for the expression to find anything: most lines have none, and expressions are slow.
type form struct {
	words []string
	re    *regexp.Regexp
	ok    func([]byte) bool
}

func (f form) cut(l []byte) []byte {
	var out []byte
	from := 0
	for _, m := range f.re.FindAllSubmatchIndex(l, -1) {
		if v := l[m[4]:m[5]]; bytes.HasPrefix(v, []byte(Removed)) || f.ok != nil && !f.ok(v) {
			continue
		}
		out = append(append(out, l[from:m[4]]...), Removed...)
		from = m[5]
	}
	if from == 0 {
		return l
	}
	return append(out, l[from:]...)
}

// notSecretName says that a name with such a word in it is of something else: the place of a secret, an id, whether there is one.
func notSecretName(n []byte) bool {
	l := strings.ToLower(string(n))
	if strings.HasSuffix(l, "secret_id") || strings.HasSuffix(l, "secret-id") { // of Vault: a secret whatever its name is
		return false
	}
	for _, s := range []string{"_file", "_files", "_path", "_id", "_endpoint", "_at", "_dir", "_set", "_configured", ".service", ".path"} {
		if strings.HasSuffix(l, s) {
			return true
		}
	}
	return false
}

func unquote(v []byte) []byte {
	v = bytes.TrimPrefix(bytes.TrimSuffix(v, []byte(`\"`)), []byte(`\"`))
	if len(v) >= 2 && v[0] == '"' {
		var s string
		if json.Unmarshal(v, &s) == nil {
			return []byte(s)
		}
	}
	return bytes.Trim(v, `"'`)
}

// plainValue says that this is no secret whatever its name is.
func plainValue(v []byte) bool {
	switch string(v) {
	case "", "true", "false", "null", "none", "{", "[", "[removed":
		return true
	}
	return bytes.HasPrefix(v, []byte(Removed))
}

// Scrubber cuts secrets out of a text that goes through it, line by line.
type Scrubber struct {
	w     io.Writer
	known *Secrets
	buf   []byte
	over  bool // the rest of a line that is too long is dropped
	// keyLeft is in how many more lines the text of a private key is looked for, inBody whether there was such a line
	keyLeft int
	inBody  bool
	// JSON says that each line is a JSON document, and stays one.
	JSON bool
	// Cut is how many places were cut, Long how many lines were too long, KeyLines how many held the text of a private key.
	Cut, Long, KeyLines int
}

// InKey says that the text begins somewhere in the middle: the first lines can be those of a private key.
func (s *Scrubber) InKey() { s.keyLeft, s.inBody = MaxKeyGap, false }

// NewScrubber is a scrubber in front of w.
func NewScrubber(w io.Writer, known *Secrets) *Scrubber { return &Scrubber{w: w, known: known} }

func (s *Scrubber) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		part := p
		if i >= 0 {
			part, p = p[:i], p[i+1:]
		} else {
			p = nil
		}
		if !s.over {
			if len(s.buf)+len(part) > MaxLine {
				part, s.over = part[:MaxLine-len(s.buf)], true
				s.Long++
			}
			s.buf = append(s.buf, part...)
		}
		if i >= 0 {
			if err := s.line(true); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

// Close writes the last line when it had no end. It does not close what is written to.
func (s *Scrubber) Close() error {
	if len(s.buf) == 0 {
		return nil
	}
	return s.line(false)
}

func (s *Scrubber) line(end bool) error {
	l := s.buf
	if s.over { // a secret could be cut in two at the end and not be known any more: what follows the last space goes too
		l = l[:max(bytes.LastIndexAny(l, " \t"), 0)]
	}
	out, n := s.known.cut(s.keys(l))
	s.Cut += n
	out = s.byForm(out)
	switch {
	case s.over && s.JSON:
		out = []byte(`{"left_out":"a record that is too long"}`)
	case s.over:
		out = append(bytes.Clone(out), " [the line is too long: the rest is left out]"...)
	case s.JSON && !json.Valid(out):
		if t, err := s.strict(l, true); err == nil {
			out = t
		}
	}
	if end {
		out = append(out, '\n')
	}
	s.over = false
	_, err := s.w.Write(out)
	s.buf = s.buf[:0]
	return err
}

// keys cuts private keys: one that stands in one line, and one whose lines follow, whatever stands in front of each. Whoever calls the SBC can write the beginning of
// a key into a header, so that no line is dropped: what is key text and nothing else is cut, and what stands in front of it stays. The lines of other programs, and of another key, may stand
// between those of a key.
func (s *Scrubber) keys(l []byte) []byte {
	if s.keyLeft > 0 {
		s.keyLeft--
		at, to := message(l)
		e := keyEnd.FindIndex(l)
		switch {
		case e != nil && !keyBegin.Match(l[:e[0]]):
			s.inBody = false // and the window stays open: this can be the end of another key, or one that a caller wrote
			l = append(append(keyRun.ReplaceAll(l[:e[0]:e[0]], []byte(Removed)), Removed...), l[e[1]:]...)
		case keyText(l[at:to], s.inBody):
			s.inBody = true
			s.KeyLines++
			return append(append(bytes.Clone(l[:at]), Removed...), l[to:]...)
		default:
			l = keyRun.ReplaceAll(l, []byte(Removed)) // a line of a key behind words of a program
		}
	}
	if !bytes.Contains(l, []byte("PRIVATE KEY")) {
		return l
	}
	for from := 0; ; {
		b := keyBegin.FindIndex(l[from:])
		if b == nil {
			return l
		}
		s.Cut++
		start := from + b[0]
		head := append(bytes.Clone(l[:start]), "[private key removed]"...)
		e := keyEnd.FindIndex(l[start:])
		if e == nil {
			s.keyLeft, s.inBody = MaxKeyGap, false
			return head
		}
		from = len(head)
		l = append(head, l[start+e[1]:]...)
	}
}

// message is where the last words of a line of the journal stand: without the time and the name in front, and without white space and quotes around them.
func message(l []byte) (from, to int) {
	if i := bytes.LastIndex(l, []byte(": ")); i >= 0 {
		from = i + 2
	}
	const around = " \t\r\"'"
	from += len(l[from:]) - len(bytes.TrimLeft(l[from:], around))
	return from, from + len(bytes.TrimRight(l[from:], around))
}

// keyText says that a message is a line of a key in PEM: 40 characters or more, or, after such a line, the short last one.
func keyText(m []byte, after bool) bool {
	return keyLine.Match(m) && (len(m) >= 40 || after && len(m)%4 == 0 && random(m))
}

func (s *Scrubber) byForm(l []byte) []byte {
	low := bytes.ToLower(l)
	has := func(words []string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return bytes.Contains(low, []byte(w)) })
	}
	for _, p := range patterns {
		if !has(p.words) {
			continue
		}
		if next := p.cut(l); !bytes.Equal(next, l) {
			s.Cut++
			l = next
		}
	}
	if !has(nameWords) {
		return l
	}
	l = s.byName(l)
	return directive.ReplaceAllFunc(l, func(m []byte) []byte {
		f := directive.FindSubmatch(m)
		if f == nil || plainValue(f[2]) && !s.known.isWeak(f[2]) {
			return m
		}
		s.Cut++
		return append(bytes.Clone(f[1]), Removed...)
	})
}

var nextName = regexp.MustCompile(`^[,;&]\s*[\w.-]+=`)

// valueEnd is where the value of a match of named ends. One without quotes goes on over a comma or the like (a password can have one), up to a space or the next name.
func valueEnd(l []byte, m []int) int {
	end := m[7]
	if c := l[m[6]]; c == '"' || c == '\'' || c == '\\' || l[m[3]] == '"' || l[m[3]] == '\\' {
		return end
	}
	for end < len(l) && !bytes.ContainsRune([]byte(" \t\r\"'\\"), rune(l[end])) {
		if nextName.Match(l[end:]) || end+1 == len(l) && l[end] == ',' || end+1 < len(l) && (l[end+1] == ' ' || l[end+1] == '\t') && bytes.IndexByte([]byte(",;&"), l[end]) >= 0 {
			break
		}
		end++
	}
	return end
}

func (s *Scrubber) byName(l []byte) []byte {
	at := named.FindAllSubmatchIndex(l, -1)
	if at == nil {
		return l
	}
	var out []byte
	from := 0
	for _, m := range at {
		v := l[m[6]:m[7]]
		// an ordinary word stays, unless it is a password of this node; a true, false or null of a JSON document always does
		literal := v[0] != '"' && l[m[3]] == '"'
		ordinary := plainValue(unquote(v)) && (literal || !s.known.isWeak(unquote(v)))
		if m[6] < from || ordinary || notSecretName(l[m[2]:m[3]]) {
			continue
		}
		end := valueEnd(l, m) // it can be far away: never looked for before the cheap questions, or a line takes the square of its length
		if string(bytes.TrimPrefix(l[m[6]:end], []byte("["))) == Removed[1:] {
			continue
		}
		out = append(out, l[from:m[6]]...)
		switch { // the text around it stays what it was: a JSON document stays one
		case v[0] == '"':
			out = append(out, `"`+Removed+`"`...)
		case bytes.HasPrefix(v, []byte(`\"`)):
			out = append(out, `\"`+Removed+`\"`...)
		case l[m[3]] == '"': // a number in a JSON document
			out = append(out, `"`+Removed+`"`...)
		default:
			out = append(out, Removed...)
		}
		from = end
		s.Cut++
	}
	return append(out, l[from:]...)
}

// IndentJSON gives a JSON document again, a value to a line, so that no line is too long for a Scrubber, and cuts every text and number below a name that is one of a
// secret, also in lists and deeper. What is no JSON document is an error.
func IndentJSON(b []byte) ([]byte, int, error) { return rewriteJSON(b, false, nil) }

// rewriteJSON is IndentJSON, or gives the document in one line (compact). change, when set, gives for each text and number that stays what stands in its place, and says
// whether that is another one; it is asked for the names too, with no name.
func rewriteJSON(b []byte, compact bool, change func(name string, v any) (any, bool)) ([]byte, int, error) {
	type level struct {
		object, secret bool
		n              int
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out bytes.Buffer
	var stack []level
	cut := 0
	key, secret, last := false, false, "" // the next token is the value of a name, and that of a secret; the name
	line := func(n int) {
		if compact {
			return
		}
		out.WriteByte('\n')
		for range n {
			out.WriteString("  ")
		}
	}
	text := func(v any) error {
		e := json.NewEncoder(&out)
		e.SetEscapeHTML(false)
		if err := e.Encode(v); err != nil {
			return err
		}
		out.Truncate(out.Len() - 1) // the newline of Encode
		return nil
	}
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) && len(stack) == 0 && out.Len() > 0 {
			if !compact {
				out.WriteByte('\n')
			}
			return out.Bytes(), cut, nil
		}
		if err != nil {
			return nil, 0, err
		}
		if len(stack) == 0 && out.Len() > 0 {
			return nil, 0, errors.New("support: more than one document")
		}
		if t == json.Delim('}') || t == json.Delim(']') {
			empty := stack[len(stack)-1].n == 0
			stack = stack[:len(stack)-1]
			if !empty {
				line(len(stack))
			}
			out.WriteString(t.(json.Delim).String())
			continue
		}
		in := false // in something secret
		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			in = top.secret
			if !key {
				if top.n > 0 {
					out.WriteByte(',')
				}
				top.n++
				line(len(stack))
				if top.object {
					name := t.(string)
					var say any = name
					if change != nil {
						if n, other := change("", name); other {
							say = n
							cut++
						}
					}
					if err := text(say); err != nil {
						return nil, 0, err
					}
					last = name
					out.WriteByte(':')
					if !compact {
						out.WriteByte(' ')
					}
					key, secret = true, !notSecretName([]byte(name)) && (in || secretName.MatchString(name))
					continue
				}
				secret = in
			}
		}
		if t, ok := t.(json.Delim); ok {
			stack = append(stack, level{object: t == '{', secret: secret})
			out.WriteString(t.String())
			key, secret = false, false
			continue
		}
		if secret {
			switch v := t.(type) {
			case string:
				if v != "" {
					t = Removed
					cut++
				}
			case json.Number:
				t = Removed
				cut++
			}
		}
		if change != nil && t != Removed {
			if n, other := change(last, t); other {
				t = n
				cut++
			}
		}
		key, secret = false, false
		if err := text(t); err != nil {
			return nil, 0, err
		}
	}
}

// strict gives a JSON document again in which every text and every number was looked at for itself. It is slower than the check of its lines and cuts more: it is for a
// document that would be none any more.
func (s *Scrubber) strict(b []byte, compact bool) ([]byte, error) {
	quoted := func(v string) string {
		q, _ := json.Marshal(v)
		return string(q)
	}
	out, n, err := rewriteJSON(b, compact, func(name string, t any) (any, bool) {
		switch v := t.(type) {
		case json.Number:
			if _, n := s.known.cut([]byte(v)); n > 0 {
				return Removed, true
			}
		case string:
			if len(v) >= MaxLine {
				return "[a text that is too long]", true
			}
			got := Scrub(s.known, v)
			if name != "" {
				if l := quoted(name) + ":" + quoted(got); Scrub(s.known, l) != l { // what the name says with it; and a value that a secret with a quote in it meets
					got = Removed
				}
			}
			return got, got != v
		}
		return t, false
	})
	s.Cut += n
	return out, err
}

// ScrubJSON gives a JSON document again, a value to a line, without its secrets. The Scrubber has the counts.
func ScrubJSON(known *Secrets, b []byte) ([]byte, *Scrubber, error) {
	var out bytes.Buffer
	s := NewScrubber(&out, known)
	in, n, err := IndentJSON(b)
	if err != nil {
		return nil, s, err
	}
	s.Cut = n
	_, _ = s.Write(in)
	_ = s.Close()
	if json.Valid(out.Bytes()) {
		return out.Bytes(), s, nil
	}
	s = NewScrubber(io.Discard, known)
	s.Cut = n
	b, err = s.strict(in, false)
	return b, s, err
}

// Scrub is the last check for a short text.
func Scrub(known *Secrets, text string) string {
	var b bytes.Buffer
	s := NewScrubber(&b, known)
	_, _ = s.Write([]byte(text))
	_ = s.Close()
	return b.String()
}
