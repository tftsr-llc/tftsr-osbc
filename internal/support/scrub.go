// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// What must never be in a bundle: passwords, private keys, tokens, the secrets of the pair and of the trunks, the keys of a session (SDES, DTLS). The parts are made
// so that none is read in the first place; this is the last check over every byte of every part, for what a program wrote into a log. It works in two ways: the values
// of the secrets of this very node are looked for, in the forms they can be written in, and what looks like a secret by its name or its form is cut.

// Removed stands where something was cut.
const Removed = "[removed]"

const (
	minSecret = 4         // a shorter one cannot be looked for: it would be found everywhere
	maxLine   = 256 << 10 // a longer line is cut
	maxKeyGap = 400       // the most lines that are cut after the beginning of a private key whose end does not come
)

// Secrets are the values that are looked for.
type Secrets struct {
	seen  map[string]bool
	by4   map[[4]byte][][]byte
	first [1 << 16]bool // the first two bytes: most places in a text are settled with it
	Short int           // how many were too short to look for
	n     int
}

// Len is how many values are looked for, each in several forms.
func (s *Secrets) Len() int { return s.n }

// Add adds a value and the forms it can be written in.
func (s *Secrets) Add(v []byte) {
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return
	}
	if len(v) < minSecret {
		s.Short++
		return
	}
	if s.seen == nil {
		s.seen, s.by4 = map[string]bool{}, map[[4]byte][][]byte{}
	}
	if s.seen[string(v)] {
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
		forms = append(forms, q(true), q(false), url.QueryEscape(string(v)), url.PathEscape(string(v)))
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
			return
		}
		for _, l := range bytes.Split(b, []byte("\n")) {
			if l = bytes.TrimSpace(l); len(l) > 0 && l[0] != '#' {
				s.Add(l)
			}
		}
		return
	}
	for _, l := range bytes.Split(b, []byte("\n")) {
		for _, f := range named.FindAllSubmatch(l, -1) {
			if v := unquote(f[3]); !notSecretName(f[1]) && !plainValue(v) {
				s.Add(v)
			}
		}
		for _, f := range directive.FindAllSubmatch(l, -1) {
			s.Add(f[2])
		}
	}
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

// nameWords are the gate of named and directive, as the words of the patterns are theirs.
var nameWords = []string{"passw", "passphrase", "pwd", "secret", "token", "key", "salt", "credential", "psk", "community", "requirepass", "masterauth", "redis"}

var (
	keyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----`)
	keyEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----`)

	secretName = regexp.MustCompile(`(?i)(?:` + secretWords + `)`)
	named      = regexp.MustCompile(`(?i)([\w.-]*(?:` + secretWords + `)[\w.-]*)(\\?["']?\s*(?:=>|[:=])\s*\[?\s*|["']\s*,\s*)` + valueForm)
	// what programs write without a sign between the name and the value
	directive = regexp.MustCompile(`(?i)(\b(?:requirepass|masterauth)\s+|--?(?:password|passwd|token|secret|api-key)[= ]+|\bpassword\s+(?:is|was)\s+|\bredis(?:-[a-z]+)?\s*=\s*)([^\s@]+)`)

	// words are what a line must have (in small letters) for the expression to find anything: most lines have none, and expressions are slow
	patterns = []struct {
		words []string
		re    *regexp.Regexp
		with  string
	}{
		{[]string{"inline:"}, regexp.MustCompile(`(?i)(\binline:)[A-Za-z0-9+/=_-]+(?:\|[^\s"\\]*)?`), "${1}" + Removed},                                                                 // SDES
		{[]string{"k="}, regexp.MustCompile(`(?i)(\bk=(?:base64|clear|uri):)[^\s"\\]+`), "${1}" + Removed},                                                                              // the key line of an SDP
		{[]string{"key-mgmt"}, regexp.MustCompile(`(?i)(\bkey-mgmt:\s*\S+\s+)[^\s"\\]+`), "${1}" + Removed},                                                                             // MIKEY
		{[]string{"client_random", "secret"}, regexp.MustCompile(`(\b(?:CLIENT_RANDOM|[A-Z_]+_TRAFFIC_SECRET(?:_\d+)?|EXPORTER_SECRET)\s+[0-9a-fA-F]+\s+)[^\s"\\]+`), "${1}" + Removed}, // a TLS key log
		{[]string{"key", "salt", "secret"}, regexp.MustCompile(`(?i)(\b(?:master|session|srtcp?|encryption|decryption|dtls)[ _-]*(?:srtp[ _-]*)?(?:key|salt|secret)\b[^A-Za-z0-9+/]{0,12})[A-Za-z0-9+/=]{16,}`), "${1}" + Removed},
		{[]string{"bearer", "basic", "negotiate"}, regexp.MustCompile(`(?i)(\b(?:bearer|basic|negotiate)\s+)[A-Za-z0-9._~+/=-]{16,}`), "${1}" + Removed},
		{[]string{"response", "nonce", "rspauth"}, regexp.MustCompile(`(?i)(\b(?:response|cnonce|nextnonce|rspauth)\s*=\s*\\?"?)[A-Za-z0-9+/=._-]{8,}`), "${1}" + Removed}, // a digest: a password can be guessed with it
		{[]string{"cookie"}, regexp.MustCompile(`(?i)(\b(?:set-)?cookie\\?["']?\s*[:=]\s*)[^\r\n]+`), "${1}" + Removed},
		{[]string{"s.", "hvb.", "hvr."}, regexp.MustCompile(`\b(?:hv[sbr]|s)\.[A-Za-z0-9_-]{20,}`), Removed},                                 // Vault
		{[]string{"eyj"}, regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?`), Removed},                     // a JWT
		{[]string{"gh", "glpat-", "xox", "akia"}, regexp.MustCompile(`\b(?:gh[pousr]_|glpat-|xox[abprs]-|AKIA)[A-Za-z0-9_-]{12,}`), Removed}, // tokens of other services
		{[]string{"$"}, regexp.MustCompile(`\$(?:argon2[a-z]*|pbkdf2[a-z0-9-]*|scrypt|2[aby]|y|gy|[156])\$[^\s"':\\]+`), Removed},            // the hash of a password
		{[]string{"://"}, regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@"']*:)[^\s/@"']+@`), "${1}" + Removed + "@"},                 // a password in an address
		{[]string{"@"}, regexp.MustCompile(`(?i)(\bsips?:[^\s:@<>"';]+:)[^\s@<>"']+@`), "${1}" + Removed + "@"},                              // and in a SIP address
	}
)

// notSecretName says that a name with such a word in it is of something else: the place of a secret, an id, whether there is one.
func notSecretName(n []byte) bool {
	l := strings.ToLower(string(n))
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
	inKey int  // how many more lines of a private key are dropped
	// Cut is how many places were cut, Long how many lines were too long.
	Cut, Long int
}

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
			if len(s.buf)+len(part) > maxLine {
				part, s.over = part[:maxLine-len(s.buf)], true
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
	out, drop := s.keys(l)
	if !drop {
		var n int
		out, n = s.known.cut(out)
		s.Cut += n
		out = s.byForm(out)
		if s.over {
			out = append(bytes.Clone(out), " [the line is too long: the rest is left out]"...)
		}
		if end {
			out = append(out, '\n')
		}
	}
	s.over = false
	if drop {
		s.buf = s.buf[:0]
		return nil
	}
	_, err := s.w.Write(out)
	s.buf = s.buf[:0]
	return err
}

// keys cuts private keys: the lines from the beginning to the end, whatever stands in front of them in each line, and one that stands in one line. A beginning with
// no end takes the lines that follow with it, up to a limit.
func (s *Scrubber) keys(l []byte) (out []byte, drop bool) {
	if s.inKey > 0 {
		e := keyEnd.FindIndex(l)
		if e == nil {
			s.inKey--
			return nil, true
		}
		s.inKey = 0
		l = l[e[1]:]
		if len(bytes.TrimSpace(l)) == 0 {
			return nil, true
		}
	}
	if !bytes.Contains(l, []byte("PRIVATE KEY")) {
		return l, false
	}
	for from := 0; ; {
		b := keyBegin.FindIndex(l[from:])
		if b == nil {
			return l, false
		}
		s.Cut++
		start := from + b[0]
		head := append(bytes.Clone(l[:start]), "[private key removed]"...)
		e := keyEnd.FindIndex(l[start:])
		if e == nil {
			s.inKey = maxKeyGap
			return head, false
		}
		from = len(head)
		l = append(head, l[start+e[1]:]...)
	}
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
		if next := p.re.ReplaceAll(l, []byte(p.with)); !bytes.Equal(next, l) {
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
		if f == nil || plainValue(f[2]) {
			return m
		}
		s.Cut++
		return append(bytes.Clone(f[1]), Removed...)
	})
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
		if notSecretName(l[m[2]:m[3]]) || plainValue(unquote(v)) {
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
		from = m[7]
		s.Cut++
	}
	return append(out, l[from:]...)
}

// IndentJSON gives a JSON document again, a value to a line, so that no line is too long for a Scrubber, and cuts every text and number below a name that is one of a
// secret, also in lists and deeper. What is no JSON document is an error.
func IndentJSON(b []byte) ([]byte, int, error) {
	type level struct {
		object, secret bool
		n              int
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out bytes.Buffer
	var stack []level
	cut := 0
	key, secret := false, false // the next token is the value of a name, and that of a secret
	line := func(n int) {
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
			out.WriteByte('\n')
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
					if err := text(name); err != nil {
						return nil, 0, err
					}
					out.WriteString(": ")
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
		key, secret = false, false
		if err := text(t); err != nil {
			return nil, 0, err
		}
	}
}

// Scrub is the last check for a short text.
func Scrub(known *Secrets, text string) string {
	var b bytes.Buffer
	s := NewScrubber(&b, known)
	_, _ = s.Write([]byte(text))
	_ = s.Close()
	return b.String()
}
