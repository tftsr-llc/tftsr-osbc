// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// A minimal LDAP v3 client: simple bind, search and StartTLS, over a connection whose certificate is always verified. What a server sends is
// read within bounds (one message, the entries of a search, the attributes of an entry).
const (
	maxLDAPMessage  = 1 << 20
	maxLDAPEntries  = 500
	maxLDAPAttrs    = 200
	maxLDAPValues   = 2000
	maxLoginName    = 256
	maxLoginSecret  = 512
	startTLSOID     = "1.3.6.1.4.1.1466.20037"
	ldapSuccess     = 0
	ldapSizeLimit   = 4
	ldapInvalidCred = 49
)

var (
	// ErrDenied is the one answer to a wrong password, an unknown user and a user that cannot be told from another.
	ErrDenied = errors.New("sso: the sign-in was refused")
	// ErrNoRole is a user who proved who they are and has no group that maps to a role.
	ErrNoRole = errors.New("sso: no role is mapped for this user")
	// ErrUnavailable is a provider that could not be used: unreachable, a certificate that is not trusted, a bad reply, a service account that is refused.
	ErrUnavailable = errors.New("sso: the provider could not be used")
	// ErrDisabled is a provider that is not switched on.
	ErrDisabled = errors.New("sso: this sign-in is not enabled")
)

func unavailable(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUnavailable, fmt.Sprintf(format, args...))
}

type ldapConn struct {
	c       net.Conn
	id      int
	timeout time.Duration
}

func (l *ldapConn) close() {
	if l.c != nil {
		_, _ = l.c.Write(tlv(tagSequence, cat(berInt(tagInteger, l.nextID()), tlv(0x42, nil))))
		_ = l.c.Close()
	}
}

func (l *ldapConn) nextID() int { l.id++; return l.id }

func tlsConfig(host, caFile, dir string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if caFile != "" {
		pem, err := readInside(dir, caFile, maxCAFile, false)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("the CA file holds no certificate")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// dialLDAP connects, encrypts and returns the connection; nothing has been sent that is secret.
func dialLDAP(ctx context.Context, s LDAPSettings, dir string) (*ldapConn, error) {
	u, err := url.Parse(s.URL)
	if err != nil || u.Hostname() == "" {
		return nil, unavailable("the URL is not valid")
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"ldaps": "636", "ldap": "389"}[u.Scheme]
	}
	cfg, err := tlsConfig(u.Hostname(), s.CAFile, dir)
	if err != nil {
		return nil, unavailable("the CA file: %v", err)
	}
	timeout := time.Duration(s.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = DefaultTimeoutSeconds * time.Second
	}
	deadline := time.Now().Add(timeout)
	d := net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, unavailable("the server cannot be reached")
	}
	_ = raw.SetDeadline(deadline)
	l := &ldapConn{c: raw, timeout: timeout}
	switch {
	case u.Scheme == "ldaps" && !s.StartTLS:
		tc := tls.Client(raw, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, unavailable("the TLS handshake failed: %v", err)
		}
		l.c = tc
	case u.Scheme == "ldap" && s.StartTLS:
		req := tlv(0x77, tlv(0x80, []byte(startTLSOID)))
		if _, err := raw.Write(tlv(tagSequence, cat(berInt(tagInteger, l.nextID()), req))); err != nil {
			_ = raw.Close()
			return nil, unavailable("StartTLS could not be asked for")
		}
		code, err := l.readResult(0x78)
		if err != nil || code != ldapSuccess {
			_ = raw.Close()
			return nil, unavailable("the server did not take StartTLS")
		}
		tc := tls.Client(raw, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, unavailable("the TLS handshake failed: %v", err)
		}
		l.c = tc
	default:
		_ = raw.Close()
		return nil, unavailable("the URL and start_tls do not agree: nothing is sent unencrypted")
	}
	_ = l.c.SetDeadline(deadline)
	return l, nil
}

// message reads the next message and gives its id, operation tag and operation body.
func (l *ldapConn) message() (id int, op byte, body []byte, err error) {
	msg, err := readMessage(l.c, maxLDAPMessage)
	if err != nil {
		return 0, 0, nil, unavailable("%v", err)
	}
	idb, rest, err := expect(msg, tagInteger)
	if err != nil {
		return 0, 0, nil, unavailable("%v", err)
	}
	if id, err = decodeInt(idb); err != nil {
		return 0, 0, nil, unavailable("%v", err)
	}
	op, body, _, err = readTLV(rest)
	if err != nil {
		return 0, 0, nil, unavailable("%v", err)
	}
	return id, op, body, nil
}

func parseResult(body []byte) (int, error) {
	cb, _, err := expect(body, tagEnumerated)
	if err != nil {
		return 0, unavailable("%v", err)
	}
	code, err := decodeInt(cb)
	if err != nil {
		return 0, unavailable("%v", err)
	}
	return code, nil
}

// readResult reads the answer to the request just sent (the id counted last) and gives its result code.
func (l *ldapConn) readResult(want byte) (int, error) {
	id, op, body, err := l.message()
	if err != nil {
		return 0, err
	}
	if id != l.id || op != want {
		return 0, unavailable("an answer that was not asked for")
	}
	return parseResult(body)
}

// bind is a simple bind. A name or a password that is empty is refused here, before anything is sent: many servers answer success to a bind with
// a name and no password (an unauthenticated bind), which must never be taken for a login.
func (l *ldapConn) bind(dn, password string) error {
	if dn == "" || password == "" || strings.ContainsRune(password, 0) || strings.ContainsRune(dn, 0) {
		return fmt.Errorf("%w: an empty or invalid name or password is never sent", ErrDenied)
	}
	req := tlv(0x60, cat(berInt(tagInteger, 3), berStr(dn), tlv(0x80, []byte(password))))
	if _, err := l.c.Write(tlv(tagSequence, cat(berInt(tagInteger, l.nextID()), req))); err != nil {
		return unavailable("the bind could not be sent")
	}
	code, err := l.readResult(0x61)
	if err != nil {
		return err
	}
	if code != ldapSuccess {
		return &ldapCodeError{code: code}
	}
	return nil
}

type ldapCodeError struct{ code int }

func (e *ldapCodeError) Error() string {
	return fmt.Sprintf("the server answered with result code %d", e.code)
}

type ldapEntry struct {
	DN    string
	Attrs map[string][]string // by lower-case name
}

func (e ldapEntry) first(a string) string {
	if v := e.Attrs[strings.ToLower(a)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// search is a subtree search. It returns the entries and whether the server cut the answer at the size limit.
func (l *ldapConn) search(base string, filter *filterNode, attrs []string, sizeLimit, timeLimit int) ([]ldapEntry, bool, error) {
	var al []byte
	for _, a := range attrs {
		al = append(al, berStr(a)...)
	}
	req := tlv(0x63, cat(berStr(base), berInt(tagEnumerated, 2), berInt(tagEnumerated, 0), berInt(tagInteger, sizeLimit), berInt(tagInteger, timeLimit),
		berBool(false), filter.encode(), tlv(tagSequence, al)))
	if _, err := l.c.Write(tlv(tagSequence, cat(berInt(tagInteger, l.nextID()), req))); err != nil {
		return nil, false, unavailable("the search could not be sent")
	}
	var out []ldapEntry
	for {
		id, op, body, err := l.message()
		if err != nil {
			return nil, false, err
		}
		if id != l.id {
			return nil, false, unavailable("an answer that was not asked for")
		}
		switch op {
		case 0x64:
			if len(out) >= maxLDAPEntries {
				return nil, false, unavailable("more than %d entries", maxLDAPEntries)
			}
			e, err := parseEntry(body)
			if err != nil {
				return nil, false, err
			}
			out = append(out, e)
		case 0x73: // a continuation reference: not followed
		case 0x65:
			code, err := parseResult(body)
			if err != nil {
				return nil, false, err
			}
			switch code {
			case ldapSuccess:
				return out, false, nil
			case ldapSizeLimit:
				return out, true, nil
			}
			return nil, false, unavailable("the search was refused with result code %d", code)
		default:
			return nil, false, unavailable("an answer that was not asked for")
		}
	}
}

func parseEntry(body []byte) (ldapEntry, error) {
	dn, rest, err := expect(body, tagOctetString)
	if err != nil {
		return ldapEntry{}, unavailable("%v", err)
	}
	attrs, _, err := expect(rest, tagSequence)
	if err != nil {
		return ldapEntry{}, unavailable("%v", err)
	}
	e := ldapEntry{DN: string(dn), Attrs: map[string][]string{}}
	n := 0
	for len(attrs) > 0 {
		var one []byte
		if one, attrs, err = expect(attrs, tagSequence); err != nil {
			return ldapEntry{}, unavailable("%v", err)
		}
		name, vals, err := expect(one, tagOctetString)
		if err != nil {
			return ldapEntry{}, unavailable("%v", err)
		}
		set, _, err := expect(vals, tagSet)
		if err != nil {
			return ldapEntry{}, unavailable("%v", err)
		}
		if n++; n > maxLDAPAttrs {
			return ldapEntry{}, unavailable("an entry has more than %d attributes", maxLDAPAttrs)
		}
		key := strings.ToLower(string(name))
		for len(set) > 0 {
			var v []byte
			if v, set, err = expect(set, tagOctetString); err != nil {
				return ldapEntry{}, unavailable("%v", err)
			}
			if len(e.Attrs[key]) >= maxLDAPValues {
				return ldapEntry{}, unavailable("an attribute has more than %d values", maxLDAPValues)
			}
			e.Attrs[key] = append(e.Attrs[key], string(v))
		}
	}
	return e, nil
}

// ---- the login -------------------------------------------------------------------------------------

var (
	dnSpaceRe = regexp.MustCompile(`\s*([,=+])\s*`)
	// the user name that goes into a session and an audit record
	externalNameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,58}$`)
	roleRank       = map[auth.Role]int{auth.RoleAdmin: 4, auth.RoleOperator: 3, auth.RoleViewer: 2, auth.RoleAuditor: 1}
)

// normDN is a DN as it is compared: lower case, with no space around the separators.
func normDN(s string) string {
	return dnSpaceRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "$1")
}

// bestRole picks the role of the highest rank among the values that map (admin, operator, viewer, auditor).
func bestRole(values []string, roleMap map[string]string, norm func(string) string) (auth.Role, string, bool) {
	m := make(map[string]string, len(roleMap))
	for k, v := range roleMap {
		m[norm(k)] = v
	}
	var best auth.Role
	var src string
	for _, v := range values {
		if r, ok := m[norm(v)]; ok && roleRank[auth.Role(r)] > roleRank[best] {
			best, src = auth.Role(r), v
		}
	}
	return best, src, best != ""
}

func loginText(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func (s LDAPSettings) serviceBind(ctx context.Context, dir string) (*ldapConn, error) {
	pw, err := readSecret(dir, s.BindPasswordFile)
	if err != nil {
		return nil, unavailable("the service account password file: %v", err)
	}
	conn, err := dialLDAP(ctx, s, dir)
	if err != nil {
		return nil, err
	}
	if err := conn.bind(s.BindDN, pw); err != nil {
		conn.close()
		if errors.Is(err, ErrUnavailable) {
			return nil, err
		}
		return nil, unavailable("the service account was refused")
	}
	return conn, nil
}

// ldapLogin checks a user name and password against the directory: the service account finds the user's entry (the name is escaped into the
// filter), then the password is checked by a bind as that entry. Only after that are the groups mapped to a role.
func ldapLogin(ctx context.Context, s LDAPSettings, dir, username, password string) (Identity, error) {
	if !s.Enabled {
		return Identity{}, ErrDisabled
	}
	if !loginText(username, maxLoginName) || password == "" || len(password) > maxLoginSecret || strings.ContainsRune(password, 0) {
		return Identity{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.TimeoutSeconds)*time.Second)
	defer cancel()
	conn, err := s.serviceBind(ctx, dir)
	if err != nil {
		return Identity{}, err
	}
	defer conn.close()
	f, err := buildFilter(s.UserFilter, map[string]string{"username": username})
	if err != nil {
		return Identity{}, unavailable("the user filter: %v", err)
	}
	ft, err := parseFilter(f)
	if err != nil {
		return Identity{}, unavailable("the user filter: %v", err)
	}
	tl := s.TimeoutSeconds
	entries, _, err := conn.search(s.UserBase, ft, []string{s.UsernameAttribute, s.GroupAttribute}, 2, tl)
	if err != nil {
		return Identity{}, err
	}
	if len(entries) != 1 {
		return Identity{}, ErrDenied // no such user, or a name that fits more than one entry
	}
	user := entries[0]
	groups := append([]string(nil), user.Attrs[strings.ToLower(s.GroupAttribute)]...)
	if s.GroupBase != "" {
		gf, err := fillFilter(s.GroupFilter, map[string]string{"dn": user.DN, "username": username})
		if err != nil {
			return Identity{}, unavailable("the group filter: %v", err)
		}
		gt, err := parseFilter(gf)
		if err != nil {
			return Identity{}, unavailable("the group filter: %v", err)
		}
		ges, _, err := conn.search(s.GroupBase, gt, []string{"cn"}, maxLDAPEntries, tl)
		if err != nil {
			return Identity{}, err
		}
		groups = groups[:0]
		for _, g := range ges {
			groups = append(groups, g.DN)
		}
	}
	if err := conn.bind(user.DN, password); err != nil {
		var ce *ldapCodeError
		if errors.Is(err, ErrDenied) || errors.As(err, &ce) {
			return Identity{}, ErrDenied
		}
		return Identity{}, err
	}
	role, src, ok := bestRole(groups, s.RoleMap, normDN)
	if !ok {
		return Identity{}, ErrNoRole
	}
	name := strings.ToLower(user.first(s.UsernameAttribute))
	if name == "" {
		name = strings.ToLower(username)
	}
	if !externalNameRe.MatchString(name) {
		return Identity{}, ErrDenied
	}
	return Identity{Realm: "ldap", Name: "ldap:" + name, Role: role, RoleSource: "group " + src}, nil
}

// ldapCheck is what the test route runs: the connection, the certificate and the service account, and a look at the user base. Nobody is logged in.
func ldapCheck(ctx context.Context, s LDAPSettings, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.TimeoutSeconds)*time.Second)
	defer cancel()
	conn, err := s.serviceBind(ctx, dir)
	if err != nil {
		return err
	}
	defer conn.close()
	if _, _, err := conn.search(s.UserBase, &filterNode{kind: fPresent, attr: "objectClass"}, []string{"1.1"}, 1, s.TimeoutSeconds); err != nil {
		return unavailable("the user base cannot be searched: %v", strings.TrimPrefix(err.Error(), ErrUnavailable.Error()+": "))
	}
	return nil
}
