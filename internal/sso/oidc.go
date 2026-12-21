// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxPending     = 1000
	pendingTTL     = 10 * time.Minute
	clockSkew      = 60 * time.Second
	maxHTTPBody    = 1 << 20
	maxIDToken     = 128 << 10
	discoveryTTL   = time.Hour
	keysTTL        = time.Hour
	keyRefetchWait = 10 * time.Second
	httpTimeout    = 15 * time.Second
	minRSABits     = 2048
)

type oidcDisc struct {
	Issuer string `json:"issuer"`
	Auth   string `json:"authorization_endpoint"`
	Token  string `json:"token_endpoint"`
	JWKS   string `json:"jwks_uri"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type pendingAuth struct {
	nonce, verifier, binding string
	created                  time.Time
}

// oidcClient is the relying party for one set of settings. A change of settings makes a new one.
type oidcClient struct {
	s      OIDCSettings
	secret string
	hc     *http.Client
	now    func() time.Time

	mu       sync.Mutex
	disc     *oidcDisc
	discAt   time.Time
	keys     []jwk
	keysAt   time.Time
	lastTrig time.Time // the last fetch of the keys that an unknown key id caused
	pending  map[string]*pendingAuth
}

func newOIDCClient(s OIDCSettings, dir string, now func() time.Time) (*oidcClient, error) {
	o := &oidcClient{s: s, now: now, pending: map[string]*pendingAuth{}}
	if s.ClientSecretFile != "" {
		sec, err := readSecret(dir, s.ClientSecretFile)
		if err != nil {
			return nil, fmt.Errorf("the client secret file: %w", err)
		}
		o.secret = sec
	}
	host := ""
	if u, err := url.Parse(s.Issuer); err == nil {
		host = u.Hostname()
	}
	cfg, err := tlsConfig(host, s.CAFile, dir)
	if err != nil {
		return nil, fmt.Errorf("the CA file: %w", err)
	}
	cfg.ServerName = "" // each request names its own server
	o.hc = &http.Client{
		Timeout: httpTimeout,
		Transport: &http.Transport{TLSClientConfig: cfg, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
			MaxResponseHeaderBytes: 64 << 10, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return o, nil
}

func (o *oidcClient) close() { o.hc.CloseIdleConnections() }

func randomText(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// fetch makes a request and reads the answer, within maxHTTPBody; a status other than 200 is returned with the (cut) body.
func (o *oidcClient) fetch(ctx context.Context, req *http.Request) (int, []byte, error) {
	req = req.WithContext(ctx)
	req.Header.Set("Accept", "application/json")
	res, err := o.hc.Do(req)
	if err != nil {
		return 0, nil, unavailable("the provider could not be reached or is not trusted")
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxHTTPBody+1))
	if err != nil {
		return 0, nil, unavailable("the answer of the provider could not be read")
	}
	if len(b) > maxHTTPBody {
		return 0, nil, unavailable("the answer of the provider is larger than %d bytes", maxHTTPBody)
	}
	return res.StatusCode, b, nil
}

func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more than one value")
	}
	return nil
}

func httpsEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// discovery returns the provider's metadata, fetched at most once an hour. Its issuer must be the configured one, exactly, and every
// endpoint must be https.
func (o *oidcClient) discovery(ctx context.Context, force bool) (*oidcDisc, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.disc != nil && !force && o.now().Sub(o.discAt) < discoveryTTL {
		return o.disc, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(o.s.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, unavailable("the issuer is not an address")
	}
	status, body, err := o.fetch(ctx, req)
	if err != nil {
		return nil, err
	}
	var d oidcDisc
	if status != http.StatusOK || decodeStrict(body, &d) != nil {
		return nil, unavailable("the discovery document could not be read (status %d)", status)
	}
	if d.Issuer != o.s.Issuer {
		return nil, unavailable("the discovery document names another issuer")
	}
	for _, e := range []string{d.Auth, d.Token, d.JWKS} {
		if !httpsEndpoint(e) {
			return nil, unavailable("the discovery document has an endpoint that is missing or is not https")
		}
	}
	o.disc, o.discAt = &d, o.now()
	return o.disc, nil
}

// loadKeys fetches the key set. The caller holds o.mu.
func (o *oidcClient) loadKeys(ctx context.Context, d *oidcDisc) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.JWKS, nil)
	if err != nil {
		return unavailable("the key set address is not valid")
	}
	status, body, err := o.fetch(ctx, req)
	if err != nil {
		return err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if status != http.StatusOK || decodeStrict(body, &set) != nil || len(set.Keys) == 0 || len(set.Keys) > 100 {
		return unavailable("the key set could not be read (status %d)", status)
	}
	o.keys, o.keysAt = set.Keys, o.now()
	return nil
}

func keyFor(keys []jwk, kid, alg string) *jwk {
	var found *jwk
	n := 0
	for i := range keys {
		k := &keys[i]
		if k.Use != "" && k.Use != "sig" || k.Alg != "" && k.Alg != alg {
			continue
		}
		if (alg == "RS256") != (k.Kty == "RSA") || (alg == "ES256") != (k.Kty == "EC") {
			continue
		}
		if kid != "" && k.Kid == kid {
			return k
		}
		found, n = k, n+1
	}
	if kid == "" && n == 1 {
		return found
	}
	return nil
}

// verifyKey finds the key of a token, fetching the key set when it is not held, is old, or does not have the key (a rotation), at most once every
// keyRefetchWait for that last reason.
func (o *oidcClient) verifyKey(ctx context.Context, d *oidcDisc, kid, alg string) (*jwk, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	fetched := false
	if o.keys == nil || o.now().Sub(o.keysAt) >= keysTTL {
		if err := o.loadKeys(ctx, d); err != nil {
			return nil, err
		}
		fetched = true
	}
	if k := keyFor(o.keys, kid, alg); k != nil {
		return k, nil
	}
	if !fetched && o.now().Sub(o.lastTrig) >= keyRefetchWait {
		o.lastTrig = o.now()
		if err := o.loadKeys(ctx, d); err != nil {
			return nil, err
		}
		if k := keyFor(o.keys, kid, alg); k != nil {
			return k, nil
		}
	}
	return nil, ErrDenied
}

// begin starts a login: it returns the address to send the browser to, and the value to keep in the browser (a cookie) so that only that browser
// can finish it.
func (o *oidcClient) begin(ctx context.Context) (authURL, binding string, err error) {
	d, err := o.discovery(ctx, false)
	if err != nil {
		return "", "", err
	}
	vals := make([]string, 4)
	for i := range vals {
		if vals[i], err = randomText(32); err != nil {
			return "", "", unavailable("no random numbers")
		}
	}
	state, nonce, verifier, binding := vals[0], vals[1], vals[2], vals[3]
	chal := sha256.Sum256([]byte(verifier))
	o.mu.Lock()
	o.dropOld()
	o.pending[sha(state)] = &pendingAuth{nonce: nonce, verifier: verifier, binding: sha(binding), created: o.now()}
	o.mu.Unlock()
	u, err := url.Parse(d.Auth)
	if err != nil {
		return "", "", unavailable("the authorization address is not valid")
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", o.s.ClientID)
	q.Set("redirect_uri", o.s.RedirectURL)
	q.Set("scope", strings.Join(o.s.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(chal[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), binding, nil
}

// dropOld forgets the logins that were not finished in time and, at the limit, the oldest. The caller holds o.mu.
func (o *oidcClient) dropOld() {
	now := o.now()
	for k, p := range o.pending {
		if now.Sub(p.created) >= pendingTTL {
			delete(o.pending, k)
		}
	}
	for len(o.pending) >= maxPending {
		var oldK string
		var old *pendingAuth
		for k, p := range o.pending {
			if old == nil || p.created.Before(old.created) {
				oldK, old = k, p
			}
		}
		delete(o.pending, oldK)
	}
}

func (o *oidcClient) pendingCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.pending)
}

// complete finishes a login: the state is used up whatever comes of the rest, the code is exchanged (with the PKCE verifier), and the ID token
// is checked.
func (o *oidcClient) complete(ctx context.Context, state, code, binding string) (Identity, error) {
	o.mu.Lock()
	key := sha(state)
	p := o.pending[key]
	delete(o.pending, key)
	o.mu.Unlock()
	if p == nil || o.now().Sub(p.created) >= pendingTTL || code == "" || len(code) > 2048 || len(state) > 256 ||
		subtle.ConstantTimeCompare([]byte(p.binding), []byte(sha(binding))) != 1 {
		return Identity{}, ErrDenied
	}
	d, err := o.discovery(ctx, false)
	if err != nil {
		return Identity{}, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {o.s.RedirectURL}, "code_verifier": {p.verifier}}
	if o.secret == "" {
		form.Set("client_id", o.s.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return Identity{}, unavailable("the token address is not valid")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if o.secret != "" {
		req.SetBasicAuth(url.QueryEscape(o.s.ClientID), url.QueryEscape(o.secret))
	}
	status, body, err := o.fetch(ctx, req)
	if err != nil {
		return Identity{}, err
	}
	if status == http.StatusBadRequest {
		return Identity{}, ErrDenied // the provider does not take the code
	}
	var tr struct {
		IDToken string `json:"id_token"`
	}
	if status != http.StatusOK || decodeStrict(body, &tr) != nil {
		return Identity{}, unavailable("the token endpoint answered with status %d", status)
	}
	if tr.IDToken == "" {
		return Identity{}, ErrDenied
	}
	claims, err := o.verify(ctx, d, tr.IDToken, p.nonce)
	if err != nil {
		return Identity{}, err
	}
	return o.identity(claims)
}

func b64dec(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// verify checks an ID token: a signature of RS256 or ES256 (never none, never a MAC) by a key of the provider, then the claims.
func (o *oidcClient) verify(ctx context.Context, d *oidcDisc, token, nonce string) (map[string]any, error) {
	if len(token) > maxIDToken {
		return nil, ErrDenied
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrDenied
	}
	hb, e1 := b64dec(parts[0])
	pb, e2 := b64dec(parts[1])
	sig, e3 := b64dec(parts[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return nil, ErrDenied
	}
	var hdr struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	if decodeStrict(hb, &hdr) != nil || (hdr.Alg != "RS256" && hdr.Alg != "ES256") || len(hdr.Crit) > 0 || len(hdr.Kid) > 256 {
		return nil, ErrDenied
	}
	k, err := o.verifyKey(ctx, d, hdr.Kid, hdr.Alg)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := verifySig(k, hdr.Alg, sum[:], sig); err != nil {
		return nil, ErrDenied
	}
	var c map[string]any
	if decodeStrict(pb, &c) != nil {
		return nil, ErrDenied
	}
	if err := o.checkClaims(c, nonce); err != nil {
		return nil, ErrDenied
	}
	return c, nil
}

func verifySig(k *jwk, alg string, sum, sig []byte) error {
	switch alg {
	case "RS256":
		n, e1 := b64dec(k.N)
		e, e2 := b64dec(k.E)
		if e1 != nil || e2 != nil || len(e) == 0 || len(e) > 4 {
			return errors.New("bad key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < minRSABits || pub.E < 3 || pub.E%2 == 0 {
			return errors.New("weak key")
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum, sig)
	case "ES256":
		x, e1 := b64dec(k.X)
		y, e2 := b64dec(k.Y)
		if k.Crv != "P-256" || e1 != nil || e2 != nil || len(x) != 32 || len(y) != 32 || len(sig) != 64 {
			return errors.New("bad key")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, append(x, y...)...))
		if err != nil {
			return err
		}
		if !ecdsa.Verify(pub, sum, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return errors.New("bad signature")
		}
		return nil
	}
	return errors.New("alg")
}

func numClaim(c map[string]any, k string) (time.Time, bool, error) {
	v, ok := c[k]
	if !ok {
		return time.Time{}, false, nil
	}
	f, isNum := v.(float64)
	if !isNum || f < 0 || f > 1e11 {
		return time.Time{}, true, errors.New("not a time")
	}
	return time.Unix(int64(f), 0), true, nil
}

func (o *oidcClient) checkClaims(c map[string]any, nonce string) error {
	if iss, _ := c["iss"].(string); iss != o.s.Issuer {
		return errors.New("iss")
	}
	var aud []string
	switch a := c["aud"].(type) {
	case string:
		aud = []string{a}
	case []any:
		for _, v := range a {
			s, ok := v.(string)
			if !ok {
				return errors.New("aud")
			}
			aud = append(aud, s)
		}
	}
	found := false
	for _, a := range aud {
		found = found || a == o.s.ClientID
	}
	if !found {
		return errors.New("aud")
	}
	if azp, has := c["azp"]; has {
		if s, _ := azp.(string); s != o.s.ClientID {
			return errors.New("azp")
		}
	} else if len(aud) > 1 {
		return errors.New("azp")
	}
	now := o.now()
	exp, has, err := numClaim(c, "exp")
	if err != nil || !has || !now.Before(exp.Add(clockSkew)) {
		return errors.New("exp")
	}
	if nbf, has, err := numClaim(c, "nbf"); err != nil || has && nbf.After(now.Add(clockSkew)) {
		return errors.New("nbf")
	}
	if iat, has, err := numClaim(c, "iat"); err != nil || has && iat.After(now.Add(clockSkew)) {
		return errors.New("iat")
	}
	if n, _ := c["nonce"].(string); n == "" || subtle.ConstantTimeCompare([]byte(n), []byte(nonce)) != 1 {
		return errors.New("nonce")
	}
	if sub, _ := c["sub"].(string); sub == "" || len(sub) > 255 {
		return errors.New("sub")
	}
	return nil
}

// claimStrings reads a claim that is a string or a list of them. A dotted name is tried as one key first, then as a path into objects.
func claimStrings(c map[string]any, path string) []string {
	var v any
	if x, ok := c[path]; ok {
		v = x
	} else {
		v = any(c)
		for _, step := range strings.Split(path, ".") {
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			if v, ok = m[step]; !ok {
				return nil
			}
		}
	}
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (o *oidcClient) identity(c map[string]any) (Identity, error) {
	name, _ := c[o.s.UsernameClaim].(string)
	if name == "" {
		name, _ = c["sub"].(string)
	}
	name = strings.ToLower(name)
	sub, _ := c["sub"].(string)
	if !externalNameRe.MatchString(name) || len(name) > 50 {
		return Identity{}, ErrDenied
	}
	// a display name can be changed by its owner and is not unique: the subject (a hash of it) is part of the identity
	name += "." + sha(o.s.Issuer + "|" + sub)[:7]
	role, src, ok := bestRole(claimStrings(c, o.s.RolesClaim), o.s.RoleMap, func(s string) string { return s })
	if !ok {
		return Identity{}, ErrNoRole
	}
	return Identity{Realm: "oidc", Name: "oidc:" + name, Role: role, RoleSource: "claim " + o.s.RolesClaim + "=" + src}, nil
}

// check fetches the discovery document and the keys, which is all that can be tried without a user.
func (o *oidcClient) check(ctx context.Context) error {
	d, err := o.discovery(ctx, true)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.loadKeys(ctx, d)
}
