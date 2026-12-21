// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	keysOnce sync.Once
	rsaKey1  *rsa.PrivateKey
	rsaKey2  *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
)

func testKeys() {
	keysOnce.Do(func() {
		rsaKey1, _ = rsa.GenerateKey(rand.Reader, 2048)
		rsaKey2, _ = rsa.GenerateKey(rand.Reader, 2048)
		ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// fakeIdP is an OpenID provider: discovery, keys and a token endpoint that checks the client, the code and the PKCE verifier.
type fakeIdP struct {
	srv      *httptest.Server
	clientID string
	secret   string

	mu          sync.Mutex
	codes       map[string]idpCode
	jwksKeys    []map[string]any
	alg         string // the alg of the next token: RS256 (default), ES256, none, HS256
	kid         string
	signRSA     *rsa.PrivateKey
	mutate      func(claims map[string]any)
	badSig      bool
	tokenBody   func() []byte // replaces the token endpoint's answer
	discoMutate func(m map[string]any)
	tokenCalls  int
	jwksCalls   int
	lastAuth    string // the Authorization header the token endpoint saw
	lastForm    url.Values
}

type idpCode struct{ nonce, challenge, redirect string }

func newFakeIdP(t *testing.T, pki testPKI) *fakeIdP {
	t.Helper()
	testKeys()
	p := &fakeIdP{clientID: "osbc", secret: "client-secret", codes: map[string]idpCode{}, alg: "RS256", kid: "rsa1", signRSA: rsaKey1}
	p.setKeys(rsaKey1.PublicKey, "rsa1")
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/jwks", p.jwks)
	mux.HandleFunc("/token", p.token)
	p.srv = httptest.NewUnstartedServer(mux)
	p.srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.cert}, MinVersion: tls.VersionTLS12}
	p.srv.StartTLS()
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeIdP) issuer() string { return p.srv.URL }

func (p *fakeIdP) setKeys(rsaPub rsa.PublicKey, kid string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ecPub, _ := ecKey.PublicKey.Bytes()
	p.jwksKeys = []map[string]any{
		{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64(rsaPub.N.Bytes()), "e": b64(big.NewInt(int64(rsaPub.E)).Bytes())},
		{"kty": "EC", "kid": "ec1", "use": "sig", "alg": "ES256", "crv": "P-256", "x": b64(ecPub[1:33]), "y": b64(ecPub[33:])},
	}
}

func (p *fakeIdP) discovery(w http.ResponseWriter, _ *http.Request) {
	m := map[string]any{"issuer": p.issuer(), "authorization_endpoint": p.issuer() + "/authorize", "token_endpoint": p.issuer() + "/token", "jwks_uri": p.issuer() + "/jwks"}
	p.mu.Lock()
	if p.discoMutate != nil {
		p.discoMutate(m)
	}
	p.mu.Unlock()
	_ = json.NewEncoder(w).Encode(m)
}

func (p *fakeIdP) jwks(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	p.jwksCalls++
	keys := p.jwksKeys
	p.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

// authorize is the browser's visit to the provider: it records what was asked for and gives the code.
func (p *fakeIdP) authorize(t *testing.T, authURL string) (code string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, p.issuer()+"/authorize?") {
		t.Fatalf("the browser was sent to %q", authURL)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != p.clientID || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" {
		t.Fatalf("the authorization request is not what code flow with PKCE needs: %v", q)
	}
	if q.Get("client_secret") != "" || strings.Contains(authURL, p.secret) {
		t.Fatal("the client secret is in the address the browser is sent to")
	}
	c := b64([]byte(time.Now().String() + q.Get("state")))
	p.mu.Lock()
	p.codes[c] = idpCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
	p.mu.Unlock()
	return c
}

func (p *fakeIdP) claims(nonce string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": p.issuer(), "aud": p.clientID, "sub": "u-1", "preferred_username": "alice", "exp": now + 300, "iat": now, "nbf": now - 5, "nonce": nonce,
		"groups": []string{"osbc-admins", "x"}}
}

func (p *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokenCalls++
	_ = r.ParseForm()
	p.lastForm = r.PostForm
	p.lastAuth = r.Header.Get("Authorization")
	if p.tokenBody != nil {
		_, _ = w.Write(p.tokenBody())
		return
	}
	fail := func(msg string) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	if r.Method != http.MethodPost || r.PostForm.Get("grant_type") != "authorization_code" {
		fail("invalid_request")
		return
	}
	id, sec, ok := r.BasicAuth()
	if p.secret != "" && (!ok || url.QueryEscape(p.clientID) != id || url.QueryEscape(p.secret) != sec) {
		fail("invalid_client")
		return
	}
	c, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code")) // a code works once
	if !ok || c.redirect != r.PostForm.Get("redirect_uri") {
		fail("invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if b64(sum[:]) != c.challenge {
		fail("invalid_grant")
		return
	}
	cl := p.claims(c.nonce)
	if p.mutate != nil {
		p.mutate(cl)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": p.sign(cl)})
}

func (p *fakeIdP) sign(claims map[string]any) string {
	hdr := map[string]any{"alg": p.alg, "kid": p.kid, "typ": "JWT"}
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(claims)
	in := b64(hb) + "." + b64(cb)
	var sig []byte
	switch p.alg {
	case "RS256":
		sum := sha256.Sum256([]byte(in))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, p.signRSA, crypto.SHA256, sum[:])
	case "ES256":
		sum := sha256.Sum256([]byte(in))
		r, s, _ := ecdsa.Sign(rand.Reader, ecKey, sum[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "HS256":
		m := hmac.New(sha256.New, []byte(p.secret))
		m.Write([]byte(in))
		sig = m.Sum(nil)
	case "none":
		return in + "."
	}
	if p.badSig {
		sig[len(sig)-1] ^= 0xff
	}
	return in + "." + b64(sig)
}
