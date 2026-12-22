// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package sso

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// These tests sign in at real providers (Keycloak, and Samba as an Active Directory domain controller), each in a container of its own, through
// the Manager that osbc-api uses. The fakes in the other tests say what we think a provider answers; these say what one does answer.

const (
	keycloakImage = "quay.io/keycloak/keycloak:26.8.2"
	callbackURL   = "https://sbc.example.test:8443/v1/sso/oidc/callback" // never contacted: the test reads the address the provider sends the browser to
	adBase        = "DC=ad,DC=example,DC=test"
)

func docker(t *testing.T, timeout time.Duration, stdin string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // a test: docker with arguments the test made
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func mustDocker(t *testing.T, timeout time.Duration, stdin string, args ...string) string {
	t.Helper()
	out, err := docker(t, timeout, stdin, args...)
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", args[0], err, out)
	}
	return out
}

func testSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "Aa1-" + hex.EncodeToString(b)
}

// container makes a container (not started), copies files into it (path in the container -> content) and removes it at the end.
func container(t *testing.T, name string, files map[string]string, args ...string) string {
	t.Helper()
	name = fmt.Sprintf("osbc-sso-%s-%d", name, time.Now().UnixNano()%1e9)
	mustDocker(t, 5*time.Minute, "", append([]string{"create", "--name", name}, args...)...)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker(t, 30*time.Second, "", "logs", "--tail", "60", name)
			t.Logf("log of %s:\n%s", name, out)
		}
		_, _ = docker(t, time.Minute, "", "rm", "-f", "-v", name)
	})
	for dst, text := range files {
		src := writeFile(t, t.TempDir(), filepath.Base(dst), text, 0o600)
		if err := os.Chmod(src, 0o644); err != nil { //nolint:gosec // read by the container's own user; the key is made for this test
			t.Fatal(err)
		}
		mustDocker(t, time.Minute, "", "cp", src, name+":"+dst)
	}
	return name
}

func hostPort(t *testing.T, name, port string) string {
	t.Helper()
	out := mustDocker(t, 30*time.Second, "", "port", name, port)
	return out[strings.LastIndex(out, ":")+1:]
}

func pemPair(t *testing.T, p testPKI) (cert, key string) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(p.cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.cert.Certificate[0]})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func realManager(t *testing.T, dir string) *Manager {
	t.Helper()
	m, err := NewManager(Options{Path: filepath.Join(t.TempDir(), "sso.json"), SecretDir: dir, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// waitFor tries until the provider in the container answers; a container that has ended is not waited for.
func waitFor(t *testing.T, name string, limit time.Duration, try func() error) {
	t.Helper()
	end := time.Now().Add(limit)
	for {
		err := try()
		if err == nil {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s did not come up: %v", name, err)
		}
		if out, ierr := docker(t, 30*time.Second, "", "inspect", "-f", "{{.State.Status}}", name); ierr != nil || out != "running" {
			t.Fatalf("%s has ended (%s %v)", name, out, ierr)
		}
		time.Sleep(time.Second)
	}
}

// ---- Keycloak ----------------------------------------------------------------------------------------

func keycloakRealm(t *testing.T, secret, userPW string) string {
	t.Helper()
	groups := map[string]any{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
		"config": map[string]string{"claim.name": "groups", "full.path": "false", "id.token.claim": "true"}}
	realmRoles := map[string]any{"name": "roles in the ID token", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-realm-role-mapper",
		"config": map[string]string{"claim.name": "realm_access.roles", "multivalued": "true", "jsonType.label": "String", "id.token.claim": "true"}}
	client := func(id string, public bool, alg string, mappers ...any) map[string]any {
		c := map[string]any{"clientId": id, "enabled": true, "protocol": "openid-connect", "publicClient": public, "standardFlowEnabled": true,
			"redirectUris": []string{callbackURL}, "protocolMappers": mappers,
			"attributes": map[string]string{"pkce.code.challenge.method": "S256", "id.token.signed.response.alg": alg}}
		if !public {
			c["secret"] = secret
		}
		return c
	}
	user := func(name string, enabled bool, roles, groups []string) map[string]any {
		return map[string]any{"username": name, "enabled": enabled, "email": name + "@example.test", "emailVerified": true, "firstName": name, "lastName": "Test",
			"realmRoles": roles, "groups": groups, "credentials": []any{map[string]any{"type": "password", "value": userPW, "temporary": false}}}
	}
	b, err := json.Marshal(map[string]any{
		"realm": "osbc", "enabled": true, "sslRequired": "all",
		"roles":  map[string]any{"realm": []any{map[string]string{"name": "osbc-operator"}}},
		"groups": []any{map[string]string{"name": "osbc-admins"}, map[string]string{"name": "osbc-viewers"}, map[string]string{"name": "others"}},
		"clients": []any{client("sbc", false, "RS256", groups), client("sbc-es256", false, "ES256", groups), client("sbc-public", true, "RS256", groups),
			client("sbc-roles", false, "RS256", realmRoles), client("sbc-hs256", false, "HS256", groups), client("sbc-plain", false, "RS256")},
		"users": []any{user("alice", true, nil, []string{"/osbc-viewers", "/osbc-admins"}), user("bob", true, []string{"osbc-operator"}, []string{"/osbc-viewers"}),
			user("carol", true, nil, []string{"/others"}), user("dave", false, nil, []string{"/osbc-admins"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var kcForm = regexp.MustCompile(`<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"`)

// errStayed says that the provider kept the browser on its own pages.
var errStayed = errors.New("the provider did not send the browser back")

// browserLogin does what a browser does with the address the login starts with: it opens the page, sends the form, and stops at the redirect
// to the SBC, whose query it returns.
func browserLogin(ctx context.Context, pool *x509.CertPool, authURL, user, pw string) (url.Values, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	defer hc.CloseIdleConnections()
	do := func(method, addr, body string) (status int, location, page string, err error) {
		req, err := http.NewRequestWithContext(ctx, method, addr, strings.NewReader(body))
		if err != nil {
			return 0, "", "", err
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, err := hc.Do(req) //nolint:gosec // a test: the address is the container's
		if err != nil {
			return 0, "", "", err
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		return res.StatusCode, res.Header.Get("Location"), string(b), err
	}
	status, loc, page, err := do(http.MethodGet, authURL, "")
	if err != nil {
		return nil, err
	}
	if status == http.StatusOK {
		f := kcForm.FindStringSubmatch(page)
		if f == nil {
			return nil, errors.New("the login page has no form")
		}
		if status, loc, _, err = do(http.MethodPost, html.UnescapeString(f[1]), url.Values{"username": {user}, "password": {pw}}.Encode()); err != nil {
			return nil, err
		}
	}
	if !strings.HasPrefix(loc, callbackURL+"?") {
		return nil, fmt.Errorf("%w: status %d", errStayed, status)
	}
	u, err := url.Parse(loc)
	if err != nil {
		return nil, err
	}
	return u.Query(), nil
}

func TestRealKeycloak(t *testing.T) {
	dir := secretDir(t)
	pki := newPKI(t, dir)
	secret, userPW := testSecret(t), testSecret(t)
	cert, key := pemPair(t, pki)
	name := container(t, "keycloak", map[string]string{"/opt/keycloak/conf/tls.crt": cert, "/opt/keycloak/conf/tls.key": key,
		"/opt/keycloak/conf/osbc-realm.json": keycloakRealm(t, secret, userPW)},
		"--tmpfs", "/tmp:exec,mode=1777", "--tmpfs", "/opt/keycloak/data:mode=1777", "-p", "127.0.0.1::8443", "--entrypoint", "sh", keycloakImage, "-c", "cd /opt/keycloak && mkdir -p data/import && cp conf/osbc-realm.json data/import/ && "+
			"exec bin/kc.sh start-dev --import-realm --https-certificate-file=conf/tls.crt --https-certificate-key-file=conf/tls.key")
	mustDocker(t, time.Minute, "", "start", name)
	issuer := "https://localhost:" + hostPort(t, name, "8443/tcp") + "/realms/osbc"
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(cert))
	secretFile := writeFile(t, dir, "oidc.secret", secret+"\n", 0o600)

	m := realManager(t, dir)
	settings := func(client string) OIDCSettings {
		return OIDCSettings{Enabled: true, Name: "Keycloak", Issuer: issuer, ClientID: client, ClientSecretFile: secretFile, RedirectURL: callbackURL,
			CAFile: pki.caFile, RolesClaim: "groups", RoleMap: map[string]string{"osbc-admins": "admin", "osbc-viewers": "viewer", "osbc-operator": "operator"}}
	}
	use := func(t *testing.T, s OIDCSettings) {
		t.Helper()
		if err := m.SetSettings(Settings{OIDC: s}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	use(t, settings("sbc"))
	waitFor(t, name, 3*time.Minute, func() error { return m.Test(ctx, "oidc") })

	login := func(t *testing.T, user, pw string) (Identity, error) {
		t.Helper()
		authURL, binding, err := m.OIDCBegin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		q, err := browserLogin(ctx, pool, authURL, user, pw)
		if err != nil {
			return Identity{}, err
		}
		if q.Get("code") == "" {
			t.Fatalf("the provider sent the browser back without a code: %s", q.Get("error"))
		}
		return m.OIDCComplete(ctx, q.Get("state"), q.Get("code"), binding)
	}
	rolesClient := settings("sbc-roles")
	rolesClient.RolesClaim = "realm_access.roles"
	publicClient := settings("sbc-public")
	publicClient.ClientSecretFile = ""
	noMapper := settings("sbc-plain")
	noMapper.RolesClaim = "realm_access.roles"
	wrongSecret := settings("sbc")
	wrongSecret.ClientSecretFile = writeFile(t, dir, "wrong.secret", "not-the-secret", 0o600)

	for _, c := range []struct {
		what     string
		s        OIDCSettings
		user, pw string
		role     auth.Role
		err      error
	}{
		{"the best of two groups", settings("sbc"), "alice", userPW, auth.RoleAdmin, nil},
		{"one group", settings("sbc"), "bob", userPW, auth.RoleViewer, nil},
		{"a group that is not mapped", settings("sbc"), "carol", userPW, "", ErrNoRole},
		{"a disabled user", settings("sbc"), "dave", userPW, "", errStayed},
		{"a wrong password", settings("sbc"), "alice", "wrong", "", errStayed},
		{"an ES256 token", settings("sbc-es256"), "alice", userPW, auth.RoleAdmin, nil},
		{"an HS256 token", settings("sbc-hs256"), "alice", userPW, "", ErrDenied},
		{"a public client", publicClient, "alice", userPW, auth.RoleAdmin, nil},
		{"realm roles with a mapper", rolesClient, "bob", userPW, auth.RoleOperator, nil},
		// Keycloak puts the realm roles in the access token only: without a mapper the ID token does not have them (docs/SSO.md)
		{"realm roles without a mapper", noMapper, "bob", userPW, "", ErrNoRole},
	} {
		t.Run(c.what, func(t *testing.T) {
			use(t, c.s)
			id, err := login(t, c.user, c.pw)
			if !errors.Is(err, c.err) {
				t.Fatalf("got %v, want %v", err, c.err)
			}
			if err == nil && (id.Role != c.role || !strings.HasPrefix(id.Name, "oidc:"+c.user+".")) {
				t.Fatalf("got %+v, want the role %s", id, c.role)
			}
		})
	}
	t.Run("a wrong client secret", func(t *testing.T) {
		use(t, wrongSecret)
		if id, err := login(t, "alice", userPW); err == nil {
			t.Fatalf("signed in as %+v", id)
		}
	})
	t.Run("a code works once", func(t *testing.T) {
		use(t, settings("sbc"))
		authURL, binding, err := m.OIDCBegin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		q, err := browserLogin(ctx, pool, authURL, "alice", userPW)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.OIDCComplete(ctx, q.Get("state"), q.Get("code"), "another browser"); err == nil {
			t.Fatal("another browser finished the login")
		}
		if _, err := m.OIDCComplete(ctx, q.Get("state"), q.Get("code"), binding); err == nil {
			t.Fatal("a state that was used up worked again")
		}
	})
}

// ---- Active Directory --------------------------------------------------------------------------------

const sambaDockerfile = `FROM debian:bookworm
RUN --mount=type=tmpfs,target=/tmp --mount=type=tmpfs,target=/var/lib/apt/lists --mount=type=tmpfs,target=/var/cache/apt \
    chmod 1777 /tmp && apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends samba samba-dsdb-modules samba-vfs-modules samba-ad-provision winbind >/dev/null && \
    rm -f /etc/samba/smb.conf
`

// sambaScript makes the domain and its users, then runs the domain controller. The passwords come in the environment.
const sambaScript = `set -e
samba-tool domain provision --realm=AD.EXAMPLE.TEST --domain=AD --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PW" \
  --option="tls keyfile=/tls/tls.key" --option="tls certfile=/tls/tls.crt" --option="tls cafile=/tls/tls.crt" >/tmp/provision.log 2>&1 || { tail -20 /tmp/provision.log; exit 1; }
chown 0:0 /tls/tls.key; chmod 0600 /tls/tls.key
samba-tool domain passwordsettings set --complexity=off --min-pwd-age=0 >/dev/null
samba-tool user create svc-osbc "$SVC_PW"
for u in alice bob carol dave eve frank; do samba-tool user create $u "$USER_PW"; done
python3 - <<'PY'
import ldb
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
lp = LoadParm(); lp.load_default()
db = SamDB(session_info=system_session(), lp=lp)
db.rename(ldb.Dn(db, "CN=eve,CN=Users,DC=ad,DC=example,DC=test"), ldb.Dn(db, r"CN=Smith\, Eve (x),CN=Users,DC=ad,DC=example,DC=test"))
PY
for g in "OSBC Admins" "OSBC Viewers" "OSBC Operators" Nested; do samba-tool group add "$g"; done
samba-tool group addmembers "OSBC Admins" alice,frank,Nested
samba-tool group addmembers "OSBC Viewers" alice,bob
samba-tool group addmembers "OSBC Operators" eve
samba-tool group addmembers Nested dave
samba-tool user disable frank
echo READY
exec samba --foreground --no-process-group --debug-stdout
`

func TestRealActiveDirectory(t *testing.T) {
	const image = "osbc-samba-ad:test"
	mustDocker(t, 10*time.Minute, sambaDockerfile, "build", "-q", "-t", image, "-")
	dir := secretDir(t)
	pki := newPKI(t, dir)
	cert, key := pemPair(t, pki)
	svcPW, userPW := testSecret(t), testSecret(t)
	// SYS_ADMIN: Samba keeps the access lists of its files in the security.* attributes
	name := container(t, "ad", map[string]string{"/tls.crt": cert, "/tls.key": key, "/run.sh": sambaScript}, "--cap-add", "SYS_ADMIN", "--hostname", "dc1",
		"-e", "ADMIN_PW="+testSecret(t), "-e", "SVC_PW="+svcPW, "-e", "USER_PW="+userPW, "-p", "127.0.0.1::636", "-p", "127.0.0.1::389", image,
		"sh", "-c", "mkdir /tls && mv /tls.crt /tls.key /tls/ && exec sh /run.sh")
	mustDocker(t, time.Minute, "", "start", name)
	ldaps, ldap := "ldaps://localhost:"+hostPort(t, name, "636/tcp"), "ldap://localhost:"+hostPort(t, name, "389/tcp")

	base := LDAPSettings{Enabled: true, Name: "AD", URL: ldaps, CAFile: pki.caFile, BindDN: "CN=svc-osbc,CN=Users," + adBase,
		BindPasswordFile: writeFile(t, dir, "ldap.pw", svcPW+"\n", 0o600), UserBase: adBase, // the root of the domain: AD answers with references too
		UserFilter: "(&(objectClass=user)(!(objectClass=computer))(sAMAccountName={username}))", UsernameAttribute: "sAMAccountName",
		RoleMap: map[string]string{"CN=OSBC Admins,CN=Users," + adBase: "admin", "cn=osbc viewers,cn=users," + strings.ToLower(adBase): "viewer",
			"CN=OSBC Operators,CN=Users," + adBase: "operator"}}
	startTLS, plain, searched, badSvc := base, base, base, base
	startTLS.URL, startTLS.StartTLS = ldap, true
	searched.GroupBase, searched.GroupFilter = adBase, "(&(objectClass=group)(member={dn}))"
	badSvc.BindPasswordFile = writeFile(t, dir, "wrong.pw", "not-the-password", 0o600)
	plain.URL = ldap

	m := realManager(t, dir)
	use := func(t *testing.T, s LDAPSettings) {
		t.Helper()
		if err := m.SetSettings(Settings{LDAP: s}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	use(t, base)
	waitFor(t, name, 3*time.Minute, func() error { return m.Test(ctx, "ldap") })

	for _, c := range []struct {
		what     string
		s        LDAPSettings
		user, pw string
		role     auth.Role
		err      error
	}{
		{"the best of two groups", base, "alice", userPW, auth.RoleAdmin, nil},
		{"a name in capitals", base, "ALICE", userPW, auth.RoleAdmin, nil},
		{"over StartTLS", startTLS, "bob", userPW, auth.RoleViewer, nil},
		{"no mapped group", base, "carol", userPW, "", ErrNoRole},
		{"a wrong password", base, "alice", "wrong", "", ErrDenied},
		{"no such user", base, "nobody", userPW, "", ErrDenied},
		{"a star for a name", base, "*", userPW, "", ErrDenied},
		{"a disabled account", base, "frank", userPW, "", ErrDenied},
		{"a DN with a comma and brackets", base, "eve", userPW, auth.RoleOperator, nil},
		{"groups by a search", searched, "alice", userPW, auth.RoleAdmin, nil},
		{"groups by a search for a DN with a comma and brackets", searched, "eve", userPW, auth.RoleOperator, nil},
		// a member of a group inside the mapped group: neither memberOf nor the search says so (docs/SSO.md)
		{"a nested group", base, "dave", userPW, "", ErrNoRole},
		{"a wrong service password", badSvc, "alice", userPW, "", ErrUnavailable},
	} {
		t.Run(c.what, func(t *testing.T) {
			use(t, c.s)
			id, err := m.LDAPLogin(ctx, c.user, c.pw)
			if !errors.Is(err, c.err) {
				t.Fatalf("got %v, want %v", err, c.err)
			}
			if err == nil && (id.Role != c.role || id.Name != "ldap:"+strings.ToLower(c.user)) {
				t.Fatalf("got %+v, want the role %s", id, c.role)
			}
		})
	}
	t.Run("a connection that is not encrypted cannot be set", func(t *testing.T) {
		if err := m.SetSettings(Settings{LDAP: plain}); err == nil {
			t.Fatal("an address without encryption was taken")
		}
	})
}
