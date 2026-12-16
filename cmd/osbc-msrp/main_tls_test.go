// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

// certificate is a self-signed certificate for 127.0.0.1 that is its own authority.
func certificate(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})
}

func secureConfig(t *testing.T, identity bool) (path, ctl, data, secure string, crt, key []byte) {
	t.Helper()
	ctl, data, secure = freeAddr(t), freeAddr(t), freeAddr(t)
	crt, key = certificate(t)
	_, port, err := net.SplitHostPort(secure)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	doc, err := json.Marshal(msrp.ServiceConfig{Control: ctl, Listen: []string{data},
		TLS: &msrp.ServiceTLS{Port: n, Callers: msrp.ServiceAuthority{PEM: string(crt)}, Trunks: []msrp.ServiceAuthority{{Name: "psap", PEM: string(crt)}}}})
	if err != nil {
		t.Fatal(err)
	}
	path = writeConfig(t, string(doc))
	if identity {
		for name, b := range map[string][]byte{msrp.ServiceCertFile: crt, msrp.ServiceKeyFile: key} {
			if err := os.WriteFile(filepath.Join(filepath.Dir(path), name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return path, ctl, data, secure, crt, key
}

func TestASecureConfigurationServesTLSAndTakesASecureCall(t *testing.T) {
	laxParse(t)
	p, ctl, _, secure, crt, key := secureConfig(t, true)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"run", "-config", p}, &out, &errb) }()
	offer := "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=message 40001 TCP/TLS/MSRP *\r\na=path:msrps://127.0.0.1:40001/s1;tcp\r\na=setup:active\r\n"
	var code int
	var body strings.Builder
	for range 100 {
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://"+ctl+"/v1/calls", strings.NewReader(offer))
		for k, v := range map[string]string{"Content-Type": "application/sdp", "X-Caller-Source": "127.0.0.1", "X-Caller-Local": "127.0.0.1", "X-Trunk-Allow": "127.0.0.1", "X-Trunk-Local": "127.0.0.1", "X-Trunk-TLS": "psap"} {
			req.Header.Set(k, v)
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			code = resp.StatusCode
			buf := make([]byte, 4096)
			n, _ := resp.Body.Read(buf)
			body.Write(buf[:n])
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	_, sport, _ := net.SplitHostPort(secure)
	if code != 200 || !strings.Contains(body.String(), "m=message "+sport+" TCP/TLS/MSRP") {
		t.Fatalf("%d %q (%s)", code, body.String(), errb.String())
	}
	// the secure port speaks TLS with the relay's certificate
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(crt)
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", secure)
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
	if err := c.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	stop()
	if rc := <-done; rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
}

func TestASecureConfigurationWithoutItsCertificateIsExit2(t *testing.T) {
	laxParse(t)
	p, _, _, _, _, _ := secureConfig(t, false)
	for _, mode := range []string{"run", "check"} {
		var out, errb bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		if rc := realMain(ctx, []string{mode, "-config", p}, &out, &errb); rc != 2 {
			t.Errorf("%s: rc %d %s", mode, rc, errb.String())
		}
		cancel()
	}
}

func TestDropInNamesTheSecureListenerToo(t *testing.T) {
	laxParse(t)
	p, _, data, secure, _, _ := secureConfig(t, false) // the drop-in reads the configuration alone
	var out, errb bytes.Buffer
	if rc := realMain(t.Context(), []string{"dropin", "-config", p}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d %s", rc, errb.String())
	}
	for _, a := range []string{data, secure} {
		if !strings.Contains(out.String(), "ListenStream="+a) {
			t.Errorf("%q is not in %q", a, out.String())
		}
	}
}

// The peers verify the relay against the address in its URI: a certificate that does not name an address the relay serves is refused before anything starts.
func TestACertificateThatDoesNotNameTheServiceAddressIsExit2(t *testing.T) {
	laxParse(t)
	p, _, _, _, _, _ := secureConfig(t, true)
	raw, err := os.ReadFile(p) //nolint:gosec // a test
	if err != nil {
		t.Fatal(err)
	}
	p2 := filepath.Join(filepath.Dir(p), "other.json")
	if err := os.WriteFile(p2, []byte(strings.Replace(string(raw), `"listen":["127.0.0.1:`, `"listen":["127.0.0.2:`, 1)), 0o600); err != nil { //nolint:gosec // the test's own directory
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := realMain(t.Context(), []string{"check", "-config", p2}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "127.0.0.2") {
		t.Fatalf("rc %d %s", rc, errb.String())
	}
}

func TestTheStatusFileIsWrittenWhileTheRelayRuns(t *testing.T) {
	laxParse(t)
	p, _, _, _, _, _ := secureConfig(t, true)
	status := filepath.Join(t.TempDir(), "status.json")
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"run", "-config", p, "-status", status}, &out, &errb) }()
	var st msrp.Status
	var err error
	for range 100 {
		if st, err = msrp.ReadStatus(status, time.Now()); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	if rc := <-done; rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if err != nil || st.MaxSessions < 1 {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestTheFileTypesOfTheConfigurationCross(t *testing.T) {
	laxParse(t)
	p, ctl, _, _, _, _ := secureConfig(t, true)
	b, err := os.ReadFile(p) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), `"control"`, `"file_types":["image/jpeg"],"max_file_bytes":1000,"control"`, 1)
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil { //nolint:gosec // the file of the test, read and written back
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"run", "-config", p}, &out, &errb) }()
	offer := "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=message 40001 TCP/TLS/MSRP *\r\na=accept-types:image/jpeg\r\na=path:msrps://127.0.0.1:40001/s1;tcp\r\na=setup:active\r\n"
	var body strings.Builder
	for range 100 {
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://"+ctl+"/v1/calls", strings.NewReader(offer))
		for k, v := range map[string]string{"Content-Type": "application/sdp", "X-Caller-Source": "127.0.0.1", "X-Caller-Local": "127.0.0.1", "X-Trunk-Allow": "127.0.0.1", "X-Trunk-Local": "127.0.0.1", "X-Trunk-TLS": "psap"} {
			req.Header.Set(k, v)
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			buf := make([]byte, 4096)
			n, _ := resp.Body.Read(buf)
			body.Write(buf[:n])
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	if rc := <-done; rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if !strings.Contains(body.String(), "a=accept-types:image/jpeg") {
		t.Errorf("%q", body.String())
	}
}
