// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package ha

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The emulator of OpenStack (sushy-tools) is a Redfish service that was not written for this project. Its fake systems take 1 to 11 seconds to go
// off after a reset it has accepted, as a server does.
const (
	sushyVersion = "2.2.0"
	spareUUID    = "4c4c4544-0042-5710-8052-b4c04f4d9999"
	sushyScript  = `set -e
pip install -q --root-user-action=ignore --disable-pip-version-check --no-cache-dir --target /tmp/v sushy-tools==` + sushyVersion + `
export PYTHONPATH=/tmp/v SUSHY_EMULATOR_STATE_DIR=/tmp/state
mkdir -p /tmp/state
python -c 'import bcrypt; print("fence:" + bcrypt.hashpw(b"s3cret-pass", bcrypt.gensalt(4)).decode())' > /tmp/htpasswd
cat > /tmp/emulator.conf <<'END'
SUSHY_EMULATOR_AUTH_FILE = "/tmp/htpasswd"
SUSHY_EMULATOR_STATE_DIR = "/tmp/state"
SUSHY_EMULATOR_FAKE_SYSTEMS = [
  {"uuid": "` + testUUID + `", "name": "peer", "power_state": "On", "nics": []},
  {"uuid": "` + spareUUID + `", "name": "spare", "power_state": "On", "nics": []},
]
END
exec python -c 'from sushy_tools.emulator.main import main; main()' --fake --config /tmp/emulator.conf --interface 0.0.0.0 --port 8000 --ssl-certificate /tls.crt --ssl-key /tls.key
`
)

func rfDocker(t *testing.T, timeout time.Duration, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	return strings.TrimSpace(string(out)), err
}

func TestRealRedfishServiceIsFenced(t *testing.T) {
	// the certificate (for 127.0.0.1) and the files of the fence are those of the other tests; the server itself is not used
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	key, err := x509.MarshalPKCS8PrivateKey(srv.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("osbc-redfish-%d", time.Now().UnixNano()%1e9)
	if out, err := rfDocker(t, 5*time.Minute, "create", "--name", name, "--tmpfs", "/tmp:exec", "-p", "127.0.0.1::8000", "python:3.12-slim-bookworm", "sh", "/run.sh"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := rfDocker(t, 30*time.Second, "logs", "--tail", "40", name)
			t.Logf("log of the emulator:\n%s", out)
		}
		_, _ = rfDocker(t, time.Minute, "rm", "-f", "-v", name)
	})
	d := t.TempDir()
	for file, text := range map[string][]byte{"run.sh": []byte(sushyScript), "tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		"tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})} {
		p := filepath.Join(d, file)
		if err := os.WriteFile(p, text, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := rfDocker(t, time.Minute, "cp", p, name+":/"+file); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	if out, err := rfDocker(t, time.Minute, "start", name); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := rfDocker(t, time.Minute, "port", name, "8000/tcp")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	port, err := strconv.Atoi(out[strings.LastIndex(out, ":")+1:])
	if err != nil {
		t.Fatal(err)
	}
	fencer := func() *RedfishFencer {
		f := redfishFor(t, srv)
		f.Port, f.SystemID, f.Pause = port, testUUID, nil // the pause of the product: a second
		return f
	}
	// power reads the state of a system with a client of its own
	power := func(id string) (string, error) {
		f := fencer()
		pool, err := readCAPool(f.CAFile)
		if err != nil {
			return "", err
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/redfish/v1/Systems/%s", port, id), nil)
		if err != nil {
			return "", err
		}
		req.SetBasicAuth("fence", "s3cret-pass")
		res, err := f.client(pool, 5*time.Second).Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = res.Body.Close() }()
		b := make([]byte, 64<<10)
		n := 0
		for n < len(b) {
			k, err := res.Body.Read(b[n:])
			n += k
			if err != nil {
				break
			}
		}
		for _, st := range []string{"On", "Off"} {
			if strings.Contains(strings.ReplaceAll(string(b[:n]), " ", ""), `"PowerState":"`+st+`"`) {
				return st, nil
			}
		}
		return "", fmt.Errorf("status %d without a power state", res.StatusCode)
	}
	for end := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
		st, err := power(testUUID)
		if err == nil && st == "On" {
			break
		}
		if s, ierr := rfDocker(t, 30*time.Second, "inspect", "-f", "{{.State.Status}}", name); ierr != nil || s != "running" || time.Now().After(end) {
			t.Fatalf("the emulator did not come up (%s): %q %v", s, st, err)
		}
	}
	ctx := context.Background()
	for what, c := range map[string]struct {
		change func(*RedfishFencer)
		want   string
	}{
		"another system than the peer": {func(f *RedfishFencer) { f.SystemID = spareUUID }, "not fenced"},
		"a system it does not have":    {func(f *RedfishFencer) { f.SystemID = "4c4c4544-0042-5710-8052-000000000000" }, "404"},
		"a wrong user":                 {func(f *RedfishFencer) { f.User = "other" }, "401"},
		"a certificate not trusted": {func(f *RedfishFencer) {
			f.CAFile = filepath.Join(filepath.Dir(f.CAFile), "other.pem")
			if err := os.WriteFile(f.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherCert(t)}), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "unknown authority"},
	} {
		f := fencer()
		c.change(f)
		if err := f.Fence(ctx); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error with %q", what, err, c.want)
		} else if c.want == "not fenced" && !errors.Is(err, errNotThePeer) {
			t.Errorf("%s: %v is not errNotThePeer", what, err)
		}
	}
	time.Sleep(12 * time.Second) // a reset that was sent all the same would have shown by now
	for _, id := range []string{testUUID, spareUUID} {
		if st, err := power(id); err != nil || st != "On" {
			t.Fatalf("a refused fence changed %s: %q %v", id, st, err)
		}
	}

	// asked only (a takeover by hand from a peer that was never heard): the state is read, and nothing is powered off
	if err := fencer().Fence(withAskOnly(ctx)); !errors.Is(err, errPeerOn) {
		t.Fatalf("asked for the state of a peer that is on: %v", err)
	}
	time.Sleep(12 * time.Second)
	if st, err := power(testUUID); err != nil || st != "On" {
		t.Fatalf("a question powered the peer off: %q %v", st, err)
	}

	start := time.Now()
	if err := fencer().Fence(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("confirmed off after %s", time.Since(start).Round(100*time.Millisecond))
	if st, err := power(testUUID); err != nil || st != "Off" {
		t.Fatalf("the fence said the peer is off: %q %v", st, err)
	}
	if st, err := power(spareUUID); err != nil || st != "On" {
		t.Fatalf("the fence touched another system: %q %v", st, err)
	}
	if err := fencer().Fence(ctx); err != nil {
		t.Fatalf("a peer that is off already: %v", err)
	}
	if err := fencer().Fence(withAskOnly(ctx)); err != nil {
		t.Fatalf("asked for the state of a peer that is off: %v", err)
	}
}
