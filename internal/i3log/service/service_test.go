// SPDX-License-Identifier: AGPL-3.0-only

package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

type taken struct {
	mu     sync.Mutex
	events []*i3log.Event
	full   bool
}

func (s *taken) Submit(e *i3log.Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		return false
	}
	s.events = append(s.events, e)
	return true
}

func (s *taken) all() []*i3log.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*i3log.Event(nil), s.events...)
}

// copyOf is a HEP 3 datagram as the signalling service sends it; mark is the correlation id.
func copyOf(mark, sip string) []byte {
	b := []byte("HEP3\x00\x00")
	add := func(typ uint16, data []byte) {
		b = binary.BigEndian.AppendUint16(b, 0)
		b = binary.BigEndian.AppendUint16(b, typ)
		b = binary.BigEndian.AppendUint16(b, uint16(6+len(data))) //nolint:gosec // test data is small
		b = append(b, data...)
	}
	add(3, []byte{192, 0, 2, 1})
	add(4, []byte{198, 51, 100, 2})
	add(7, binary.BigEndian.AppendUint16(nil, 5060))
	add(8, binary.BigEndian.AppendUint16(nil, 5070))
	add(9, binary.BigEndian.AppendUint32(nil, 1765708800))
	add(10, binary.BigEndian.AppendUint32(nil, 0))
	add(11, []byte{1})
	add(17, []byte(mark))
	add(15, []byte(sip))
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b))) //nolint:gosec // test data is small
	return b
}

const goodMark = "i3|in|urn:emergency:uid:callid:abcdef0123456789:sbc1.example.com|urn:emergency:uid:incidentid:0123456789abcdef:sbc1.example.com|a@h"

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func receive(t *testing.T, to Submitter) (*Counters, net.Conn, func() error) {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	n, done := &Counters{}, make(chan error, 1)
	go func() { done <- Receive(ctx, l, to, "sbc1.example.com", "county.example.org", n) }()
	c, err := net.Dial("udp", l.LocalAddr().String()) //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	stop := func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("Receive did not return")
			return nil
		}
	}
	t.Cleanup(func() { cancel(); _ = c.Close(); _ = l.Close() })
	return n, c, stop
}

func TestReceiveSubmitsAnEventForEachCopy(t *testing.T) {
	to := &taken{}
	n, c, stop := receive(t, to)
	send := func(b []byte) {
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	send([]byte("junk"))
	send(copyOf("a-call-id", "BYE sip:a SIP/2.0\r\n\r\n"))
	send(copyOf(goodMark, "BYE sip:a SIP/2.0\r\n\r\n"))
	wait(t, "the event", func() bool { return len(to.all()) == 1 })
	p, err := to.all()[0].Payload()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(p, &got); err != nil {
		t.Fatal(err)
	}
	if got["elementId"] != "sbc1.example.com" || got["agencyId"] != "county.example.org" || got["callIdSIP"] != "a@h" {
		t.Errorf("event %s", p)
	}
	if r, m, x, s := n.Received.Load(), n.Malformed.Load(), n.NotMarked.Load(), n.Submitted.Load(); r != 3 || m != 1 || x != 1 || s != 1 {
		t.Errorf("received %d malformed %d notMarked %d submitted %d", r, m, x, s)
	}
	if err := stop(); err != nil {
		t.Errorf("stopping: %v", err)
	}
}

// A datagram larger than the usual packet buffer is read whole.
func TestReceiveTakesALargeCopy(t *testing.T) {
	to := &taken{}
	n, c, _ := receive(t, to)
	if _, err := c.Write(copyOf(goodMark, "INFO sip:a SIP/2.0\r\n\r\n"+strings.Repeat("x", 8000))); err != nil {
		t.Skipf("this host does not send a datagram of that size: %v", err)
	}
	wait(t, "the event", func() bool { return n.Submitted.Load() == 1 })
}

func TestAnEventTheSpoolDoesNotTakeIsCounted(t *testing.T) {
	n, c, _ := receive(t, &taken{full: true})
	if _, err := c.Write(copyOf(goodMark, "BYE sip:a SIP/2.0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	wait(t, "the drop", func() bool { return n.Dropped.Load() == 1 })
	if n.Submitted.Load() != 0 {
		t.Error("counted as submitted")
	}
}

func TestReceiveReturnsAReadError(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if err := Receive(context.Background(), l, &taken{}, "sbc1.example.com", "a.example.org", &Counters{}); err == nil {
		t.Error("no error for a socket that cannot be read")
	}
}

// writeTLS writes a CA-like certificate and its key in dir.
func writeTLS(t *testing.T, dir string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for name, data := range map[string][]byte{"logs-ca.pem": crt, "logs.crt": crt, "logs.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func loadable() config.Config {
	return config.Config{
		TLSContexts: []config.TLSContext{{Name: "logs", CAFile: "/etc/osbc/tls/logs-ca.pem", CertificateFile: "/etc/osbc/tls/logs.crt", PrivateKeyFile: "/etc/osbc/tls/logs.key"}},
		I3Logging: &config.I3Logging{ElementID: "SBC1.example.com", AgencyID: "county.example.org", TLSContext: "logs", SpoolMaxMB: 100, MaxAgeHours: 2,
			Servers: []config.I3LogServer{{URL: "https://log1.example.com/i3", Name: "primary"}, {URL: "https://log2.example.com/i3"}}},
	}
}

func TestLoadMakesTheSpoolAndOneClientForEachServer(t *testing.T) {
	dir := t.TempDir()
	writeTLS(t, dir)
	s, err := Load(loadable(), dir, "/var/lib/osbc-i3log/spool")
	if err != nil {
		t.Fatal(err)
	}
	// the element is written in lower case, as in the identifiers the signalling service makes
	if s.ElementID != "sbc1.example.com" || s.AgencyID != "county.example.org" {
		t.Errorf("element %q agency %q", s.ElementID, s.AgencyID)
	}
	o := s.Spool
	if o.Dir != "/var/lib/osbc-i3log/spool" || o.MaxBytes != 100<<20 || o.MaxAge != 2*time.Hour {
		t.Errorf("spool %+v", o)
	}
	if want := []string{"https://log1.example.com/i3", "https://log2.example.com/i3"}; len(o.Servers) != 2 || o.Servers[0] != want[0] || o.Servers[1] != want[1] {
		t.Errorf("queues %v", o.Servers)
	}
	if len(s.Servers) != 2 || s.Servers[0].BaseURL != o.Servers[0] || s.Servers[1].BaseURL != o.Servers[1] {
		t.Fatalf("clients %d", len(s.Servers))
	}
	for i, c := range s.Servers {
		if c.RootCAs == nil || c.ClientCertificate == nil || c.Signer != nil || c.RequireSigned || c.InsecureHTTP {
			t.Errorf("client %d: roots %v certificate %v signer %v", i, c.RootCAs != nil, c.ClientCertificate != nil, c.Signer != nil)
		}
	}
	if len(s.Names) != 2 || s.Names[0] != "primary" || s.Names[1] != "server2" {
		t.Errorf("names %v", s.Names)
	}
}

func TestLoadRefusesWhatItCannotUse(t *testing.T) {
	dir := t.TempDir()
	writeTLS(t, dir)
	for name, change := range map[string]func(*config.Config){
		"no section":  func(c *config.Config) { c.I3Logging = nil },
		"missing ca":  func(c *config.Config) { c.TLSContexts[0].CAFile = "/etc/osbc/tls/none.pem" },
		"ca is a key": func(c *config.Config) { c.TLSContexts[0].CAFile = "/etc/osbc/tls/logs.key" },
		"missing key": func(c *config.Config) { c.TLSContexts[0].PrivateKeyFile = "/etc/osbc/tls/none.key" },
		"no signing file": func(c *config.Config) {
			c.I3Logging.Signing = config.I3Signing{Key: "/etc/osbc/tls/sig.key", Cert: "/etc/osbc/tls/sig.pem"}
		},
	} {
		c := loadable()
		change(&c)
		if _, err := Load(c, dir, dir); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestLoadWithoutHTTPSNeedsNoFiles(t *testing.T) {
	c := loadable()
	c.TLSContexts = nil
	c.I3Logging.TLSContext, c.I3Logging.InsecureHTTP, c.I3Logging.SingleServerOK = "", true, true
	c.I3Logging.Servers = []config.I3LogServer{{URL: "http://log1.example.com/i3"}}
	s, err := Load(c, "/nonexistent", t.TempDir())
	if err != nil || len(s.Servers) != 1 || !s.Servers[0].InsecureHTTP {
		t.Errorf("servers %d err %v", len(s.Servers), err)
	}
}

// The client's private key gets the checks the signing key gets; the other files must be regular files.
func TestLoadRefusesAPrivateKeyOthersCanReadAndFilesThatAreNotFiles(t *testing.T) {
	dir := t.TempDir()
	writeTLS(t, dir)
	key := filepath.Join(dir, "logs.key")
	for _, mode := range []os.FileMode{0o644, 0o660, 0o604} {
		if err := os.Chmod(key, mode); err != nil { //nolint:gosec // the modes that must be refused
			t.Fatal(err)
		}
		if _, err := Load(loadable(), dir, dir); err == nil {
			t.Errorf("a key with mode %o was taken", mode)
		}
	}
	if err := os.Chmod(key, 0o640); err != nil { //nolint:gosec // a mode that must be taken
		t.Fatal(err)
	}
	if _, err := Load(loadable(), dir, dir); err != nil {
		t.Errorf("a key its group reads: %v", err)
	}
	ca := filepath.Join(dir, "logs-ca.pem")
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(ca, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := Load(loadable(), dir, dir); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a pipe was taken for the CA file")
		}
	case <-time.After(5 * time.Second):
		t.Error("a pipe holds the start")
	}
}

// What is waiting on the socket when the service is told to stop is read before it ends: a socket unit throws it away once the process has gone.
func TestWhatIsQueuedAtAStopIsRead(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	c, err := net.Dial("udp", l.LocalAddr().String()) //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	const queued = 20
	for range queued {
		if _, err := c.Write(copyOf(goodMark, "BYE sip:a SIP/2.0\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond) // they are in the socket's buffer
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	to, n, started := &taken{}, &Counters{}, time.Now()
	if err := Receive(ctx, l, to, "sbc1.example.com", "a.example.org", n); err != nil {
		t.Fatal(err)
	}
	if len(to.all()) != queued {
		t.Errorf("%d of %d read", len(to.all()), queued)
	}
	if d := time.Since(started); d > 5*time.Second {
		t.Errorf("stopping took %s", d)
	}
}

// The LoST sidecar hands its events over whole, on the same port. Only LoST events are taken that way.
func TestReceiveTakesTheEventsOfTheLoSTSidecar(t *testing.T) {
	common := i3log.Common{Time: time.Now(), ElementID: "sbc1.example.com", AgencyID: "county.example.org",
		CallID: "urn:emergency:uid:callid:abcdef0123456789:sbc1.example.com", IncidentID: "urn:emergency:uid:incidentid:0123456789abcdef:sbc1.example.com",
		IPAddressPort: "192.0.2.9:443", CallIDSIP: "a@b"}
	body, err := i3log.NewBody("<findService/>")
	if err != nil {
		t.Fatal(err)
	}
	q, err := i3log.NewLostQuery(common, i3log.Outgoing, "urn:emergency:uid:queryid:abc123:sbc1.example.com", body)
	if err != nil {
		t.Fatal(err)
	}
	end, err := i3log.NewCallEnd(common, i3log.Incoming, "")
	if err != nil {
		t.Fatal(err)
	}
	s := &taken{}
	n, conn, stop := receive(t, s)
	for _, e := range []*i3log.Event{q, end} {
		b, err := e.Payload()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	// under another element's or agency's name: not the sidecar of this SBC
	for _, other := range []i3log.Common{{ElementID: "other.example.com", AgencyID: common.AgencyID}, {ElementID: common.ElementID, AgencyID: "other.example.org"}} {
		c := common
		c.ElementID, c.AgencyID = other.ElementID, other.AgencyID
		e, err := i3log.NewLostQuery(c, i3log.Outgoing, "urn:emergency:uid:queryid:abc124:sbc1.example.com", body)
		if err != nil {
			t.Fatal(err)
		}
		b, err := e.Payload()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write([]byte(`{"logEventType":"x"}`)); err != nil {
		t.Fatal(err)
	}
	wait(t, "the datagrams", func() bool { return n.Received.Load() == 5 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n.Submitted.Load() != 1 || n.Malformed.Load() != 4 {
		t.Errorf("submitted %d, malformed %d", n.Submitted.Load(), n.Malformed.Load())
	}
}
