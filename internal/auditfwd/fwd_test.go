// SPDX-License-Identifier: AGPL-3.0-only

package auditfwd

import (
	"bufio"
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
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
)

func key() []byte { return bytes.Repeat([]byte{0x42}, 32) }

// ---- certificates --------------------------------------------------------------------------------

type pki struct {
	caPEM  []byte
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial int64
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return &pki{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca: ca, caKey: k, serial: 1}
}

// leaf makes a certificate for 127.0.0.1, usable by a server and a client, as PEM files in dir.
func (p *pki) leaf(t *testing.T, dir, name string) (certFile, keyFile string, cert tls.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, c
}

// ---- a collector ---------------------------------------------------------------------------------

type collector struct {
	t         *testing.T
	ln        net.Listener
	mu        sync.Mutex
	msgs      []string
	conns     int
	dropAt    int  // close a connection after this many messages on it (0: never) ...
	dropConns int  // ... for the first dropConns connections
	stall     bool // accept connections and never read
	accepted  chan struct{}
}

func newCollector(t *testing.T, cert tls.Certificate, clientCAs *x509.CertPool) *collector {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if clientCAs != nil {
		cfg.ClientCAs, cfg.ClientAuth = clientCAs, tls.RequireAndVerifyClientCert
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{t: t, ln: ln, accepted: make(chan struct{}, 100)}
	t.Cleanup(func() { _ = ln.Close() })
	go c.serve()
	return c
}

func (c *collector) addr() string { return c.ln.Addr().String() }

func (c *collector) serve() {
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			return
		}
		go c.handle(conn)
	}
}

// handle reads octet-counted frames (RFC 5425) until the peer closes or dropAt messages arrived.
func (c *collector) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.HandshakeContext(context.Background()); err != nil {
			return
		}
	}
	c.mu.Lock()
	c.conns++
	drop := 0
	if c.conns <= c.dropConns {
		drop = c.dropAt
	}
	c.mu.Unlock()
	c.accepted <- struct{}{}
	c.mu.Lock()
	stall := c.stall
	c.mu.Unlock()
	if stall {
		time.Sleep(30 * time.Second)
		return
	}
	br := bufio.NewReader(conn)
	n := 0
	for {
		lenText, err := br.ReadString(' ')
		if err != nil {
			return
		}
		size, err := strconv.Atoi(strings.TrimSuffix(lenText, " "))
		if err != nil || size < 1 || size > 1<<20 {
			c.t.Errorf("a frame that does not start with its length: %q", lenText)
			return
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		c.mu.Lock()
		c.msgs = append(c.msgs, string(buf))
		c.mu.Unlock()
		n++
		if drop > 0 && n >= drop {
			return
		}
	}
}

func (c *collector) messages() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.msgs...)
}

func (c *collector) waitFor(n int) []string {
	c.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if m := c.messages(); len(m) >= n {
			return m
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.t.Fatalf("only %d of %d messages arrived: %v", len(c.messages()), n, c.messages())
	return nil
}

// ---- fixtures ------------------------------------------------------------------------------------

type env struct {
	dir string
	log *audit.Log
	pki *pki
	col *collector
	cfg Config
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	l, err := audit.Open(filepath.Join(dir, "audit"), key())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	p := newPKI(t)
	_, _, srv := p.leaf(t, dir, "collector")
	col := newCollector(t, srv, nil)
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, p.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	e := &env{dir: dir, log: l, pki: p, col: col}
	e.cfg = Config{Addr: col.addr(), CAFile: caFile, StateFile: filepath.Join(dir, "forward.state"), Hostname: "sbc-1",
		Wait: 20 * time.Millisecond, Settle: 30 * time.Millisecond, Backoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond, Batch: 3}
	return e
}

func (e *env) write(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := e.log.Append(audit.Event{Actor: "alice", Role: "admin", Source: "192.0.2.7", Action: "config.commit", Target: "config",
			Result: audit.ResultOK, Detail: map[string]string{"version": strconv.Itoa(i)}}); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *env) start(t *testing.T) (*Forwarder, context.CancelFunc, <-chan struct{}) {
	t.Helper()
	f, err := New(e.log, e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := f.Run(ctx)
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return f, cancel, done
}

// sealedState writes a position file as the forwarder does, sealed with the log's key.
func sealedState(t *testing.T, l *audit.Log, path string, seq uint64, mac string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"acked_seq": seq, "acked_mac": mac, "chk": l.Sign("forward-position", strconv.FormatUint(seq, 10), mac)})
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ---- tests ---------------------------------------------------------------------------------------

func TestRecordsAreForwardedInOrderAsRFC5424OverTLS(t *testing.T) {
	e := newEnv(t)
	e.write(t, 5)
	e.start(t)
	msgs := e.col.waitFor(5)
	for i, m := range msgs[:5] {
		if !strings.HasPrefix(m, "<110>1 ") {
			t.Errorf("message %d: %q", i, m)
		}
		fields := strings.SplitN(m, " ", 8)
		if len(fields) < 8 || fields[2] != "sbc-1" || fields[3] != "osbc-audit" || fields[4] != "-" || fields[5] != "config.commit" {
			t.Fatalf("header of message %d: %q", i, m)
		}
		if _, err := time.Parse(time.RFC3339Nano, fields[1]); err != nil || !strings.HasSuffix(fields[1], "Z") {
			t.Errorf("timestamp %q: %v", fields[1], err)
		}
		if !strings.HasPrefix(fields[6], `[osbc@32473`) && !strings.HasPrefix(fields[6]+" "+fields[7], `[osbc@32473`) {
			t.Errorf("structured data of message %d: %q", i, m)
		}
		for _, p := range []string{fmt.Sprintf(`seq="%d"`, i+1), `actor="alice"`, `role="admin"`, `source="192.0.2.7"`, `result="ok"`, `target="config"`,
			fmt.Sprintf(`detail="{\"version\":\"%d\"}"`, i), `prev="`, `mac="`} {
			if !strings.Contains(m, p) {
				t.Errorf("message %d lacks %s: %q", i, p, m)
			}
		}
	}
	rs, _ := audit.Read(filepath.Join(e.dir, "audit"), key(), 5)
	for _, r := range rs { // newest first
		if !strings.Contains(msgs[r.Seq-1], `mac="`+r.MAC+`"`) || !strings.Contains(msgs[r.Seq-1], `prev="`+r.Prev+`"`) {
			t.Errorf("record %d: the MAC and prev are not carried so that the collector can check the chain", r.Seq)
		}
	}
}

func TestNewRecordsAreForwardedAsTheyAreWritten(t *testing.T) {
	e := newEnv(t)
	f, _, _ := e.start(t)
	e.col.waitFor(0)
	e.write(t, 2)
	e.col.waitFor(2)
	e.write(t, 4)
	e.col.waitFor(6)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && f.Status().Acked < 6 {
		time.Sleep(10 * time.Millisecond)
	}
	if st := f.Status(); st.Acked != 6 || st.Head != 6 || !st.Connected || st.LastError != "" {
		t.Errorf("%+v", st)
	}
}

func TestTheSentPositionSurvivesARestartAndNothingIsSentTwice(t *testing.T) {
	e := newEnv(t)
	e.write(t, 3)
	f1, cancel, done := e.start(t)
	e.col.waitFor(3)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && f1.Status().Acked < 3; time.Sleep(10 * time.Millisecond) {
	}
	cancel()
	<-done
	if fi, err := os.Stat(e.cfg.StateFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the state file: %v %v", fi, err)
	}
	e.write(t, 2)
	e.start(t)
	e.col.waitFor(5)
	time.Sleep(200 * time.Millisecond)
	msgs := e.col.messages()
	if len(msgs) != 5 || !strings.Contains(msgs[3], `seq="4"`) || !strings.Contains(msgs[4], `seq="5"`) {
		t.Errorf("%d messages: %v", len(msgs), msgs)
	}
}

func TestACollectorThatDropsTheConnectionLosesNothing(t *testing.T) {
	e := newEnv(t)
	e.col.mu.Lock()
	e.col.dropAt, e.col.dropConns = 2, 3
	e.col.mu.Unlock()
	e.write(t, 9)
	e.start(t)
	deadline := time.Now().Add(20 * time.Second)
	seen := map[int]bool{}
	for time.Now().Before(deadline) && len(seen) < 9 {
		for _, m := range e.col.messages() {
			i := strings.Index(m, `seq="`)
			n, _ := strconv.Atoi(strings.SplitN(m[i+5:], `"`, 2)[0])
			seen[n] = true
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(seen) != 9 {
		t.Fatalf("records that arrived: %v", seen)
	}
	e.col.mu.Lock()
	defer e.col.mu.Unlock()
	if e.col.conns < 4 {
		t.Errorf("the first 3 connections were dropped but only %d connections were made", e.col.conns)
	}
}

func TestACollectorWhoseCertificateIsNotTrustedGetsNothing(t *testing.T) {
	e := newEnv(t)
	other := newPKI(t)
	_, _, cert := other.leaf(t, e.dir, "rogue")
	rogue := newCollector(t, cert, nil)
	e.cfg.Addr = rogue.addr()
	e.write(t, 3)
	f, _, _ := e.start(t)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && f.Status().LastError == "" {
		time.Sleep(10 * time.Millisecond)
	}
	if st := f.Status(); st.LastError == "" || st.Connected || st.Acked != 0 {
		t.Errorf("%+v", st)
	}
	if len(rogue.messages()) != 0 {
		t.Error("records were sent to a collector whose certificate is not trusted")
	}
}

func TestAClientCertificateIsPresentedWhenOneIsConfigured(t *testing.T) {
	dir := t.TempDir()
	p := newPKI(t)
	_, _, srv := p.leaf(t, dir, "collector")
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	col := newCollector(t, srv, pool)
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, p.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile, _ := p.leaf(t, dir, "sbc")
	l, err := audit.Open(filepath.Join(dir, "audit"), key())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if _, err := l.Append(audit.Event{Actor: "a", Action: "x", Result: audit.ResultOK}); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Addr: col.addr(), CAFile: caFile, StateFile: filepath.Join(dir, "s1"), Wait: 20 * time.Millisecond, Backoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond}
	run := func(c Config) (*Forwarder, func()) {
		f, err := New(l, c)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := f.Run(ctx)
		return f, func() { cancel(); <-done }
	}
	f, stop := run(cfg) // no client certificate: the collector refuses the handshake
	time.Sleep(300 * time.Millisecond)
	if len(col.messages()) != 0 || f.Status().Acked != 0 {
		t.Error("a collector that requires a client certificate got records without one")
	}
	stop()
	cfg.CertFile, cfg.KeyFile, cfg.StateFile = certFile, keyFile, filepath.Join(dir, "s2")
	_, stop = run(cfg)
	defer stop()
	col.waitFor(1)
}

func TestValuesAreEscapedInStructuredData(t *testing.T) {
	r := audit.Record{Seq: 7, Actor: `a"b\c]d`, Action: "x", Result: audit.ResultDenied, Target: "t", Prev: strings.Repeat("a", 64), MAC: strings.Repeat("b", 64),
		Detail: map[string]string{"k=1 ]": `v"]\`}}
	m := string(format(r, "host name"))
	if !strings.Contains(m, `actor="a\"b\\c\]d"`) {
		t.Errorf("%q", m)
	}
	if !strings.HasPrefix(m, "<108>1 ") || !strings.Contains(m, " host_name osbc-audit ") {
		t.Errorf("a denied record is a warning (108) and the host name has no spaces: %q", m)
	}
	if !strings.Contains(m, `detail="{\"k=1 \]\":\"v\\\"\]\\\\\"}"`) {
		t.Errorf("the details are one JSON value, escaped as a parameter value, so that no key is changed or lost: %q", m)
	}
	if strings.Count(m, "[osbc@32473") != 1 {
		t.Errorf("%q", m)
	}
	e := format(audit.Record{Seq: 1, Actor: "a", Action: "x", Result: audit.ResultError, Prev: "p", MAC: "m"}, "")
	if !strings.HasPrefix(string(e), "<107>1 ") || !strings.Contains(string(e), " - osbc-audit ") {
		t.Errorf("an error is 107 and an empty host name is the nil value: %q", e)
	}
}

func TestAChangedLogIsNotForwardedPastTheChange(t *testing.T) {
	e := newEnv(t)
	e.write(t, 6)
	p := filepath.Join(e.dir, "audit", audit.LogFile)
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	lines[3] = strings.Replace(lines[3], `"version":"3"`, `"version":"X"`, 1)
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	f, _, _ := e.start(t)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && f.Status().LastError == "" {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if st := f.Status(); !strings.Contains(st.LastError, "changed") || st.Acked > 3 {
		t.Errorf("%+v", st)
	}
	for _, m := range e.col.messages() {
		if strings.Contains(m, `\"version\":\"X\"`) {
			t.Error("a changed record was forwarded")
		}
	}
}

func TestAStateAheadOfTheLogIsRefusedBecauseTheLogWasRolledBack(t *testing.T) {
	e := newEnv(t)
	e.write(t, 2)
	sealedState(t, e.log, e.cfg.StateFile, 9, strings.Repeat("c", 64))
	f, _, _ := e.start(t)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && f.Status().LastError == "" {
		time.Sleep(10 * time.Millisecond)
	}
	if st := f.Status(); !strings.Contains(st.LastError, "ahead") {
		t.Errorf("%+v", st)
	}
	if len(e.col.messages()) != 0 {
		t.Error("records were sent although the log is behind what was acknowledged")
	}
}

func TestAStateFileOthersCanWriteOrThatIsNotOursIsRefused(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.cfg.StateFile, []byte(`{"acked_seq":0,"acked_mac":""}`+"\n"), 0o666); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := os.Chmod(e.cfg.StateFile, 0o666); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := New(e.log, e.cfg); err == nil {
		t.Error("a state file that others can write was accepted")
	}
	if err := os.WriteFile(e.cfg.StateFile, []byte(`{"acked_seq":0,"acked_mac":"","surprise":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.cfg.StateFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(e.log, e.cfg); err == nil {
		t.Error("a state file with an unknown field was accepted")
	}
}

func TestPrunedRecordsAreSkippedAndTheGapIsAudited(t *testing.T) {
	dir := t.TempDir()
	adir := filepath.Join(dir, "audit")
	l, err := audit.Open(adir, key())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSegmentLimit(audit.MinSegmentBytes); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 60; i++ {
		if _, err := l.Append(audit.Event{Actor: "alice", Action: "config.commit", Result: audit.ResultOK}); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	if _, err := audit.Prune(adir, key(), 1); err != nil {
		t.Fatal(err)
	}
	l, err = audit.Open(adir, key())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	p := newPKI(t)
	_, _, srv := p.leaf(t, dir, "collector")
	col := newCollector(t, srv, nil)
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, p.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Addr: col.addr(), CAFile: caFile, StateFile: filepath.Join(dir, "s"), Wait: 20 * time.Millisecond, Backoff: 10 * time.Millisecond,
		MaxBackoff: 50 * time.Millisecond, Batch: 100}
	sealedState(t, l, cfg.StateFile, 2, strings.Repeat("d", 64))
	f, err := New(l, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := f.Run(ctx)
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && f.Status().Acked < 61 {
		time.Sleep(20 * time.Millisecond)
	}
	if st := f.Status(); st.Acked != 61 || st.LastError != "" {
		t.Fatalf("%+v", st)
	}
	rs, _ := audit.Read(adir, key(), 1)
	if len(rs) != 1 || rs[0].Action != "audit.forward.gap" || rs[0].Actor != "system" || rs[0].Detail["lost_from"] != "3" {
		t.Errorf("the gap was not audited: %+v", rs)
	}
	last := col.messages()[len(col.messages())-1]
	if !strings.Contains(last, `seq="61"`) || !strings.Contains(last, "audit.forward.gap") {
		t.Errorf("the gap record itself is forwarded: %q", last)
	}
}

func TestTheConfigurationIsChecked(t *testing.T) {
	e := newEnv(t)
	bad := map[string]func(*Config){
		"no address":       func(c *Config) { c.Addr = "" },
		"no port":          func(c *Config) { c.Addr = "collector.example.org" },
		"no state file":    func(c *Config) { c.StateFile = "" },
		"a missing CA":     func(c *Config) { c.CAFile = filepath.Join(e.dir, "none.pem") },
		"a CA that is not": func(c *Config) { c.CAFile = e.cfg.StateFile; _ = os.WriteFile(c.CAFile, []byte("x"), 0o600) },
		"a cert without a key": func(c *Config) {
			c.CertFile = e.cfg.CAFile
		},
		"a batch too large": func(c *Config) { c.Batch = audit.MaxBatch + 1 },
	}
	for name, mod := range bad {
		c := e.cfg
		mod(&c)
		if _, err := New(e.log, c); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := New(nil, e.cfg); err == nil {
		t.Error("no log")
	}
}

func TestAPositionWithoutItsSealOrWithoutAMACIsRefused(t *testing.T) {
	e := newEnv(t)
	e.write(t, 3)
	write := func(body string) {
		if err := os.WriteFile(e.cfg.StateFile, []byte(body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mac := strings.Repeat("c", 64)
	for name, body := range map[string]string{
		"no seal":                  `{"acked_seq":3,"acked_mac":"` + mac + `"}`,
		"a seal that is not ours":  `{"acked_seq":3,"acked_mac":"` + mac + `","chk":"` + strings.Repeat("0", 64) + `"}`,
		"a position without a MAC": `{"acked_seq":3,"acked_mac":"","chk":"` + e.log.Sign("forward-position", "3", "") + `"}`,
		"a MAC without a position": `{"acked_seq":0,"acked_mac":"` + mac + `","chk":"` + e.log.Sign("forward-position", "0", mac) + `"}`,
		"a seal of another label":  `{"acked_seq":3,"acked_mac":"` + mac + `","chk":"` + e.log.Sign("other", "3", mac) + `"}`,
	} {
		write(body)
		if _, err := New(e.log, e.cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	sealedState(t, e.log, e.cfg.StateFile, 3, mac)
	if _, err := New(e.log, e.cfg); err != nil {
		t.Errorf("a sealed position: %v", err)
	}
	// the seal covers the position: moving it forward by hand (to hide records from the collector) is found
	b, _ := os.ReadFile(e.cfg.StateFile)                                                                                                  //nolint:gosec // test path
	if err := os.WriteFile(e.cfg.StateFile, []byte(strings.Replace(string(b), `"acked_seq":3`, `"acked_seq":2`, 1)), 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if _, err := New(e.log, e.cfg); err == nil {
		t.Error("a position that was moved by hand was accepted")
	}
}

func TestTheTimestampFollowsTheGrammarOfRFC5424(t *testing.T) {
	re := regexp.MustCompile(`^<\d{1,3}>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z [!-~]+ [!-~]{1,48} - [!-~]{1,32} \[`)
	for _, ns := range []int{0, 1, 123456789, 100000000, 999999999} {
		m := string(format(audit.Record{Seq: 1, Time: time.Date(2026, 11, 29, 23, 30, 25, ns, time.UTC), Actor: "a", Action: "x", Result: audit.ResultOK, Prev: "p", MAC: "m"}, "h"))
		if !re.MatchString(m) {
			t.Errorf("%d ns: %q", ns, m)
		}
	}
	if m := string(format(audit.Record{Seq: 1, Time: time.Date(2026, 11, 29, 23, 30, 25, 5, time.FixedZone("x", 3600)), Actor: "a", Action: "x", Result: audit.ResultOK}, "h")); !strings.Contains(m, "T22:30:25") {
		t.Errorf("a zone other than UTC: %q", m)
	}
}

func TestSequenceNumberAndChainComeFirstAndEveryDetailSurvives(t *testing.T) {
	d := map[string]string{}
	for i := 0; i < 5; i++ {
		d[fmt.Sprintf("a-very-long-detail-name-number-%d-with-more", i)] = fmt.Sprintf("v%d", i) // the first 32 characters would be the same
	}
	d["clé"] = "é"
	m := string(format(audit.Record{Seq: 3, Actor: "a", Action: "x", Result: audit.ResultOK, Prev: "pp", MAC: "mm", Detail: d}, "h"))
	i, j, k := strings.Index(m, `seq="3"`), strings.Index(m, `prev="pp"`), strings.Index(m, `mac="mm"`)
	if i < 0 || j < i || k < j || strings.Index(m, `actor=`) < k {
		t.Errorf("seq, prev and mac come first, so that a collector that cuts long messages keeps them: %q", m)
	}
	for k, v := range d {
		if !strings.Contains(m, strings.ReplaceAll(`\"`+k+`\":\"`+v+`\"`, `\"`, `\\"`)) && !strings.Contains(m, `\"`+k+`\"`) {
			t.Errorf("the detail %q was lost: %q", k, m)
		}
	}
}

func TestAGapIsRecordedBeforeThePositionMoves(t *testing.T) {
	e := newEnv(t)
	e.write(t, 2)
	sealedState(t, e.log, e.cfg.StateFile, 1, strings.Repeat("c", 64))
	f, err := New(e.log, e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(e.cfg.StateFile) //nolint:gosec // test path
	_ = e.log.Close()                         // the gap record cannot be written
	if err := f.skipPruned(&audit.PrunedError{First: 2, PrevMAC: strings.Repeat("d", 64)}); err == nil {
		t.Fatal("no error although the gap record could not be written")
	}
	after, _ := os.ReadFile(e.cfg.StateFile) //nolint:gosec // test path
	if !bytes.Equal(before, after) || f.st.AckedSeq != 1 {
		t.Error("the position moved past records that were never sent, with no trace of it")
	}
}

func TestAKeyThatIsALinkOrReadableByTheGroupIsRefused(t *testing.T) {
	e := newEnv(t)
	certFile, keyFile, _ := e.pki.leaf(t, e.dir, "client")
	e.cfg.CertFile, e.cfg.KeyFile = certFile, keyFile
	if _, err := New(e.log, e.cfg); err != nil {
		t.Fatalf("a private key: %v", err)
	}
	if err := os.Chmod(keyFile, 0o640); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := New(e.log, e.cfg); err == nil {
		t.Error("a key the group can read")
	}
	if err := os.Chmod(keyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(e.dir, "link.key")
	if err := os.Symlink(keyFile, link); err != nil {
		t.Fatal(err)
	}
	e.cfg.KeyFile = link
	if _, err := New(e.log, e.cfg); err == nil {
		t.Error("a key that is a link")
	}
}

func TestFlushSendsWhatIsLeftAtShutdown(t *testing.T) {
	e := newEnv(t)
	f, err := New(e.log, e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.write(t, 7) // the forwarder has not run: this is what a stopping service still has
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	e.col.waitFor(7)
	if st := f.Status(); st.Acked != 7 {
		t.Errorf("%+v", st)
	}
	if err := f.Flush(ctx); err != nil { // nothing left: done at once
		t.Error(err)
	}
}

func TestStoppingInterruptsAWriteThatIsBlocked(t *testing.T) {
	e := newEnv(t)
	e.col.mu.Lock()
	e.col.stall = true // the collector accepts and never reads
	e.col.mu.Unlock()
	e.cfg.Batch = audit.MaxBatch
	big := map[string]string{}
	for i := 0; i < 10; i++ {
		big[fmt.Sprintf("k%d", i)] = strings.Repeat("v", 240)
	}
	for i := 0; i < 1000; i++ { // about 3 MB: more than the sockets hold, so the write blocks
		if _, err := e.log.Append(audit.Event{Actor: "alice", Action: "config.commit", Result: audit.ResultOK, Detail: big}); err != nil {
			t.Fatal(err)
		}
	}
	_, cancel, done := e.start(t)
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the forwarder did not stop while a write was blocked")
	}
}
