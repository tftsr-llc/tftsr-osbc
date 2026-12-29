// SPDX-License-Identifier: AGPL-3.0-only

package collect

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

const callerNumber = "+13145551234"

type fakeTrace struct {
	calls []trace.Call
	err   error
}

func (f fakeTrace) State(context.Context) (trace.State, error) {
	st := trace.State{}
	for _, c := range f.calls {
		st.Calls = append(st.Calls, c.CallInfo)
	}
	return st, f.err
}

func (f fakeTrace) Call(_ context.Context, id string) (trace.Call, error) {
	for _, c := range f.calls {
		if c.ID == id {
			return c, nil
		}
	}
	return trace.Call{}, errors.New("gone")
}

// host is a node made of files, with a program that prints what the test says.
type host struct {
	t            *testing.T
	env          Env
	spool, state string
	says         func(program string, args []string) string
	free         uint64
	log          []string
	oldest       string // the first line of the journal, when it is asked for
}

func newHost(t *testing.T) *host {
	t.Helper()
	b, err := os.ReadFile("../testdata/support-test.pub")
	if err != nil {
		t.Fatal(err)
	}
	k, err := support.ParseKey(string(b))
	if err != nil {
		t.Fatal(err)
	}
	h := &host{t: t, spool: t.TempDir(), state: t.TempDir(), says: func(p string, _ []string) string { return "what " + p + " prints\n" }, free: 100 << 30}
	h.env = Env{Root: t.TempDir(), Owner: os.Getuid(), Version: "1.2.3", Key: k, Now: func() time.Time { return now }, Trace: fakeTrace{}, Free: func(string) (uint64, error) { return h.free, nil },
		Run: func(_ context.Context, w io.Writer, p string, args ...string) error {
			text := h.says(p, args)
			if p == "journalctl" {
				text = backwards(text)
			}
			_, err := io.WriteString(w, text)
			return err
		}, Logf: func(f string, a ...any) { h.log = append(h.log, fmt.Sprintf(f, a...)) }}
	h.put("/proc/sys/kernel/hostname", "sbc-1\n")
	return h
}

// backwards is a text as "journalctl --reverse" gives it: the last entry first, and the further lines of an entry, which are indented, behind its first.
func backwards(s string) string {
	var out, entry []string
	for _, l := range slices.Backward(strings.SplitAfter(strings.TrimSuffix(s, "\n")+"\n", "\n")) {
		entry = append([]string{l}, entry...)
		if l != "" && !strings.HasPrefix(l, " ") {
			out, entry = append(out, entry...), nil
		}
	}
	return strings.Join(append(out, entry...), "")
}

func (h *host) put(p, s string) {
	h.t.Helper()
	p = filepath.Join(h.env.Root, p)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil { //nolint:gosec // in a folder of the test
		h.t.Fatal(err)
	}
}

func (h *host) client() support.Client {
	return support.Client{Spool: h.spool, State: h.state, Now: h.env.Now}
}

func (h *host) ask(change func(*support.Request)) {
	h.t.Helper()
	r := support.Request{Action: support.ActionMake, By: "alice", From: now.Add(-support.DefaultWindow), To: now, What: "no sound"}
	if change != nil {
		change(&r)
	}
	if _, err := h.client().Ask(r, []byte(`{"dashboards":[{"uid":"calls"}]}`)); err != nil {
		h.t.Fatal(err)
	}
}

// open opens the finished bundle and gives its files.
func (h *host) open() (map[string]string, support.Status) {
	h.t.Helper()
	f, st, err := h.client().Open()
	if err != nil {
		h.t.Fatalf("%v %+v", err, st)
	}
	defer func() { _ = f.Close() }()
	key, err := os.ReadFile("../testdata/support-test.key")
	if err != nil {
		h.t.Fatal(err)
	}
	u, err := support.PrivateKey(key)
	if err != nil {
		h.t.Fatal(err)
	}
	r, err := support.Open(f, u)
	if err != nil {
		h.t.Fatal(err)
	}
	got := map[string]*buffer{}
	if _, err := support.ReadArchive(r, support.DefaultReadLimits(), func(n string) (io.WriteCloser, error) { got[n] = &buffer{}; return got[n], nil }); err != nil {
		h.t.Fatal(err)
	}
	out := map[string]string{}
	for n, b := range got {
		out[n] = b.String()
	}
	return out, st
}

type buffer struct{ bytes.Buffer }

func (*buffer) Close() error { return nil }

func (h *host) made() (map[string]string, support.Status) {
	h.t.Helper()
	if err := Handle(context.Background(), h.spool, h.state, h.env); err != nil {
		h.t.Fatal(err)
	}
	return h.open()
}

type noApplier struct{}

func (noApplier) Check(config.Config) error { return nil }
func (noApplier) Apply(config.Config) error { return nil }

func (h *host) commit(c config.Config) {
	h.t.Helper()
	dir := filepath.Join(h.env.Root, configDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		h.t.Fatal(err)
	}
	s, err := cfgstore.Open(dir, noApplier{})
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	rev, err := s.SetCandidate("alice", s.CandidateRevision(), c)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := s.Commit("alice", rev, 0); err != nil {
		h.t.Fatal(err)
	}
}

func sample(port int) config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: port, Transport: "udp"}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
	}
}

func TestEveryPartHasItsFunction(t *testing.T) {
	var want []string
	for _, p := range support.Contents() {
		want = append(want, p.ID)
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(collectors)); !slices.Equal(got, want) {
		t.Errorf("%v\n%v", got, want)
	}
}

func full(t *testing.T) *host {
	h := newHost(t)
	h.commit(sample(5060))
	h.commit(sample(5061))
	h.put("/var/lib/osbc/alarms.json", `{"active":[{"key":"trunk.down","text":"carrier-a"}]}`)
	h.put("/var/lib/osbc/audit/audit.log", `{"seq":1,"time":"2026-12-23T01:00:00Z","action":"too early"}`+"\n"+`{"seq":2,"time":"2026-12-23T11:00:00Z","action":"config.commit"}`+"\n")
	if err := os.Chtimes(filepath.Join(h.env.Root, "/var/lib/osbc/audit/audit.log"), now, now); err != nil {
		t.Fatal(err)
	}
	h.put("/run/osbc-license/status.json", `{"state":"valid"}`)
	h.put("/var/lib/osbc-dns/addresses.json", `{"carrier.example.org":["203.0.113.9"]}`)
	h.put("/run/osbc-ha/status.json", `{"state":"active","peer":{"state":"standby"}}`)
	dir := filepath.Join(h.env.Root, "/var/lib/osbc-cdr")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := cdr.Open(cdr.Options{Dir: dir, Now: h.env.Now})
	if err != nil {
		t.Fatal(err)
	}
	rec := func(id string, at time.Time) cdr.Record {
		return cdr.Record{Answered: true, ID: id, CallID: id + "@x", StartTime: at, EndTime: at.Add(time.Minute), CallerNumber: callerNumber, CalledNumber: "911", Direction: cdr.DirInbound, EndCause: cdr.CauseCallerHangup}
	}
	if n, err := s.Append([]cdr.Record{rec("aaaaaaaaaaaaaaaaaaaaaaaa", now.Add(-48*time.Hour)), rec("bbbbbbbbbbbbbbbbbbbbbbbb", now.Add(-time.Hour))}); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	s.Close()
	h.env.Trace = fakeTrace{calls: []trace.Call{{CallInfo: trace.CallInfo{ID: "1", CallID: "aaaaaaaaaaaaaaaaaaaaaaaa@x", Caller: callerNumber}}, {CallInfo: trace.CallInfo{ID: "2", CallID: "other@x"}}}}
	return h
}

func TestABundleHoldsWhatTheListSays(t *testing.T) {
	h := full(t)
	h.env.TimeService = timeService(t)
	h.put("/usr/lib/os-release", "NAME=\"An OS\"\n")
	if err := os.MkdirAll(filepath.Join(h.env.Root, "/etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../usr/lib/os-release", filepath.Join(h.env.Root, "/etc/os-release")); err != nil {
		t.Fatal(err)
	}
	h.ask(func(r *support.Request) { r.CallID = "aaaaaaaaaaaaaaaaaaaaaaaa@x" })
	got, st := h.made()
	for name, want := range map[string]string{
		"request/request.json": "no sound", "node/node.json": "sbc-1", "node/packages.txt": "rpm prints", "services/units.txt": "systemctl prints", "system/time.json": "192.0.2.123",
		"alarms/alarms.json": "carrier-a", "audit/audit.jsonl": "config.commit", "license/license.json": "valid", "status/high-availability.json": "standby", "status/dns.json": "203.0.113.9",
		"config/running.json": "5061", "config/versions/000001.json": "5060", "config/versions.json": "alice", "network/firewall.txt": "nft prints", "metrics/metrics.json": "calls",
		"trace/call-0001.json": callerNumber, "calls/calls.jsonl": callerNumber, "calls/call.jsonl": "aaaaaaaaaaaaaaaaaaaaaaaa@x", "journal/kamailio.txt": "journalctl prints", "journal/kernel.txt": "journalctl prints", "contents.json": "1.2.3",
	} {
		if !strings.Contains(got[name], want) {
			t.Errorf("%s: %q %+v", name, got[name], st.Parts)
		}
	}
	if strings.Contains(got["audit/audit.jsonl"], "too early") || strings.Contains(got["calls/calls.jsonl"], "aaaaaaaaaaaaaaaaaaaaaaaa") || got["trace/call-0002.json"] != "" {
		t.Error("it holds what was not asked for")
	}
	var doc configdoc.Document
	if json.Unmarshal([]byte(got["config/running.json"]), &doc) != nil || len(doc.Config) == 0 {
		t.Errorf("the configuration is not the export: %s", got["config/running.json"])
	}
	if st.State != support.StateDone || !st.TestKey || len(st.SHA256) != 64 || st.Expires.Sub(st.Ended) != support.Keep || len(st.Parts) != len(support.Contents()) || !strings.Contains(strings.Join(h.log, " "), st.SHA256) {
		t.Errorf("%+v %v", st, h.log)
	}
	for _, p := range st.Parts {
		if p.Files == 0 && len(p.Notes) == 0 {
			t.Errorf("%s: nothing, and nothing said", p.ID)
		}
	}
	if ents, _ := os.ReadDir(h.spool); len(ents) != 0 {
		t.Errorf("the spool holds %v", ents)
	}
}

// Secrets of every place are planted in everything a bundle is made of. (The values are no key of anything.)
func TestNoSecretIsInABundle(t *testing.T) {
	h := full(t)
	key, err := os.ReadFile("../testdata/support-test.key")
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(key[bytes.Index(key, []byte("-----BEGIN")):])
	secrets := map[string]string{ //nolint:gosec // the file, and the planted value in it
		"/etc/osbc-ha/key": "pair-0f1e2d3c4b5a", "/etc/osbc-ha/fence.cred": "bmc-hunter2 long", "/etc/osbc-api/channel.secret": "chan-secret-1", "/etc/osbc-api/otel.token": "otel-tok-2", "/etc/osbc-api/sso/ldap-bind-password": "ldapBind!3",
		"/etc/osbc-api/sso/oidc-client": "oidc~4~secret", "/etc/osbc-capture/homer.secret": "homer%5", "/etc/osbc-logfwd/x.token": "logfwd-6", "/run/osbc-ha-password/password": "vk-pass-7", "/var/lib/osbc/audit.key": "audit-key-8", "/var/lib/osbc-license/clock.key": "clock-9-key",
	}
	for i, p := range []string{ // the names of the documents, and any other: nobody can know how a person names a file
		"/etc/osbc-api/snmp-auth.pw", "/etc/osbc-api/snmp-priv.pw", "/etc/osbc-api/bearer", "/etc/osbc-api/hook.conf", "/etc/osbc-api/x.json", "/etc/osbc-api/hooks.secret", "/etc/osbc-api/sso/ldap-bind",
		"/etc/osbc-capture/ops", "/etc/osbc-ha/zebra.txt", "/etc/osbc-ha/pve.cred", "/etc/osbc-logfwd/token", "/etc/osbc-logfwd/any.list", "/run/osbc-ha-password/other", "/etc/osbc-snmp-keys/nms-auth.secret", "/etc/osbc-snmp-keys/nms",
		"/srv/elsewhere/a", "/srv/elsewhere/b", "/srv/elsewhere/c", "/srv/elsewhere/d", // named by a field that ends in _file, and by an argument
	} {
		secrets[p] = fmt.Sprintf("Zq%d-planted-Value", i)
	}
	for p, v := range secrets {
		h.put(p, v+"\n")
	}
	h.put("/etc/osbc-api/alarms.json", `{"channels":[{"name":"n","type":"snmpv3","auth_password_file":"/srv/elsewhere/a"},{"name":"w","type":"webhook","url":"https://hooks.example.org/Zq-address-planted"}]}`)
	h.put("/var/lib/osbc/sso.json", `{"ldap":{"bind_password_file":"/srv/elsewhere/b"}}`)
	h.put("/etc/osbc-logfwd/logship.json", `{"bearer_file":"/srv/elsewhere/c"}`)
	h.put("/etc/osbc-api/osbc-api.conf", "OSBC_API_ARGS=-syslog-addr x:1 -syslog-key /srv/elsewhere/d\n")
	inFiles := map[string]string{ //nolint:gosec // planted
		"/etc/kamailio/capture-secret.cfg": "modparam(\"siptrace\", \"auth_key\", \"%s\")\n", "/etc/rtpengine/rtpengine.conf": "[rtpengine]\nredis = %s@127.0.0.1:6379/5\n",
		"/etc/valkey/valkey.conf": "port 6379\nrequirepass %s\n", "/etc/osbc-snmp/osbc.json": `{"users":[{"name":"nms","auth_password":"%s"}]}`, "/etc/osbc-siprec/osbc.json": `{"recorder":"rec","auth_password":"%s"}`, "/var/lib/osbc/auth/auth.json": `{"users":[{"name":"alice","salt":"c2FsdHNhbHQ","hash":"%s"}]}`,
	}
	i := 0
	values := slices.Collect(maps.Values(secrets))
	for p, f := range inFiles {
		i++
		v := fmt.Sprintf("in-a-file-%d-value", i)
		values = append(values, v)
		h.put(p, fmt.Sprintf(f, v))
	}
	values = append(values, "Zq-address-planted")
	h.put("/etc/osbc/tls/server.key", pemKey)
	h.put("/etc/osbc/tls/both.pem", pemKey)

	var planted strings.Builder
	for i, v := range values {
		fmt.Fprintf(&planted, "2026-12-23T11:00:0%d sbc-1 x[1]: the value %s and %s as %q\n", i%10, v, base64.StdEncoding.EncodeToString([]byte(v)), v)
	}
	forms := []string{"Q7pLm2xR9vTz4KcW8nYb", "d6JhsN3fGqVe5XaUo1Ti"} // not of this node: known by what stands around them
	fmt.Fprintf(&planted, "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:%s|2^31\nAuthorization: Digest username=\"a\", response=\"%s\"\npassword=%s token: %s\nINVITE sip:a:%s@h\n", forms[0], forms[1], forms[0], forms[1], forms[0])
	for _, l := range strings.Split(strings.TrimSpace(pemKey), "\n") {
		fmt.Fprintf(&planted, "2026-12-23T11:00:00 sbc-1 osbc-files[1]: %s\n", l)
	}
	fmt.Fprintf(&planted, "2026-12-23T11:00:00 sbc-1 x[1]: %s caller %s at 38.6270,-90.1994\n", strings.Join(strings.Split(strings.TrimSpace(pemKey), "\n"), `\n`), callerNumber)
	all := planted.String()
	h.says = func(string, []string) string { return all }
	js, _ := json.Marshal(map[string]any{"time": "2026-12-23T11:00:00Z", "text": all, "password": forms[0], "nested": `{"token":"` + forms[1] + `"}`})
	for _, p := range []string{"/var/lib/osbc/alarms.json", "/run/osbc-license/status.json", "/run/osbc-ha/status.json", "/run/osbc-siprec/status.json", "/run/osbc-i3log/status.json", "/run/osbc-msrp/status.json", "/run/osbc-snmp-agent/status.json", "/run/osbc-sigstatus/status.json",
		"/run/osbc-sigstatus/dialogs.json", "/var/lib/osbc-maint/state.json", "/var/lib/osbc/peer-release.json", "/run/osbc-crl/fetch.json", "/var/lib/osbc/audit/audit.log"} {
		h.put(p, string(js)+"\n")
	}
	if err := os.Chtimes(filepath.Join(h.env.Root, "/var/lib/osbc/audit/audit.log"), now, now); err != nil {
		t.Fatal(err)
	}
	h.put("/var/lib/osbc-upgrade/upgrade.journal", all)
	consoleOf(h, all, all)
	h.put("/var/lib/osbc-console/not-checked", all)
	h.put("/run/osbc-console/lockdown-failed", all)
	h.put("/var/spool/osbc-upgrade/status.json", string(js))
	h.put("/var/spool/osbc-console/"+strings.Repeat("7", 20)+"-00000000000000cc.json", `{"actor":"a","action":"console.x","target":"password=`+forms[0]+`","result":"ok","detail":{"reason":"`+values[0]+` token: `+forms[1]+`"}}`)
	h.put("/etc/resolv.conf", all)
	h.env.Trace = fakeTrace{calls: []trace.Call{{CallInfo: trace.CallInfo{ID: "1", CallID: "x", Caller: all}}}}
	h.ask(func(r *support.Request) { r.What = "it says password=" + forms[0] + " and " + values[0] })

	got, st := h.made()
	bodies := strings.Split(strings.TrimSpace(pemKey), "\n")
	for name, text := range got {
		for _, v := range append(append(slices.Clone(values), forms...), bodies[1:len(bodies)-1]...) {
			for _, f := range []string{v, strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(v)), "="), strings.Trim(fmt.Sprintf("%q", v), `"`)} {
				if strings.Contains(text, f) {
					t.Errorf("%s holds %s", name, f)
				}
			}
		}
		if strings.HasSuffix(name, ".json") && !json.Valid([]byte(text)) {
			t.Errorf("%s is no JSON any more:\n%s", name, text)
		}
	}
	for _, name := range []string{"journal/osbc.txt", "journal/kernel.txt", "upgrades/upgrade.txt", "alarms/alarms.json", "trace/call-0001.json", "audit/audit.jsonl", "features/snmp-agent.json"} {
		if !strings.Contains(got[name], callerNumber) || !strings.Contains(got[name], "38.6270,-90.1994") { // and what support needs is there
			t.Errorf("%s has lost the caller", name)
		}
	}
	for _, p := range st.Parts {
		if p.ID == "journal" && p.Removed == 0 {
			t.Error("the journal does not say that something was cut")
		}
	}
}

// noSecrets are the folders of the product that hold none, and why.
var noSecrets = map[string]string{
	"/etc/osbc-appliance-kernel": "a file: a version", "/etc/osbc-appliance-kernel-module": "a file: a version", "/etc/osbc-appliance-packages": "a file: the list of the packages",
	"/etc/osbc-kamailio-packages": "a file: the list of the packages", "/etc/osbc-sbc-packages": "a file: the list of the packages",
	"/etc/osbc-firewall": "rules made of the configuration, which holds no secret", "/etc/osbc-journal": "a number of days", "/etc/osbc-shutdown": "a number of seconds", "/run/osbc-shutdown": "times and a count of calls", "/etc/osbc-license": "the license file is signed, not secret; it is not in a bundle",
	"/run/osbc": "the installer's medium, not on an SBC", "/run/osbc-installer": "the installer's lock, not on an SBC", "/run/osbc-crl": "the state of public lists", "/run/osbc-crl-installed": "the state of public lists",
	"/run/osbc-apply": "one word: whether the services of the calls were left on other files", "/run/osbc-calls": "the saved calls, with the keys of SRTP: none of them is in a bundle, only the numbers of the last start",
	"/run/osbc-dialog": "a socket", "/run/osbc-ha": "the published state", "/run/osbc-ha-sync": "sockets", "/run/osbc-i3log": "the published state", "/run/osbc-license": "the published state, without the key",
	"/run/osbc-msrp": "the published state", "/run/osbc-reaper": "the list of the media sessions that stay (Call-IDs, ports and times), the published state of the watch over media and that of its last run (Call-IDs and addresses of media)", "/run/osbc-replica": "a socket", "/run/osbc-sigstatus": "the published state", "/run/osbc-siprec": "the published state", "/run/osbc-trace": "a socket",
	"/run/osbc-upgrade": "the mounted medium of a release", "/run/osbc-snmp": "the state the agent answers with", "/run/osbc-snmp-agent": "the published state", "/run/osbc-support": "an empty folder: the helper works",
	"/var/lib/osbc-dns":     "the last known addresses of the host names of the configuration",
	"/var/lib/osbc-mediafw": "the last known addresses of host names of the configuration", "/run/osbc-mediafw": "a count of refused packets and host names",
	"/var/lib/osbc-apply": "the times of the last apply and load, and the hash of the file of the SNMP agent; not in a bundle", "/var/lib/osbc-cdr": "call records", "/var/lib/osbc-crl": "public lists", "/var/lib/osbc-crl-sources": "addresses and public certificates",
	"/var/lib/osbc-crl-staging": "public lists", "/var/lib/osbc-firstboot": "the first configuration, which holds no secret", "/var/lib/osbc-ha": "a number", "/var/lib/osbc-hostnet": "links and addresses",
	"/var/lib/osbc-i3log": "events that wait: calls, no keys", "/var/lib/osbc-logfwd": "a position in the journal", "/var/lib/osbc-maint": "what was asked", "/var/lib/osbc-ocsp-sources": "addresses and public certificates",
	"/var/lib/osbc-ocsp-staging": "public answers", "/var/lib/osbc-support": "the sealed bundle", "/var/lib/osbc-upgrade": "packages, the journal, and copies of the configuration, which holds no secret",
	"/etc/osbc-console": "public SSH keys", "/run/osbc-esp": "the mounted start partition, when a first lockdown is undone", "/run/osbc-console": "a socket, locks and the mounted medium of a command", "/var/lib/osbc-console": "the state of the console, captures, sealed backups, and what was there before the first lockdown, of which a bundle takes only the state",
	"/var/lib/osbc-upgrade-web": "a release image", "/var/lib/osbc-upgrading": "a file: the marker of a roll", "/var/lib/osbc-snmp": "the engine ID and a count of starts, both sent in the clear",
}

// A new folder of the product is a place of secrets, or is in noSecrets with the reason: so that none is forgotten.
func TestEveryFolderOfTheProductIsKnown(t *testing.T) {
	known := map[string]bool{}
	for _, p := range slices.Concat(secretFolders, wholeFolders, secretFiles) {
		if noSecrets[p] != "" {
			t.Errorf("%s is in both lists", p)
		}
		known[regexp.MustCompile(`^/(etc|run|var/lib)/[^/]+`).FindString(p)] = true
	}
	re := regexp.MustCompile(`/(?:etc|run|var/lib)/osbc[a-z0-9-]*`)
	dirs := regexp.MustCompile(`(?m)^(Runtime|State|Configuration)Directory=(.+)$`)
	files := 0
	for _, top := range []string{"../../../packaging", "../../../cmd", "../../../internal"} {
		if err := filepath.WalkDir(top, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() && (e.Name() == "testdata" || e.Name() == "out") {
				if err == nil {
					return filepath.SkipDir
				}
				return err
			}
			if fi, err := e.Info(); err != nil || !fi.Mode().IsRegular() || fi.Size() > 4<<20 || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, ".mjs") {
				return err
			}
			b, err := os.ReadFile(p) //nolint:gosec // a file of the repository
			if err != nil {
				return err
			}
			files++
			found := re.FindAllString(string(b), -1)
			for _, m := range dirs.FindAllStringSubmatch(string(b), -1) {
				for _, d := range strings.Fields(m[2]) {
					if strings.HasPrefix(d, "osbc") {
						found = append(found, map[string]string{"Runtime": "/run/", "State": "/var/lib/", "Configuration": "/etc/"}[m[1]]+strings.Split(d, "/")[0])
					}
				}
			}
			for _, d := range found {
				if d = strings.TrimSuffix(d, "-"); !known[d] && noSecrets[d] == "" {
					t.Errorf("%s names %s: does it hold secrets? Add it to the places of secrets, or to noSecrets with the reason", p, d)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if files < 300 {
		t.Errorf("only %d files were looked at", files)
	}
}

// A configuration has names such as "password file" in it, and must come through as it is.
func TestTheExportOfAConfigurationIsNotChanged(t *testing.T) {
	files, err := filepath.Glob("../../configdoc/testdata/v1_full*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no sample", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // a file of the repository
		if err != nil {
			t.Fatal(err)
		}
		if got := support.Scrub(nil, string(b)); got != string(b) {
			t.Errorf("the check for secrets changes %s", f)
		}
		if _, n, err := support.IndentJSON(b); err != nil || n != 0 {
			t.Errorf("%s: %d places are cut (%v)", f, n, err)
		}
	}
}

func TestAPartThatFailsStopsNothing(t *testing.T) {
	h := full(t)
	h.env.Trace = fakeTrace{err: errors.New("down")}
	h.env.Run = func(_ context.Context, w io.Writer, p string, _ ...string) error {
		if p == "nft" {
			return errors.New("exit status 1: cannot: password=abcdefgh")
		}
		if p == "journalctl" {
			_, _ = io.WriteString(w, "the first line\n")
			return errors.New("killed")
		}
		_, err := io.WriteString(w, p+"\n")
		return err
	}
	h.ask(nil)
	got, st := h.made()
	if !strings.Contains(got["journal/osbc.txt"], "the first line") || got["network/addresses.txt"] == "" {
		t.Error("what there was is not there")
	}
	notes := ""
	for _, p := range st.Parts {
		notes += p.ID + ": " + strings.Join(p.Notes, "; ") + "\n"
	}
	for _, want := range []string{"firewall.txt: not whole: exit status 1", "trace: the trace service does not answer", "osbc.txt: not whole: killed"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no %q in\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "abcdefgh") || strings.Contains(got["contents.json"], "abcdefgh") {
		t.Error("a note holds a password")
	}
}

func TestLogsAreLeftOutWhenASecretCannotBeRead(t *testing.T) {
	h := full(t)
	h.put("/etc/osbc-ha/key", strings.Repeat("x", maxSecretFile+1))
	h.ask(nil)
	got, st := h.made()
	if got["journal/osbc.txt"] != "" || got["alarms/alarms.json"] != "" || got["config/running.json"] == "" {
		t.Error("the parts are not the right ones")
	}
	if last := st.Parts[len(st.Parts)-1]; len(last.Notes) != 1 || !strings.Contains(last.Notes[0], "/etc/osbc-ha/key") {
		t.Errorf("%+v", last)
	}
}

// The folders of secrets can be written by services that are not root: what one of them puts there must not stop the helper, and must not be passed over in silence.
func TestAPlaceOfSecretsThatIsNoPlainFileIsNotPassedOver(t *testing.T) {
	const secret = "Zq9-planted-Value" //nolint:gosec // planted, no secret
	for name, c := range map[string]struct {
		make func(h *host, at string) error
		kept bool // the journal is there, without the secret
	}{
		"a link to a file":      {func(h *host, at string) error { return os.Symlink(filepath.Join(h.env.Root, "/elsewhere/ok"), at) }, true},
		"a link to nothing":     {func(_ *host, at string) error { return os.Symlink("/nowhere/at/all", at) }, true},
		"a link to a large one": {func(h *host, at string) error { return os.Symlink(filepath.Join(h.env.Root, "/elsewhere/big"), at) }, false},
		"a link to a folder":    {func(h *host, at string) error { return os.Symlink(filepath.Join(h.env.Root, "/elsewhere"), at) }, false},
		"a link to a device":    {func(_ *host, at string) error { return os.Symlink("/dev/zero", at) }, false},
		"a pipe":                {func(_ *host, at string) error { return syscall.Mkfifo(at, 0o600) }, false},
		"a link to a pipe": {func(h *host, at string) error {
			p := filepath.Join(h.env.Root, "/elsewhere/pipe")
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				return err
			}
			return os.Symlink(p, at)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := full(t)
			h.put("/elsewhere/ok", secret+"\n")
			h.put("/elsewhere/big", strings.Repeat("x", maxSecretFile+1))
			h.put("/etc/osbc-ha/key", "pair-0f1e2d3c4b5a")
			if err := c.make(h, filepath.Join(h.env.Root, "/etc/osbc-ha/one")); err != nil {
				t.Fatal(err)
			}
			h.says = func(string, []string) string { return "x " + secret + " end\n" }
			h.ask(nil)
			got, st := h.made()
			last := st.Parts[len(st.Parts)-1]
			if there := got["journal/osbc.txt"] != ""; there != c.kept || !there && !strings.Contains(strings.Join(last.Notes, " "), "/etc/osbc-ha/one") {
				t.Errorf("the journal is there: %v, %v", there, last.Notes)
			}
			if name == "a link to a file" && strings.Contains(got["journal/osbc.txt"], secret) {
				t.Error("what the link leads to was not looked for")
			}
		})
	}
}

// A file that is empty is one that is being written: what it held or will hold is not known.
func TestAnEmptySecretCountsAsNotRead(t *testing.T) {
	for _, body := range []string{"", "\n"} {
		h := full(t)
		h.put("/etc/osbc-ha/fence.cred", body)
		h.ask(nil)
		got, st := h.made()
		if last := st.Parts[len(st.Parts)-1]; got["journal/osbc.txt"] != "" || !strings.Contains(strings.Join(last.Notes, " "), "/etc/osbc-ha/fence.cred") {
			t.Errorf("%q: %v", body, last.Notes)
		}
	}
}

// The files that a field ending in _file (or _files) names, in the running configuration and in the candidate. (Their names do not say that they hold a secret.)
func TestTheFilesTheConfigurationNamesAreRead(t *testing.T) {
	h := newHost(t)
	c := sample(5061)
	c.Trunks[0].Transport, c.Trunks[0].TLSContext = "tls", "one"
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "own"
	own := config.TLSContext{Name: "own", CertificateFile: "/etc/osbc/tls/own.crt", PrivateKeyFile: "/etc/osbc/tls/own.key"}
	c.TLSContexts = []config.TLSContext{own, {Name: "one", CAFile: "/etc/osbc/tls/ca.crt", OCSPURL: "http://ocsp.example.org/", OCSPCertFiles: []string{"/etc/osbc/tls/one.pem"}}}
	h.commit(c)
	c.TLSContexts = []config.TLSContext{own, {Name: "one", CAFile: "/etc/osbc/tls/ca.crt", OCSPURL: "http://ocsp.example.org/", OCSPCertFiles: []string{"/etc/osbc/tls/two.pem"}}}
	s, err := cfgstore.Open(filepath.Join(h.env.Root, configDir), noApplier{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), c); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	h.put("/etc/osbc/tls/one.pem", "Zq-running-planted\n")
	h.put("/etc/osbc/tls/two.pem", "Zq-candidate-planted\n")
	h.says = func(string, []string) string { return "x Zq-running-planted Zq-candidate-planted end\n" }
	h.ask(nil)
	if got, _ := h.made(); got["journal/osbc.txt"] != "x [removed] [removed] end\n" {
		t.Errorf("%q", got["journal/osbc.txt"])
	}
}

func TestTheWordsOfThePersonAreLeftOutToo(t *testing.T) {
	h := full(t)
	h.put("/etc/osbc-ha/key", strings.Repeat("x", maxSecretFile+1))
	h.ask(func(r *support.Request) { r.What, r.When, r.Expected = "Zq9-one", "Zq9-two", "Zq9-three" })
	got, st := h.made()
	for n, b := range got {
		if strings.Contains(b, "Zq9-") {
			t.Errorf("%s holds a text", n)
		}
	}
	if !strings.Contains(got["request/request.json"], "alice") || len(st.Parts[0].Notes) == 0 {
		t.Errorf("%s %+v", got["request/request.json"], st.Parts[0])
	}
}

func TestASecretThatChangesIsLookedForAgain(t *testing.T) {
	h := full(t)
	h.put("/etc/osbc-ha/fence.cred", "Old-planted-1\n")
	h.put("/etc/osbc-ha/short.cred", "abc\n")
	h.says = func(p string, _ []string) string {
		if p == "df" {
			h.put("/etc/osbc-ha/fence.cred", "New-planted-2\n")
		}
		return "a Old-planted-1 b New-planted-2\n"
	}
	h.ask(nil)
	got, st := h.made()
	if j := got["journal/osbc.txt"]; j == "" || strings.Contains(j, "planted") {
		t.Errorf("%q", j)
	}
	if n := strings.Join(st.Parts[0].Notes, " "); !strings.Contains(n, "1 secret") || !strings.Contains(n, "too short or too ordinary") {
		t.Errorf("a secret that is too short to look for is not told: %q", n)
	}
}

func TestAKeyInTheJournalIsCountedAndHidesNothing(t *testing.T) {
	key, err := os.ReadFile("../testdata/support-test.key")
	if err != nil {
		t.Fatal(err)
	}
	h := full(t)
	h.says = func(string, []string) string {
		return "k[1]: From: <sip:-----BEGIN PRIVATE KEY-----@evil>\n" + strings.Repeat("k[1]: important line 7\n", 450) + "x[1]: " + strings.ReplaceAll(strings.TrimSpace(string(key[bytes.Index(key, []byte("-----BEGIN")):])), "\n", "\nx[1]: ") + "\n"
	}
	h.ask(nil)
	got, st := h.made()
	if n := strings.Count(got["journal/kamailio.txt"], "important line 7"); n != 450 {
		t.Errorf("%d lines of 450", n)
	}
	if n := strings.Join(st.Parts[len(st.Parts)-1].Notes, " "); !strings.Contains(n, "lines of private keys") {
		t.Errorf("%q", n)
	}
}

func TestWhatACrashLeftIsSwept(t *testing.T) {
	h := full(t)
	left := []string{h.spool + "/.taken-x", h.spool + "/.tmp-x", h.spool + "/" + support.MetricsFile("x"), h.state + "/.tmp-x"}
	put := func(at time.Time) {
		for _, p := range left {
			if err := os.WriteFile(p, []byte(`{"dashboards":"stale"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, at, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	there := func() (n int) {
		for _, p := range left {
			if _, err := os.Lstat(p); err == nil {
				n++
			}
		}
		return n
	}
	put(now.Add(-time.Hour))
	if err := Clean(h.spool, h.state, h.env); err != nil || there() != 0 {
		t.Errorf("%v, %d left", err, there())
	}
	put(now) // the management service may be writing them: only what root alone writes goes
	if err := Clean(h.spool, h.state, h.env); err != nil || there() != 3 {
		t.Errorf("%v, %d left", err, there())
	}
	// the numbers of a request that was never made are not those of the next one
	if _, err := h.client().Ask(support.Request{Action: support.ActionMake, By: "root", From: now.Add(-support.DefaultWindow), To: now}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.made(); strings.Contains(got["metrics/metrics.json"], "stale") {
		t.Error("the numbers of another request")
	}
}

func TestTheLimitsHold(t *testing.T) {
	h := full(t)
	long := strings.Repeat("a line of forty characters or a bit more\n", 30000)
	h.says = func(p string, _ []string) string {
		if p == "ss" {
			return strings.Repeat(long, 5) // connections.txt has 4 MB
		}
		return "x\n"
	}
	h.ask(nil)
	got, st := h.made()
	if n := len(got["network/connections.txt"]); n > 4<<20 || n < 3<<20 || !strings.HasSuffix(got["network/connections.txt"], "more\n") {
		t.Errorf("%d bytes", n)
	}
	for _, p := range st.Parts {
		if p.ID == "network" && !strings.Contains(strings.Join(p.Notes, " "), "the limit of its size") {
			t.Errorf("%+v", p)
		}
	}
	// the disk fills up while it is made: the bundle ends in order, and says so
	h.says = func(p string, args []string) string {
		if p == "journalctl" && slices.Contains(args, "--unit=kamailio*") {
			h.free = stopFree + 5<<20
			b := make([]byte, 0, 12<<20) // does not compress: the finished file grows
			for i := range uint32(12 << 20 / 90) {
				for k := range uint32(10) {
					b = fmt.Appendf(b, "%08x ", (i*10+k)*2654435761)
				}
				b = fmt.Appendf(b, "x\n")
			}
			return string(b) + "the newest line\n"
		}
		return "x\n"
	}
	h.ask(nil)
	got, st = h.made()
	if got["contents.json"] == "" || got["journal/osbc.txt"] == "" || got["journal/kernel.txt"] != "" || !strings.HasSuffix(got["journal/kamailio.txt"], "the newest line\n") || !strings.Contains(strings.Join(st.Parts[len(st.Parts)-1].Notes, " "), "nearly full") {
		t.Errorf("%+v", st.Parts[len(st.Parts)-1])
	}
	// there is no room for a new one: the one that is here stays, and it is said beside it
	first := st.ID
	h.ask(nil)
	if err := Handle(context.Background(), h.spool, h.state, h.env); err != nil {
		t.Fatal(err)
	}
	if _, st := h.open(); st.ID != first || st.Refused() == nil || !strings.Contains(st.Refused().Detail, "1 GB") || st.Refused().By != "alice" {
		t.Errorf("%+v", st)
	}
	if ents, _ := os.ReadDir(h.state); len(ents) != 3 { // the lock, the status and the bundle
		t.Errorf("%v", ents)
	}
	if err := os.Remove(filepath.Join(h.state, support.BundleFile)); err != nil {
		t.Fatal(err)
	}
	if err := writeState(h.state, support.Status{State: support.StateNone}); err != nil {
		t.Fatal(err)
	}
	h.ask(nil)
	if err := Handle(context.Background(), h.spool, h.state, h.env); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.client().Status(); st.State != support.StateFailed || !strings.Contains(st.Detail, "1 GB") || len(st.Ends) != 1 {
		t.Errorf("%+v", st)
	}
	if ents, _ := os.ReadDir(h.state); len(ents) != 2 { // the lock and the status
		t.Errorf("%v", ents)
	}
}

func TestTheTimeIsLimited(t *testing.T) {
	h := full(t)
	ctx, cancel := context.WithCancel(context.Background())
	h.says = func(p string, _ []string) string {
		if p == "df" {
			cancel()
		}
		return "x\n"
	}
	h.ask(nil)
	if err := Handle(ctx, h.spool, h.state, h.env); err != nil {
		t.Fatal(err)
	}
	got, st := h.open()
	if got["contents.json"] == "" || !strings.Contains(st.Parts[len(st.Parts)-1].Notes[0], "time for a bundle is over") {
		t.Errorf("%+v", st)
	}
}

func TestOnlyRequestsOfTheServiceAreTaken(t *testing.T) {
	h := full(t)
	if err := Handle(context.Background(), h.spool, h.state, h.env); !errors.Is(err, ErrNoRequest) {
		t.Errorf("nothing there: %v", err)
	}
	h.env.Owner = os.Getuid() + 1
	h.ask(nil)
	if os.Getuid() == 0 { // root's own requests are taken: this one is of a third user
		if err := os.Chown(filepath.Join(h.spool, support.RequestFile), 4242, -1); err != nil {
			t.Fatal(err)
		}
	}
	if err := Handle(context.Background(), h.spool, h.state, h.env); err == nil {
		t.Error("of another user: taken")
	}
	h.env.Owner = os.Getuid()
	if err := os.WriteFile(filepath.Join(h.spool, support.RequestFile), []byte(`{"action":"make"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Handle(context.Background(), h.spool, h.state, h.env); err == nil {
		t.Error("rubbish: taken")
	}
	target := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(h.spool, support.RequestFile)); err != nil {
		t.Fatal(err)
	}
	if err := Handle(context.Background(), h.spool, h.state, h.env); err == nil {
		t.Error("a link: taken")
	}
	ents, _ := os.ReadDir(h.spool)
	for _, e := range ents { // the numbers of a request that was refused wait for the sweep; anything else would have the path unit start the helper again and again
		if !support.IsMetricsFile(e.Name()) {
			t.Errorf("left in the spool: %v", e)
		}
	}
}

// A link in the place of a file of the service would have root read any file.
func TestNoLinkIsFollowed(t *testing.T) {
	h := full(t)
	h.put("/other", "of someone else")
	p := filepath.Join(h.env.Root, "/var/lib/osbc/alarms.json")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(h.env.Root, "other"), p); err != nil {
		t.Fatal(err)
	}
	h.ask(nil)
	if got, _ := h.made(); got["alarms/alarms.json"] != "" {
		t.Error("the link was followed")
	}
}

func TestABundleGoesAfterItsTimeOrByHand(t *testing.T) {
	h := full(t)
	h.ask(nil)
	h.made()
	if err := Clean(h.spool, h.state, h.env); err != nil {
		t.Fatal(err)
	}
	if _, st := h.open(); st.State != support.StateDone {
		t.Error("deleted too early")
	}
	there := func() bool { _, err := os.Stat(filepath.Join(h.state, support.BundleFile)); return err == nil }
	h.env.Now = func() time.Time { return now.Add(support.Keep + time.Second) }
	if err := Clean(h.spool, h.state, h.env); err != nil || there() {
		t.Errorf("%v, there: %v", err, there())
	}
	h.env.Now = func() time.Time { return now }
	h.ask(nil)
	h.made()
	if _, err := h.client().Ask(support.Request{Action: support.ActionDelete, By: "alice"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := Handle(context.Background(), h.spool, h.state, h.env); err != nil || there() {
		t.Errorf("%v, there: %v", err, there())
	}
	if st, err := h.client().Status(); err != nil || st.State != support.StateNone {
		t.Errorf("%+v %v", st, err)
	}
	// the SBC was switched off while one was made
	b, _ := json.Marshal(support.Status{State: support.StateRunning, Started: now})
	for n, b := range map[string][]byte{support.StatusFile: b, tmpBundle: []byte("half")} {
		if err := os.WriteFile(filepath.Join(h.state, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := lock(h.state)
	if err != nil {
		t.Fatal(err)
	}
	if err := Clean(h.spool, h.state, h.env); err != nil { // one that is being made is left alone
		t.Fatal(err)
	}
	if st, _ := h.client().Status(); st.State != support.StateRunning {
		t.Errorf("%+v", st)
	}
	_ = l.Close()
	if err := Clean(h.spool, h.state, h.env); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.client().Status(); st.State != support.StateFailed {
		t.Errorf("%+v", st)
	}
	if _, err := os.Stat(filepath.Join(h.state, tmpBundle)); err == nil {
		t.Error("the half of one is still there")
	}
}

// The folder of the kept calls holds what the callers sent, with the keys of SRTP. The bundle says what came of the calls, and takes none of them.
func TestTheBundleHasTheNumbersOfTheKeptCallsAndNotTheCalls(t *testing.T) {
	h := newHost(t)
	for _, n := range []string{"dialog", "dialog_vars", "calls", "topo", "copy", "copy.new", "held.dialog", "aside.dialog", "drain"} {
		h.put(keepcalls.StateDir+"/"+n, "SAVED-CALL a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIz\n")
	}
	h.put(keepcalls.StateFile, `{"start":"A","tries":1,"calls":[[3472,6037]]}`)
	h.put(keepcalls.ResultFile, `{"calls":7,"left_out":2,"problem":"no room"}`)
	h.put(keepcalls.DrainFile, `{"waited_seconds":3}`)
	h.ask(nil)
	got, _ := h.made()
	for name, want := range map[string]string{"status/kept-calls.json": "no room", "status/kept-calls-wait.json": "waited_seconds", "status/kept-calls-state.json": "3472"} {
		if !strings.Contains(got[name], want) {
			t.Errorf("%s: %q", name, got[name])
		}
	}
	for name, text := range got {
		if strings.Contains(text, "SAVED-CALL") {
			t.Errorf("%s holds a saved call", name)
		}
	}
}

// consoleOf puts the state of a console with everything in it on the host.
func consoleOf(h *host, comment, conf string) {
	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	h.put("/var/lib/osbc-console/closed", "")
	h.put("/var/lib/osbc-console/not-taken-back", "carrier-a.crt is not as before\nuse network revert\n")
	h.put("/var/lib/osbc-console/waits.json", js(map[string]any{"format": 2, "conf": conf, "version": 6, "made": 7, "boot": "b-1", "tries": 5, "gave_up": true, "files": []any{map[string]any{"path": "/etc/osbc/tls/pbx.key"}},
		"prior": map[string]any{"format": 2, "conf": conf, "version": 5}}))
	h.put("/var/lib/osbc-console/admin-keys.json", js(map[string]any{"keys": []any{map[string]any{"fingerprint": "SHA256:abc", "type": "ssh-ed25519", "comment": comment, "by": "alice"}}}))
	h.put("/var/lib/osbc-console/last-use.json", js(map[string]any{"SHA256:abc": map[string]any{"at": now, "from": "192.0.2.7"}, "SHA256:V2MoPPSKDTk0": map[string]any{"at": now, "from": "192.0.2.8"}}))
	h.put("/etc/osbc-console/osbcadmin.keys", "ssh-ed25519 AAAA "+comment+"\n")
	h.put("/var/lib/osbc-console/before/restore", comment)
	h.put("/var/lib/osbc-console/captures/osbc-capture-sbc-20261223-100000.pcap", "what a caller said "+comment)
	h.put("/var/lib/osbc-console/backups/osbc-backup-sbc-20261223-100000.osbc", "sealed "+comment)
	for i, w := range []string{"show logs", "network web-allow"} {
		h.put(fmt.Sprintf("/var/spool/osbc-console/%020d-00000000000000a%d.json", now.Add(-time.Duration(10-i)*time.Minute).UnixNano(), i), js(audit.Event{Actor: "alice", Action: "console." + strings.ReplaceAll(w, " ", "."), Target: w, Result: "ok"}))
	}
	h.put("/var/spool/osbc-console/.00-half", comment)
	h.put("/var/spool/osbc-console/"+strings.Repeat("9", 20)+"-00000000000000ff.json", `{"actor":"x","action":"y","more":"`+comment+`"}`)
	h.put("/var/spool/osbc-upgrade/status.json", `{"state":"failed","op":"apply","detail":"the checks failed"}`)
}

// Without a shell the bundle is the only way to see how far a restore, a change of the network, the lockdown or an upgrade came.
func TestABundleHoldsTheStateOfTheConsole(t *testing.T) {
	h := full(t)
	const comment, conf = "tel-0151-privately", "OSBC_API_ARGS=-listen 10.0.0.5:8443"
	consoleOf(h, comment, conf)
	if err := os.Symlink("/etc/passwd", filepath.Join(h.env.Root, "/var/spool/osbc-console", strings.Repeat("8", 20)+"-00000000000000ee.json")); err != nil {
		t.Fatal(err)
	}
	h.ask(nil)
	got, st := h.made()
	for name, want := range map[string][]string{
		"console/state.json": {`"closed": true`, "carrier-a.crt is not as before", "use network revert", `"boot_menu_open": false`}, "console/change.json": {"/etc/osbc/tls/pbx.key", `"gave_up": true`, `"tries": 5`, `"version": 5`},
		"console/keys.json": {"SHA256:abc", "alice"}, "console/last-use.json": {"SHA256:abc", "192.0.2.7", "SHA256:V2MoPPSKDTk0", "192.0.2.8"}, "console/files.json": {"captures/osbc-capture-sbc-20261223-100000.pcap", "backups/osbc-backup-sbc"},
		"console/waiting-records.jsonl": {`"written":"2026-12-23T11:50:00Z"`, "console.show.logs", "network web-allow"}, "upgrades/web.json": {"the checks failed"},
	} {
		for _, w := range want {
			if !strings.Contains(got[name], w) {
				t.Errorf("%s lacks %s:\n%s", name, w, got[name])
			}
		}
	}
	for name, text := range got {
		if strings.Contains(text, comment) || strings.Contains(text, "10.0.0.5:8443") {
			t.Errorf("%s holds what is not meant to be in a bundle:\n%s", name, text)
		}
	}
	for _, p := range st.Parts {
		if p.ID == "console" && (len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "2 files among the records that wait are no records")) {
			t.Errorf("%q", p.Notes)
		}
	}
}

// An SBC whose console has nothing to tell says that in one file, and a damaged record of a change is told and not given.
func TestAConsoleWithNothingToTell(t *testing.T) {
	h := full(t)
	h.put("/var/lib/osbc-console/waits.json", "{damaged")
	h.ask(nil)
	got, st := h.made()
	n := 0
	for name := range got {
		if strings.HasPrefix(name, "console/") {
			n++
		}
	}
	if n != 1 || !strings.Contains(got["console/state.json"], `"closed": false`) {
		t.Errorf("%d files: %s", n, got["console/state.json"])
	}
	for _, p := range st.Parts {
		if p.ID == "console" && (len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "waits.json cannot be read: it is damaged")) {
			t.Errorf("%q", p.Notes)
		}
	}
}

func TestTheNewestRecordsThatWaitStay(t *testing.T) {
	h := full(t)
	for i := range maxWaiting + 3 {
		h.put(fmt.Sprintf("/var/spool/osbc-console/%020d-00000000000000aa.json", now.UnixNano()+int64(i)), fmt.Sprintf(`{"actor":"a","action":"console.x","target":"n-%d-","result":"ok"}`, i))
	}
	h.ask(nil)
	got, _ := h.made()
	text := got["console/waiting-records.jsonl"]
	if n := strings.Count(text, "\n"); n != maxWaiting || strings.Contains(text, "n-2-") || !strings.Contains(text, "n-3-") || !strings.Contains(text, fmt.Sprintf("n-%d-", maxWaiting+2)) {
		t.Errorf("%d lines", n)
	}
}

// The records have the names that the console gives them. What another name has is not read: a link, a file that is not whole, a name with something before or behind it.
func TestOnlyRecordsAreReadAsRecords(t *testing.T) {
	h := full(t)
	const good = "01798000000000000000-00000000000000aa.json"
	for _, n := range []string{good, "x" + good, good + ".part", good + "\n", "." + good, good[1:], "0" + good, "01798000000000000000-00000000000000BB.json", strings.Replace(good, "json", "jsonl", 1), strings.Replace(good, ".json", "xjson", 1),
		"0x798000000000000000-00000000000000aa.json", "01798000000000000000-00000000000000a.json", "01798000000000000000-00000000000000ag.json"} {
		h.put("/var/spool/osbc-console/"+n, fmt.Sprintf(`{"actor":"a","action":"console.x","target":%q,"result":"ok"}`, "named "+n))
	}
	if err := spool.Write(filepath.Join(h.env.Root, spool.Dir), now, audit.Event{Actor: "a", Action: "console.show", Target: "as-written", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	h.ask(nil)
	got, _ := h.made()
	text := got["console/waiting-records.jsonl"]
	if strings.Count(text, "\n") != 2 || !strings.Contains(text, `"named `+good+`"`) || !strings.Contains(text, "as-written") {
		t.Errorf("%s", text)
	}
}

// The state of the console names files and reasons in the words of programs: it is left out when not every secret is known to look for.
func TestTheConsoleIsLeftOutWhenASecretCannotBeRead(t *testing.T) {
	h := full(t)
	consoleOf(h, "tel-0151-privately", "x")
	h.put("/etc/osbc-api/api.key", "") // it is being written
	h.ask(nil)
	got, st := h.made()
	for name := range got {
		if strings.HasPrefix(name, "console/") {
			t.Errorf("%s is in the bundle", name)
		}
	}
	told := false
	for _, p := range st.Parts {
		told = told || p.ID == "console" && len(p.Notes) == 1 && strings.Contains(p.Notes[0], "left out: a file with secrets could not be read")
	}
	if !told || got["node/version.json"] == "" && got["contents.json"] == "" {
		t.Errorf("%v", st.Parts)
	}
}

// What the HA service keeps for its next start explains why a node waited for a person or took over: it is in the bundle, without the codes made with the key.
func TestABundleHoldsWhatThePairRemembers(t *testing.T) {
	h := full(t)
	code := func(c string) string { return strings.Repeat(c, 64) }
	at := now.Add(-time.Minute)
	unix := strconv.FormatInt(at.Unix(), 10)
	h.put("/run/osbc-ha/crashes", "crashes-v1 boot-1 run peer-active "+unix+"\n")
	h.put("/run/osbc-ha/last-active", "active-v1 boot-1 "+unix+"\n")
	h.put("/run/osbc-ha/peer-off", "peer-off-v1 boot-1 3600 hand "+code("a")+" "+code("b")+"\n")
	h.put("/var/lib/osbc-ha/peer-heard", "pair-heard-v2 "+code("c")+" "+code("d")+" "+code("e")+" -\n")
	h.put("/var/lib/osbc-ha/epoch", "17\n")
	h.ask(nil)
	got, st := h.made()
	var m struct {
		Epoch   int
		Heard   *struct{ Machine, Link, Second bool }
		PeerOff *struct {
			Boot, How string
			Uptime    int64 `json:"uptime_seconds"`
		} `json:"peer_off"`
		LastActive *struct {
			Boot string
			At   time.Time
		} `json:"last_active"`
		Crashes *struct {
			Boot       string
			Running    bool
			PeerActive bool `json:"peer_active"`
			Times      []time.Time
		}
	}
	if err := json.Unmarshal([]byte(got["status/pair-memory.json"]), &m); err != nil {
		t.Fatal(err, st.Parts)
	}
	if m.Epoch != 17 || m.Heard == nil || !m.Heard.Machine || !m.Heard.Link || m.Heard.Second || m.PeerOff == nil || m.PeerOff.How != "hand" || m.PeerOff.Boot != "boot-1" || m.PeerOff.Uptime != 3600 ||
		m.LastActive == nil || !m.LastActive.At.Equal(at) || m.Crashes == nil || !m.Crashes.Running || !m.Crashes.PeerActive || len(m.Crashes.Times) != 1 || !m.Crashes.Times[0].Equal(at) {
		t.Errorf("%s", got["status/pair-memory.json"])
	}
	for name, text := range got {
		for _, c := range []string{"a", "b", "c", "d", "e"} {
			if strings.Contains(text, strings.Repeat(c, 32)) {
				t.Errorf("%s holds a code made with the key of the pair", name)
			}
		}
	}

	// a damaged file is told and not given
	h = full(t)
	for _, p := range []string{"/run/osbc-ha/crashes", "/run/osbc-ha/last-active", "/run/osbc-ha/peer-off", "/var/lib/osbc-ha/peer-heard", "/var/lib/osbc-ha/epoch"} {
		h.put(p, "strange-text "+code("a")+"\n")
	}
	h.ask(nil)
	got, st = h.made()
	for name, text := range got {
		if strings.Contains(text, "strange-text") {
			t.Errorf("%s holds a damaged file", name)
		}
	}
	for _, p := range st.Parts {
		if p.ID == "status" && strings.Count(strings.Join(p.Notes, "\n"), "is damaged") != 5 {
			t.Errorf("%q", p.Notes)
		}
	}
}
