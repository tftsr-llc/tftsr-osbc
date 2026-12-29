// SPDX-License-Identifier: AGPL-3.0-only

package collect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

const (
	configDir  = "/var/lib/osbc/config"
	maxJSON    = 8 << 20
	maxVersion = 20
	maxCalls   = 20000
	maxCerts   = 500
	smallFile  = 256 << 10
)

func (r *run) request() {
	if len(r.unread) > 0 {
		r.withoutTexts()
		r.note("your words are left out: a file with secrets could not be read, so that they could not be looked for in them (%s)", strings.Join(r.unread, ", "))
	}
	r.value("request.json", r.req)
}

func (r *run) withoutTexts() { r.req.What, r.req.When, r.req.Expected = "", "", "" }

func (r *run) node() {
	n := map[string]any{"product": r.Version, "time": r.Now().UTC()}
	for name, p := range map[string]string{"host": "/proc/sys/kernel/hostname", "kernel": "/proc/version", "uptime_seconds": "/proc/uptime", "boot": "/proc/sys/kernel/random/boot_id"} {
		if b, err := r.read(p, smallFile); err == nil {
			n[name] = strings.TrimSpace(string(b))
		} else {
			r.note("%s: %v", name, reason(err))
		}
	}
	b, err := r.read("/usr/lib/os-release", smallFile) // (/etc/os-release is a link to it, and no link is followed)
	if err != nil {
		b, err = r.read("/etc/os-release", smallFile)
	}
	if err == nil {
		n["os_release"] = strings.TrimSpace(string(b))
	} else {
		r.note("os_release: %v", reason(err))
	}
	if c, err := r.running(); err == nil {
		if c.HA != nil {
			n["pair_node_id"] = c.HA.NodeID // which node of the pair this is
			n["pair_peer"] = c.HA.Link.Peer
		} else {
			n["pair_node_id"] = "this SBC is not in a pair"
		}
	}
	r.value("node.json", n)
	r.command("packages.txt", noLimit, "rpm", "-qa", "--queryformat", `%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH} %{INSTALLTIME}\n`)
}

func (r *run) services() {
	units := []string{"osbc-*", "kamailio*", "rtpengine*", "valkey*", "chronyd*", "NetworkManager*", "sshd*"}
	r.command("units.txt", noLimit, "systemctl", append([]string{"list-units", "--all", "--plain", "--no-pager", "--full"}, units...)...)
	r.command("failed.txt", noLimit, "systemctl", "list-units", "--failed", "--plain", "--no-pager", "--full")
	r.command("timers.txt", noLimit, "systemctl", "list-timers", "--all", "--no-pager", "--full")
	r.command("details.txt", noLimit, "systemctl", append([]string{"show", "--no-pager", "--property=Id,ActiveState,SubState,Result,ExecMainStatus,NRestarts,ActiveEnterTimestamp,InactiveEnterTimestamp,MainPID,MemoryCurrent,CPUUsageNSec,TasksCurrent"}, units...)...)
}

func (r *run) system() {
	r.command("disk.txt", noLimit, "df", "-PT")
	r.command("inodes.txt", noLimit, "df", "-Pi")
	for name, p := range map[string]string{"memory.txt": "/proc/meminfo", "load.txt": "/proc/loadavg", "cpu.txt": "/proc/stat", "pressure-cpu.txt": "/proc/pressure/cpu", "pressure-memory.txt": "/proc/pressure/memory", "pressure-io.txt": "/proc/pressure/io"} {
		r.text(name, p)
	}
	r.command("processes.txt", noLimit, "ps", "-eo", "pid,ppid,user,ni,stat,pcpu,pmem,rss,etimes,comm") // (no arguments: one can be a password)
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if t, err := chronyState(ctx, r.TimeService); err == nil {
		r.value("time.json", t)
	} else {
		r.note("time.json: the time service does not answer: %v", err)
	}
}

// text adds a small file as it is.
func (r *run) text(name, p string) {
	b, err := r.read(p, smallFile)
	if err != nil {
		r.note("%s: %v", name, reason(err))
		return
	}
	r.file(name, noLimit, func(w io.Writer) error { _, err := w.Write(b); return err })
}

// reason is an error without the path in it.
func reason(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("this SBC has none")
	}
	return err
}

func (r *run) alarms() { r.copied("alarms.json", "/var/lib/osbc/alarms.json", maxJSON) }

func (r *run) status() {
	r.copied("maintenance.json", "/var/lib/osbc-maint/state.json", maxJSON)
	r.copied("high-availability.json", "/run/osbc-ha/status.json", maxJSON)
	r.pairMemory()
	r.copied("peer-release.json", "/var/lib/osbc/peer-release.json", maxJSON)
	r.copied("dns.json", "/var/lib/osbc-dns/addresses.json", maxJSON) // the last known addresses of the host names of the configuration
	r.copied("signalling.json", "/run/osbc-sigstatus/status.json", maxJSON)
	r.copied("dialogs.json", "/run/osbc-sigstatus/dialogs.json", maxJSON)
	// what came of the calls at the last restart. The calls themselves, in the same folder, hold the keys of SRTP and what the callers sent: they are in no bundle
	r.copied("kept-calls.json", keepcalls.ResultFile, smallFile)
	r.copied("kept-calls-wait.json", keepcalls.DrainFile, smallFile)
	r.copied("kept-calls-state.json", keepcalls.StateFile, maxJSON)
	r.copied("call-records.json", cdr.StatusFile, maxJSON)
	r.copied("crl-fetched.json", "/run/osbc-crl/fetch.json", maxJSON)
	r.copied("crl-installed.json", "/run/osbc-crl-installed/status.json", maxJSON)
	r.copied("ocsp.json", "/run/osbc-crl-installed/ocsp.json", maxJSON)
}

// pairMemory is what the HA service keeps for its next start, field by field, without the codes made with the key of the pair.
func (r *run) pairMemory() {
	var m ha.Memory
	found := false
	for _, f := range ha.MemoryFiles {
		b, err := r.read(f.Path, 4<<10)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = f.Put(&m, string(b))
		}
		if err != nil {
			r.note("pair-memory.json: %s: %v", path.Base(f.Path), err)
			continue
		}
		found = true
	}
	if found {
		r.value("pair-memory.json", m)
	}
}

func (r *run) license() { r.copied("license.json", "/run/osbc-license/status.json", smallFile) }

func (r *run) features() {
	r.copied("recording.json", "/run/osbc-siprec/status.json", smallFile)
	r.copied("i3-logging.json", "/run/osbc-i3log/status.json", smallFile)
	r.copied("text.json", "/run/osbc-msrp/status.json", smallFile)
	r.copied("snmp-agent.json", "/run/osbc-snmp-agent/status.json", smallFile)
}

// exported is a stored document the way the export of the web interface gives it: read as a configuration and written again, so that only what the product knows as
// configuration is in it. A document that is none is not given.
func exported(b []byte, now time.Time) (config.Config, []byte, error) {
	c, err := config.Parse(bytes.NewReader(b))
	if err != nil {
		return c, nil, errors.New("it cannot be read as a configuration of this release")
	}
	out, err := configdoc.Export(c, nil, now)
	return c, out, err
}

func (r *run) running() (config.Config, error) {
	b, err := cfgstore.ReadRunningDocument(r.path(configDir))
	if err != nil {
		return config.Config{}, err
	}
	c, _, err := exported(b, r.Now())
	return c, err
}

func (r *run) config() {
	h, err := cfgstore.ReadHistory(r.path(configDir))
	if err != nil {
		r.note("%v", err)
		return
	}
	r.value("versions.json", h)
	give := func(name, digest string) {
		b, err := cfgstore.ReadDocument(r.path(configDir), digest)
		if err == nil {
			_, b, err = exported(b, r.Now())
		}
		if err != nil {
			r.note("%s: %v", name, err)
			return
		}
		r.document(name, b)
	}
	if h.Running != "" {
		give("running.json", h.Running)
	}
	if h.Candidate != "" {
		give("candidate.json", h.Candidate)
	}
	done := 0
	for _, v := range slices.Backward(h.Versions) { // the newest first
		if v.Digest == h.Running {
			continue
		}
		if done++; done > maxVersion {
			break
		}
		give(fmt.Sprintf("versions/%06d.json", v.N), v.Digest)
	}
}

func (r *run) network() {
	r.command("addresses.txt", noLimit, "ip", "-s", "address")
	r.command("routes.txt", noLimit, "ip", "route", "show", "table", "all")
	r.command("routes6.txt", noLimit, "ip", "-6", "route", "show", "table", "all")
	r.command("rules.txt", noLimit, "ip", "rule")
	r.command("neighbours.txt", noLimit, "ip", "neighbour")
	r.command("sockets.txt", noLimit, "ss", "-s")
	r.command("listening.txt", noLimit, "ss", "-lntu", "--cgroup")
	r.command("connections.txt", 4<<20, "ss", "-nt", "--cgroup")
	r.command("firewall.txt", 8<<20, "nft", "list", "ruleset")
	r.text("counters.txt", "/proc/net/snmp")
	r.text("counters-udp6.txt", "/proc/net/snmp6")
	r.text("softnet.txt", "/proc/net/softnet_stat")
	r.text("dns.txt", "/etc/resolv.conf")
}

// certificate is what is said of a certificate: all of it is public.
type certificate struct {
	File      string    `json:"file"`
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Names     []string  `json:"names,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Serial    string    `json:"serial"`
	SHA256    string    `json:"sha256"`
	Key       string    `json:"key"`
	Signature string    `json:"signature"`
	Authority bool      `json:"authority"`
	PEM       string    `json:"pem"`
}

func (r *run) certificates() {
	var out []certificate
	for _, d := range []string{"/etc/osbc", "/etc/osbc-api", "/etc/osbc-ha", "/etc/osbc-logfwd", "/etc/osbc-lost", "/etc/osbc-msrp", "/etc/osbc-siprec", "/etc/osbc-i3log"} {
		r.certificatesIn(d, 0, &out)
	}
	r.value("certificates.json", out)
}

func (r *run) certificatesIn(dir string, depth int, out *[]certificate) {
	ents, err := os.ReadDir(r.path(dir))
	if err != nil || depth > 2 {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.note("%s cannot be read", dir)
		}
		return
	}
	for _, e := range ents {
		p := path.Join(dir, e.Name())
		if e.IsDir() {
			r.certificatesIn(p, depth+1, out)
			continue
		}
		b, err := r.read(p, 4<<20)
		if err != nil {
			continue
		}
		for len(b) > 0 {
			var block *pem.Block
			if block, b = pem.Decode(b); block == nil {
				break
			}
			if block.Type != "CERTIFICATE" { // a key stands in such a file too: it is passed over
				continue
			}
			if len(*out) >= maxCerts {
				r.note("there are more than %d: the others are left out", maxCerts)
				return
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				r.note("%s: a certificate in it cannot be read", p)
				continue
			}
			sum := sha256.Sum256(c.Raw)
			names := slices.Clone(c.DNSNames)
			for _, ip := range c.IPAddresses {
				names = append(names, ip.String())
			}
			for _, u := range c.URIs {
				names = append(names, u.String())
			}
			*out = append(*out, certificate{File: p, Subject: c.Subject.String(), Issuer: c.Issuer.String(), Names: names, NotBefore: c.NotBefore, NotAfter: c.NotAfter, Serial: c.SerialNumber.Text(16),
				SHA256: hex.EncodeToString(sum[:]), Key: c.PublicKeyAlgorithm.String(), Signature: c.SignatureAlgorithm.String(), Authority: c.IsCA, PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))})
		}
	}
}

func (r *run) upgrades() {
	r.stream("upgrade.txt", "/var/lib/osbc-upgrade/upgrade.journal")
	r.copied("web.json", "/var/spool/osbc-upgrade/status.json", maxJSON)
}

// stream adds a file of any size, up to the limit of the part.
func (r *run) stream(name, p string) {
	f, err := r.open(p)
	if err != nil {
		r.note("%s: %v", name, reason(err))
		return
	}
	defer func() { _ = f.Close() }()
	r.file(name, noLimit, func(w io.Writer) error { _, err := io.Copy(w, f); return err })
}

func (r *run) trace() {
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	st, err := r.Trace.State(ctx)
	if err != nil {
		r.note("the trace service does not answer")
		return
	}
	r.value("state.json", st)
	n := 0
	for _, c := range st.Calls {
		if r.req.CallID != "" && c.CallID != r.req.CallID {
			continue
		}
		call, err := r.Trace.Call(ctx, c.ID)
		if err != nil {
			r.note("the call %s: %v", c.CallID, err)
			continue
		}
		n++
		r.value(fmt.Sprintf("call-%04d.json", n), call)
		if r.stopped() || n >= 500 {
			break
		}
	}
	if n == 0 {
		r.note("no such call was traced: a trace is started by hand and is kept in memory only")
	}
}

func (r *run) calls() {
	var stores []*cdr.Store
	for name, d := range map[string]string{"this node": "/var/lib/osbc-cdr", "the copy of the other node": "/var/lib/osbc/cdr-peer"} {
		s, err := cdr.Open(cdr.Options{Dir: r.path(d), ReadOnly: true})
		if err != nil {
			r.note("the records of %s: %v", name, reason(err))
			continue
		}
		defer s.Close()
		stores = append(stores, s)
	}
	give := func(name string, f cdr.Filter) {
		n := r.file(name, noLimit, func(w io.Writer) error {
			return cdr.Export(r.ctx, stores, f, maxCalls, func(rec cdr.Record) error {
				l, err := rec.Line()
				if err != nil {
					return err
				}
				_, err = w.Write(l)
				return err
			})
		})
		if n >= maxCalls {
			r.note("%s: there are more than %d records: the older ones are left out", name, maxCalls)
		}
	}
	if len(stores) == 0 {
		return
	}
	if r.req.CallID != "" {
		give("call.jsonl", cdr.Filter{CallID: r.req.CallID})
	}
	give("calls.jsonl", cdr.Filter{From: r.req.From, To: r.req.To})
}

func (r *run) audit() {
	dir := r.path(audit.DefaultDir)
	segs, err := audit.Segments(dir)
	if err != nil {
		r.note("%v", reason(err))
		return
	}
	names := make([]string, 0, len(segs)+1)
	for _, s := range segs {
		names = append(names, s.Name)
	}
	names = append(names, "audit.log")
	r.file("audit.jsonl", noLimit, func(w io.Writer) error {
		for _, n := range names {
			if err := r.auditFile(w, path.Join(audit.DefaultDir, n)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *run) auditFile(w io.Writer, p string) error {
	f, err := r.open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || fi.ModTime().Before(r.req.From) { // its last record is older
		return err
	}
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64<<10), 1<<20)
	for s.Scan() {
		var e struct {
			Time time.Time `json:"time"`
		}
		if json.Unmarshal(s.Bytes(), &e) != nil || e.Time.Before(r.req.From) || e.Time.After(r.req.To) {
			continue
		}
		if _, err := w.Write(append(s.Bytes(), '\n')); err != nil {
			return err
		}
	}
	return s.Err()
}

func (r *run) charts() {
	if r.metrics == nil {
		r.note("the management service has them in its memory and gave none: it was not running, or the bundle was made without it")
		return
	}
	r.document("metrics.json", r.metrics)
}
