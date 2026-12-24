// SPDX-License-Identifier: AGPL-3.0-only

package snmpagent

import (
	"context"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
	"github.com/tftsr-llc/tftsr-osbc/internal/mib/smi"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

func ptr[T any](v T) *T { return &v }

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func fullSnapshot() Snapshot {
	return Snapshot{Version: fileVersion, Time: now, Product: "1.4.0", Paired: true, Role: "active", PeerRole: "standby", PeerState: "degraded", TakingCalls: "yes", Calls: ptr(7), CallsEarly: ptr(2), Attempts: ptr(int64(1) << 33), AttemptsSince: now.Add(-time.Hour),
		MemoryPercent: ptr(12), PortsPercent: ptr(3), License: &License{State: "active", MaxCalls: 100, Expires: now.AddDate(1, 0, 0)},
		Trunks:   []Trunk{{Name: "carrier-a", State: "up", Calls: ptr(4), LastAnswer: now}, {Name: "b", State: "not_checked"}},
		Alarms:   &Alarms{Major: 1, Unacknowledged: 1, Active: []Alarm{{Seq: 42, ID: "trunk.tls", Key: "b", Severity: "major", Title: "A trunk", Raised: now}}},
		Services: []Service{{ServiceSignalling, "up"}, {ServiceRecording, "unknown"}}, Certificates: []Certificate{{Name: "sbc.pem", Use: "signalling", NotAfter: now.Add(36 * time.Hour)}, {Name: "bad.pem", Use: "authority"}}}
}

// host is a small /proc and /sys.
func hostRoot(t testing.TB) string {
	t.Helper()
	root := t.TempDir()
	for f, s := range map[string]string{
		"proc/uptime": "1000.50 900.0\n", "proc/stat": "cpu  100 0 100 700 50 10 40 0 5 0\ncpu0 1 2 3\n", "proc/meminfo": "MemTotal:       8000000 kB\nMemFree:  1 kB\nMemAvailable:   6000000 kB\n",
		"sys/class/net/bonding_masters": "", "sys/class/net/eth0/ifindex": "2\n", "sys/class/net/eth0/type": "1\n", "sys/class/net/eth0/mtu": "1500\n", "sys/class/net/eth0/speed": "10000\n",
		"sys/class/net/eth0/flags": "0x1003\n", "sys/class/net/eth0/operstate": "up\n", "sys/class/net/eth0/address": "52:54:00:12:34:56\n", "sys/class/net/eth0/device/x": "",
		"sys/class/net/eth0/statistics/rx_bytes": "5000000000\n", "sys/class/net/eth0/statistics/tx_bytes": "10\n", "sys/class/net/eth0/statistics/rx_packets": "100\n", "sys/class/net/eth0/statistics/multicast": "30\n",
		"sys/class/net/lo/ifindex": "1\n", "sys/class/net/lo/type": "772\n", "sys/class/net/lo/flags": "0x9\n", "sys/class/net/lo/operstate": "unknown\n",
		"var/lib/x": "", "var/log/x": "",
	} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// built gives the instances by the names of their objects.
func built(t testing.TB, h Host, before *CPUTime, s *Snapshot) map[string]snmpv3.Value {
	t.Helper()
	v := &view{}
	e := Engine{ID: []byte{0x80, 0, 0, 1, 5}, Boots: 3, Time: 9, Up: time.Second, Name: "sbc-1", MaxMessageSize: 4096}
	v.engine(e, s)
	v.host(h, before)
	v.links(h)
	v.status(s, now)
	if v.err != nil {
		t.Fatal(v.err)
	}
	if _, err := Build(e, h, before, s, now); err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, m := range []map[string]object{standardObjects, statusObjects} {
		for n := range m {
			o, _ := lookup(n)
			names[o.oid] = n
		}
	}
	out := map[string]snmpv3.Value{}
	for _, b := range v.binds {
		best := ""
		for oid := range names {
			if strings.HasPrefix(b.OID, oid+".") && len(oid) > len(best) {
				best = oid
			}
		}
		out[names[best]+strings.TrimPrefix(b.OID, best)] = b.Value
	}
	return out
}

// Every object the agent has is in the module with the same place and type, and every object of the module that can be read is one the agent has, in a group, and
// answered when there is something to answer.
func TestTheObjectsAreThoseOfTheMIB(t *testing.T) {
	text, err := mib.Text(mib.Status, "")
	if err != nil {
		t.Fatal(err)
	}
	defs, err := smi.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	grouped, seen, readable := map[string]int{}, map[string]string{}, map[string]smi.Object{}
	for _, d := range defs {
		if was, ok := seen[d.OID]; ok {
			t.Errorf("%s and %s are both %s", was, d.Name, d.OID)
		}
		seen[d.OID] = d.Name
		switch {
		case d.Kind == "OBJECT-GROUP":
			for _, m := range d.Members {
				grouped[m]++
			}
		case d.Kind == "OBJECT-TYPE" && d.Access == "read-only":
			readable[d.Name] = d
		case d.Kind == "OBJECT-TYPE" && d.Access != "not-accessible":
			t.Errorf("%s has the access %s", d.Name, d.Access)
		}
	}
	for n, d := range readable {
		o, ok := statusObjects[n]
		if !ok || statusRoot+"."+o.oid != d.OID || kind(smi.Tag(d.Syntax)) != o.kind || grouped[n] != 1 {
			t.Errorf("%s: the module says %+v, the agent %+v; in %d groups", n, d, o, grouped[n])
		}
	}
	h := ReadHost(hostRoot(t))
	h.Synced = ptr(true)
	s := fullSnapshot()
	have := map[string]bool{}
	for n := range built(t, h, &CPUTime{Busy: 100, Total: 500}, &s) {
		name, _, _ := strings.Cut(n, ".")
		have[name] = true
	}
	for _, m := range []map[string]object{standardObjects, statusObjects} {
		for n := range m {
			if _, ok := readable[n]; !ok && statusObjects[n].oid != "" {
				t.Errorf("the agent has %s, the module does not", n)
			}
			if !have[n] {
				t.Errorf("%s is never answered", n)
			}
		}
	}
}

// The words the agent knows are those of the module, in the order of their numbers.
func TestTheEnumerationsAreThoseOfTheMIB(t *testing.T) {
	text, _ := mib.Text(mib.Status, "")
	defs, err := smi.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	for name, words := range map[string][]string{"osbcPairRole": append([]string{"unknown"}, roleWords...), "osbcPeerRole": append([]string{"unknown"}, roleWords...), "osbcPeerState": append([]string{"unknown"}, peerWords...),
		"osbcTakingCalls": append([]string{"unknown"}, takingWords...), "osbcLicenseState": append([]string{"unknown"}, licenseWords...), "osbcTrunkState": append([]string{"unknown"}, trunkWords...),
		"osbcServiceState": append([]string{"unknown"}, serviceWords...), "osbcActiveAlarmSeverity": severityWords, "osbcCertificateUse": useWords, "osbcHealth": {"unknown", "good", "warning", "critical"}} {
		i := slices.IndexFunc(defs, func(d smi.Object) bool { return d.Name == name })
		var got []string
		for k, m := range regexp.MustCompile(`(\w+)\((\d+)\)`).FindAllStringSubmatch(defs[i].Syntax, -1) {
			if m[2] != fmt.Sprint(k+1) {
				t.Errorf("%s: %s is %s", name, m[1], m[2])
			}
			got = append(got, strings.ToLower(m[1]))
		}
		var want []string
		for _, w := range words {
			want = append(want, strings.ReplaceAll(w, "_", ""))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the module has %v, the agent %v", name, got, want)
		}
	}
}

func TestTheValues(t *testing.T) {
	h := ReadHost(hostRoot(t))
	h.Links = steady(nil, h.Links)
	s := fullSnapshot()
	got := built(t, h, &CPUTime{Busy: 100, Total: 500}, &s)
	date := func(x time.Time) snmpv3.Value {
		return snmpv3.String(string([]byte{0x07, byte(x.Year() - 1792), byte(x.Month()), byte(x.Day()), byte(x.Hour()), byte(x.Minute()), byte(x.Second()), 0, '+', 0, 0})) //nolint:gosec // a test
	}
	const carrier = ".99.97.114.114.105.101.114.45.97"
	for n, want := range map[string]snmpv3.Value{
		"sysDescr.0": snmpv3.String("OSBC session border controller 1.4.0"), "sysName.0": snmpv3.String("sbc-1"), "osbcHealth.0": snmpv3.Integer(3), "osbcPairRole.0": snmpv3.Integer(2), "osbcPeerRole.0": snmpv3.Integer(3),
		"osbcPeerState.0": snmpv3.Integer(3), "osbcCallsUp.0": snmpv3.Unsigned(7), "osbcCallAttempts.0": snmpv3.Counter64(1 << 33), "osbcCallAttemptsSince.0": date(now.Add(-time.Hour)), "osbcLicenseState.0": snmpv3.Integer(3), "osbcLicenseExpires.0": date(now.AddDate(1, 0, 0)),
		"osbcTrunkCalls" + carrier: snmpv3.Unsigned(4), "osbcTrunkLastAnswer" + carrier: date(now), "osbcTrunkState.98": snmpv3.Integer(5), "osbcActiveAlarmSeverity.42": snmpv3.Integer(2), "osbcServiceState.9": snmpv3.Integer(1),
		"osbcServiceState.1": snmpv3.Integer(2), "osbcCertificateDaysLeft.1": snmpv3.Integer(1), "osbcCertificateUse.2": snmpv3.Integer(2), "osbcHostUptime.0": snmpv3.TimeTicks(100050),
		"osbcCpuPercent.0": snmpv3.Unsigned(30), "osbcMemoryPercent.0": snmpv3.Unsigned(25), "osbcMemoryUsed.0": snmpv3.Unsigned(2000000), "osbcDiskPercent.1": snmpv3.Unsigned(67), "osbcDiskSize.3": snmpv3.Unsigned(1000),
		"ifNumber.0": snmpv3.Integer(2), "ifDescr.2": snmpv3.String("eth0"), "ifSpeed.2": snmpv3.Unsigned(4294967295), "ifHighSpeed.2": snmpv3.Unsigned(10000), "ifInOctets.2": snmpv3.Counter32(705032704), "ifHCInOctets.2": snmpv3.Counter64(5000000000),
		"ifHCInUcastPkts.2": snmpv3.Counter64(70), "ifType.1": snmpv3.Integer(24), "ifOperStatus.1": snmpv3.Integer(1), "ifOperStatus.2": snmpv3.Integer(1), "ifPhysAddress.2": snmpv3.String("RT\x00\x124V"), "ifConnectorPresent.2": snmpv3.Integer(1),
	} {
		if got[n] != want {
			t.Errorf("%s is %v, want %v", n, got[n], want)
		}
	}
	for _, n := range []string{"osbcTrunkCalls.98", "osbcTrunkLastAnswer.98", "osbcCertificateNotAfter.2", "osbcCertificateDaysLeft.2", "osbcServiceState.2", "osbcTimeSynchronized.0"} {
		if v, ok := got[n]; ok {
			t.Errorf("%s is not known and is answered with %v", n, v)
		}
	}
}

// What the management service said a while ago is not shown as the state of now.
func TestAnOldSnapshotSaysNothing(t *testing.T) {
	old, future := fullSnapshot(), fullSnapshot()
	old.Time, future.Time = now.Add(-SnapshotMaxAge-time.Second), now.Add(time.Hour)
	for what, s := range map[string]*Snapshot{"none": nil, "old": &old, "from the future": &future} {
		got := built(t, Host{}, nil, s)
		if got["osbcHealth.0"] != snmpv3.Integer(1) {
			t.Errorf("%s: the health is %v", what, got["osbcHealth.0"])
		}
		for n := range got {
			if strings.HasPrefix(n, "osbc") && n != "osbcHealth.0" && n != "osbcStatusAge.0" {
				t.Errorf("%s: %s is answered", what, n)
			}
		}
	}
}

func TestStrangeValuesDoNotSpoilTheTree(t *testing.T) {
	s := fullSnapshot()
	s.Trunks = append(s.Trunks, Trunk{Name: "b", State: "up"}, Trunk{Name: strings.Repeat("x", 65)}, Trunk{Name: ""}, Trunk{Name: "ü", State: "?"})
	s.Alarms.Active = append(s.Alarms.Active, s.Alarms.Active[0], Alarm{Seq: 0, Severity: "major"}, Alarm{Seq: 1 << 40, Severity: "major"}, Alarm{Seq: 5, Severity: "?"})
	for i := range 300 {
		s.Alarms.Active = append(s.Alarms.Active, Alarm{Seq: uint64(100 + i), Severity: "info", Title: strings.Repeat("ü", 300) + "\n"}) //nolint:gosec // small
	}
	s.Services = append(s.Services, s.Services[0], Service{Number: 99})
	s.Calls, s.Attempts = ptr(-1), ptr(int64(-1))
	got := built(t, Host{}, nil, &s)
	n := 0
	for k := range maps.Keys(got) {
		if strings.HasPrefix(k, "osbcActiveAlarmId.") {
			n++
		}
	}
	if n != MaxAlarmRows || got["osbcCallsUp.0"] != nil || got["osbcCallAttempts.0"] != nil || got["osbcCallAttemptsSince.0"] != nil || got["osbcTrunkState.195.188"] != snmpv3.Integer(1) || got["osbcServiceName.99"] != nil {
		t.Errorf("%d alarms", n)
	}
}

// A lost, damaged or used up state makes a new engine; else the ID stays and the count goes up.
func TestTheEngineStateLastsOverARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.json")
	a, n, said, err := startEngine(path, "")
	if err != nil || n != 1 || said != "" || len(a) != 13 {
		t.Fatalf("%x %d %q %v", a, n, said, err)
	}
	b, n, _, err := startEngine(path, "")
	if err != nil || n != 2 || string(a) != string(b) {
		t.Fatalf("%x %d %v", b, n, err)
	}
	for _, bad := range []string{"{", `{"engine_id":"zz","boots":4}`, `{"engine_id":"80000001050102","boots":2147483646}`, `{"engine_id":"80000001050102","boots":0}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		c, n, said, err := startEngine(path, "")
		if err != nil || n != 1 || said == "" || string(c) == string(a) || len(c) != 13 {
			t.Errorf("%s: %x %d %q %v", bad, c, n, said, err)
		}
	}
	if _, _, _, err := startEngine(filepath.Join(t.TempDir(), "none", "engine.json"), ""); err == nil {
		t.Error("an engine whose starts are not counted runs")
	}
}

func goodConfig() Config {
	return Config{Listen: []string{"127.0.0.1"}, Port: 1161, Sources: []string{"127.0.0.0/8"}, Users: []User{{"nms", "sha256", "auth password", "priv password"}}}
}

func TestTheConfigurationIsReadStrictly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osbc.json")
	text, err := goodConfig().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadConfig(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // the mistake that is tested
		t.Fatal(err)
	}
	if _, err := ReadConfig(path); err == nil {
		t.Error("a file everybody can read was taken")
	}
	for what, change := range map[string]func(*Config){
		"every address": func(c *Config) { c.Listen = []string{"0.0.0.0"} }, "every address, IPv6": func(c *Config) { c.Shared = "::" }, "any source": func(c *Config) { c.Sources = []string{"0.0.0.0/0"} }, "no source": func(c *Config) { c.Sources = nil },
		"no user": func(c *Config) { c.Users = nil }, "sha1": func(c *Config) { c.Users[0].Auth = "sha1" }, "a short password": func(c *Config) { c.Users[0].PrivPassword = "short" }, "one password": func(c *Config) { c.Users[0].PrivPassword = c.Users[0].AuthPassword }, "no port": func(c *Config) { c.Port = 0 },
	} {
		c := goodConfig()
		change(&c)
		if _, err := c.Marshal(); err == nil {
			t.Errorf("%s was taken", what)
		} else if strings.Contains(err.Error(), "password") && strings.Contains(err.Error(), c.Users[0].AuthPassword) {
			t.Errorf("%s: the error has a password", what)
		}
	}
}

// freePort is a UDP port nobody listens on.
func freePort(t *testing.T) int {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	return pc.LocalAddr().(*net.UDPAddr).Port //nolint:forcetypeassert // a UDP socket
}

func TestTheServiceAnswersItsSourcesAndTellsItsState(t *testing.T) {
	dir := t.TempDir()
	snap := fullSnapshot()
	snap.Time = time.Now()
	if err := WriteSnapshot(filepath.Join(dir, "state.json"), snap); err != nil {
		t.Fatal(err)
	}
	c := goodConfig()
	c.Port = freePort(t)
	c.Listen = append(c.Listen, "192.0.2.77") // not an address of this machine
	c.Shared = "192.0.2.78"
	run := func(c Config) (stop func()) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, Options{Config: c, Engine: filepath.Join(dir, "engine.json"), State: filepath.Join(dir, "state.json"), Status: filepath.Join(dir, "status.json"), Root: hostRoot(t), Every: 50 * time.Millisecond, Retry: 50 * time.Millisecond, Logf: t.Logf})
		}()
		return func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	// discovery is enough to see whether the service answers at all
	asks := func() bool {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "udp", fmt.Sprintf("127.0.0.1:%d", c.Port))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 2000)
		for range 40 { // on Linux a port that nobody listens on yet is an error at once, not a silence
			time.Sleep(10 * time.Millisecond)
			_, _ = conn.Write([]byte("\x30\x38\x02\x01\x03\x30\x0e\x02\x01\x01\x02\x03\x00\xff\xe3\x04\x01\x04\x02\x01\x03\x04\x10\x30\x0e\x04\x00\x02\x01\x00\x02\x01\x00\x04\x00\x04\x00\x04\x00\x30\x11\x04\x00\x04\x00\xa0\x0b\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x00"))
			_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if n, err := conn.Read(buf); err == nil && n > 50 {
				return true
			}
		}
		return false
	}
	// until asks again until f holds: a service that starts late on a busy machine has not seen what was sent before it listened
	until := func(f func() bool) bool {
		for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if f() {
				return true
			}
		}
		return false
	}
	stop := run(c)
	if !until(asks) {
		t.Error("the service does not answer")
	}
	var st Status
	until(func() bool {
		st, _ = ReadStatus(filepath.Join(dir, "status.json"), time.Now())
		return len(st.Listening) == 1 && len(st.Failed) == 1
	})
	if !slices.Equal(st.Listening, []string{"127.0.0.1"}) || len(st.Failed) != 1 || !strings.HasPrefix(st.Failed[0], "192.0.2.77: ") || st.Boots != 1 || len(st.EngineID) != 26 {
		t.Errorf("%+v", st)
	}
	stop()
	c.Sources = []string{"192.0.2.0/24"}
	stop = run(c)
	until(func() bool {
		if asks() {
			t.Error("a source that is not allowed is answered")
			return true
		}
		st, _ = ReadStatus(filepath.Join(dir, "status.json"), time.Now())
		return st.Boots == 2 && st.Refused > 0
	})
	if st.Boots != 2 || st.Refused == 0 {
		t.Errorf("%+v", st)
	}
	stop()
	if _, err := ReadStatus(filepath.Join(dir, "status.json"), time.Now().Add(2*time.Minute)); err == nil {
		t.Error("an old status was taken")
	}
}

// The standard objects are where the standard modules say, with the types they say (where the machine has net-snmp and the modules).
func TestTheStandardObjectsAreThoseOfTheStandardMIBs(t *testing.T) {
	prog, err := exec.LookPath("snmptranslate")
	if err != nil {
		t.Skip("no snmptranslate on this machine")
	}
	types := map[kind][]string{integer: {"INTEGER", "Integer32", "InterfaceIndex", "TruthValue"}, str: {"OCTET STRING", "SnmpEngineID", "SnmpAdminString", "DisplayString", "PhysAddress"}, objID: {"OBJECT IDENTIFIER"}, count32: {"Counter32"}, gauge: {"Gauge32"}, ticks: {"TimeTicks"}, count64: {"Counter64"}}
	syntax := regexp.MustCompile(`(?m)^\s*SYNTAX\s+(\S+(?: STRING| IDENTIFIER)?)`)
	for n, o := range standardObjects {
		out, err := exec.CommandContext(t.Context(), prog, "-m", "IF-MIB:SNMPv2-MIB:SNMP-USER-BASED-SM-MIB", "-Td", "."+o.oid).Output() //nolint:gosec // a test
		m := syntax.FindStringSubmatch(string(out))
		if err != nil || m == nil {
			t.Skipf("the standard modules are not here: %v %s", err, out)
		}
		if !strings.Contains(string(out), "\n"+n+" OBJECT-TYPE") || !slices.Contains(types[o.kind], m[1]) {
			t.Errorf("%s: %s", n, out)
		}
	}
}
