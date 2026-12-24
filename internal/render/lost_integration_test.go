// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// LoST routing in a running SBC: Kamailio, the media relay, the real sidecar and a LoST server (siprobe lost-server), all in one container.

// lostLive is three trunks on the probe's address (carrier-a, the default; psap-b, which keeps the service URN; psap-r, which gets sip:911) with the
// LoST server beside them. The probe's own address is eligible to mark emergency calls; 127.0.0.1 may call but is not.
func lostLive(workers int) func(*config.Config) {
	return func(c *config.Config) {
		ip := c.Listen.Address
		c.Trunks = []config.Trunk{
			{Name: "carrier-a", Host: ip, Port: 5080, Transport: "udp"},
			{Name: "psap-b", Host: ip, Port: 5081, Transport: "udp", LoSTURIs: []string{"sip:911@psap-b.example.com"}},
			{Name: "psap-r", Host: ip, Port: 5082, Transport: "udp", LoSTURIs: []string{"sip:911@psap-r.example.com"}, EmergencyRequestURI: config.EmergencyURIRewrite},
		}
		c.Listen.TCPPort = 5060
		c.Security.AllowedSources = []string{"127.0.0.1"}
		c.Security.Limits = config.Limits{UnknownInvitePerSec: 100, TrustedInvitePerSec: 1000, GlobalInvitePerSec: 10000}
		c.Emergency = &config.Emergency{Numbers: []string{"911", "933"}, MaxInvitePerSec: 1000, MaxPerSourcePerSec: 1000}
		c.LoST = &config.LoST{Servers: []string{"http://" + ip + ":3100/lost"}, InsecureHTTP: true, DefaultTrunk: "carrier-a", Workers: workers}
	}
}

// startLoST starts the SBC with LoST routing. sidecar is "" for the real one, a mode of siprobe's fake one, or "none".
func startLoST(t *testing.T, workers int, sidecar string, post func(Files), change ...func(*config.Config)) *sbc {
	t.Helper()
	return startLoSTWith(t, workers, sidecar, "", nil, post, change...)
}

// startLoSTWith is startLoST with a folder for the sidecar's TLS files (tlsDir, in the container) and the preparation that writes them.
func startLoSTWith(t *testing.T, workers int, sidecar, tlsDir string, prep func(dir, ip string), post func(Files), change ...func(*config.Config)) *sbc {
	t.Helper()
	s := newSBC(t)
	ent := nenaLicense()
	ent.Features = append(ent.Features, license.FeatureLoST)
	s.ent = &ent
	s.boot(func(c *config.Config) {
		lostLive(workers)(c)
		for _, f := range change {
			f(c)
		}
	}, post, prep)
	s.detach("", "/work/siprobe "+s.ip+" lost-server")
	switch sidecar {
	case "none":
		return s
	case "":
		cmd := "/usr/sbin/osbc-lost run -config /work/osbc-lost.json"
		if tlsDir != "" {
			cmd += " -tls-dir " + tlsDir
		}
		s.detach("osbc-lost", cmd)
	default:
		s.detach("", "/work/siprobe "+s.ip+" fake-sidecar:"+sidecar)
	}
	s.waitPort("127.0.0.1", 8095)
	s.waitPort(s.ip, 3100)
	return s
}

// detach runs a command in the container, as user when it is named, and leaves it running.
func (s *sbc) detach(user, command string) {
	s.t.Helper()
	args := []string{"exec", "-d"}
	if user != "" {
		args = append(args, "-u", user)
	}
	if out, err := run(30*time.Second, "", nil, "docker", append(args, s.name, "sh", "-c", command+" >/tmp/detached-$$.log 2>&1")...); err != nil {
		s.t.Fatalf("%s: %v\n%s", command, err, out)
	}
}

func (s *sbc) waitPort(host string, port int) {
	s.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err := s.exec("bash", "-c", "exec 3<>/dev/tcp/"+host+"/"+strconv.Itoa(port)); err == nil {
			return
		}
		if time.Now().After(end) {
			logs, _ := s.exec("sh", "-c", "cat /tmp/detached-*.log")
			s.t.Fatalf("nothing listens on %s:%d\n%s", host, port, logs)
		}
	}
}

// stop ends the processes whose command line holds word.
func (s *sbc) stop(word string) {
	s.t.Helper()
	script := `for p in /proc/[0-9]*; do [ "${p#/proc/}" != $$ ] && tr '\0' ' ' <$p/cmdline 2>/dev/null | grep -q -- "$1" && kill -9 ${p#/proc/}; done; true`
	if out, err := s.exec("sh", "-c", script, "sh", word); err != nil {
		s.t.Fatalf("stopping %s: %v\n%s", word, err, out)
	}
	time.Sleep(200 * time.Millisecond)
}

func (s *sbc) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(s.dir, name)) //nolint:gosec // a file of this test's directory
	return string(b)
}

// field is the value of key=value in a probe's result.
func field(got, key string) string {
	for _, f := range strings.Fields(got) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}

func number(t *testing.T, got, key string) int {
	t.Helper()
	n, err := strconv.Atoi(field(got, key))
	if err != nil {
		t.Fatalf("no %s in %q", key, got)
	}
	return n
}

// wantCall checks a lost-call result: the trunk it reached and that the call then worked, media anchored.
func wantCall(t *testing.T, what, got, trunk string) {
	t.Helper()
	if field(got, "trunk") != trunk || !strings.Contains(got, "status=200 anchored=true ack=true bye=true") {
		t.Errorf("%s: want a whole call on %s, got %q", what, trunk, got)
	}
}

func TestLoSTRoutesACallToThePSAPOfItsLocation(t *testing.T) {
	s := startLoST(t, 16, "", nil)
	keepRoute := "route=<sip:" + s.ip + ":5081;transport=udp;lr>"

	got := s.probe("lost-call:urn:geo=10")
	wantCall(t, "geo", got, "psap-b")
	if field(got, "ruri") != "urn:service:sos" || !strings.Contains(got, keepRoute) {
		t.Errorf("keep: %q", got)
	}
	got = s.probe("lost-call:urn:pidf=20")
	wantCall(t, "PIDF-LO", got, "psap-r")
	if field(got, "ruri") != "sip:911@"+s.ip+":5082" || field(got, "route") != "-" {
		t.Errorf("rewrite: %q", got)
	}
	// a body far over a script variable's buffer
	wantCall(t, "large body", s.probe("lost-call:urn:big=10"), "psap-b")
	got = s.probe("lost-call:fire:geo=10")
	wantCall(t, "sub-service", got, "psap-b")
	if field(got, "ruri") != "urn:service:sos.fire" {
		t.Errorf("%q", got)
	}
	wantCall(t, "test service", s.probe("lost-call:test:geo=10"), "psap-b")
	got = s.probe("lost-call:number:geo=10")
	wantCall(t, "dialled number", got, "psap-b")
	if field(got, "ruri") != "sip:911@"+s.ip+":5081" || field(got, "route") != "-" {
		t.Errorf("number: %q", got)
	}
	log := s.read("lost.log")
	for _, want := range []string{"urn:emergency:uid:callid:abc123:bcf.example.com", "urn:emergency:uid:incidentid:inc789:bcf.example.com", "urn:service:sos.fire", "urn:service:test.sos"} {
		if !strings.Contains(log, want) {
			t.Errorf("the LoST server was not told %q", want)
		}
	}
	// a callback marked with Priority and Resource-Priority is routed by its number, and no location is asked about
	before := strings.Count(s.read("lost.log"), "\n")
	got = s.probe("lost-call:callback:geo=10")
	wantCall(t, "callback", got, "carrier-a")
	if n := strings.Count(s.read("lost.log"), "\n"); n != before {
		t.Errorf("a callback was looked up (%d queries, then %d)", before, n)
	}
}

func TestLoSTFailuresTakeTheDefaultTrunk(t *testing.T) {
	s := startLoST(t, 16, "", nil)
	def := func(what, scenario string) string {
		t.Helper()
		got := s.probe(scenario)
		wantCall(t, what, got, "carrier-a")
		return got
	}
	def("no location", "lost-call:urn:none")
	def("a URI no trunk has", "lost-call:urn:geo=30")
	def("a slow server", "lost-call:urn:geo=40")
	def("garbage from the server", "lost-call:urn:geo=50")
	s.stop("lost-server")
	def("the server down", "lost-call:urn:geo=11")
	s.stop("osbc-lost run")
	if got := def("the sidecar down", "lost-call:urn:geo=10"); number(t, got, "ms") > 1000 {
		t.Errorf("a sidecar that refuses the connection delayed the call: %q", got)
	}
	for _, mode := range []string{"garbage", "evil", "error", "hang"} {
		s.detach("", "/work/siprobe "+s.ip+" fake-sidecar:"+mode)
		s.waitPort("127.0.0.1", 8095)
		if got := def("a sidecar that answers "+mode, "lost-call:urn:geo=10"); number(t, got, "ms") > 3000 {
			t.Errorf("%s: %q", mode, got)
		}
		s.stop("fake-sidecar:" + mode)
	}
}

func TestLoSTRoutesACallThatCameOverTCP(t *testing.T) {
	s := startLoST(t, 16, "", nil)
	if got := s.probe("lost-tcp"); got != "trunk=psap-b trying=true ok=true" {
		t.Errorf("%q", got)
	}
}

func TestLoSTIgnoresASourceThatIsNotEligible(t *testing.T) {
	s := startLoST(t, 16, "", nil)
	if got := s.probe("lost-attack"); got != "status=403 trunk=none" {
		t.Errorf("a service URN from a source that may not mark emergency calls: %q", got)
	}
	if s.read("lost.log") != "" {
		t.Error("its location was asked about")
	}
}

func TestLoSTCancelWhileTheCallWaits(t *testing.T) {
	s := startLoST(t, 16, "slow", nil)
	if got := s.probe("lost-cancel"); got != "cancel=200 invite=487 again=487 trunk=none" {
		t.Errorf("%q", got)
	}
	// the workers' count came back: calls are still handed over
	wantCall(t, "after", s.probe("lost-call:urn:geo=10"), "psap-b")
}

func TestLoSTRetransmissionsWhileTheCallWaits(t *testing.T) {
	s := startLoST(t, 16, "slow", nil)
	if got := s.probe("lost-retransmit"); got != "invites=1 trunks=psap-b finals=" {
		t.Errorf("%q", got)
	}
	if n := strings.Count(s.read("sidecar.log"), "lr1@probe"); n != 1 {
		t.Errorf("the sidecar was asked %d times", n)
	}
}

// A sidecar that hangs holds the lost workers only: everything else is served as before, and the calls beyond the workers go to the default trunk at once.
func checkFlood(got string) []string {
	var bad []string
	value := func(k string) int {
		n, err := strconv.Atoi(field(got, k))
		if err != nil {
			return -1
		}
		return n
	}
	for _, c := range []struct {
		key      string
		min, max int
	}{{"options_ms", 0, 500}, {"ordinary_ms", 0, 500}, {"urn", 40, 40}, {"quick", 36, 36}, {"last_ms", 0, 3500}} {
		if v := value(c.key); v < c.min || v > c.max {
			bad = append(bad, c.key+"="+strconv.Itoa(v))
		}
	}
	return bad
}

func TestLoSTAHungSidecarDoesNotHoldTheOrdinaryWorkers(t *testing.T) {
	s := startLoST(t, 4, "hang", nil)
	got := s.probe("lost-flood:40")
	t.Log(got)
	if bad := checkFlood(got); bad != nil {
		t.Errorf("%v of %q", bad, got)
	}
}

// A refused INVITE is not looked up and keeps no worker's place.
func TestLoSTARefusedCallIsNotLookedUpAndKeepsNoPlace(t *testing.T) {
	s := startLoST(t, 2, "", nil)
	if got := s.probe("lost-refused:4"); got != "400,400,400,400" {
		t.Errorf("%q", got)
	}
	if s.read("lost.log") != "" {
		t.Error("a refused call was looked up")
	}
	wantCall(t, "after", s.probe("lost-call:urn:geo=10"), "psap-b")
}

func TestLoSTFailoverGivesTheAlternateARouteToItself(t *testing.T) {
	s := startLoST(t, 16, "", nil, func(c *config.Config) {
		c.Trunks[1].Alternates = []config.Alternate{{Host: c.Listen.Address, Port: 5083}}
	})
	got := s.probe("lost-failover")
	want := "first=<sip:" + s.ip + ":5081;transport=udp;lr> second=<sip:" + s.ip + ":5083;transport=udp;lr> ruri=urn:service:sos"
	if got != want {
		t.Errorf("want %q, got %q", want, got)
	}
}

// A trunk that takes 911 gets it for a call to the emergency service and no other: a test call and a call to another number stay what they are.
func TestLoSTRewritesOnlyTheEmergencyServiceTo911(t *testing.T) {
	s := startLoST(t, 16, "", nil)
	trunk := "@" + s.ip + ":5082"
	for _, c := range []struct{ kind, ruri string }{
		{"urn", "sip:911" + trunk},
		{"fire", "sip:911" + trunk},
		{"number", "sip:911" + trunk},
		{"933", "sip:933" + trunk},
		{"test", "urn:service:test.sos"},
	} {
		got := s.probe("lost-call:" + c.kind + ":geo=20")
		wantCall(t, c.kind, got, "psap-r")
		route := "-"
		if c.kind == "test" {
			route = "<sip:" + s.ip + ":5082;transport=udp;lr>"
		}
		if field(got, "ruri") != c.ruri || field(got, "route") != route {
			t.Errorf("%s: want %s with route %s, got %q", c.kind, c.ruri, route, got)
		}
	}
}

// An INVITE that the SIP server ends by itself keeps no worker's place.
func TestLoSTABrokenInviteKeepsNoPlace(t *testing.T) {
	for _, how := range []string{"method", "cseq", "noto", "require"} {
		t.Run(how, func(t *testing.T) {
			s := startLoST(t, 2, "", nil)
			s.probe("lost-broken:" + how + ":4")
			wantCall(t, "after", s.probe("lost-call:urn:geo=10"), "psap-b")
		})
	}
}

// ---- the probes must be able to fail ---------------------------------------

func TestProbeDetectsMissingEligibilityCheckForLoST(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weaken(t, f, "route(EMERG_SRC);\n\tif ($var(esrc) == 1) {\n\t\t$var(lostcall) = 1;\n\t}", "$var(lostcall) = 1;")
	})
	got := s.probe("lost-attack")
	t.Log(got)
	if field(got, "trunk") != "psap-b" {
		t.Fatalf("the probe does not see that any source is routed by location: %q", got)
	}
}

func TestProbeDetectsMissingTrunkRecheck(t *testing.T) {
	s := startLoST(t, 16, "evil", func(f Files) {
		weakenRoutes(t, f, "if ($var(lostcall) == 1) {\n\t\t$var(rt) = \"carrier-a\";", "if ($var(lostcall) == 1) {\n\t\t$var(rt) = $var(lost);")
	})
	got := s.probe("lost-call:urn:geo=10")
	t.Log(got)
	if got != "trunk=none status=404" {
		t.Fatalf("the probe does not see that the sidecar's name is taken as it is: %q", got)
	}
}

func TestProbeDetectsMissingAdmissionLimit(t *testing.T) {
	s := startLoST(t, 4, "hang", func(f Files) { weaken(t, f, "if ($var(place) == 0) {", "if ($var(place) == -1) {") })
	got := s.probe("lost-flood:40")
	t.Log(got)
	if number(t, got, "quick") >= 36 {
		t.Fatalf("the probe does not see calls queueing behind hung workers: %q", got)
	}
}

func TestProbeDetectsAQueryInTheOrdinaryWorkers(t *testing.T) {
	s := startLoST(t, 4, "hang", func(f Files) {
		weaken(t, f, "if ($var(place) == 0) {", "if ($var(place) == -1) {")
		weaken(t, f, "if (sworker_task(\"lost\")) {\n\t\tdrop;\n\t}", "route(LOST_QUERY);")
	})
	got := s.probe("lost-flood:40")
	t.Log(got)
	if number(t, got, "options_ms") >= 0 && number(t, got, "options_ms") <= 500 && number(t, got, "ordinary_ms") >= 0 && number(t, got, "ordinary_ms") <= 500 {
		t.Fatalf("the probe does not see SIP workers waiting for the sidecar: %q", got)
	}
}

func TestProbeDetectsALostCancel(t *testing.T) {
	s := startLoST(t, 16, "slow", func(f Files) { weaken(t, f, "$sht(lostq=>$var(lk)) = 2;", "$sht(lostq=>$var(lk)) = 1;") })
	got := s.probe("lost-cancel")
	t.Log(got)
	if field(got, "trunk") != "psap-b" {
		t.Fatalf("the probe does not see a cancelled call go on: %q", got)
	}
}

func TestProbeDetectsRetransmissionsHandedOver(t *testing.T) {
	s := startLoST(t, 16, "slow", func(f Files) { weaken(t, f, "if ($var(ls) != 0) {", "if ($var(ls) > 3) {") })
	s.probe("lost-retransmit")
	n := strings.Count(s.read("sidecar.log"), "lr1@probe")
	t.Log("asked", n)
	if n < 2 {
		t.Fatalf("the probe does not see retransmissions asked about again (%d)", n)
	}
}

// The units under systemd: the setup unit in its sandbox, the sidecar from the socket it is handed, the port held whatever becomes of the service, and
// only the signalling service's user let through to it.
func TestTheLoSTUnitsHoldTheRoutingPortUnderSystemd(t *testing.T) {
	dir := mkFixtureDir(t, "lost-systemd-")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(dir, "siprobe"), "./test/siprobe"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cfg := base()
	cfg.Emergency = &config.Emergency{Numbers: []string{"911"}}
	cfg.LoST = &config.LoST{Servers: []string{"http://198.51.100.50:3100/lost"}, InsecureHTTP: true, DefaultTrunk: cfg.Trunks[0].Name}
	cfg.Trunks[0].LoSTURIs = []string{"sip:911@psap.example.com"}
	ent := nenaLicense()
	ent.Features = append(ent.Features, license.FeatureLoST)
	files, err := KamailioFor(cfg, ent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, LoSTConfigFile), []byte(files[LoSTConfigFile]), 0o644); err != nil { //nolint:gosec // read by a container
		t.Fatal(err)
	}
	s := &sbc{t: t, dir: dir, name: "osbc-lost-systemd-" + strconv.FormatInt(time.Now().UnixNano(), 10)}
	// the kernel's settings are the whole Docker host's, not the container's: booting systemd must leave them as they are
	hostSettings := func() string {
		out, err := run(60*time.Second, "", nil, "docker", "run", "--rm", testimage.SBC(), "cat", "/proc/sys/kernel/core_pattern", "/proc/sys/kernel/core_uses_pid", "/proc/sys/fs/suid_dumpable")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	before := hostSettings()
	defer func() {
		if after := hostSettings(); after != before {
			t.Errorf("the test changed the Docker host's core settings from %q to %q", before, after)
		}
	}()
	if out, err := run(60*time.Second, "", nil, "docker", "run", "-d", "--rm", "--name", s.name, "--privileged", "--cgroupns=host", "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "-v", "/dev/null:/etc/systemd/system/systemd-sysctl.service",
		"-v", dir+":/work", testimage.SBC(), "/sbin/init"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := s.exec("journalctl", "--no-pager", "-n", "60", "-u", "osbc-lost*")
			t.Log(out)
		}
		_, _ = run(30*time.Second, "", nil, "docker", "rm", "-f", s.name)
	})
	sh := func(script string) (string, error) { return s.exec("sh", "-c", script) }
	must := func(script string) string {
		t.Helper()
		out, err := sh(script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return strings.TrimSpace(out)
	}
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if _, err := sh("systemctl start multi-user.target"); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal("systemd did not start")
		}
	}
	// On an Arm host Docker runs the image with Rosetta, which reads /proc/sys when a program starts and ends it when it cannot. The unit hides that directory
	// (ProcSubset=pid): only there, and only that one setting is lifted. On x86-64 the unit is tested as it is shipped.
	if runtime.GOARCH == "arm64" {
		t.Log("emulated: the unit runs without ProcSubset=pid; only a run on x86-64 tests it as it is shipped")
		must("mkdir -p /etc/systemd/system/osbc-lost.service.d && printf '[Service]\\nProcSubset=all\\n' > /etc/systemd/system/osbc-lost.service.d/99-emulated.conf && systemctl daemon-reload")
	}
	// somebody else's try to listen where the sidecar does
	squat := func() bool {
		out, _ := sh("timeout 2 setpriv --reuid=65534 --regid=65534 --clear-groups /work/siprobe 127.0.0.1 fake-sidecar:error 2>&1; echo rc=$?")
		return !strings.Contains(out, "address already in use")
	}
	ask := func(user string) string {
		out, _ := sh("setpriv --reuid=" + user + " --regid=" + user + " --clear-groups curl -s -m 3 --data-binary x http://127.0.0.1:8095/v1/route; echo \" rc=$?\"")
		return strings.TrimSpace(out)
	}
	if !squat() {
		t.Fatal("something holds the port before there is a configuration")
	}

	must("install -m 0640 -g osbc-lost /work/" + LoSTConfigFile + " /etc/osbc-lost/osbc.json && systemctl restart osbc-lost-setup.service")
	must("systemctl is-active osbc-lost.socket osbc-lost.service")
	if got := must("cat /etc/systemd/system/osbc-lost.service.d/10-servers.conf"); !strings.Contains(got, "IPAddressAllow=198.51.100.50") {
		t.Errorf("drop-in: %q", got)
	}
	if got := ask("kamailio"); got != "reason=no-location rc=0" {
		t.Errorf("the signalling service's user: %q", got)
	}
	if got := ask("nobody"); strings.Contains(got, "reason=") {
		t.Errorf("another user was answered: %q", got)
	}
	if squat() {
		t.Error("another user bound the port beside the sidecar")
	}
	must("systemctl stop osbc-lost.service")
	if squat() {
		t.Error("another user bound the port while the service is stopped")
	}
	if got := ask("kamailio"); got != "reason=no-location rc=0" {
		t.Errorf("a connection did not start the service again: %q", got)
	}
	// the guard is there with the port, before the service ever starts
	must("systemctl stop osbc-lost.service osbc-lost.socket && nft flush ruleset && systemctl start osbc-lost.socket")
	if _, err := sh("systemctl is-active -q osbc-lost.service"); err == nil {
		t.Error("the service runs: the check below proves nothing")
	}
	must("nft list table inet osbc_lost")
	if got := ask("nobody"); strings.Contains(got, "reason=") {
		t.Errorf("another user's connection started the sidecar and was answered: %q", got)
	}
	// a configuration the sidecar cannot run on: the service fails again and again, and the port stays held
	must("systemctl stop osbc-lost.service && echo broken >/etc/osbc-lost/osbc.json")
	for range 8 {
		if got := ask("kamailio"); strings.Contains(got, "reason=") {
			t.Errorf("a broken sidecar answered: %q", got)
		}
	}
	if squat() {
		t.Error("another user bound the port while the service cannot start")
	}
	must("systemctl is-active osbc-lost.socket")
	if _, err := sh("systemctl restart osbc-lost-setup.service"); err == nil {
		t.Error("the setup took a broken configuration")
	}
	// LoST routing removed: the port is given up
	must("rm /etc/osbc-lost/osbc.json && systemctl restart osbc-lost-setup.service")
	if _, err := sh("test -e /etc/systemd/system/osbc-lost.service.d/10-servers.conf || systemctl is-active -q osbc-lost.socket"); err == nil {
		t.Error("the drop-in or the socket is left")
	}
	if !squat() {
		t.Error("the port is still held")
	}
}

func TestProbeDetectsAKeptWorkersPlace(t *testing.T) {
	s := startLoST(t, 2, "", func(f Files) { weakenAll(t, f, "route(LOST_DONE);", "") })
	s.probe("lost-refused:4")
	got := s.probe("lost-call:urn:geo=10")
	t.Log(got)
	if field(got, "trunk") != "carrier-a" {
		t.Fatalf("the probe does not see places that refused calls keep: %q", got)
	}
	// and a place that was never given back frees itself
	time.Sleep(time.Duration(lostPlaceSeconds+1) * time.Second)
	wantCall(t, "after the places have run out", s.probe("lost-call:urn:geo=10"), "psap-b")
}

// A location by reference is fetched over TLS from the one location server the configuration lists, and the call is routed by what it says; the same URI at a
// host or port that is not listed is never fetched. The probe's location server logs each request it gets.
func TestLoSTFetchesALocationByReferenceFromAListedServerOnly(t *testing.T) {
	pki := prepPKI(t)
	prep := func(dir, ip string) {
		pki(dir, ip)
		ca, err := os.ReadFile(filepath.Join(dir, "tls", "ca.pem")) //nolint:gosec // the fixture this test just made
		if err != nil {
			t.Fatal(err)
		}
		// the apply helper installs the CA of the context under this name in the sidecar's folder
		writeFixture(t, filepath.Join(dir, "tls", LoSTCAFile), ca)
	}
	s := startLoSTWith(t, 16, "", "/work/tls", prep, nil, func(c *config.Config) {
		c.TLSContexts = []config.TLSContext{{Name: "lost-ca", CAFile: "/etc/osbc/tls/ca.pem"}}
		c.LoST.TLSContext = "lost-ca"
		c.LoST.DereferenceHosts = []string{c.Listen.Address + ":3101"}
	})
	s.detach("", "/work/siprobe "+s.ip+" loc-server")
	s.waitPort(s.ip, 3101)

	got := s.probe("lost-call:urn:ref=10")
	wantCall(t, "a location by reference", got, "psap-b")
	if log := s.read("loc.log"); strings.Count(log, "GET /loc/10") != 1 || !strings.Contains(log, "accept=application/pidf+xml") || strings.Contains(log, "cert=yes") {
		t.Errorf("the location server's log: %q", log)
	}
	before := s.read("loc.log")
	wantCall(t, "a server at another port", s.probe("lost-call:urn:refother=10"), "carrier-a")
	wantCall(t, "a server that redirects", s.probe("lost-call:urn:ref=redirect"), "carrier-a")
	wantCall(t, "an answer that is not a location", s.probe("lost-call:urn:ref=junk"), "carrier-a")
	wantCall(t, "a location by value and a reference", s.probe("lost-call:urn:refgeo=10"), "psap-b")
	if after := s.read("loc.log"); strings.Contains(strings.TrimPrefix(after, before), "/loc/other") || strings.Count(after, "GET /loc/10") != 1 {
		t.Errorf("a request that must not be made was made: %q", strings.TrimPrefix(after, before))
	}
}
