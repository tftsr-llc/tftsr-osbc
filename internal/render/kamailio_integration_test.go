// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// run executes name with args under a deadline and returns its combined output.
// Every external process in these tests goes through here, so a hung docker
// call cannot stall the suite. Arguments are constants from this file or
// values the tests generated themselves (temp directories, container names).
func run(timeout time.Duration, dir string, env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // see above
	cmd.Dir = dir
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// namePrefix begins the names of the containers. OSBC_IT_NAME gives another one, so that two runs on one host can tell theirs apart.
var namePrefix = cmp.Or(os.Getenv("OSBC_IT_NAME"), "osbc-sbc-test-")

// mkFixtureDir makes a scratch directory under the package directory (a VM-backed Docker, Colima or Docker Desktop, shares only the home
// directory, so t.TempDir() is no use) and returns its absolute path. It is removed with the test. The containers run with every capability
// dropped, so even their root user needs real permission to read what is mounted: the directory is 0755 and not MkdirTemp's 0700, which a
// Mac's file sharing forgives and a Linux CI runner does not.
func mkFixtureDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // a fixture directory read by a container, holding no secrets
		t.Fatal(err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// checkWithKamailio runs the real `kamailio -c` against rendered files and
// fails the test if Kamailio rejects them.
func checkWithKamailio(t *testing.T, f Files) string {
	t.Helper()
	out, err := runKamailioCheck(t, f)
	if err != nil {
		t.Fatalf("kamailio -c failed: %v\n%s", err, out)
	}
	return out
}

func runKamailioCheck(t *testing.T, f Files) (string, error) {
	t.Helper()
	dir := mkFixtureDir(t, "kamailio-check-")
	for name, content := range f {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil { //nolint:gosec // test fixture read by a container
			t.Fatal(err)
		}
	}
	return run(60*time.Second, "", nil, "docker", "run", "--rm", "--network=none", "--cap-drop=ALL", "--read-only",
		"-v", dir+":/etc/kamailio:ro", testimage.SBC(), "kamailio", "-M", strconv.Itoa(config.CheckMemoryMB), "-c", "-f", "/etc/kamailio/kamailio.cfg")
}

func TestRenderedConfigPassesKamailioCheck(t *testing.T) {
	out := checkWithKamailio(t, mustRender(t, base()))
	if !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected kamailio output:\n%s", out)
	}
}

func TestRenderedConfigWithoutRoutesPassesKamailioCheck(t *testing.T) {
	c := base()
	c.Routes = nil
	out := checkWithKamailio(t, mustRender(t, c))
	if !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected kamailio output:\n%s", out)
	}
}

// Proves the check above can fail: a typo in routes.cfg must be rejected.
func TestKamailioCheckRejectsBrokenConfig(t *testing.T) {
	f := mustRender(t, base())
	f["routes.cfg"] = strings.Replace(f["routes.cfg"], "sl_send_reply", "sl_send_replyy", 1)
	out, err := runKamailioCheck(t, f)
	if err == nil {
		t.Fatalf("kamailio -c accepted a broken config:\n%s", out)
	}
	if !strings.Contains(out, "sl_send_replyy") {
		t.Fatalf("expected the error to name the typo, got:\n%s", out)
	}
}

// ---- behavioural probes against a running SBC -----------------------------

// sbc is a running Kamailio + RTPEngine pair inside the test image.
type sbc struct {
	deleteDelay int // seconds the relay keeps an ended session (as shipped: 5)
	t           *testing.T
	name        string
	ip          string
	dir         string // fixture directory shared with the container as /work
	// ent is what the host's license carries when it is not the usual one of these tests (a pair needs the HA feature)
	ent *license.Entitlements
	// capped keeps the license's bound on the calls held at once; every other test runs without one, as they open more calls than the free tier has
	capped bool
	// noLabCapture keeps the lab capture feed out of this SBC's configuration: the tests of load and floods are exempt (capture_harness_integration_test.go)
	noLabCapture bool
	// ready says that the signalling service answers, for a configuration the usual OPTIONS cannot reach
	ready func() bool
	// captureKeys are the passwords of the capture receivers the host read (Runtime.CaptureKeys)
	captureKeys map[string]string
	shm         int // the shared memory the signalling service is started with (MB)
}

func (s *sbc) exec(args ...string) (string, error) {
	s.t.Helper()
	return run(60*time.Second, "", nil, "docker", append([]string{"exec", s.name}, args...)...)
}

// startRTPEngine starts the media relay. Without s.deleteDelay, --delete-delay=0 makes deletions visible immediately
// (the default keeps a deleted session for 30 s).
func (s *sbc) startRTPEngine() {
	s.t.Helper()
	// the relay runs on the configuration the renderer produced (its interface lines come from media_addresses), as on an SBC
	if out, err := run(30*time.Second, "", nil, "docker", "exec", "-d", s.name, "sh", "-c",
		"exec rtpengine --config-file=/work/rtpengine.conf --delete-delay="+strconv.Itoa(s.deleteDelay)+" --foreground --log-stderr >/tmp/rtpengine.log 2>&1"); err != nil {
		s.t.Fatalf("starting rtpengine: %v\n%s", err, out)
	}
	// Kamailio's module tests the relay once at start and again only after a few seconds: a relay that is not yet listening when Kamailio starts leaves the
	// first calls without a proxy ("no available proxies"). So the relay's control port (UDP 22222, 0x56CE) is waited for. It listens after half a second, and after ten
	// where the emulated image gets a twentieth of a processor: the limit is for a busy machine.
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if out, err := s.exec("sh", "-c", "grep -q ':56CE ' /proc/net/udp /proc/net/udp6 && echo listening"); err == nil && strings.Contains(out, "listening") {
			return
		}
		if time.Now().After(deadline) {
			out, _ := s.exec("sh", "-c", "grep -l rtpengine /proc/[0-9]*/comm || echo it does not run; tail -n 20 /tmp/rtpengine.log")
			s.t.Fatalf("rtpengine never listened on its control port\n%s", out)
		}
	}
}

// stopRTPEngine kills the media relay (pkill is not in the image).
func (s *sbc) stopRTPEngine() {
	s.t.Helper()
	out, err := s.exec("sh", "-c", `for d in /proc/[0-9]*; do if grep -q '^rtpengine' "$d/comm" 2>/dev/null; then kill "${d#/proc/}"; fi; done`)
	if err != nil {
		s.t.Fatalf("stopping rtpengine: %v\n%s", err, out)
	}
	time.Sleep(time.Second)
}

// signalRTPEngine sends a signal such as STOP or CONT to the media relay (used to stall it).
func (s *sbc) signalRTPEngine(sig string) {
	s.t.Helper()
	out, err := s.exec("sh", "-c", `for d in /proc/[0-9]*; do if grep -q '^rtpengine' "$d/comm" 2>/dev/null; then kill -`+sig+` "${d#/proc/}"; fi; done`)
	if err != nil {
		s.t.Fatalf("signalling rtpengine: %v\n%s", err, out)
	}
}

// kamcmd runs a Kamailio RPC command inside the container.
func (s *sbc) kamcmd(args ...string) string {
	s.t.Helper()
	out, err := s.exec(append([]string{"kamcmd"}, args...)...)
	if err != nil {
		s.t.Fatalf("kamcmd %v: %v\n%s", args, err, out)
	}
	return out
}

var dialogState = regexp.MustCompile(`state:\s*(\d+)`)

// dialogStates returns the state of every dialog Kamailio currently holds
// (3 = answered, no ACK yet; 4 = confirmed; 5 = ending).
func (s *sbc) dialogStates() []string {
	s.t.Helper()
	var states []string
	for _, m := range dialogState.FindAllStringSubmatch(s.kamcmd("dlg.list"), -1) {
		states = append(states, m[1])
	}
	return states
}

// callSlots returns how many entries the active-calls table holds.
func (s *sbc) callSlots() int {
	s.t.Helper()
	return strings.Count(s.kamcmd("htable.dump", "calls"), "name:")
}

func (s *sbc) signal(name string) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), []byte("1"), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// skipWhenTopologyIsForced leaves out a test that cannot hold while a verification run (OSBC_IT_TOPOLOGY=1) hides the topology in every test: one that reads the
// Contact as the far side wrote it, or one that weakens a check the hiding has a second one of.
func skipWhenTopologyIsForced(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("OSBC_IT_TOPOLOGY") == "1" {
		t.Skip("topology hiding is forced: " + why)
	}
}

func (s *sbc) waitFor(name string, d time.Duration) {
	s.t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(s.dir, name)); err == nil {
			return
		}
		// a probe that has ended without the signal says why, and there is no use in waiting on
		if r, err := os.ReadFile(filepath.Join(s.dir, "probe-result")); err == nil {
			s.t.Fatalf("the probe ended before it signalled %q: %s", name, r)
		}
	}
	s.t.Fatalf("timed out waiting for the probe to signal %q", name)
}

// probeAsync starts a scenario that pauses on signal files; call the returned
// function to collect its RESULT line.
func (s *sbc) probeAsync(scenario string) func() string {
	return s.probeAsyncFor(60*time.Second, scenario)
}

// probeAsyncFor is probeAsync with a longer allowance, for scenarios that wait on a timer.
func (s *sbc) probeAsyncFor(limit time.Duration, scenario string) func() string {
	out := make(chan string, 1)
	go func() {
		r := ""
		defer func() {
			_ = os.WriteFile(filepath.Join(s.dir, "probe-result"), []byte(r), 0o600)
			out <- r
		}()
		o, err := run(limit, "", nil, "docker", "exec", s.name, "/work/siprobe", s.ip, scenario)
		if err != nil {
			r = "ERROR " + err.Error() + " " + o
			return
		}
		for _, l := range strings.Split(o, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "RESULT "); ok {
				r = v
				return
			}
		}
		r = "ERROR no RESULT: " + o
	}()
	return func() string {
		select {
		case r := <-out:
			return r
		case <-time.After(limit):
			return "ERROR probe did not finish"
		}
	}
}

// probe runs one siprobe scenario and returns its RESULT line without the prefix.
func (s *sbc) probe(scenario string) string {
	s.t.Helper()
	out, err := s.exec("/work/siprobe", s.ip, scenario)
	if err != nil {
		s.t.Fatalf("siprobe %s: %v\n%s", scenario, err, out)
	}
	for _, l := range strings.Split(out, "\n") {
		if r, ok := strings.CutPrefix(strings.TrimSpace(l), "RESULT "); ok {
			return r
		}
	}
	s.t.Fatalf("siprobe %s printed no RESULT:\n%s", scenario, out)
	return ""
}

// startSBC renders the config (optionally mutated), starts RTPEngine and
// Kamailio in a fresh container and waits until Kamailio answers OPTIONS.
// The trunk is the probe itself, on the container's own address.
func startSBC(t *testing.T, post func(Files)) *sbc {
	t.Helper()
	return startSBCConfig(t, nil, post)
}

// startSBCConfig is startSBC with a hook to change the configuration before it is rendered.
func startSBCConfig(t *testing.T, cfg func(*config.Config), post func(Files)) *sbc {
	t.Helper()
	return startSBCPrepared(t, cfg, post, nil)
}

// startSBCPrepared is startSBCConfig with a step that runs once the container's address is known and before Kamailio
// starts: it may put files in the work directory (the TLS tests place their certificates there, under tls/).
func startSBCPrepared(t *testing.T, cfg func(*config.Config), post func(Files), prep func(dir, ip string)) *sbc {
	t.Helper()
	s := newSBC(t)
	s.boot(cfg, post, prep)
	return s
}

// newSBC starts the container (and builds the probe for it); boot then renders the configuration and starts the relay and Kamailio in it. The two steps are
// apart so that a pair can start both containers and learn both addresses before either is configured.
func newSBC(t *testing.T) *sbc { return newSBCWith(t) }

// newSBCWith is newSBC with more arguments for docker run (a capability, for a test that changes the container's own routes).
func newSBCWith(t *testing.T, dockerArgs ...string) *sbc {
	t.Helper()
	dir := mkFixtureDir(t, "kamailio-run-")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}

	// Build the probe for Linux, same architecture as the host's Docker VM.
	// osbc-keepcalls runs before every start of Kamailio, as in the unit.
	if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"),
		"go", "build", "-o", dir+"/", "./test/siprobe", "./cmd/osbc-keepcalls", "./cmd/osbc-dns"); err != nil {
		t.Fatalf("building siprobe and osbc-keepcalls: %v\n%s", err, out)
	}

	s := &sbc{t: t, dir: dir, name: fmt.Sprintf("%s%d", namePrefix, time.Now().UnixNano())}
	if out, err := run(60*time.Second, "", nil, "docker", append(append([]string{"run", "-d", "--rm", "--name", s.name, "-v", dir + ":/work"}, dockerArgs...), testimage.SBC(), "sleep", "600")...); err != nil {
		t.Fatalf("starting container: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := os.ReadFile(filepath.Join(dir, "kamailio.log")) //nolint:gosec // path built from a directory this test created
			t.Logf("kamailio log:\n%s", log)
			// the work directory is removed after the test: a crash's core is kept beside the logs of the run
			if kept := s.keepCores(filepath.Join("..", "..", ".logs", "cores", s.name)); len(kept) > 0 {
				t.Logf("cores of the crash: %v", kept)
			}
		}
		_, _ = run(30*time.Second, "", nil, "docker", "rm", "-f", s.name)
	})

	ipOut, err := s.exec("hostname", "-i")
	if err != nil {
		t.Fatal(err)
	}
	s.ip = strings.Fields(ipOut)[0]
	return s
}

func (s *sbc) boot(cfg func(*config.Config), post func(Files), prep func(dir, ip string)) {
	if prep != nil {
		prep(s.dir, s.ip)
	}
	quiesced := s.install(cfg, post)
	if out, err := s.exec("mkdir", "-p", "/run/kamailio"); err != nil {
		s.t.Fatalf("%v\n%s", err, out)
	}
	s.startRTPEngine()
	s.startKamailio(quiesced)
}

// install writes the files of a configuration to /work, as a commit does; nothing reads them before the next start. It says whether they quiesce the SBC.
func (s *sbc) install(cfg func(*config.Config), post func(Files)) (quiesced bool) {
	s.t.Helper()
	t, dir := s.t, s.dir
	c := base()
	c.Listen.Address = s.ip
	c.Trunks = []config.Trunk{{Name: "carrier-a", Host: s.ip, Port: 5080, Transport: "udp"}}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}}
	if cfg != nil {
		cfg(&c)
	}
	// A verification run (OSBC_IT_TOPOLOGY=1) hides the topology in every test that does not say otherwise: the whole suite then runs against the masking, and
	// what fails is a test that reads a Via, a Record-Route or a Contact as the far side wrote it, or a call the masking breaks.
	if os.Getenv("OSBC_IT_TOPOLOGY") == "1" && c.TopologyHiding == nil {
		c.TopologyHiding = &config.TopologyHiding{}
	}
	if !s.noLabCapture {
		addLabCapture(t, &c, labCaptureReachable)
	}
	ent, rt := nenaLicense(), Runtime{CaptureKeys: s.captureKeys}
	if s.ent != nil {
		ent, rt = *s.ent, Runtime{SessionPassword: testSessionPassword, CaptureKeys: s.captureKeys}
	}
	if !s.capped {
		ent.Unlimited = true
	}
	files, err := KamailioWith(c, ent, rt)
	if err != nil {
		t.Fatal(err)
	}
	if post != nil {
		post(files)
	}
	// the checker is installed under /etc/kamailio on a real SBC; here it sits next to the config
	files["kamailio.cfg"] = strings.ReplaceAll(files["kamailio.cfg"], EgressJSPath, "/work/osbc-egress.js")
	files["routes.cfg"] = strings.NewReplacer(DNSNamesPath, "/work/osbc-dns.json", DNSProgram, "/work/osbc-dns").Replace(files["routes.cfg"])
	// the certificates and the profiles that name them sit in the work directory too
	files["kamailio.cfg"] = strings.ReplaceAll(files["kamailio.cfg"], TLSConfigPath, "/work/tls.cfg")
	files["kamailio.cfg"] = strings.ReplaceAll(files["kamailio.cfg"], "/etc/osbc/tls/", "/work/tls/") // the files a capture feed's probe reads
	files["kamailio.cfg"] = strings.ReplaceAll(files["kamailio.cfg"], DispatcherListPath, "/work/dispatcher.list")
	if _, ok := files["tls.cfg"]; ok {
		files["tls.cfg"] = strings.ReplaceAll(files["tls.cfg"], "/etc/osbc/tls/", "/work/tls/")
	}
	// the fixtures' default media addresses include one that is no address of the container (fd00:77::5, there for the SDP checks):
	// the relay could not bind it, so it is left out of the relay's file here; a test that names real addresses keeps them all
	files["rtpengine.conf"] = strings.ReplaceAll(files["rtpengine.conf"], "interface = 127.0.0.1;fd00:77::5\n", "interface = 127.0.0.1\n")
	// the route table is a file of a text database, in a directory of its own
	files["kamailio.cfg"] = strings.ReplaceAll(files["kamailio.cfg"], "text://"+RoutesDBDir, "text:///work/dbtext")
	if tbl, ok := files["routes.dbtext"]; ok {
		delete(files, "routes.dbtext")
		if err := os.MkdirAll(filepath.Join(dir, "dbtext"), 0o755); err != nil { //nolint:gosec // fixture read by a container
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "dbtext", RoutesDBTable), []byte(tbl), 0o644); err != nil { //nolint:gosec // fixture read by a container
			t.Fatal(err)
		}
	}
	quiesced = strings.Contains(files["maint.dbtext"], ":code:")
	if tbl, ok := files["maint.dbtext"]; ok {
		delete(files, "maint.dbtext")
		if err := os.MkdirAll(filepath.Join(dir, "dbtext"), 0o755); err != nil { //nolint:gosec // fixture read by a container
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "dbtext", MaintenanceDBTable), []byte(tbl), 0o644); err != nil { //nolint:gosec // fixture read by a container
			t.Fatal(err)
		}
	}
	for fname, content := range files {
		if err := os.WriteFile(filepath.Join(dir, fname), []byte(content), 0o644); err != nil { //nolint:gosec // fixture read by a container
			t.Fatal(err)
		}
	}
	// (the second is where the resolver keeps the addresses it found: systemd-tmpfiles makes it on an SBC)
	if out, err := s.exec("mkdir", "-p", "/run/kamailio", filepath.Dir(hostdns.StatePath)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	s.shm = c.Security.Limits.SharedMemory()
	return quiesced
}

// launchKamailio starts the signalling service of the rendered files and does not wait for it: for a test in which a probe holds the port the question needs. What
// it says is added to /work/kamailio.log.
func (s *sbc) launchKamailio() {
	s.t.Helper()
	if out, err := run(30*time.Second, "", nil, "docker", "exec", "-d", s.name, "sh", "-c", "ulimit -c unlimited; mkdir -p -m 700 /run/osbc-calls; "+keepcallsCommand("restore")+" >>/work/keepcalls.log 2>&1; kamailio -m "+strconv.Itoa(s.shm)+" -M "+strconv.Itoa(config.PrivateMemoryMB)+" -DD -E -w /work -f /work/kamailio.cfg >>/work/kamailio.log 2>&1"); err != nil {
		s.t.Fatalf("starting kamailio: %v\n%s", err, out)
	}
}

// keepcallsCommand is osbc-keepcalls as the unit runs it, on the script of the tests.
func keepcallsCommand(what string) string {
	return "/work/osbc-keepcalls " + what + " -script /work/kamailio.cfg"
}

// startKamailio starts the signalling service of the rendered files and waits until it answers.
func (s *sbc) startKamailio(quiesced bool) {
	t := s.t
	t.Helper()
	s.launchKamailio()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if s.ready != nil && s.ready() {
			return
		}
		// a table that quiesces from the start answers OPTIONS with the refusal
		if out, err := s.exec("/work/siprobe", s.ip, "options"); err == nil && (strings.Contains(out, "RESULT SIP/2.0 200") || quiesced && strings.Contains(out, "RESULT SIP/2.0 ")) {
			return
		}
		if time.Now().After(deadline) {
			s.t.Fatal("kamailio never answered OPTIONS")
		}
	}
}

// stopKamailio ends the signalling service and waits until its processes are gone.
func (s *sbc) stopKamailio() {
	s.t.Helper()
	if out, err := s.exec("sh", "-c", `gone() { for d in /proc/[0-9]*; do read -r c < $d/comm && [ "$c" = kamailio ] && [ "$1" ] && kill -TERM ${d#/proc/}; [ "$c" = kamailio ] && left=1; done 2>/dev/null; [ -z "$left" ]; }
left=; gone kill; for i in $(seq 100); do left=; gone && exit 0; sleep 0.1; done; exit 1`); err != nil {
		s.t.Fatalf("stopping kamailio: %v\n%s", err, out)
	}
}

func TestNormalCallThroughSBC(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("normal-call"); got != "OK" {
		t.Fatalf("a normal call (INVITE, 200, ACK, BYE, 200) must work end to end with media anchored: %s", got)
	}
}

func TestConfirmedDialogCannotRelayToThirdParty(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("confirmed-abuse")
	if !strings.Contains(got, "victim=none") || !strings.Contains(got, "trunk=INVITE") {
		t.Fatalf("an in-dialog re-INVITE aimed at a third party must be pinned to the trunk, got %q", got)
	}
	if !strings.Contains(got, `message="SIP/2.0 405`) {
		t.Fatalf("an in-dialog MESSAGE must be refused with 405, got %q", got)
	}
}

func TestEarlyDialogCannotRelayToThirdParty(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("early-abuse"); !strings.Contains(got, "victim=none") {
		t.Fatalf("an invented To-tag on an early dialog must not reach a third party, got %q", got)
	}
}

func TestTrunkCanHangUpAnEstablishedCall(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("trunk-bye"); got != "OK" {
		t.Fatalf("a BYE from the trunk must reach the caller, got %q", got)
	}
}

func TestThirdPartyAtAnotherAddressCannotTouchALiveCall(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("spoof-source")
	for _, want := range []string{`bye="SIP/2.0 403`, "byeTrunk=none", `reinvite="SIP/2.0 403`, "reinviteCaller=none", "after=OK"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestCallIDReuseCannotHijackALiveCall(t *testing.T) {
	// the attacker here is a source that may call (an unknown one is refused earlier, by the ACL)
	s := startSBCConfig(t, func(c *config.Config) { c.Security.AllowedSources = []string{"127.0.0.1"} }, nil)
	got := s.probe("reuse-callid")
	for _, want := range []string{`reuse="SIP/2.0 482`, "trunk=none", "media=alive", "after=OK"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestMultipartBodyIsAnchoredAndKept(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("multipart")
	// A NENA i3 INVITE carries SDP plus PIDF-LO; the media address must be hidden and the location kept.
	if !strings.Contains(got, "trunk=INVITE") || !strings.Contains(got, "anchored=true") || !strings.Contains(got, "pidf=true") {
		t.Fatalf("multipart INVITE must be anchored with the PIDF part intact, got %q", got)
	}
}

// Control for the media checks: the RTPEngine query helper must be able to say "gone".
func TestRTPEngineQueryDistinguishesUnknownCalls(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("ng-unknown"); got != "gone" {
		t.Fatalf("querying a call that never existed must say gone, got %q: the media-alive assertions would be vacuous", got)
	}
}

func TestRejectedReinviteKeepsTheCallsMedia(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("reinvite-reject")
	if !strings.Contains(got, `reinvite="SIP/2.0 488`) || !strings.Contains(got, "media=alive") {
		t.Fatalf("a refused re-INVITE must not delete the media of the established call, got %q", got)
	}
}

func TestInviteIsRejectedWhenTheMediaRelayIsDown(t *testing.T) {
	s := startSBC(t, nil)
	s.stopRTPEngine()
	if got := s.probe("routable-invite"); !strings.HasPrefix(got, "SIP/2.0 503") {
		t.Fatalf("with no media relay an INVITE must get 503 and not be relayed unanchored, got %q", got)
	}
}

func TestUnknownDialogIsRefused(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("fresh-abuse")
	if !strings.Contains(got, "SIP/2.0 404") || !strings.Contains(got, "victim=none") {
		t.Fatalf("an in-dialog request for an unknown dialog must get 404, got %q", got)
	}
}

func TestForeignRequestURIIsRefused(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("foreign-ruri"); !strings.HasPrefix(got, "SIP/2.0 403") {
		t.Fatalf("a request for another host must get 403, got %q", got)
	}
}

func TestUnroutableNumberGets404(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("no-route"); !strings.HasPrefix(got, "SIP/2.0 404") {
		t.Fatalf("an unrouted number must get 404, got %q", got)
	}
}

func TestIPv6ListenerPassesKamailioCheck(t *testing.T) {
	out := checkWithKamailio(t, mustRender(t, baseV6()))
	if !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

// ---- the probes must be able to fail ---------------------------------------
//
// Each test weakens one guard in the rendered config and requires the matching
// probe to notice. Without these, a probe that always passes would look the same.

func weaken(t *testing.T, f Files, from, to string) {
	t.Helper()
	if !strings.Contains(f["kamailio.cfg"], from) {
		t.Fatalf("%q not found in the template; update this test", from)
	}
	f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], from, to, 1)
}

// noEgress removes the post-rewrite egress check, so a test aimed at the pre-screen layer sees that layer alone
// (the two overlap on purpose: either one stops most of what the other misses).
func noEgress(t *testing.T, f Files) {
	t.Helper()
	weakenAll(t, f, `route(SDP_EGRESS);`, `$var(egress) = 0;`)
	weakenAll(t, f, `route(SDP_PRECHECK);`, `$var(egress) = 0;`)
}

// weakenJS edits the generated egress checker the way weaken edits the config.
func weakenJS(t *testing.T, f Files, from, to string) {
	t.Helper()
	if !strings.Contains(f["osbc-egress.js"], from) {
		t.Fatalf("%q not found in osbc-egress.js; update this test", from)
	}
	f["osbc-egress.js"] = strings.Replace(f["osbc-egress.js"], from, to, 1)
}

func weakenAll(t *testing.T, f Files, from, to string) {
	t.Helper()
	if !strings.Contains(f["kamailio.cfg"], from) {
		t.Fatalf("%q not found in the template; update this test", from)
	}
	f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], from, to)
}

func TestProbeDetectsOpenRelayForUnknownDialogs(t *testing.T) {
	s := startSBC(t, func(f Files) {
		// the dialog check in request_route (not the one route[FLOOD] uses to count strangers)
		weaken(t, f, "if (!is_known_dlg()) {\n\t\t\t\t$var(cdr_c) = \"404\";", "if (false) {\n\t\t\t\t$var(cdr_c) = \"404\";")
		weaken(t, f, "route(INDIALOG_PEER);", "")
		weaken(t, f, "$du = $var(peer);", "")
	})
	if got := s.probe("fresh-abuse"); !strings.Contains(got, "victim=INVITE") {
		t.Fatalf("probe failed to detect the open relay, got %q", got)
	}
}

func TestProbeDetectsRelayWhenNextHopIsNotPinned(t *testing.T) {
	s := startSBC(t, func(f Files) { weaken(t, f, "$du = $var(peer);", "") })
	if got := s.probe("confirmed-abuse"); strings.Contains(got, "victim=none") {
		t.Fatalf("confirmed-dialog probe failed to detect an unpinned next hop, got %q", got)
	}
	if got := s.probe("early-abuse"); strings.Contains(got, "victim=none") {
		t.Fatalf("early-dialog probe failed to detect an unpinned next hop, got %q", got)
	}
}

// Each guard below is weakened in turn; the matching scenario must notice. Without
// these, a scenario that always passes would be indistinguishable from a working one.

func TestProbeDetectsMissingSourceBinding(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "if ($si != $dlg_var(caller_ip) || $dlg_var(to_trunk) == $null) {", "if (false) {")
	})
	got := s.probe("spoof-source")
	if strings.Contains(got, `bye="SIP/2.0 403`) || strings.Contains(got, "byeTrunk=none") {
		t.Fatalf("probe failed to detect missing source binding, got %q", got)
	}
}

func TestProbeDetectsCallIDReuse(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) { c.Security.AllowedSources = []string{"127.0.0.1"} }, func(f Files) {
		weaken(t, f, "if ($sht(calls=>$var(ckey)) != $null) {", "if (false) {")
	})
	if got := s.probe("reuse-callid"); strings.Contains(got, `reuse="SIP/2.0 482`) {
		t.Fatalf("probe failed to detect missing Call-ID reuse check, got %q", got)
	}
}

func TestProbeDetectsMethodAllowListRemoval(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if (!is_method("INVITE|ACK|BYE|CANCEL|UPDATE|PRACK|INFO|OPTIONS")) {`, "if (false) {")
	})
	if got := s.probe("confirmed-abuse"); strings.Contains(got, `message="SIP/2.0 405`) {
		t.Fatalf("probe failed to detect the missing method allow-list, got %q", got)
	}
}

func TestProbeDetectsFailedReinviteDeletingMedia(t *testing.T) {
	// Two layers protect the call: the cleanup flag is set only for the initial INVITE, and the
	// failure route is armed only for the initial INVITE. Both are removed here.
	s := startSBC(t, func(f Files) {
		weaken(t, f, "if (is_method(\"INVITE\") && !has_totag()) {\n\t\t\tsetflag(1);", "if (is_method(\"INVITE\")) {\n\t\t\tsetflag(1);")
		weaken(t, f, "if (is_method(\"INVITE\") && !has_totag()) {\n\t\tt_on_failure(\"MEDIA_FAIL\");", "if (is_method(\"INVITE\")) {\n\t\tt_on_failure(\"MEDIA_FAIL\");")
	})
	if got := s.probe("reinvite-reject"); strings.Contains(got, "media=alive") {
		t.Fatalf("probe failed to detect a rejected re-INVITE deleting the call's media, got %q", got)
	}
}

func TestProbeDetectsFailOpenMedia(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($var(mediaok) != 1) {
			if (is_method("ACK")) {`, `if (false) {
			if (is_method("ACK")) {`)
	})
	s.stopRTPEngine()
	if got := s.probe("routable-invite"); strings.HasPrefix(got, "SIP/2.0 503") {
		t.Fatalf("probe failed to detect an INVITE relayed without media anchoring, got %q", got)
	}
}

func TestProbeDetectsMissingRequestURICheck(t *testing.T) {
	s := startSBC(t, func(f Files) { weaken(t, f, "if (!(uri == myself)) {", "if (false) {") })
	if got := s.probe("foreign-ruri"); strings.HasPrefix(got, "SIP/2.0 403") {
		t.Fatalf("probe failed to detect the missing Request-URI check, got %q", got)
	}
}

func TestProbeDetectsUnanchoredMedia(t *testing.T) {
	s := startSBC(t, func(f Files) {
		// Skip the media relay entirely on the request path.
		weaken(t, f, `if ($var(mpbad) == 0 && rtpengine_manage("$var(rtpflags)")) {`, `if (false) {`)
		weaken(t, f, `if ($var(mediaok) != 1) {
			if (is_method("ACK")) {`, `if (false) {
			if (is_method("ACK")) {`)
		weaken(t, f, `if ($var(mpbad) == 0 && rtpengine_manage("$var(rf)")) {`, `if (false) {`)
		weaken(t, f, `if ($var(mediaok) != 1) {
				$var(ok) = 0;`, `if (false) {
				$var(ok) = 0;`)
	})
	if got := s.probe("normal-call"); got == "OK" {
		t.Fatalf("probe failed to detect media that is not anchored, got %q", got)
	}
}

// ---- dialog state over time, call slots and final replies ------------------
//
// These cover what the first behavioural tests missed: the dialog must follow the
// call (ACK confirms it, BYE ends it), and nothing may be left behind in shared
// memory on any exit path.

func TestDialogFollowsTheCallAndSlotsAreReleased(t *testing.T) {
	s := startSBC(t, nil)
	result := s.probeAsync("hold-call")
	s.waitFor("established", 20*time.Second)
	if got := s.dialogStates(); len(got) != 1 || got[0] != "4" {
		t.Fatalf("after the ACK the dialog must be confirmed (state 4), got %v", got)
	}
	if n := s.callSlots(); n != 1 {
		t.Fatalf("an active call holds exactly one slot, got %d", n)
	}
	s.signal("continue")
	if got := result(); got != "OK" {
		t.Fatalf("hang-up of the held call failed: %s", got)
	}
	// State 5 is a deleted dialog waiting for Kamailio's cleanup timer; anything else is a live dialog.
	for _, st := range s.dialogStates() {
		if st != "5" {
			t.Fatalf("after the BYE no live dialog may remain, got state %s", st)
		}
	}
	if n := s.callSlots(); n != 0 {
		t.Fatalf("after the BYE the call slot must be free, got %d entries", n)
	}
}

func TestSlotIsReleasedWhenTheTrunkRejectsTheCall(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("reject-initial"); !strings.HasPrefix(got, "SIP/2.0 486") {
		t.Fatalf("expected the 486 to reach the caller, got %q", got)
	}
	if n := s.callSlots(); n != 0 {
		t.Fatalf("a rejected call must free its slot, got %d entries", n)
	}
}

func TestSlotIsReleasedWhenMediaIsRefused(t *testing.T) {
	s := startSBC(t, nil)
	s.stopRTPEngine()
	if got := s.probe("routable-invite"); !strings.HasPrefix(got, "SIP/2.0 503") {
		t.Fatalf("expected 503, got %q", got)
	}
	// The 503 path runs no failure route; a leaked slot per INVITE would let an
	// unauthenticated sender fill shared memory.
	if n := s.callSlots(); n != 0 {
		t.Fatalf("the 503 path must free the call slot, got %d entries", n)
	}
}

func TestARefusedReinviteKeepsTheCallSlot(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("reinvite-reject"); !strings.Contains(got, "media=alive") {
		t.Fatalf("unexpected result %q", got)
	}
	if n := s.callSlots(); n != 1 {
		t.Fatalf("the established call must keep its slot after a refused re-INVITE, got %d entries", n)
	}
}

func TestAFinalReplyNeverCarriesTheTrunksMediaAddress(t *testing.T) {
	s := startSBC(t, nil)
	result := s.probeAsync("answer-media-failure")
	s.waitFor("invite-seen", 20*time.Second)
	s.stopRTPEngine()
	s.signal("go")
	got := result()
	// The replacement is a media-less SDP of 39 bytes; the trunk's real one is over 100.
	if !strings.Contains(got, "caller200=yes") || !strings.Contains(got, "leaked=false") || !strings.Contains(got, "bodyLen=39") {
		t.Fatalf("a 200 that could not be anchored must not carry the trunk's media address, got %q", got)
	}
}

// ---- mutation tests for the guards above -----------------------------------

func TestProbeDetectsDialogThatNeverSeesTheACK(t *testing.T) {
	// dlg_get() claims the dialog for the request, so the dialog never sees the ACK or BYE.
	s := startSBC(t, func(f Files) {
		weaken(t, f, "if (!is_known_dlg()) {", `if (!dlg_get("$ci", "$ft", "$tt")) {`)
	})
	result := s.probeAsync("hold-call")
	s.waitFor("established", 20*time.Second)
	got := s.dialogStates()
	s.signal("continue")
	_ = result()
	if len(got) == 1 && got[0] == "4" {
		t.Fatalf("probe failed to detect a dialog stuck before the confirmed state, got %v", got)
	}
}

func TestProbeDetectsLeakedSlotOn503(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weakenAll(t, f, "$sht(calls=>$var(ckey)) = $null;", "$var(noop) = 0;") // every release in the request route, including the 503 path
	})
	s.stopRTPEngine()
	_ = s.probe("routable-invite")
	if n := s.callSlots(); n == 0 {
		t.Fatal("probe failed to detect a call slot leaked on the 503 path")
	}
}

func TestProbeDetectsFailedReinviteReleasingTheSlot(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "if (is_method(\"INVITE\") && !has_totag()) {\n\t\tt_on_failure(\"MEDIA_FAIL\");", "if (is_method(\"INVITE\")) {\n\t\tt_on_failure(\"MEDIA_FAIL\");")
	})
	_ = s.probe("reinvite-reject")
	if n := s.callSlots(); n == 1 {
		t.Fatal("probe failed to detect a refused re-INVITE releasing the established call's slot")
	}
}

func TestProbeDetectsFinalReplyLeak(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weakenAll(t, f, `set_body("v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n", "application/sdp");`, "$var(noop) = 0;")
	})
	result := s.probeAsync("answer-media-failure")
	s.waitFor("invite-seen", 20*time.Second)
	s.stopRTPEngine()
	s.signal("go")
	if got := result(); strings.Contains(got, "leaked=false") && strings.Contains(got, "bodyLen=39") {
		t.Fatalf("probe failed to detect the trunk's media address reaching the caller, got %q", got)
	}
}

func TestProbeDetectsTrunkSideSourceCheckRemoval(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "if ($var(trunksrc) != 1 || $dlg_var(to_caller) == $null) {", "if (false) {")
	})
	if got := s.probe("spoof-source"); strings.Contains(got, `reinvite="SIP/2.0 403`) {
		t.Fatalf("probe failed to detect the missing trunk-side source check, got %q", got)
	}
}

// ---- malformed requests, retransmissions, CANCEL and release paths ---------

func TestMalformedInitialInvitesLeaveNothingBehind(t *testing.T) {
	s := startSBC(t, nil)
	for _, scenario := range []string{"no-from-tag", "empty-callid"} {
		if got := s.probe(scenario); !strings.HasPrefix(got, "SIP/2.0 400") {
			t.Fatalf("%s: a malformed initial INVITE must be refused with 400, got %q", scenario, got)
		}
	}
	// Before the fix an INVITE without a From-tag left a call slot behind for 12 hours.
	if n := s.callSlots(); n != 0 {
		t.Fatalf("malformed INVITEs must not take a call slot, got %d entries", n)
	}
}

func TestCallersRetransmissionIsNotRefusedWith482(t *testing.T) {
	s := startSBC(t, nil)
	s.signalRTPEngine("STOP") // the first INVITE is still being processed when its retransmission arrives
	got := s.probe("retransmit")
	s.signalRTPEngine("CONT")
	if strings.Contains(got, "482") {
		t.Fatalf("the caller's own retransmission must be absorbed, not refused with 482: %q", got)
	}
}

func TestCancelledCallReleasesItsSlot(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("cancel-early"); got != "caller=487" {
		t.Fatalf("expected the caller to get 487 after CANCEL, got %q", got)
	}
	time.Sleep(time.Second)
	if n := s.callSlots(); n != 0 {
		t.Fatalf("a cancelled call must free its slot, got %d entries", n)
	}
}

func TestProbeDetectsMissingFromTagCheck(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($ft == $null || $ft == "" || $ft =~ "[^!-~]" || $ci =~ "^[ \t]*$" || $ci =~ "[^!-~]") {`, "if (false) {")
	})
	if got := s.probe("no-from-tag"); strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect the missing From-tag check, got %q", got)
	}
}

func TestProbeDetectsRetransmissionBeingRefused(t *testing.T) {
	s := startSBC(t, func(f Files) {
		// it is absorbed in route[FLOOD] when there are routing rules (the 911 safety net always adds some), and at the call slot
		weaken(t, f, "if ($via0(branch) != $null && $sht(calls=>$var(fk)) != $null && $sht(calls=>$var(fk)) == $via0(branch)) {", "if (false) {")
		weaken(t, f, "if ($sht(calls=>$var(ckey)) == $via0(branch)) {", "if (false) {")
	})
	s.signalRTPEngine("STOP")
	got := s.probe("retransmit")
	s.signalRTPEngine("CONT")
	if !strings.Contains(got, "482") {
		t.Fatalf("probe failed to detect a retransmission being refused, got %q", got)
	}
}

func TestProbeDetectsSlotNotReleasedAtDialogEnd(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "$sht(calls=>$dlg_var(ckey)) = $null;", "$var(noop) = 0;")
	})
	result := s.probeAsync("hold-call")
	s.waitFor("established", 20*time.Second)
	s.signal("continue")
	_ = result()
	if n := s.callSlots(); n == 0 {
		t.Fatal("probe failed to detect a call slot surviving the end of the call")
	}
}

func TestProbeDetectsSlotNotReleasedWhenTrunkRejects(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "$var(ckey) = $(ci{s.md5});\n\t$sht(calls=>$var(ckey)) = $null;\n}", "$var(noop) = 0;\n}")
	})
	_ = s.probe("reject-initial")
	if n := s.callSlots(); n == 0 {
		t.Fatal("probe failed to detect a call slot surviving a rejected call")
	}
}

// ---- forged replies, Via branch and tag-parameter validation ---------------

func TestForgedRepliesAreNotRelayed(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("forged-reply")
	if !strings.Contains(got, "victim=none") || !strings.Contains(got, "trunk=none") {
		t.Fatalf("a reply matching no transaction must not be relayed anywhere, got %q", got)
	}
}

func TestInvitesWithUnusableBranchOrTagsAreRefused(t *testing.T) {
	s := startSBC(t, nil)
	for _, scenario := range []string{"no-branch", "bad-cookie", "dup-tag"} {
		if got := s.probe(scenario); !strings.HasPrefix(got, "SIP/2.0 400") {
			t.Errorf("%s: want 400, got %q", scenario, got)
		}
	}
	if n := s.callSlots(); n != 0 {
		t.Fatalf("refused INVITEs must not take a slot, got %d entries", n)
	}
}

func TestProbeDetectsRelayOfForgedReplies(t *testing.T) {
	skipWhenTopologyIsForced(t, "the hiding refuses a reply with another Via than the SBC's itself, so the weakened check shows nothing")
	s := startSBC(t, func(f Files) {
		weaken(t, f, "if (!t_check_trans()) {\n\t\troute(LATE_REPLY);", "if (false) {\n\t\troute(LATE_REPLY);")
	})
	if got := s.probe("forged-reply"); strings.Contains(got, "victim=none") && strings.Contains(got, "trunk=none") {
		t.Fatalf("probe failed to detect the relay of a forged reply, got %q", got)
	}
}

func TestProbeDetectsMissingBranchCheck(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($via0(branch) == $null || $via0(branch) == "" || $(via0(branch){s.substr,0,7}) != "z9hG4bK" || $(via0(branch){s.len}) > 128) {`, "if (false) {")
	})
	for _, scenario := range []string{"no-branch", "bad-cookie"} {
		if got := s.probe(scenario); strings.HasPrefix(got, "SIP/2.0 400") {
			t.Fatalf("probe %s failed to detect the missing branch check, got %q", scenario, got)
		}
	}
}

func TestProbeDetectsMissingDuplicateTagCheck(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($var(fromparams) =~ ";[ \t\r\n]*tag[ \t\r\n]*=.*;[ \t\r\n]*tag[ \t\r\n]*=") {`, "if (false) {")
	})
	if got := s.probe("dup-tag"); strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect the missing duplicate-tag check, got %q", got)
	}
}

func TestProbeDetectsMissingCallIDCheck(t *testing.T) {
	// The Call-ID half of the malformed-request condition must be tested on its own.
	s := startSBC(t, func(f Files) { weaken(t, f, ` || $ci =~ "^[ \t]*$"`, "") })
	if got := s.probe("empty-callid"); strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect the missing blank Call-ID check, got %q", got)
	}
}

func TestProbeDetectsSlotNotReleasedWhenACallIsCancelled(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "$var(ckey) = $(ci{s.md5});\n\t$sht(calls=>$var(ckey)) = $null;\n}", "$var(noop) = 0;\n}")
	})
	_ = s.probe("cancel-early")
	time.Sleep(time.Second)
	if n := s.callSlots(); n == 0 {
		t.Fatal("probe failed to detect a call slot surviving a cancelled call")
	}
}

// The INVITE transaction timer is configured in milliseconds; a unit mistake once ended every call
// that was not answered within 180 ms. Answering after several seconds is what a ringing phone does.
func TestAnAnswerAfterSeveralSecondsIsRelayedAndAnchored(t *testing.T) {
	s := startSBC(t, nil)
	result := s.probeAsync("answer-media-failure")
	s.waitFor("invite-seen", 20*time.Second)
	time.Sleep(6 * time.Second) // ringing
	s.signal("go")
	got := result()
	if !strings.Contains(got, "caller200=yes") || !strings.Contains(got, "leaked=false") || strings.Contains(got, "bodyLen=39") {
		t.Fatalf("a 200 answered after 6 s must reach the caller with the media relay's SDP (not the 39-byte fallback), got %q", got)
	}
}

func TestProbeDetectsATooShortInviteTimer(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `modparam("tm", "max_inv_lifetime", 300000)`, `modparam("tm", "max_inv_lifetime", 300)`)
	})
	result := s.probeAsync("answer-media-failure")
	s.waitFor("invite-seen", 20*time.Second)
	time.Sleep(3 * time.Second)
	s.signal("go")
	if got := result(); strings.Contains(got, "caller200=yes") {
		t.Fatalf("probe failed to detect the INVITE transaction ending early, got %q", got)
	}
}

// ---- sixth review: late answers, From/Via parsing, SDP in other methods, timers --------

func TestRetransmittedAnswersReachTheCallerAnchoredAndALateACKGetsThrough(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("retransmit-200")
	// The trunk sends its 200 five times, 400 ms apart, until it is ACKed: with one lost UDP packet
	// the caller would otherwise never learn the call was answered.
	if !strings.Contains(got, "leaked=false") || !strings.Contains(got, "ack=ok") {
		t.Fatalf("retransmitted 200s must reach the caller with media anchored and the late ACK must reach the trunk, got %q", got)
	}
	var n int
	if _, err := fmt.Sscanf(got, "caller200=%d", &n); err != nil || n < 3 {
		t.Fatalf("the caller must see the retransmitted 200s (at least 3 of 5), got %q", got)
	}
}

func TestProbeDetectsDroppedRetransmittedAnswers(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if (status =~ "^2" && $rm == "INVITE" && dlg_get("$ci", "$ft", "$tt")) {`, "if (false) {")
	})
	got := s.probe("retransmit-200")
	var n int
	if _, err := fmt.Sscanf(got, "caller200=%d", &n); err == nil && n >= 3 {
		t.Fatalf("probe failed to detect retransmitted 200s being dropped, got %q", got)
	}
}

func TestProbeDetectsRetransmittedAnswersLeakingTheTrunksMedia(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `set_body("$dlg_var(a_sdp)", "$dlg_var(a_ct)");`, "$var(noop) = 0;")
	})
	if got := s.probe("retransmit-200"); strings.Contains(got, "leaked=false") {
		t.Fatalf("probe failed to detect an unanchored retransmitted 200, got %q", got)
	}
}

func TestAForgedLateAnswerFromAnotherAddressIsNotRelayed(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("forged-late-200"); got != "caller_got=none" {
		t.Fatalf("a replayed 200 from a non-trunk address must be dropped, got %q", got)
	}
}

func TestProbeDetectsForgedLateAnswers(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "if ($var(trunksrc) == 1 || $si == $dlg_var(caller_ip)) {", "if (true) {")
	})
	if got := s.probe("forged-late-200"); got == "caller_got=none" {
		t.Fatalf("probe failed to detect a forged late answer being relayed, got %q", got)
	}
}

func TestFromAndViaParsing(t *testing.T) {
	s := startSBC(t, nil)
	for _, v := range []string{"dup-space", "dup-tab", "dup-fold", "cookie-upper", "no-contact", "ctl-callid", "nul-callid",
		"nul-contact-lead", "contact-star", "contact-empty", "contact-garbage", "contact-list", "contact-two", "ctl-from"} {
		if got := s.probe("from-" + v); !strings.HasPrefix(got, "SIP/2.0 400") {
			t.Errorf("%s must be refused with 400, got %q", v, got)
		}
	}
	// Legal callers must not be refused: a display name may contain ";tag=", the tag parameter may be
	// upper case, and the From URI may carry its own tag parameter.
	for _, v := range []string{"legal-display", "legal-upper", "legal-uriparam", "legal-escquote"} {
		if got := s.probe("from-" + v); strings.HasPrefix(got, "SIP/2.0 400") {
			t.Errorf("%s is legal and must not be refused, got %q", v, got)
		}
	}
	if n := s.callSlots(); n != 4 {
		t.Errorf("only the four legal calls may hold a slot, got %d", n)
	}
}

func TestProbeDetectsTheOldFromRegexFalsePositives(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($var(fromparams) =~`, `if ($hdr(From) =~`)
	})
	if got := s.probe("from-legal-display"); !strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect a legal caller being refused, got %q", got)
	}
}

func TestProbeDetectsWhitespaceDuplicateTagBypass(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `";[ \t\r\n]*tag[ \t\r\n]*=.*;[ \t\r\n]*tag[ \t\r\n]*="`, `";tag=.*;tag="`)
	})
	if got := s.probe("from-dup-space"); strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect the whitespace bypass, got %q", got)
	}
}

func TestProbeDetectsCaseInsensitiveCookie(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `$(via0(branch){s.substr,0,7}) != "z9hG4bK"`, `!($via0(branch) =~ "^z9hG4bK.")`)
	})
	if got := s.probe("from-cookie-upper"); strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect the case-insensitive cookie check, got %q", got)
	}
}

// sendToTheName takes the check of the trunk's name out and sends calls to the name itself, which is in no table: the relay of the INVITE fails.
func sendToTheName(t *testing.T, f Files, hostPort string) {
	t.Helper()
	host, port, _ := strings.Cut(hostPort, ":")
	weakenRoutes(t, f, `$du = "sip:" + $var(dnsa) + ":`+port, `$du = "sip:`+hostPort)
	weakenRoutes(t, f, `$var(dnsa) =~ "^-$"`, "false")
	weakenRoutes(t, f, "$sht(dnsname=>"+host+") == $null", "false")
}

func TestAnUnresolvableTrunkReleasesTheMediaSession(t *testing.T) {
	cfg := func(c *config.Config) {
		c.Trunks = append(c.Trunks, config.Trunk{Name: "nohost", Host: "nohost.invalid", Port: 5060, Transport: "udp"})
		c.Routes = append(c.Routes, config.Route{Name: "nohost", Prefix: "2", Trunk: "nohost"})
	}
	s := startSBCConfig(t, cfg, func(f Files) { sendToTheName(t, f, "nohost.invalid:5060") })
	got := s.probe("unresolvable")
	if strings.HasPrefix(got, "SIP/2.0 100") || got == "" {
		t.Fatalf("an unresolvable trunk must produce an error response, got %q", got)
	}
	time.Sleep(time.Second)
	if n := s.probe("ng-count"); n != "calls=0" {
		t.Fatalf("the offer's RTPEngine session must be released when the relay fails, got %q", n)
	}
	if n := s.callSlots(); n != 0 {
		t.Fatalf("the call slot must be released too, got %d", n)
	}
}

func TestProbeDetectsMediaLeakOnRelayFailure(t *testing.T) {
	cfg := func(c *config.Config) {
		c.Trunks = append(c.Trunks, config.Trunk{Name: "nohost", Host: "nohost.invalid", Port: 5060, Transport: "udp"})
		c.Routes = append(c.Routes, config.Route{Name: "nohost", Prefix: "2", Trunk: "nohost"})
	}
	s := startSBCConfig(t, cfg, func(f Files) {
		sendToTheName(t, f, "nohost.invalid:5060")
		weaken(t, f, `if (isflagset(1)) {
				rtpengine_delete();`, `if (isflagset(1)) {
				$var(noop) = 0;`)
	})
	_ = s.probe("unresolvable")
	time.Sleep(time.Second)
	if n := s.probe("ng-count"); n == "calls=0" {
		t.Fatalf("probe failed to detect an RTPEngine session surviving a failed relay, got %q", n)
	}
}

func TestSDPInMethodsOutsideOfferAnswerIsRefusedOrReplaced(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("options-sdp")
	if !strings.Contains(got, `resp="SIP/2.0 415`) || !strings.Contains(got, "trunk=none") {
		t.Fatalf("an SDP in an in-dialog OPTIONS must be refused with 415, got %q", got)
	}
	if got := s.probe("options-reply"); got != "caller200=yes leaked=false" {
		t.Fatalf("an SDP in the reply to OPTIONS must not carry the trunk's media address, got %q", got)
	}
}

func TestProbeDetectsSDPPassthroughInOtherMethods(t *testing.T) {
	s := startSBC(t, func(f Files) { weaken(t, f, `sl_send_reply("415", "Unsupported Media Type");`, `$var(noop) = 0;`) })
	if got := s.probe("options-sdp"); strings.Contains(got, `resp="SIP/2.0 415`) {
		t.Fatalf("probe failed to detect an SDP passing through OPTIONS, got %q", got)
	}
}

func TestProbeDetectsSDPLeakInRepliesToOtherMethods(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "} else {\n\t\t\t# A reply to OPTIONS", "} else if (false) {\n\t\t\t# A reply to OPTIONS")
	})
	if got := s.probe("options-reply"); strings.Contains(got, "leaked=false") {
		t.Fatalf("probe failed to detect the trunk's SDP reaching the caller, got %q", got)
	}
}

func TestRingTimeIsConfigurable(t *testing.T) {
	cfg := func(c *config.Config) { c.Timers.RingSeconds = 30 }
	s := startSBCConfig(t, cfg, nil)
	result := s.probeAsync("ring-wait")
	s.waitFor("ringing", 20*time.Second)
	time.Sleep(10 * time.Second) // ringing for 10 s, within the 30 s limit
	s.signal("go")
	if got := result(); !strings.HasPrefix(got, "caller=200") {
		t.Fatalf("an answer after 10 s of ringing must be relayed when the ring limit is 30 s, got %q", got)
	}
}

func TestACallRingingPastTheConfiguredLimitIsEnded(t *testing.T) {
	cfg := func(c *config.Config) { c.Timers.RingSeconds = 30 }
	s := startSBCConfig(t, cfg, nil)
	result := s.probeAsync("ring-wait")
	s.waitFor("ringing", 20*time.Second)
	time.Sleep(38 * time.Second) // past the 30 s limit; the 180 does not extend an absolute lifetime
	s.signal("go")
	got := result()
	if !strings.HasPrefix(got, "caller=408") || !strings.Contains(got, "late200=false") {
		t.Fatalf("a call ringing past the configured limit must be ended with 408 and a late 200 must not be relayed afterwards, got %q", got)
	}
}

func TestMediaRelayRecoversWithinSecondsOfARestart(t *testing.T) {
	s := startSBC(t, nil)
	s.stopRTPEngine()
	if got := s.probe("routable-invite"); !strings.HasPrefix(got, "SIP/2.0 503") {
		t.Fatalf("expected 503 while the relay is down, got %q", got)
	}
	s.startRTPEngine()
	start := time.Now()
	for time.Since(start) < 15*time.Second {
		if got := s.probe("routable-invite"); !strings.HasPrefix(got, "SIP/2.0 503") {
			if d := time.Since(start); d > 8*time.Second {
				t.Fatalf("calls were refused for %v after the relay came back", d)
			}
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("calls were still refused 15 s after the relay came back")
}

func TestProbeDetectsSlowMediaRelayRecovery(t *testing.T) {
	s := startSBC(t, func(f Files) { weaken(t, f, `modparam("rtpengine", "ping_interval", 3)`, "") })
	s.stopRTPEngine()
	_ = s.probe("routable-invite")
	s.startRTPEngine()
	start := time.Now()
	for time.Since(start) < 12*time.Second {
		if got := s.probe("routable-invite"); !strings.HasPrefix(got, "SIP/2.0 503") {
			t.Fatalf("probe failed to detect slow recovery: calls worked after %v without the ping interval", time.Since(start))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func TestProbeDetectsNulByteInCallID(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($(ci{s.len}) > 1024 || $(ci{s.encode.hexa}) =~ "^(..)*00") {`, "if (false) {")
	})
	if got := s.probe("from-nul-callid"); strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect the missing NUL check, got %q", got)
	}
}

// The transaction dies before any provisional reply (here: a far too short INVITE timer), the caller is
// told 408, and the trunk's 200 arrives afterwards. The dialog-state gate is what keeps that 200 away
// from a caller that has already been told the call failed.
func TestALateAnswerAfterTheCallFailedIsNotRelayed(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `modparam("tm", "max_inv_lifetime", 300000)`, `modparam("tm", "max_inv_lifetime", 300)`)
	})
	result := s.probeAsync("answer-media-failure")
	s.waitFor("invite-seen", 20*time.Second)
	time.Sleep(3 * time.Second)
	s.signal("go")
	if got := result(); strings.Contains(got, "caller200=yes") {
		t.Fatalf("a 200 after the call failed must not reach the caller, got %q", got)
	}
}

func TestProbeDetectsALateAnswerRelayedAfterTheCallFailed(t *testing.T) {
	skipWhenTopologyIsForced(t, "the hiding has a check of its own that keeps the late answer away, so the weakened checks cannot show the probe")
	s := startSBC(t, func(f Files) {
		weaken(t, f, `modparam("tm", "max_inv_lifetime", 300000)`, `modparam("tm", "max_inv_lifetime", 300)`)
		// three independent checks keep a late 200 away from a failed call: dialog state, CSeq and the
		// caller's Via signature. All three go, or the probe cannot tell.
		weaken(t, f, "($dlg(state) == 3 || $dlg(state) == 4) && $cs == $dlg_var(a_cseq)", "true")
		weaken(t, f, "if ($var(sig) == $dlg_var(a_via)) {", "if (true) {")
	})
	result := s.probeAsync("answer-media-failure")
	s.waitFor("invite-seen", 20*time.Second)
	time.Sleep(3 * time.Second)
	s.signal("go")
	if got := result(); !strings.Contains(got, "caller200=yes") {
		t.Fatalf("probe failed to detect a late 200 being relayed after the call failed, got %q", got)
	}
}

// ---- seventh review: media on refusals, late offer, SDP in odd places, identity ---------

func TestARefusedReinviteWithABodyKeepsTheCallsMedia(t *testing.T) {
	s := startSBC(t, nil)
	// rtpengine_manage deletes the whole call on any reply of 300 or more that has a body: a refused
	// re-INVITE with an SDP or a text body used to destroy the media of an established call.
	if got := s.probe("reinvite-reject-sdp"); !strings.Contains(got, "media=alive") || !strings.Contains(got, "leaked=false") || !strings.Contains(got, `reinvite="SIP/2.0 488`) {
		t.Fatalf("a 488 carrying an SDP must not touch the call's media or leak the trunk's address, got %q", got)
	}
	s2 := startSBC(t, nil)
	if got := s2.probe("reinvite-reject-text"); !strings.Contains(got, "media=alive") || !strings.Contains(got, `reinvite="SIP/2.0 491`) {
		t.Fatalf("a 491 carrying a text body must not touch the call's media, got %q", got)
	}
}

func TestProbeDetectsErrorReplyDeletingTheCall(t *testing.T) {
	s := startSBC(t, func(f Files) { weaken(t, f, `if (status =~ "^[3-9]") {`, "if (false) {") })
	if got := s.probe("reinvite-reject-sdp"); strings.Contains(got, "media=alive") && strings.Contains(got, "leaked=false") {
		t.Fatalf("probe failed to detect a refused re-INVITE destroying the call's media, got %q", got)
	}
}

func TestRetransmittedAnswersOfALateOfferCallKeepOneMediaPort(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("lateoffer-retransmit")
	// The 200 is the OFFER on a late-offer call. Answering it instead of offering it gave every
	// retransmission a new port: audio went to a port the caller no longer used.
	if !strings.Contains(got, "ports=1") || !strings.Contains(got, "leaked=false") || strings.Contains(got, "port= ") {
		t.Fatalf("every copy of the 200 must carry the same anchored media port, got %q", got)
	}
	var n int
	if _, err := fmt.Sscanf(got, "caller200=%d", &n); err != nil || n < 3 {
		t.Fatalf("the caller must see the retransmitted 200s, got %q", got)
	}
}

func TestProbeDetectsRetransmittedAnswersNotReplayed(t *testing.T) {
	// without the stored SDP a retransmission carries the media-less fallback: no anchored port at all
	s := startSBC(t, func(f Files) { weaken(t, f, "$dlg_var(a_sdp) = $rb;", "$var(noop) = 0;") })
	if got := s.probe("lateoffer-retransmit"); strings.Contains(got, "ports=1") {
		t.Fatalf("probe failed to detect retransmitted answers losing their anchored media, got %q", got)
	}
}

func TestProbeDetectsALateAnswerThatReachesTheMediaRelay(t *testing.T) {
	// a copy that calls the relay again moves media: put the call back into LATE_REPLY
	s := startSBC(t, func(f Files) {
		weaken(t, f, `set_body("$dlg_var(a_sdp)", "$dlg_var(a_ct)");`, `rtpengine_answer("replace-origin ICE=remove");`)
	})
	if got := s.probe("lateoffer-retransmit"); strings.Contains(got, "ports=1") {
		t.Fatalf("probe failed to detect a retransmitted 200 moving media, got %q", got)
	}
}

func TestALateOfferCallRefusedAfterAnEarlyAnswerReleasesItsMedia(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("lateoffer-183-486"); got != "caller=486" {
		t.Fatalf("expected 486 at the caller, got %q", got)
	}
	time.Sleep(time.Second)
	if n := s.probe("ng-count"); n != "calls=0" {
		t.Fatalf("a refused late-offer call must not leave an RTPEngine session behind, got %q", n)
	}
}

func TestProbeDetectsLateOfferMediaLeftBehind(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `rtpengine_delete("from-tag=$dlg_var(m_tag) to-tag=$ft");
	}
	# What a later`, "$var(noop) = 0;\n\t}\n\t# What a later")
		weaken(t, f, `	if ($dlg_var(media) == "2") {
		rtpengine_delete("from-tag=$dlg_var(m_tag) to-tag=$ft");
	}`, "")
		weaken(t, f, `if ($dlg_var(media) == "2" && $dlg_var(m_tag) != $null) {`, "if (false) {")
	})
	_ = s.probe("lateoffer-183-486")
	time.Sleep(time.Second)
	if n := s.probe("ng-count"); n == "calls=0" {
		t.Fatalf("probe failed to detect an RTPEngine session surviving a refused late-offer call, got %q", n)
	}
}

func TestSDPSmuggledInOtherMultipartTypesOrInABYEIsRefused(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("info-multipart"); !strings.Contains(got, `resp="SIP/2.0 415`) || !strings.Contains(got, "trunk=none") {
		t.Fatalf("an SDP inside multipart/related in an INFO must be refused, got %q", got)
	}
	s2 := startSBC(t, nil)
	if got := s2.probe("bye-sdp"); !strings.Contains(got, `resp="SIP/2.0 415`) || !strings.Contains(got, "trunk=none") {
		t.Fatalf("a BYE carrying an SDP must be refused, got %q", got)
	}
}

func TestANonSDPBodyNamingAMediaAddressIsNotRelayed(t *testing.T) {
	for _, sc := range []string{"info-trickle", "info-trickle-fqdn", "info-trickle-numeric", "info-trickle-mdns", "info-trickle-remote", "info-trickle-raddr", "info-trickle-json", "info-trickle-spaced", "info-trickle-sep-cr", "info-trickle-sep-vt", "info-trickle-sep-nbsp", "info-trickle-sep-nel", "info-trickle-json-crlf", "info-trickle-plain-cand", "info-trickle-json-key", "info-trickle-json-twice", "info-trickle-cdata", "info-trickle-pct", "info-trickle-plural-attr", "info-trickle-after-space", "info-trickle-pct20", "info-trickle-formfeed", "info-trickle-amp-remote", "info-trickle-pct-upper", "info-trickle-signed", "info-trickle-json-tabs", "info-trickle-tab-remote", "info-trickle-json-escaped", "info-trickle-json-nested", "info-trickle-ns-element"} {
		got := startSBC(t, nil).probe(sc)
		if !strings.Contains(got, `resp="SIP/2.0 488`) || !strings.Contains(got, "trunk=none") || !strings.Contains(got, "leaked=false") {
			t.Errorf("%s: want 488 and nothing relayed, got %q", sc, got)
		}
	}
	// A hang-up must always reach the other leg: a BYE whose body is refused goes on without the body.
	for _, sc := range []string{"bye-trickle", "bye-trickle-fqdn"} {
		got := startSBC(t, nil).probe(sc)
		// and it ends the call exactly as a BYE without a body does: the media session is released
		if !strings.Contains(got, "trunk=BYE") || !strings.Contains(got, "leaked=false") || !strings.Contains(got, "media=gone") {
			t.Errorf("%s: want the BYE relayed without its body and the media released, got %q", sc, got)
		}
	}
	for _, sc := range []string{"reply-trickle-ip", "reply-trickle-fqdn", "reply-trickle-json", "reply-trickle-remote"} {
		got := startSBC(t, nil).probe(sc)
		if !strings.Contains(got, "leaked=false") || strings.Contains(got, "FAIL") {
			t.Errorf("%s: an error reply's body crossed the SBC, got %q", sc, got)
		}
	}
	// a legitimate text body still passes
	if got := startSBC(t, nil).probe("reinvite-reject-text"); !strings.Contains(got, `reinvite="SIP/2.0 491`) {
		t.Errorf("a plain text reply body must still pass, got %q", got)
	}
}

func TestALocationBodyThatMerelyContainsTheWordCandidateIsRelayed(t *testing.T) {
	for _, sc := range []string{"pidf-word", "pidf-word-colon", "pidf-word-plural", "pidf-word-assign", "pidf-word-attr", "pidf-word-aeq"} {
		if got := startSBC(t, nil).probe(sc); got != "trunk=INVITE" {
			t.Errorf("%s: ordinary text with the word candidate must not refuse a 911 call, got %q", sc, got)
		}
	}
}

// One unauthenticated packet must not tie a worker up: the candidate screen runs twice per message, so a
// body of long newline runs (which made a regex quadratic) must be answered quickly.
func TestLongNewlineRunsInALocationBodyDoNotStallTheScript(t *testing.T) {
	got := startSBC(t, nil).probe("pidf-nl-runs")
	var ms int
	if _, err := fmt.Sscanf(got[strings.Index(got, "ms=")+3:], "%d", &ms); err != nil || !strings.HasPrefix(got, "trunk=INVITE") || ms > 2000 {
		t.Fatalf("a 27 KB body of newline runs must be relayed within 2 s, got %q", got)
	}
}

// The candidate screen runs twice per message on a body any caller may send: whatever its shape (runs of
// control or Unicode white space between the fields of a candidate line, many windows in one body), a message
// must be answered within 2 s.
func TestAdversarialWhiteSpaceInALocationBodyDoesNotStallTheScript(t *testing.T) {
	for _, sc := range []string{"pidf-gap-1c", "pidf-gap-nbsp", "pidf-gap-shape", "pidf-gap-spaces"} {
		got := startSBC(t, nil).probe(sc)
		var ms int
		if _, err := fmt.Sscanf(got[strings.Index(got, "ms=")+3:], "%d", &ms); err != nil || ms > 2000 {
			t.Errorf("%s: must be answered within 2 s, got %q", sc, got)
		}
	}
}

func TestAnErrorReplyOfAnyClassCannotCarryACandidateOrDeleteTheMedia(t *testing.T) {
	if got := startSBC(t, nil).probe("reply-trickle-799"); !strings.Contains(got, "leaked=false") || strings.Contains(got, "FAIL") {
		t.Errorf("a 7xx reply's body crossed the SBC, got %q", got)
	}
	if got := startSBC(t, nil).probe("reply-sdp-799"); !strings.Contains(got, "media=alive") {
		t.Errorf("a refused re-INVITE answered with an SDP in a 7xx must not delete the call's media, got %q", got)
	}
}

func TestACancelInsideADialogCannotCarryABodyToTheTrunk(t *testing.T) {
	if got := startSBC(t, nil).probe("cancel-indialog"); strings.Contains(got, "sdp_relayed=true") || strings.Contains(got, "FAIL") {
		t.Fatalf("an in-dialog CANCEL matches no transaction, so tm would forward its SDP: got %q", got)
	}
	w := startSBC(t, func(f Files) {
		weaken(t, f, "if ($var(cxl) == 1) {\n\t\t$var(sdp) = 0;", "if (is_method(\"CANCEL\")) {\n\t\t$var(sdp) = 0;")
		weaken(t, f, `} else if ($(rb{s.len}) > 0 && $var(cxl) != 1) {`, `} else if ($(rb{s.len}) > 0 && !is_method("CANCEL")) {`)
	})
	if got := w.probe("cancel-indialog"); !strings.Contains(got, "sdp_relayed=true") {
		t.Fatalf("probe failed to detect an in-dialog CANCEL's body crossing, got %q", got)
	}
}

func TestACancelIsRelayedWhateverBodyItCarries(t *testing.T) {
	for _, sc := range []string{"cancel-sdp", "cancel-body-noct"} {
		if got := startSBC(t, nil).probe(sc); !strings.HasPrefix(got, "trunk=CANCEL caller=487") {
			t.Errorf("%s: a CANCEL must reach the trunk without a body, got %q", sc, got)
		}
	}
	w := startSBC(t, func(f Files) {
		weaken(t, f, "if ($var(cxl) == 1) {\n\t\t$var(sdp) = 0;", "if (false) {\n\t\t$var(sdp) = 0;")
	})
	if got := w.probe("cancel-sdp"); !strings.HasPrefix(got, "trunk=none") {
		t.Errorf("probe failed to detect a CANCEL being refused over its body, got %q", got)
	}
}

func TestAnOrdinaryOfferWithAnICECandidateIsStillRelayed(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("ice-offer"); got != "trunk=INVITE candidate_relayed=false" {
		t.Fatalf("an SDP offer with a candidate must be relayed with the candidate stripped, got %q", got)
	}
	w := startSBC(t, func(f Files) {
		weaken(t, f, "$var(bodyhex) = \"\";\n\t$var(nonsdp) = 0;", "$var(bodyhex) = \"\";\n\t$var(nonsdp) = 1;")
	})
	if got := w.probe("ice-offer"); !strings.HasPrefix(got, "trunk=none") {
		t.Fatalf("probe failed to detect the non-SDP flag leaking into the SDP path, got %q", got)
	}
}

func TestARepeatedFinalReplyWithANonSDPBodyNamingACandidateIsNotRelayed(t *testing.T) {
	if got := startSBC(t, nil).probe("late-trickle"); !strings.Contains(got, "leaked=false") || strings.Contains(got, "FAIL") {
		t.Fatalf("a late repeat of the 200 carried a candidate across, got %q", got)
	}
	w := startSBC(t, func(f Files) {
		weaken(t, f, "} else if ($(rb{s.len}) > 0) {\n\t\t# A body the screens judged not to be SDP gets the same checks as everywhere else.\n\t\troute(NONSDP_CHECK);", "} else if ($(rb{s.len}) > 0) {\n\t\t# A body the screens judged not to be SDP gets the same checks as everywhere else.\n\t\troute(SDP_PRECHECK);\n\t\tif ($var(egress) == 0) {\n\t\t\troute(SDP_EGRESS);\n\t\t}")

		// the check of the body that is sent now refuses a candidate on its own: the probe sees the missing non-SDP check only with that one out as well
		weakenJS(t, f, `if (mode === "post" && hasCandidate(seen))`, "if (false)")
	})
	if got := w.probe("late-trickle"); !strings.Contains(got, "leaked=true") {
		t.Fatalf("probe failed to detect the late-reply path skipping the non-SDP check, got %q", got)
	}
}

func TestProbeDetectsTheBodyScreenBeingLimitedToOfferAnswerMethods(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `} else if ($(rb{s.len}) > 0 && $var(cxl) != 1) {
		# Any method`, `} else if (is_method("INVITE|UPDATE|PRACK|ACK") && $(rb{s.len}) > 0) {
		# Any method`)
	})
	if got := s.probe("info-trickle"); !strings.Contains(got, "leaked=true") {
		t.Fatalf("probe failed to detect the body screen being limited to offer/answer methods, got %q", got)
	}
}

func TestProbeDetectsErrorReplyBodiesBeingUnchecked(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "} else if ($(rb{s.len}) > 0) {\n\t\t# A body the screens judged not to be SDP still goes through the same checks (see route[RELAY]),", "} else if ($(rb{s.len}) > 0 && status =~ \"^[12]\") {\n\t\t# A body the screens judged not to be SDP still goes through the same checks (see route[RELAY]),")
	})
	if got := s.probe("reply-trickle-fqdn"); !strings.Contains(got, "leaked=true") {
		t.Fatalf("probe failed to see an error reply body cross, got %q", got)
	}
}

func TestProbeDetectsMultipartSDPNotRecognised(t *testing.T) {
	s := startSBC(t, func(f Files) {
		// several independent signs see this SDP (its media type, v=0, IN IP4): all must go
		noEgress(t, f)
		weaken(t, f, bodySigns, ``)
	})
	if got := s.probe("info-multipart"); strings.Contains(got, `resp="SIP/2.0 415`) {
		t.Fatalf("probe failed to detect multipart SDP going unrecognised, got %q", got)
	}
}

func TestReplayedOrInventedAnswersDoNotMoveTheMedia(t *testing.T) {
	for _, scenario := range []string{"stale-200", "invented-200"} {
		s := startSBC(t, nil)
		if got := s.probe(scenario); got != "replayed_relayed=none" {
			t.Errorf("%s: an old or never-sent 200 must not be relayed, got %q", scenario, got)
		}
	}
}

func TestProbeDetectsMissingCSeqCheckOnLateAnswers(t *testing.T) {
	skipWhenTopologyIsForced(t, "the hiding has a check of its own for the CSeq of a late answer, so the weakened one cannot show the probe")
	s := startSBC(t, func(f Files) { weaken(t, f, " && $cs == $dlg_var(a_cseq)", "") })
	// the invented 200 shares the stored caller Via with the real one, so only the CSeq tells them apart
	if got := s.probe("invented-200"); got == "replayed_relayed=none" {
		t.Fatalf("probe failed to detect the missing CSeq check, got %q", got)
	}
}

func TestAnInviteWithOnlyALocationBodyIsRelayedNotRefused(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("pidf-only"); got != "trunk=INVITE" {
		t.Fatalf("an INVITE whose only body is a PIDF-LO has no media to anchor and must be relayed, got %q", got)
	}
}

func TestProbeDetectsNonSDPBodiesGoingToTheMediaRelay(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if (is_method("INVITE|UPDATE|PRACK|ACK") && $var(sdp) == 1) {`, `if (is_method("INVITE|UPDATE|PRACK|ACK") && has_body()) {`)
	})
	if got := s.probe("pidf-only"); got == "trunk=INVITE" {
		t.Fatalf("probe failed to detect a PIDF-only INVITE being refused, got %q", got)
	}
}

func TestProbeDetectsLeadingNulInContact(t *testing.T) {
	// the Contact shape check also stops a leading NUL (the C string is empty), so remove both: the
	// reviewer's bypass was the NUL check alone being blind to it
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($(hdr(Contact){s.len}) > 1024 || $(hdr(Contact){s.encode.hexa}) =~ "^(..)*00") {`, "if (false) {")
		weaken(t, f, `if ($var(c) =~ "^[ \t]*\*" || $var(c) =~ "," || !($var(c) =~ "(sips?|tel):")) {`, "if (false) {")
	})
	if got := s.probe("from-nul-contact-lead"); strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect the missing NUL check on Contact, got %q", got)
	}
}

func TestProbeDetectsContactShapeChecksRemoved(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($var(c) =~ "^[ \t]*\*" || $var(c) =~ "," || !($var(c) =~ "(sips?|tel):")) {`, "if (false) {")
		weaken(t, f, `if ($hdr(Contact) == $null || $(hdr(Contact)[1]) != $null) {`, "if (false) {")
	})
	for _, v := range []string{"contact-star", "contact-garbage", "contact-list", "contact-two"} {
		if got := s.probe("from-" + v); strings.HasPrefix(got, "SIP/2.0 400") {
			t.Errorf("probe failed to detect the missing %s check, got %q", v, got)
		}
	}
}

func TestProbeDetectsControlByteInFromDisplayName(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `$hdr(From) =~ "[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]" || `, `false || `)
	})
	if got := s.probe("from-ctl-from"); strings.HasPrefix(got, "SIP/2.0 400") {
		t.Fatalf("probe failed to detect the missing control-byte check, got %q", got)
	}
}

// The packaged file is what a relay on another host gets: it ends no session for silence (the 60 s default deleted the session of an answered
// call with no RTP, an inactive hold or an open line). The rendered values for a relay on this host are tested in
// rtpengine_test.go.
func TestThePackagedRelayFileKeepsLongSilenceTimeouts(t *testing.T) {
	b, err := os.ReadFile("../../packaging/rtpengine/rtpengine.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\ntimeout = 315360000", "\nsilent-timeout = 315360000"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("rtpengine.conf must contain %q", want)
		}
	}
}

// A call whose dialog is ended from the inside (the cap on its length, a missing ACK) never meets the script's BYE handling: the end of the
// dialog releases the media session of an early-offer call, or it would stay in the relay for as long as the relay's timeouts, which are as
// long as the longest call.
func TestTheEndOfADialogReleasesTheMediaOfAnEarlyOfferCall(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("dialog-end-media"); got != "before=calls=1 after=calls=0" && got != "before=1 after=0" {
		t.Errorf("the media of a call whose dialog was ended is still in the relay: %q", got)
	}
	// without the releases the session stays: that of the end event, and that of the BYE the SBC makes (endevent_integration_test.go)
	weak := startSBC(t, func(f Files) {
		weaken(t, f, `if ($dlg_var(media) == "1" && $dlg_var(media_end) == $null) {`, `if (false) {`)
		weaken(t, f, `rtpengine_delete("call-id=$ci from-tag=$ft");`, `xlog("L_INFO", "weakened\n");`)
	})
	if got := weak.probe("dialog-end-media"); strings.HasSuffix(got, "after=calls=0") || strings.HasSuffix(got, "after=0") || strings.HasPrefix(got, "FAIL") {
		t.Errorf("the probe cannot tell a released session from one that stays: %q", got)
	}
}

func TestAnEstablishedLateOfferCallReleasesItsMediaOnBYEFromEitherSide(t *testing.T) {
	for _, side := range []string{"caller", "trunk"} {
		s := startSBC(t, nil)
		if got := s.probe("lateoffer-call-bye-" + side); got != "calls=0" {
			t.Errorf("BYE from the %s must release a late-offer call's media, got %q", side, got)
		}
	}
}

func TestProbeDetectsLateOfferMediaSurvivingABYE(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "if (is_method(\"BYE\")) {\n\t\t# Only BYE releases", "if (false) {\n\t\t# Only BYE releases")
		weaken(t, f, `if ($dlg_var(media) == "2" && $dlg_var(m_tag) != $null) {`, "if (false) {")
	})
	if got := s.probe("lateoffer-call-bye-caller"); got == "calls=0" {
		t.Fatalf("probe failed to detect media surviving a BYE, got %q", got)
	}
}

// ---- eighth review: Content-Type Kamailio cannot parse must never skip the media relay ------

func TestAnUnparseableOrOddContentTypeNeverLeaksTheCallersMedia(t *testing.T) {
	// "upper" is legal and must still reach the trunk, anchored; the others are refused or anchored,
	// never relayed raw.
	s := startSBC(t, nil)
	if got := s.probe("ct-upper"); got != "trunk=INVITE leaked=false" {
		t.Errorf("a legal upper-case Content-Type must be relayed anchored, got %q", got)
	}
	for _, v := range []string{"quoted-comma", "list", "none", "dup", "dup-compact", "nul"} {
		s := startSBC(t, nil)
		got := s.probe("ct-" + v)
		if strings.Contains(got, "leaked=true") || !strings.Contains(got, "leaked=false") && !strings.Contains(got, "SIP/2.0 503") {
			t.Errorf("ct-%s: must be refused (503) or anchored, got %q", v, got)
		}
	}
}

func TestAMultipartSDPPartIsAnchoredWhateverItsHeaderSpelling(t *testing.T) {
	for _, v := range []string{"compact", "space", "fold", "nul"} {
		s := startSBC(t, nil)
		got := s.probe("mp-" + v)
		if strings.Contains(got, "leaked=true") || !strings.Contains(got, "leaked=false") && !strings.Contains(got, "SIP/2.0 503") && !strings.Contains(got, "SIP/2.0 488") {
			t.Errorf("mp-%s: the SDP part must be anchored or refused, never relayed raw: %q", v, got)
		}
	}
}

func TestProbeDetectsMultipartPartHeaderVariantsGoingUnanchored(t *testing.T) {
	s := startSBC(t, func(f Files) {
		noEgress(t, f)
		weaken(t, f, bodySigns, ``)
	})
	for _, v := range []string{"compact", "space", "fold", "nul"} {
		if got := s.probe("mp-" + v); !strings.Contains(got, "leaked=true") {
			t.Errorf("probe failed to detect mp-%s going unanchored, got %q", v, got)
		}
	}
}

func TestRetransmittedAnswersInABurstShareOnePort(t *testing.T) {
	s := startSBC(t, nil)
	got := s.probe("burst-200")
	if !strings.Contains(got, "ports=1") {
		t.Fatalf("copies of a 200 that race the transaction must replay one SDP, got %q", got)
	}
}

func TestProbeDetectsBurstedAnswersMovingTheMedia(t *testing.T) {
	// the in-transaction replay is the only thing stopping a copy from calling the relay again
	moved := false
	for i := 0; i < 5 && !moved; i++ {
		s := startSBC(t, func(f Files) {
			weaken(t, f, `$tt == $dlg_var(a_tt)`, `false`)
		})
		moved = !strings.Contains(s.probe("burst-200"), "ports=1")
	}
	if !moved {
		t.Fatal("probe failed to detect bursted answers moving the media (5 attempts)")
	}
}

func TestProbeDetectsEachContentTypeClauseOnItsOwn(t *testing.T) {
	// (a body with no Content-Type needs no clause of its own: Kamailio's has_body already treats it as SDP,
	// so "$cT == $null" is belt and braces and cannot be mutation-tested)
	cases := map[string]struct{ from, to, scenario string }{
		"comma": {`$cT =~ "," ||`, `false ||`, "ct-quoted-comma"},
		"dup":   {`$(hdr(Content-Type)[1]) != $null ||`, `false ||`, "ct-dup-compact"},
		"nul":   {`|| $(cT{s.encode.hexa}) =~ "^(..)*00"`, `|| false`, "ct-nul"},
	}
	for name, c := range cases {
		s := startSBC(t, func(f Files) {
			noEgress(t, f)
			weaken(t, f, bodySigns, ``) // the body's own v=0 line is a second, independent signal
			weaken(t, f, c.from, c.to)
			if name == "comma" {
				// the quoted-comma form also contains application/sdp, so that clause must go too
				weaken(t, f, `$cT =~ "application/sdp" ||`, `false ||`)
			}
		})
		if got := s.probe(c.scenario); !strings.Contains(got, "leaked=true") {
			t.Errorf("%s: probe failed to detect the removed clause, got %q", name, got)
		}
	}
}

func TestADialogEndedByTheNoACKTimerReleasesItsLateOfferMedia(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about three minutes")
	}
	s := startSBC(t, shortNoACK(t))
	result := s.probeAsyncFor(260*time.Second, "lateoffer-noack")
	s.waitFor("answered", 20*time.Second)
	time.Sleep(175 * time.Second) // noack_timeout 60 s plus the 90 s sweep
	s.signal("go")
	if got := result(); got != "calls=0" {
		t.Fatalf("the dialog:end backstop must release the session, got %q", got)
	}
}

func TestProbeDetectsContentTypeParseFailureBypass(t *testing.T) {
	s := startSBC(t, func(f Files) {
		// the body itself (its v=0 line) also marks an SDP now; the Content-Type rules are what is under test
		noEgress(t, f)
		weaken(t, f, bodySigns, ``)
		weaken(t, f, `$cT =~ "application/sdp" || $cT =~ "," || $(hdr(Content-Type)[1]) != $null`, "false")
	})
	if got := s.probe("ct-quoted-comma"); strings.Contains(got, "leaked=true") {
		return
	}
	t.Fatalf("probe failed to detect an SDP slipping past the media relay behind an unparseable Content-Type")
}

func TestLateOfferMediaIsReleasedWhenTheFinalReplyCarriesAnotherTag(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("lateoffer-183-other-tag"); got != "caller=480 calls=0" {
		t.Fatalf("a 480 under a different To-tag must still release the 183's session, got %q", got)
	}
}

func TestProbeDetectsLateOfferMediaKeptAfterAForeignTagFinal(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `rtpengine_delete("from-tag=$dlg_var(m_tag) to-tag=$ft");
	}
	# What a later`, "$var(noop) = 0;\n\t}\n\t# What a later")
		weaken(t, f, `	if ($dlg_var(media) == "2") {
		rtpengine_delete("from-tag=$dlg_var(m_tag) to-tag=$ft");
	}`, "")
		weaken(t, f, `if ($dlg_var(media) == "2" && $dlg_var(m_tag) != $null) {`, "if (false) {")
	})
	if got := s.probe("lateoffer-183-other-tag"); got == "caller=480 calls=0" {
		t.Fatalf("probe failed to detect a leaked late-offer session, got %q", got)
	}
}

func TestLateOfferMediaIsReleasedWhenTheRingTimerEndsTheCall(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) { c.Timers.RingSeconds = 30 }, nil)
	if got := s.probe("lateoffer-183-timeout"); got != "caller=408 calls=0" {
		t.Fatalf("a locally generated 408 must release the 183's session, got %q", got)
	}
}

func TestProbeDetectsLateOfferMediaKeptAfterALocalTimeout(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) { c.Timers.RingSeconds = 30 }, func(f Files) {
		weaken(t, f, `	if ($dlg_var(media) == "2") {
		rtpengine_delete("from-tag=$dlg_var(m_tag) to-tag=$ft");
	}`, "")
		weaken(t, f, `if ($dlg_var(media) == "2" && $dlg_var(m_tag) != $null) {`, "if (false) {")
	})
	if got := s.probe("lateoffer-183-timeout"); got == "caller=408 calls=0" {
		t.Fatalf("probe failed to detect a leaked session after a ring timeout, got %q", got)
	}
}

func TestProbeDetectsALateOfferSessionSurvivingTheNoACKTimer(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about three minutes")
	}
	s := startSBC(t, func(f Files) {
		shortNoACK(t)(f)
		weaken(t, f, `if ($dlg_var(media) == "2" && $dlg_var(m_tag) != $null) {`, "if (false) {")
	})
	result := s.probeAsyncFor(260*time.Second, "lateoffer-noack")
	s.waitFor("answered", 20*time.Second)
	time.Sleep(175 * time.Second)
	s.signal("go")
	if got := result(); got == "calls=0" {
		t.Fatalf("probe failed to detect a session surviving the no-ACK timer, got %q", got)
	}
}

// ---- tenth review: structural SDP detection ------------------------------------------------

// every body-level sign of an SDP, as one contiguous piece of the template, for the tests that must remove
// all of them to see a message slip through (the signs overlap on purpose)
const bodySigns = ` || $rb =~ "application/sdp" || $var(bodyhex) =~ "^(..)*00" || $var(bodyhex) =~ "^((..)*(0a|0d|20|09))?763d30(0d|0a)" || $var(bodyhex) =~ "^(..)*(49|69)(4e|6e)(20|09)+(49|69)(50|70)(34|36)"`

var oddVariants = []string{"slash-space", "slash-tab", "slash-fold", "two-sdp", "comment", "encoding"}

func TestNoSpellingOfAMultipartBodyLetsARawAddressThroughInEitherDirection(t *testing.T) {
	for _, v := range append(oddVariants, "encoding-compact", "alternative") {
		s := startSBC(t, nil)
		got := s.probe("xo-" + v)
		if strings.Contains(got, "leaked=true") || strings.Contains(got, "other=true") {
			t.Errorf("request xo-%s: the caller's (or a decoy) media address reached the trunk: %q", v, got)
		}
		if !strings.Contains(got, "leaked=false") && !strings.Contains(got, "SIP/2.0 503") && !strings.Contains(got, "SIP/2.0 488") {
			t.Errorf("request xo-%s: expected an anchored relay or a refusal, got %q", v, got)
		}
	}
	for _, v := range oddVariants {
		s := startSBC(t, nil)
		got := s.probe("yo-" + v)
		if strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: the trunk's media address reached the caller: %q", v, got)
		}
	}
}

func TestTheStandardMultipartCallsAreAnchoredAndOddSpellingsNeverLeak(t *testing.T) {
	// guards the harness and the policy: the plain NG911 forms, including free text that merely looks like
	// SDP syntax ("rev=0"), must come out anchored, or the leak checks prove nothing. One fresh SBC per
	// scenario: on a shared one the trunk never answers and Kamailio's INVITE retransmissions are read as
	// the next scenario's message.
	for _, v := range []string{"std", "ng911"} {
		s := startSBC(t, nil)
		if got := s.probe("xo-" + v); got != "trunk=INVITE leaked=false other=false" {
			t.Errorf("xo-%s must be anchored, got %q", v, got)
		}
	}
	// RTPEngine cannot always read these spellings; whichever way it goes they are anchored or refused
	for _, v := range []string{"slash-space", "comment", "alternative", "part-fold"} {
		s := startSBC(t, nil)
		got := s.probe("xo-" + v)
		if got != "trunk=INVITE leaked=false other=false" && !strings.Contains(got, "SIP/2.0 503") {
			t.Errorf("xo-%s must be anchored or refused (503), got %q", v, got)
		}
	}
	s := startSBC(t, nil)
	if got := s.probe("xo-two-sdp"); !strings.Contains(got, "SIP/2.0 488") {
		t.Errorf("a body with two SDP parts must be refused with 488, got %q", got)
	}
}

func TestProbeDetectsTheStructuralBodyRuleBeingWeakened(t *testing.T) {
	for name, mut := range map[string]func(Files){
		"anywhere-in-body": func(f Files) {
			weaken(t, f, bodySigns, ``)
		},
		"encoding": func(f Files) {
			weaken(t, f, bodySigns, ``)
			weaken(t, f, ` || ($hdr(Content-Encoding) != $null && !($hdr(Content-Encoding) =~ "^[ \t]*identity[ \t]*$"))`, ``)
			weaken(t, f, ` || ($hdr(e) != $null && !($hdr(e) =~ "^[ \t]*identity[ \t]*$"))`, ``)
		},
		"multisdp": func(f Files) {
			weaken(t, f, `$var(bodyhex) =~ "^((..)*(0a|0d|20|09))?763d30(..)*(0a|0d|20|09)763d30(0d|0a)" || $rb =~ "application/sdp.*application/sdp"`, `false`)
		},
	} {
		s := startSBC(t, func(f Files) { noEgress(t, f); mut(f) })
		var scenario string
		switch name {
		case "anywhere-in-body":
			scenario = "xo-slash-space"
		case "encoding":
			scenario = "xo-encoding"
		default:
			scenario = "xo-two-sdp"
		}
		got := s.probe(scenario)
		if !strings.Contains(got, "leaked=true") && !strings.Contains(got, "other=true") {
			t.Errorf("%s: probe failed to detect the weakened rule via %s, got %q", name, scenario, got)
		}
	}
}

func TestSeveralSDPPartsInAReplyAreNotRelayed(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("yo-two-sdp"); strings.Contains(got, "leaked=true") {
		t.Fatalf("a 200 with two SDP parts must not hand the trunk's address to the caller, got %q", got)
	}
	s2 := startSBC(t, func(f Files) {
		noEgress(t, f)
		weaken(t, f, `} else if ($var(multisdp) == 1) {`, `} else if (false) {`)
	})
	if got := s2.probe("yo-two-sdp"); !strings.Contains(got, "leaked=true") {
		t.Fatalf("probe failed to detect an unrefused multi-SDP reply, got %q", got)
	}
}

// ---- eleventh review: part-level spellings, NUL between parts, slot release ----------------

var partVariants = []string{"part-space", "part-tab", "part-fold", "nul-two-sdp", "spaced-two-sdp", "cr-part", "sp-part", "tab-part", "nul-cr-two", "spaced-qp-two"}

func TestNoSpellingOfAnSDPPartLetsARawAddressThroughInEitherDirection(t *testing.T) {
	for _, v := range partVariants {
		s := startSBC(t, nil)
		got := s.probe("xo-" + v)
		if strings.Contains(got, "leaked=true") || strings.Contains(got, "other=true") {
			t.Errorf("request xo-%s: a raw media address reached the trunk: %q", v, got)
		}
		if !strings.Contains(got, "leaked=false") && !strings.Contains(got, "SIP/2.0 503") && !strings.Contains(got, "SIP/2.0 488") {
			t.Errorf("request xo-%s: expected anchored or refused, got %q", v, got)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: the trunk's media address reached the caller: %q", v, got)
		}
	}
}

// (the repeated Content-Encoding clauses cannot be mutation-tested with a plain-text SDP: its v=0 line already
// marks it; they exist for compressed bodies, which hide that line)
func TestProbeDetectsThePartLevelRulesBeingWeakened(t *testing.T) {
	for name, c := range map[string]struct {
		mut      func(Files)
		scenario string
	}{
		"v=0 line": {func(f Files) { weaken(t, f, bodySigns, ``) }, "xo-part-space"},
		"nul count": {func(f Files) {
			weaken(t, f, `$var(bodyhex) =~ "^((..)*(0a|0d|20|09))?763d30(..)*(0a|0d|20|09)763d30(0d|0a)" || `, ``)
		}, "xo-nul-two-sdp"},
	} {
		s := startSBC(t, func(f Files) { noEgress(t, f); c.mut(f) })
		got := s.probe(c.scenario)
		if !strings.Contains(got, "leaked=true") && !strings.Contains(got, "other=true") {
			t.Errorf("%s: probe failed to detect the weakened rule via %s, got %q", name, c.scenario, got)
		}
	}
}

func TestARefusedMultiSDPInviteReleasesItsCallSlot(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("xo-two-sdp"); !strings.Contains(got, "SIP/2.0 488") {
		t.Fatalf("expected 488, got %q", got)
	}
	if n := s.callSlots(); n != 0 {
		t.Fatalf("a 488 must not leave a call slot behind, got %d", n)
	}
	s2 := startSBC(t, func(f Files) {
		weaken(t, f, `		# Release the slot the INVITE took: this path runs no failure route.
		if (is_method("INVITE") && !has_totag()) {
			$sht(calls=>$var(ckey)) = $null;
		}
		if (!is_method("ACK")) {`, `		if (!is_method("ACK")) {`)
	})
	_ = s2.probe("xo-two-sdp")
	if n := s2.callSlots(); n == 0 {
		t.Fatal("probe failed to detect a leaked call slot after a 488")
	}
}

func TestALargeNonSDPBodyIsRelayedQuickly(t *testing.T) {
	s := startSBC(t, nil)
	start := time.Now()
	got := s.probe("xo-big-pidf")
	if !strings.Contains(got, "trunk=INVITE") || time.Since(start) > 5*time.Second {
		t.Fatalf("a 20 KB PIDF-only INVITE must be relayed promptly (the body checks run on its hex form), got %q after %v", got, time.Since(start))
	}
}

func TestABodyDeclaredIdentityEncodedIsNotMistakenForACompressedOne(t *testing.T) {
	// Content-Encoding: identity on a PIDF-only INVITE is legitimate and must be relayed, not refused
	// ($hdr(e) is the compact name of Content-Encoding, so a clause combining the two refused every body that had one).
	s := startSBC(t, nil)
	if got := s.probe("xo-identity-pidf"); !strings.HasPrefix(got, "trunk=INVITE") {
		t.Fatalf("got %q", got)
	}
}

func TestProbeDetectsTheRelaxedLineStartAndEncodedPartRules(t *testing.T) {
	vline := `$var(bodyhex) =~ "^((..)*(0a|0d|20|09))?763d30(0d|0a)" ||`
	inip := `|| $var(bodyhex) =~ "^(..)*(49|69)(4e|6e)(20|09)+(49|69)(50|70)(34|36)"`
	two := `$var(bodyhex) =~ "^((..)*(0a|0d|20|09))?763d30(..)*(0a|0d|20|09)763d30(0d|0a)" ||`
	cte := ` || $rb =~ "content-transfer-encoding[ \t\r\n]*:[ \t\r\n]*([(][^)]*[)][ \t\r\n]*)*(base64|quoted-printable)|content-encoding[ \t\r\n]*:"`
	for name, c := range map[string]struct {
		mut      func(Files)
		scenario string
	}{
		"cr before v=0": {func(f Files) {
			weaken(t, f, strings.TrimSuffix(vline, " ||")+" || "+strings.TrimPrefix(inip, "|| "), `false`)
		}, "xo-cr-part"},
		"nul and cr": {func(f Files) { weaken(t, f, two, ``) }, "xo-nul-cr-two"},
		// the structure reader now refuses an encoded part on its own (a multipart body): the probe sees the missing config rule only with that out too
		"quoted-printable": {func(f Files) {
			weakenAll(t, f, cte, ``)
			weakenJS(t, f, `if (mpBoundary(ct) !== null && mpEncodedAnywhere(body))`, "if (false)")
			weakenJS(t, f, `if (d === null && mpEnc && mpBoundary(ct) !== null)`, "if (false)")
		}, "xo-spaced-qp-two"},
	} {
		s := startSBC(t, func(f Files) { noEgress(t, f); c.mut(f) })
		got := s.probe(c.scenario)
		if !strings.Contains(got, "leaked=true") {
			t.Errorf("%s: probe failed to detect the weakened rule via %s, got %q", name, c.scenario, got)
		}
	}
}

// ---- thirteenth review: the post-rewrite egress check ----------------------------------------

var egressVariants = []string{"msrp-only", "v0-space-two", "v0-tab-two", "altc", "xalt"}

// Audio with a text stream is not refused: the stream is taken out and declined, and the address it named goes nowhere, in an offer or an answer.
func TestAudioWithATextStreamIsCarriedAndTheTextAddressGoesNowhere(t *testing.T) {
	for _, v := range []string{"msrp", "msrp-tls"} {
		if got := startSBC(t, nil).probe("xo-" + v); got != "trunk=INVITE leaked=false other=false" {
			t.Errorf("request xo-%s: %q", v, got)
		}
		if got := startSBC(t, nil).probe("yo-" + v); !strings.Contains(got, "leaked=false anchored=true") {
			t.Errorf("reply yo-%s: %q", v, got)
		}
	}
}

func TestWhatRTPEngineLetsThroughIsStoppedByTheEgressCheck(t *testing.T) {
	for _, v := range egressVariants {
		s := startSBC(t, nil)
		got := s.probe("xo-" + v)
		if !strings.Contains(got, "SIP/2.0 488") || strings.Contains(got, "leaked=true") {
			t.Errorf("request xo-%s: expected 488, got %q", v, got)
		}
		if n := s.callSlots(); n != 0 {
			t.Errorf("request xo-%s: a refused INVITE must free its slot, got %d", v, n)
		}
		if strings.HasPrefix(v, "msrp") || v == "altc" {
			if !strings.Contains(got, "ng=0") {
				t.Errorf("request xo-%s: the refused offer's RTPEngine session must be deleted, got %q", v, got)
			}
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: the trunk's address reached the caller: %q", v, got)
		} else if (strings.HasPrefix(v, "msrp") || v == "altc") && !strings.Contains(got, "ng=0") {
			t.Errorf("reply yo-%s: the session of the refused reply must be deleted, got %q", v, got)
		}
	}
}

func TestProbeDetectsTheEgressCheckBeingRemoved(t *testing.T) {
	mut := func(f Files) {
		weakenAll(t, f, `route(SDP_EGRESS);`, `$var(egress) = 0;`)
		weakenAll(t, f, `route(SDP_PRECHECK);`, `$var(egress) = 0;`)
	}
	for _, v := range []string{"msrp-only", "v0-space-two", "altc", "xalt"} {
		s := startSBC(t, mut)
		if got := s.probe("xo-" + v); !strings.Contains(got, "leaked=true") {
			t.Errorf("request xo-%s: probe failed to detect the removed egress check, got %q", v, got)
		}
	}
	s := startSBC(t, mut)
	if got := s.probe("yo-msrp-only"); !strings.Contains(got, "leaked=true") {
		t.Errorf("reply yo-msrp-only: probe failed to detect the removed egress check, got %q", got)
	}
}

func TestProbeDetectsAnEgressRefusedOfferLeavingItsSessionBehind(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, `				rtpengine_delete();
				$sht(calls=>$var(ckey)) = $null;
			}
			if ($var(egress) == 1) {`, `				$sht(calls=>$var(ckey)) = $null;
			}
			if ($var(egress) == 1) {`)
		// the pre-check refuses MSRP before the relay is touched (no session to leak); let it through so
		// the post-rewrite refusal, which does leave a session, is what this test sees
		weakenAll(t, f, `route(SDP_PRECHECK);`, `$var(egress) = 0;`)
	})
	if got := s.probe("xo-msrp"); strings.Contains(got, "ng=0") {
		t.Fatalf("probe failed to detect a leaked RTPEngine session, got %q", got)
	}
}

func TestAnOfferRTPEngineCannotParseIsRefusedAndFreesItsSlot(t *testing.T) {
	// RTPEngine keeps a tag-less call object for an offer it could not parse; it can only be deleted by
	// Call-ID alone, which would also delete a live call that reuses the Call-ID, so it is left to RTPEngine's
	// own timeout (documented in docs/CONFIG.md). What must hold: refusal, no slot, no dialog.
	s := startSBC(t, nil)
	if got := s.probe("xo-fqdn"); !strings.Contains(got, "SIP/2.0 503") {
		t.Fatalf("expected 503, got %q", got)
	}
	if n := s.callSlots(); n != 0 {
		t.Fatalf("a refused INVITE must free its slot, got %d", n)
	}
}

// ---- fourteenth review: IPv6 and other address forms, boundaries, false positives ----------

func TestAddressFormsRTPEngineDoesNotRewriteAreRefusedInEitherDirection(t *testing.T) {
	for _, v := range []string{"altc6", "xalt6", "xmapped", "msrp-host"} {
		s := startSBC(t, nil)
		if got := s.probe("xo-" + v); !strings.Contains(got, "SIP/2.0 488") {
			t.Errorf("request xo-%s: expected 488, got %q", v, got)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: an address reached the caller: %q", v, got)
		}
	}
}

func TestAVersionStringIsNotMistakenForAnAddress(t *testing.T) {
	// s=Vendor 1.2.3.4 is a legal session name; refusing it would drop the call (and on a reply answer it
	// with no audio at all)
	s := startSBC(t, nil)
	if got := s.probe("xo-sver"); got != "trunk=INVITE leaked=false other=false" {
		t.Errorf("request: got %q", got)
	}
	s2 := startSBC(t, nil)
	if got := s2.probe("yo-sver"); !strings.Contains(got, "leaked=false anchored=true") {
		t.Errorf("reply must be relayed anchored, got %q", got)
	}
}

// the two pre-screen layers hide what the egress check alone must catch
func isolateEgress(t *testing.T, f Files) {
	t.Helper()
	weakenAll(t, f, `route(SDP_PRECHECK);`, `$var(egress) = 0;`)
	weakenAll(t, f, `$var(multisdp) = 1;`, `$var(multisdp) = 0;`)
}

func TestTheEgressCheckAloneCatchesWhatTheScreensMiss(t *testing.T) {
	for _, v := range []string{"v0-neighbor", "hidden-v6", "hidden-host", "boundary-eat", "vtab", "altc6", "msrp-host"} {
		s := startSBC(t, func(f Files) { isolateEgress(t, f) })
		got := s.probe("xo-" + v)
		if !strings.Contains(got, "SIP/2.0 488") || strings.Contains(got, "leaked=true") {
			t.Errorf("request xo-%s: the egress check alone must refuse it, got %q", v, got)
		}
		s2 := startSBC(t, func(f Files) { isolateEgress(t, f) })
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: the egress check alone must stop it, got %q", v, got)
		}
	}
}

func TestProbeDetectsEachEgressRuleBeingWeakened(t *testing.T) {
	cases := map[string]struct {
		mut      func(Files)
		scenario string
	}{
		"exact address match (127.0.0.10 is not 127.0.0.1)": {func(f Files) {
			weakenJS(t, f, `return x.v === 4 ? ADV4[x.a] === true : ADV6[x.a] === true;`, `return x.v === 4 ? x.a.indexOf("127.0.0.1") === 0 : ADV6[x.a] === true;`)
		}, "xo-v0-neighbor"},
		"ipv6 literals": {func(f Files) {
			weakenJS(t, f, `while ((m = re6.exec(line)) !== null) {`, `while (false) {`)
		}, "xo-altc6"},
		"host name after IN IP4": {func(f Files) {
			weakenJS(t, f, `if (one === null || !allowed(one)) {`, `if (one !== null && !allowed(one)) {`)
		}, "xo-hidden-host"},
		"i= u= e= p= lines": {func(f Files) {
			weakenJS(t, f, `var all = addrs(rest, l === "s" || /^a=tool:/i.test(full));`, `var all = l === "i" ? [] : addrs(rest, l === "s" || /^a=tool:/i.test(full));`)
		}, "xo-i-line"},
		"fingerprint exemption is exact": {func(f Files) {
			weakenJS(t, f, `/^a=fingerprint:/i.test(full)`, `/^a=fingerprint/i.test(full)`)
		}, "xo-fp-prefix"},
		"address next to a period": {func(f Files) {
			weakenJS(t, f, `re4 = /\d{1,3}(?:\.\d{1,3}){3}(?!\d)/g;`, `re4 = /\d{1,3}(?:\.\d{1,3}){3}(?![0-9.])/g;`)
		}, "xo-dot-port"},
	}
	for name, c := range cases {
		s := startSBC(t, func(f Files) { isolateEgress(t, f); c.mut(f) })
		got := s.probe(c.scenario)
		if !strings.Contains(got, "leaked=true") {
			t.Errorf("%s: probe failed to detect the weakened rule via %s, got %q", name, c.scenario, got)
		}
	}
}

func TestProbeDetectsThePreCheckMsrpRuleBeingWeakened(t *testing.T) {
	// RTPEngine puts the session's own c= into the MSRP section, so with the egress check off a missing
	// MSRP rule shows as the sender's address leaving
	s := startSBC(t, func(f Files) {
		weakenAll(t, f, `route(SDP_EGRESS);`, `$var(egress) = 0;`) // only the post-rewrite check is off: the pre-check rule is under test
		weakenJS(t, f, `if ((l === "m" && /^message\b/i.test(rest)) || /msrps?:\/\//i.test(rest)) {`, `if (false) {`)
	})
	if got := s.probe("xo-msrp-host"); !strings.Contains(got, "leaked=true") {
		t.Fatalf("probe failed to detect the removed MSRP rule, got %q", got)
	}
}

// Bodies of 8 KB and more used to switch the checks off (a failed Kamailio transformation assigns 0 and
// every later regex ran on "0"). The checker reads the body whole, whatever its size.
func TestLargeBodiesAreCheckedWholeInBothDirections(t *testing.T) {
	for _, v := range []string{"pad8190", "pad9k", "pad31k", "pidf9k"} {
		s := startSBC(t, nil)
		if got := s.probe("xo-" + v); !strings.Contains(got, "SIP/2.0 488") {
			t.Errorf("request xo-%s: a %s body naming an address must be refused, got %q", v, v, got)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: an address reached the caller: %q", v, got)
		}
	}
	// and a clean large body must still be relayed
	s := startSBC(t, nil)
	if got := s.probe("xo-big-pidf"); !strings.Contains(got, "trunk=INVITE") || strings.Contains(got, "leaked=true") {
		t.Errorf("a clean 20 KB PIDF-only INVITE must be relayed, got %q", got)
	}
}

func TestOtherSDPLinesNamingAnAddressAreRefused(t *testing.T) {
	for _, v := range []string{"i-line", "u-line", "e-line", "fp-trick", "fp-prefix", "dot-after", "dot-port"} {
		s := startSBC(t, nil)
		got := s.probe("xo-" + v)
		if strings.Contains(got, "leaked=true") || !strings.Contains(got, "SIP/2.0 4") && !strings.Contains(got, "SIP/2.0 5") {
			t.Errorf("request xo-%s: must be refused, got %q", v, got)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: an address reached the caller: %q", v, got)
		}
	}
}

func TestAMissingOrBrokenCheckerRefusesEverythingItWouldHaveChecked(t *testing.T) {
	// the script is the only thing that clears $var(egress): without it every body is refused
	s := startSBC(t, func(f Files) { weakenJS(t, f, `function osbc_post() {`, `function osbc_postX() {`) })
	if got := s.probe("xo-std"); !strings.Contains(got, "SIP/2.0 488") && !strings.Contains(got, "SIP/2.0 503") {
		t.Fatalf("a call must be refused when the egress checker cannot run, got %q", got)
	}
}

// ---- sixteenth review: line models, whole-address tokens, cname ------------------------------

func TestControlCharactersAndNamedHostsCannotHideAnAddress(t *testing.T) {
	for _, v := range []string{"cr-attr", "ls-attr", "cr-altc", "host-prefix", "host-prefix2"} {
		s := startSBC(t, nil)
		if got := s.probe("xo-" + v); !strings.Contains(got, "SIP/2.0 488") {
			t.Errorf("request xo-%s: expected 488, got %q", v, got)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: an address reached the caller: %q", v, got)
		}
	}
}

func TestAnAddressInASSRCCnameIsReplacedNotRefused(t *testing.T) {
	// RFC 3550 recommends cname user@host and legacy phones put an address there: a 911 call must not fail
	// over it, and the address must not cross the SBC
	s := startSBC(t, nil)
	if got := s.probe("xo-ssrc-cname"); got != "trunk=INVITE leaked=false other=false" {
		t.Errorf("request: got %q", got)
	}
	s2 := startSBC(t, nil)
	if got := s2.probe("yo-ssrc-cname"); !strings.Contains(got, "leaked=false anchored=true") {
		t.Errorf("reply: got %q", got)
	}
}

func TestProbeDetectsTheLineModelAndWholeTokenRulesBeingWeakened(t *testing.T) {
	cases := map[string]struct {
		mut      func(Files)
		scenario string
	}{
		"coarse reading (a lone CR inside a line)": {func(f Files) {
			weakenJS(t, f, `if (checkLines(coarse, mode) !== 0) { return 1; }`, ``)
		}, "xo-cr-attr"},
		"whole-token address": {func(f Files) {
			weakenJS(t, f, `if (one === null || !allowed(one)) {`, `if (one !== null && !allowed(one)) {`)
		}, "xo-host-prefix"},
	}
	for name, c := range cases {
		s := startSBC(t, func(f Files) { isolateEgress(t, f); c.mut(f) })
		if got := s.probe(c.scenario); !strings.Contains(got, "leaked=true") {
			t.Errorf("%s: probe failed to detect the weakened rule via %s, got %q", name, c.scenario, got)
		}
	}
}

// ---- seventeenth review: bytes beyond Content-Length, control-character line prefixes -------

func TestBytesBeyondAReplysContentLengthAreNeverRelayedAsSDP(t *testing.T) {
	// a reply is not sanity-checked; the media relay rewrites only the Content-Length part and the
	// Content-Length is then raised to cover the rest, so what follows it reached the caller
	for _, v := range []string{"trail-c", "trail-ctl", "trail-bom", "trail-bare"} {
		s := startSBC(t, nil)
		if got := s.probe("yo-" + v); !strings.Contains(got, "caller=200") || strings.Contains(got, "leaked=true") {
			t.Errorf("yo-%s: the call must be answered, without the trunk's address: %q", v, got)
		}
	}
}

func TestProbeDetectsTheContentLengthAndLinePrefixRulesBeingWeakened(t *testing.T) {
	noCL := func(f Files) {
		weakenJS(t, f, `if (isNaN(cl) || cl > want || !/^[\r\n]*$/.test(body.substring(cl))) {`, `if (false) {`)
	}
	cases := map[string]struct {
		mut      func(Files)
		scenario string
	}{
		"content-length check (a bare address line has no x= prefix)": {noCL, "yo-trail-bare"},
		"control-character prefix (a non-SDP body, as deployed)": {func(f Files) {
			weakenJS(t, f, `var LINE = /^(?:[\x00-\x20\x7f\x85\xa0]|\xc2[\x80-\xa0]|\xe1\x9a\x80|\xe2\x80[\x80-\x8b\xa8\xa9\xaf]|\xe2\x81\x9f|\xe3\x80\x80|\xef\xbb\xbf)*([a-zA-Z])=(.*)$/;`, `var LINE = /^[ \t]*([a-zA-Z])=(.*)$/;`)
		}, "xo-pidf-ctl"},
	}
	for name, c := range cases {
		s := startSBC(t, c.mut)
		if got := s.probe(c.scenario); !strings.Contains(got, "leaked=true") {
			t.Errorf("%s: probe failed to detect the weakened rule via %s, got %q", name, c.scenario, got)
		}
	}
}

func TestANULInAnAttributeIsRefusedAndAToolVersionIsNot(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("xo-nul-attr"); !strings.Contains(got, "SIP/2.0 488") && !strings.Contains(got, "SIP/2.0 503") {
		t.Errorf("a NUL byte in the body must be refused, got %q", got)
	}
	s2 := startSBC(t, nil)
	if got := s2.probe("xo-tool-version"); got != "trunk=INVITE leaked=false other=false" {
		t.Errorf("a four-part version in a=tool is free text and must be relayed, got %q", got)
	}
}

// ---- eighteenth review: unparseable replies, VT/FF/FS joins, trailing CRLF, duplicate Content-Length ----

func TestAReplyKamailioCannotParseIsDroppedNotRelayedRaw(t *testing.T) {
	// one unparseable header makes get_body() fail: $rb is $null and every body check saw "no body" while tm
	// relayed the trunk's SDP byte for byte, unanchored
	for _, v := range []string{"badhdr-plus", "badhdr-list", "badhdr-via", "badhdr-to", "badhdr-negcl", "badhdr-l"} {
		s := startSBC(t, nil)
		if got := s.probe("yo-" + v); got != "caller=none" {
			t.Errorf("yo-%s: the reply must be dropped, got %q", v, got)
		}
	}
	s := startSBC(t, func(f Files) {
		weaken(t, f, `if ($rb == $null) {
		route(LOG_OK);
		if ($var(logok) == 1) {
			xlog("L_WARN", "unparseable reply from $si dropped\n");
		}
		drop;
	}`, `if (false) {
		drop;
	}`)
	})
	if got := s.probe("yo-badhdr-plus"); !strings.Contains(got, "leaked=true") {
		t.Errorf("probe failed to detect the removed guard, got %q", got)
	}
}

func TestATwoContentLengthReplyIsRefusedAndATrailingCRLFIsNot(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("yo-badhdr-dupcl"); got != "caller=none" {
		t.Errorf("a reply with two Content-Length headers must be dropped, got %q", got)
	}
	s2 := startSBC(t, nil)
	// a datagram that ends in a blank line is legal (RFC 3261 18.3): the call must be anchored, not silenced
	if got := s2.probe("yo-trailing-crlf"); !strings.Contains(got, "leaked=false anchored=true") {
		t.Errorf("a trailing CRLF after the body is harmless, got %q", got)
	}
}

func TestLinesJoinedWithVTFFOrFSAreSeenAsSeparateLines(t *testing.T) {
	for _, v := range []string{"vt-join", "fs-join", "vt-tool", "tool-prefix"} {
		s := startSBC(t, nil)
		if got := s.probe("xo-" + v); strings.Contains(got, "leaked=true") || strings.HasPrefix(got, "trunk=INVITE") {
			t.Errorf("request xo-%s: must be refused, got %q", v, got)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("reply yo-%s: an address reached the caller: %q", v, got)
		}
	}
	for name, c := range map[string]struct {
		mut      func(Files)
		scenario string
	}{
		"fine reading splits at VT/FF/FS": {func(f Files) {
			weakenJS(t, f, `/\r\n|\xc2\x85|\xe2\x80[\x85\xa8\xa9]|[\r\n\v\f\x1c-\x1e\x85]/`, `/\r\n|\xc2\x85|\xe2\x80[\x85\xa8\xa9]|[\r\n]/`)
		}, "xo-vt-join"},
		"a=tool exemption is exact": {func(f Files) {
			weakenJS(t, f, `/^a=tool:/i.test(full));`, `/^a=t/i.test(full));`)
		}, "xo-tool-prefix"},
	} {
		s := startSBC(t, func(f Files) { isolateEgress(t, f); c.mut(f) })
		if got := s.probe(c.scenario); !strings.Contains(got, "leaked=true") {
			t.Errorf("%s: probe failed to detect the weakened rule via %s, got %q", name, c.scenario, got)
		}
	}
}

func TestNonSDPBodiesAreCheckedForControlPrefixedLines(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("xo-pidf-ctl"); strings.Contains(got, "leaked=true") || strings.HasPrefix(got, "trunk=INVITE") {
		t.Errorf("a control-prefixed attribute line in a PIDF-only body must be refused, got %q", got)
	}
}

// ---- nineteenth review: duplicate Content-Length without a body, no Content-Length on UDP, Latin-1 ------

func TestATwoContentLengthReplyWithoutABodyIsDropped(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("dupcl-180"); got != "caller180=none" {
		t.Errorf("a 180 with two Content-Length headers must be dropped, got %q", got)
	}
	s2 := startSBC(t, func(f Files) {
		weaken(t, f, `	if ($(hdr(Content-Length)[1]) != $null || $(hdr(l)[1]) != $null) {
		route(LOG_OK);
		if ($var(logok) == 1) {
			xlog("L_WARN", "reply from $si with two Content-Length headers dropped\n");
		}
		drop;
	}`, `	if (false) {
		drop;
	}`)
	})
	if got := s2.probe("dupcl-180"); got != "caller180=relayed" {
		t.Errorf("probe failed to detect the removed guard, got %q", got)
	}
	s3 := startSBC(t, nil)
	if got := s3.probe("yo-dupcl-valid"); got != "caller=none" {
		t.Errorf("a valid second Content-Length (l: is the same header) must drop the reply, got %q", got)
	}
}

func TestAMessageWithoutContentLengthOverUDPIsRelayedAnchored(t *testing.T) {
	// RFC 3261 18.3 and 20.14: over UDP the body is the rest of the datagram. It used to be refused (488) and,
	// as a reply, answered with no media at all
	s := startSBC(t, nil)
	if got := s.probe("xo-nocl"); got != "trunk=INVITE leaked=false other=false" {
		t.Errorf("request: got %q", got)
	}
	s2 := startSBC(t, nil)
	if got := s2.probe("yo-nocl"); !strings.Contains(got, "leaked=false anchored=true") {
		t.Errorf("reply: got %q", got)
	}
}

func TestANonUTF8ByteInASessionNameDoesNotFailTheCall(t *testing.T) {
	// the script reads the body as bytes: a Latin-1 s=Caf\xe9 is not a reason to refuse a 911 call
	s := startSBC(t, nil)
	if got := s.probe("xo-latin1"); got != "trunk=INVITE leaked=false other=false" {
		t.Errorf("request: got %q", got)
	}
	s2 := startSBC(t, nil)
	if got := s2.probe("yo-latin1"); !strings.Contains(got, "leaked=false anchored=true") {
		t.Errorf("reply: got %q", got)
	}
}

// ---- twentieth review: quadratic regexes, a doubled Content-Length on UDP to TCP, UTF-8 with a cname, lone NEL ----

func TestLongRunsInAnAttributeDoNotStallTheScript(t *testing.T) {
	// the cname rewrite and the token trim were quadratic in the length of a run of address characters: a
	// handful of such INVITEs a minute held every worker. Each of these must be relayed at once.
	for _, v := range []string{"redos-cname", "redos-colon"} {
		s := startSBC(t, nil)
		start := time.Now()
		if got := s.probe("xo-" + v); got != "trunk=INVITE leaked=false other=false" {
			t.Errorf("xo-%s: must be relayed without delay, got %q", v, got)
		}
		if d := time.Since(start); d > 2500*time.Millisecond {
			t.Errorf("xo-%s took %s", v, d)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); !strings.Contains(got, "caller=200 leaked=false anchored=true") {
			t.Errorf("yo-%s: the answer must reach the caller, anchored, got %q", v, got)
		}
	}
	// the old quadratic forms make the probe fail (the trunk sees nothing within its wait)
	s := startSBC(t, func(f Files) {
		weakenJS(t, f, `function (run) { return run.split(":").length > 2 ? "x" : run; }`, `function (run) { return run; }`)
		weakenJS(t, f, `.replace(/[0-9a-fA-F:.]+/g,`, `.replace(/[0-9a-fA-F:.]*:[0-9a-fA-F:.]*:[0-9a-fA-F:.]*/g,`)
	})
	if got := s.probe("xo-redos-cname"); got == "trunk=INVITE leaked=false other=false" {
		t.Errorf("probe failed to detect the quadratic cname pattern, got %q", got)
	}
	s2 := startSBC(t, func(f Files) {
		weakenJS(t, f, `var t = trimTail(cand[c]);`, `var t = cand[c].replace(/[.:]+$/, function (x) { return x === "::" ? "::" : ""; });`)
	})
	if got := s2.probe("xo-redos-colon"); got == "trunk=INVITE leaked=false other=false" {
		t.Errorf("probe failed to detect the quadratic trim, got %q", got)
	}
}

func TestATCPCallerGetsExactlyOneContentLengthFromAUDPTrunkThatSentNone(t *testing.T) {
	// accepted, refused (the SBC replaces the body), an error reply, and a retransmission replayed from the stored answer
	for kind, want := range map[string]string{
		"200": "caller=200 exact=true leaked=false", "183": "caller=183 exact=true leaked=false",
		"bad": "caller=200 exact=true leaked=false", "486": "caller=486 exact=true leaked=false",
		"replay": "caller=200,200 exact=true leaked=false",
	} {
		s := startSBC(t, nil)
		if got := s.probe("tcp-nocl-" + kind); got != want {
			t.Errorf("%s: every message needs exactly one correct Content-Length, want %q got %q", kind, want, got)
		}
	}
	// without the normalisation the relay's Content-Length and the core's both reach the caller
	if os.Getenv("OSBC_IT_TOPOLOGY") == "1" {
		return // the hiding normalises it once more itself, so the weakened one shows nothing
	}
	s := startSBC(t, func(f Files) {
		weaken(t, f, `	if ($var(nocl) == 1) {
		msg_apply_changes();
		remove_hf("Content-Length");`, `	if (false) {
		msg_apply_changes();
		remove_hf("Content-Length");`)
	})
	if got := s.probe("tcp-nocl-bad"); strings.Contains(got, "exact=true") {
		t.Errorf("probe failed to detect the removed normalisation, got %q", got)
	}
}

func TestUTF8NextToACnameAddressIsRelayedWithTheAddressReplaced(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("xo-cname-utf8"); got != "trunk=INVITE leaked=false other=false" {
		t.Errorf("a UTF-8 session name must not make the cname rewrite refuse the call, got %q", got)
	}
	s2 := startSBC(t, nil)
	if got := s2.probe("xo-cname-ascii"); got != "trunk=INVITE leaked=false other=false" {
		t.Errorf("control: got %q", got)
	}
}

func TestHostNamedConnectionLinesWithUnusualSeparatorsAreRefused(t *testing.T) {
	// a host name carries no address literal, so only the "IN IP4 <token>" rule sees it: the fields may be
	// separated by white space a lenient parser accepts (UTF-8 U+3000 and NBSP, Latin-1 NBSP)
	for _, v := range []string{"sep-u3000", "sep-nbsp8", "sep-nbsp1", "sep-nel8", "sep-bom", "sep-u2005"} {
		s := startSBC(t, nil)
		if got := s.probe("xo-" + v); strings.Contains(got, "leaked=true") || strings.HasPrefix(got, "trunk=INVITE") {
			t.Errorf("xo-%s: must be refused, got %q", v, got)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") || strings.Contains(got, "caller=none") {
			t.Errorf("yo-%s: a host name reached the caller, or the caller got nothing: %q", v, got)
		}
		m := startSBC(t, func(f Files) {
			isolateEgress(t, f)
			switch v {
			case "sep-nel8", "sep-u2005":
				// U+0085 and U+2005 must be replaced as whole sequences, not as their lone 0x85 byte (the old
				// order turned U+0085 into c2 20, which no separator rule matches)
				weakenJS(t, f, `var SEP_COARSE = /\xc2\x85|\xe2\x80[\x85\xa8\xa9]|[\r\v\f\x85]/g;`, `var SEP_COARSE = /[\r\v\f\x85]|\xe2\x80[\xa8\xa9]/g;`)
				weakenJS(t, f, `var SEP_FINE = /\r\n|\xc2\x85|\xe2\x80[\x85\xa8\xa9]|[\r\n\v\f\x1c-\x1e\x85]/;`, `var SEP_FINE = /\r\n|[\r\n\v\f\x1c-\x1e]|\xe2\x80[\xa8\xa9]/;`)
				// FSEP also matches these two directly in the unmodified reading: narrow it too, so the test isolates the replacement order
				weakenJS(t, f, `var FSEP = "(?:[ \\t\\v\\f\\x1c-\\x1f\\x85\\xa0]|\\xc2[\\x80-\\xa0]|\\xe1\\x9a\\x80|\\xe2\\x80[\\x80-\\x8b\\xa8\\xa9\\xaf]|\\xe2\\x81\\x9f|\\xe3\\x80\\x80|\\xef\\xbb\\xbf)";`, `var FSEP = "[ \\t]";`)
			default:
				weakenJS(t, f, `var FSEP = "(?:[ \\t\\v\\f\\x1c-\\x1f\\x85\\xa0]|\\xc2[\\x80-\\xa0]|\\xe1\\x9a\\x80|\\xe2\\x80[\\x80-\\x8b\\xa8\\xa9\\xaf]|\\xe2\\x81\\x9f|\\xe3\\x80\\x80|\\xef\\xbb\\xbf)";`, `var FSEP = "[ \\t]";`)
			}
		})
		if got := m.probe("xo-" + v); !strings.Contains(got, "leaked=true") {
			t.Errorf("xo-%s: probe failed to detect the narrowed rule, got %q", v, got)
		}
	}
}

func TestALoneNELOrNBSPDoesNotHideAConnectionLine(t *testing.T) {
	for _, v := range []string{"nel"} {
		s := startSBC(t, nil)
		if got := s.probe("xo-" + v); strings.Contains(got, "leaked=true") || strings.HasPrefix(got, "trunk=INVITE") {
			t.Errorf("xo-%s: must be refused, got %q", v, got)
		}
		s2 := startSBC(t, nil)
		if got := s2.probe("yo-" + v); strings.Contains(got, "leaked=true") {
			t.Errorf("yo-%s: an address reached the caller: %q", v, got)
		}
	}
	for name, c := range map[string]struct {
		mut      func(Files)
		scenario string
	}{
		// two independent defences: the line split and the wider separator in "IN IP4 addr"
		"lone NEL splits lines and separates fields": {func(f Files) {
			weakenJS(t, f, `/\r\n|\xc2\x85|\xe2\x80[\x85\xa8\xa9]|[\r\n\v\f\x1c-\x1e\x85]/`, `/\r\n|\xc2\x85|\xe2\x80[\x85\xa8\xa9]|[\r\n\v\f\x1c-\x1e]/`)
			weakenJS(t, f, `var FSEP = "(?:[ \\t\\v\\f\\x1c-\\x1f\\x85\\xa0]|\\xc2[\\x80-\\xa0]|\\xe1\\x9a\\x80|\\xe2\\x80[\\x80-\\x8b\\xa8\\xa9\\xaf]|\\xe2\\x81\\x9f|\\xe3\\x80\\x80|\\xef\\xbb\\xbf)";`, `var FSEP = "[ \\t]";`)
		}, "xo-nel"},
	} {
		s := startSBC(t, func(f Files) { isolateEgress(t, f); c.mut(f) })
		if got := s.probe(c.scenario); !strings.Contains(got, "leaked=true") {
			t.Errorf("%s: probe failed to detect the weakened rule via %s, got %q", name, c.scenario, got)
		}
	}
}

func TestASecondContentLengthInCompactFormDropsTheReply(t *testing.T) {
	// hdr(Content-Length) matches the compact form l: as well, so one test covers both spellings
	s := startSBC(t, nil)
	if got := s.probe("dupcl-180-l"); got != "caller180=none" {
		t.Errorf("a body-less reply with Content-Length and l: must be dropped, got %q", got)
	}
	s2 := startSBC(t, func(f Files) {
		weaken(t, f, `	if ($(hdr(Content-Length)[1]) != $null || $(hdr(l)[1]) != $null) {
		route(LOG_OK);
		if ($var(logok) == 1) {
			xlog("L_WARN", "reply from $si with two Content-Length headers dropped\n");
		}
		drop;
	}`, `	if (false) {
		drop;
	}`)
	})
	if got := s2.probe("dupcl-180-l"); got != "caller180=relayed" {
		t.Errorf("probe failed to detect the removed guard, got %q", got)
	}
}

// ---- source ACL and flood limits ----------------------------------------------------

func TestAnInitialInviteFromAnUnknownSourceIsRefused(t *testing.T) {
	got := startSBC(t, nil).probe("acl-invite")
	if !strings.Contains(got, `resp="SIP/2.0 403`) || !strings.Contains(got, "trunk=none") {
		t.Fatalf("an INVITE from an address that is neither a trunk nor allowed must get 403 and go nowhere, got %q", got)
	}
	// the same INVITE from an allowed address is routed
	s := startSBCConfig(t, func(c *config.Config) { c.Security.AllowedSources = []string{"127.0.0.1"} }, nil)
	if got := s.probe("acl-invite"); !strings.Contains(got, "trunk=INVITE") {
		t.Fatalf("an allowed source must be routed, got %q", got)
	}
	// and removing the check is seen
	w := startSBC(t, func(f Files) {
		weaken(t, f, "if (is_method(\"INVITE\")) {\n\t\t\troute(LOG_OK);", "if (false) {\n\t\t\troute(LOG_OK);")
	})
	if got := w.probe("acl-invite"); strings.Contains(got, `resp="SIP/2.0 403`) {
		t.Fatalf("probe failed to detect the ACL being removed, got %q", got)
	}
}

func TestAnUnknownSourceThatFloodsIsBannedAndTrustedCallsStillWork(t *testing.T) {
	u := startSBC(t, nil)
	got := u.probe("flood-unknown")
	// an unknown source is the ban list's business: it spends no counter of the trusted sources' refusals
	for _, n := range []string{"rate_refused_source", "rate_refused_global"} {
		if out := u.kamcmd("htable.get", "stats", n); regexp.MustCompile(`value:\s+[1-9]`).MatchString(out) {
			t.Errorf("%s counted a refusal of an unknown source: %q", n, out)
		}
	}
	if !strings.Contains(got, "banned=true") || !strings.Contains(got, "normal=OK") || strings.Contains(got, "refused=0") || strings.Contains(got, "refused=12") {
		t.Fatalf("want some 403s, then silence, and a working trusted call, got %q", got)
	}
	w := startSBC(t, func(f Files) { weaken(t, f, "$sht(ban=>$si) = 1;", "$var(unused) = 1;") })
	if got := w.probe("flood-unknown"); strings.Contains(got, "banned=true") {
		t.Fatalf("probe failed to detect the ban being removed, got %q", got)
	}
}

func TestATrustedSourceOverItsLimitGetsBusyNotBanned(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.Limits = config.Limits{TrustedInvitePerSec: 8} }
	s := startSBCConfig(t, cfg, nil)
	got := s.probe("flood-trusted")
	if strings.Contains(got, "busy=0") || !strings.Contains(got, "retryafter=true") || !strings.Contains(got, "normal=OK") {
		t.Fatalf("want 503 with Retry-After for the excess and a working call afterwards, got %q", got)
	}
	// the refusals are counted: the management service raises invite.refused from this counter
	if out := s.kamcmd("htable.get", "stats", "rate_refused_source"); !regexp.MustCompile(`value:\s+[1-9]`).MatchString(out) {
		t.Errorf("rate_refused_source = %q", out)
	}
	w := startSBCConfig(t, cfg, func(f Files) { weaken(t, f, "if ($var(n) > 8) {", "if (false) {") })
	if got := w.probe("flood-trusted"); !strings.Contains(got, "busy=0") {
		t.Fatalf("probe failed to detect the per-source limit being removed, got %q", got)
	}
}

func TestTheGlobalInviteLimitCoversEverySource(t *testing.T) {
	// two allowed sources, each under its own limit of 5, together over the global limit of 5
	cfg := func(c *config.Config) {
		c.Security.AllowedSources = []string{"127.0.0.1"}
		c.Security.Limits = config.Limits{UnknownInvitePerSec: 1, TrustedInvitePerSec: 5, GlobalInvitePerSec: 5}
	}
	g := startSBCConfig(t, cfg, nil)
	got := g.probe("flood-global")
	if strings.Contains(got, "busy=0") {
		t.Fatalf("six INVITEs from two sources must go over a global limit of 5, got %q", got)
	}
	if out := g.kamcmd("htable.get", "stats", "rate_refused_global"); !regexp.MustCompile(`value:\s+[1-9]`).MatchString(out) {
		t.Errorf("rate_refused_global = %q", out)
	}
	w := startSBCConfig(t, cfg, func(f Files) {
		weaken(t, f, "if ($var(cnt) > 5) {\n\t\troute(LOG_OK_T);\n\t\tif ($var(logok) == 1) {\n\t\t\txlog(\"L_WARN\", \"INVITE from $si refused: over the global", "if (false) {\n\t\troute(LOG_OK_T);\n\t\tif ($var(logok) == 1) {\n\t\t\txlog(\"L_WARN\", \"INVITE from $si refused: over the global")
	})
	if got := w.probe("flood-global"); !strings.Contains(got, "busy=0") {
		t.Fatalf("probe failed to detect the global limit being removed, got %q", got)
	}
}

func TestOneSourceOverItsLimitCannotUseUpTheOthersBudget(t *testing.T) {
	cfg := func(c *config.Config) {
		c.Security.AllowedSources = []string{"127.0.0.1"}
		c.Security.Limits = config.Limits{UnknownInvitePerSec: 1, TrustedInvitePerSec: 5, GlobalInvitePerSec: 10}
	}
	if got := startSBCConfig(t, cfg, nil).probe("flood-starve"); got != "other_source_refused=false" {
		t.Fatalf("a second source must not be refused because the first one flooded, got %q", got)
	}
}

func TestARetransmittedInviteIsNotCountedAgain(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.Limits = config.Limits{TrustedInvitePerSec: 5} }
	if got := startSBCConfig(t, cfg, nil).probe("retransmit-after-burst"); got != "x_got_503=false" {
		t.Fatalf("an admitted INVITE's retransmission must reach the transaction, not a 503, got %q", got)
	}
	// the counters are per second: on a loaded machine the SBC may read the burst in two of them, and refuses nothing then
	got := ""
	for range 4 {
		w := startSBCConfig(t, cfg, func(f Files) {
			weaken(t, f, "if (t_lookup_request() > 0) {", "if (false) {")
			weaken(t, f, "if ($via0(branch) != $null && $sht(calls=>$var(fk)) != $null && $sht(calls=>$var(fk)) == $via0(branch)) {", "if (false) {")
		})
		if got = w.probe("retransmit-after-burst"); got == "x_got_503=true" {
			return
		}
	}
	t.Fatalf("probe failed to detect retransmissions being counted, got %q", got)
}

func TestStrangersInsideDialogsAreBannedToo(t *testing.T) {
	got := startSBC(t, nil).probe("stranger-flood")
	// (not "every one was answered" as well: the counters are per second, and a flood that straddles two seconds on a loaded host is answered in full and banned by the
	// next request; the mutation below shows that the ban comes from the counting of strangers)
	if !strings.Contains(got, "banned=true") {
		t.Fatalf("20 requests for dialogs that do not exist must end in a ban, got %q", got)
	}
	w := startSBC(t, func(f Files) {
		weaken(t, f, "if (!is_known_dlg()) {\n\t\t\troute(STRANGER);", "if (!is_known_dlg()) {\n\t\t\t$var(unused) = 1;")
		weaken(t, f, "route(STRANGER);\n\t\t$var(cdr_c) = \"404\";", "$var(cdr_c) = \"404\";")
	})
	if got := w.probe("stranger-flood"); !strings.Contains(got, "banned=false") {
		t.Fatalf("probe failed to detect strangers not being counted, got %q", got)
	}
}

func TestOnlyInvitesCountAgainstATrustedSource(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.Limits = config.Limits{TrustedInvitePerSec: 8} }
	if got := startSBCConfig(t, cfg, nil).probe("options-then-invite"); got != "trunk=INVITE" {
		t.Fatalf("OPTIONS from a trusted source must not use up its INVITE budget, got %q", got)
	}
}

func TestWarningsFromOutsideTrafficAreRateLimitedInTheLog(t *testing.T) {
	count := func(s *sbc) int {
		_ = s.probe("leak-burst")
		// Kamailio's stderr goes to a file and is buffered: stop it so the lines are written out
		_, _ = s.exec("sh", "-c", `for d in /proc/[0-9]*; do read -r c < $d/comm; [ "$c" = kamailio ] && kill -TERM ${d#/proc/}; done; true`)
		time.Sleep(2 * time.Second)
		log, err := os.ReadFile(filepath.Join(s.dir, "kamailio.log"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(log), "it still names a media address")
	}
	if n := count(startSBC(t, nil)); n == 0 || n > 40 {
		t.Fatalf("45 requests that each warn must log at most 20 warnings a second (at most 40 across two seconds), got %d", n)
	}
	w := startSBC(t, func(f Files) { weaken(t, f, "if ($var(lc) <= 20) {", "if (true) {") })
	if n := count(w); n < 44 {
		t.Fatalf("probe failed to detect the log limit being removed, got %d lines", n)
	}
}

// A configuration that validates must also load: the largest allow list (256 networks) with 20 trunks of 8
// sources each must pass the real parser with the private memory the service has.
func TestTheLargestAllowListStillLoads(t *testing.T) {
	c := base()
	c.Trunks = nil
	c.Routes = nil
	for i := 0; i < 20; i++ {
		var src []string
		for j := 0; j < 8; j++ {
			src = append(src, fmt.Sprintf("203.0.%d.%d", i, j+1))
		}
		name := fmt.Sprintf("t%d", i)
		c.Trunks = append(c.Trunks, config.Trunk{Name: name, Host: fmt.Sprintf("203.0.%d.200", i), Port: 5060, Transport: "udp", Sources: src})
		c.Routes = append(c.Routes, config.Route{Name: name, Prefix: fmt.Sprint(100 + i), Trunk: name})
	}
	for i := 0; i < config.MaxAllowedSources; i++ {
		c.Security.AllowedSources = append(c.Security.AllowedSources, fmt.Sprintf("10.%d.0.0/16", i))
	}
	out := checkWithKamailio(t, mustRender(t, c))
	if !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected kamailio output:\n%s", out)
	}
}

func TestAHostNameInTheAllowListIsTrustedByItsAddress(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.AllowedSources = []string{"localhost"} } // the probe's attacker is 127.0.0.1
	s := startSBCConfig(t, cfg, nil)
	time.Sleep(5 * time.Second) // the first resolution runs a couple of seconds after start
	if got := s.probe("acl-invite"); !strings.Contains(got, "trunk=INVITE") {
		t.Fatalf("an address the allowed host name resolves to must be routed, got %q", got)
	}
	w := startSBCConfig(t, cfg, func(f Files) {
		f["osbc-dns.json"] = strings.ReplaceAll(f["osbc-dns.json"], "localhost", "nonexistent.invalid")
	})
	time.Sleep(5 * time.Second)
	if got := w.probe("acl-invite"); !strings.Contains(got, `resp="SIP/2.0 403`) {
		t.Fatalf("probe failed to detect the resolution being removed, got %q", got)
	}
}

// A name with several addresses trusts all of them, whichever comes first, and a name that does not resolve yet
// is retried every 2 s until it does.
func TestEveryAddressOfAHostNameIsTrustedAndAnUnresolvedNameIsRetried(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.AllowedSources = []string{"multi.test"} }
	s := startSBCConfig(t, cfg, nil)
	time.Sleep(5 * time.Second) // the name does not resolve yet: the SBC has to keep trying
	if out, err := s.exec("sh", "-c", `printf '10.9.9.1 multi.test\n127.0.0.1 multi.test\n' >> /etc/hosts`); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	time.Sleep(5 * time.Second)
	// both addresses of the name must be in the table (the probe alone proves nothing about the second)
	dump := s.kamcmd("htable.dump", "dnstrusted")
	if !strings.Contains(dump, "10.9.9.1") || !strings.Contains(dump, "127.0.0.1") {
		t.Fatalf("every address of the name must be stored, the table holds:\n%s", dump)
	}
	if got := s.probe("acl-invite"); !strings.Contains(got, "trunk=INVITE") {
		t.Fatalf("every address of the name must be trusted, and the name retried until it resolved, got %q", got)
	}
}

// An address that is banned before its name resolves is released once it is trusted.
func TestAnAddressThatBecomesTrustedAfterBeingBannedIsReleased(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.AllowedSources = []string{"late.test"} }
	s := startSBCConfig(t, cfg, nil)
	_ = s.probe("flood-unknown") // the attacker (127.0.0.1) is unknown and banned
	if out, err := s.exec("sh", "-c", `printf '127.0.0.1 late.test\n' >> /etc/hosts`); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	time.Sleep(5 * time.Second)
	if got := s.probe("acl-invite"); !strings.Contains(got, "trunk=INVITE") {
		t.Fatalf("an address that became trusted must not stay banned, got %q", got)
	}
}

// A source trusted through a host name is as trusted as one listed by address: the unknown-source cap (here scaled
// down to nothing) must not touch it.
func TestAHostNameSourceIsNotSubjectToTheUnknownSourceCap(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.AllowedSources = []string{"localhost"} }
	s := startSBCConfig(t, cfg, func(f Files) { weaken(t, f, "> 2000)", "> 0)") })
	time.Sleep(5 * time.Second)
	if got := s.probe("acl-invite"); !strings.Contains(got, "trunk=INVITE") {
		t.Fatalf("an address trusted by host name must be routed even when unknown sources are capped, got %q", got)
	}
}

// A configuration must load whatever it lists: no single address, only host names, nothing at all.
func TestConfigurationsWithoutSingleAddressesStillLoad(t *testing.T) {
	cases := map[string]func(*config.Config){
		"nothing configured": func(c *config.Config) { c.Trunks, c.Routes = nil, nil },
		"hostname trunk only": func(c *config.Config) {
			c.Trunks = []config.Trunk{{Name: "pbx", Host: "pbx.example.com", Port: 5070, Transport: "tcp"}}
			c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "pbx"}}
		},
		"anyone plus a hostname trunk": func(c *config.Config) {
			c.Trunks = []config.Trunk{{Name: "pbx", Host: "pbx.example.com", Port: 5070, Transport: "tcp"}}
			c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "pbx"}}
			c.Security.AllowedSources = []string{"0.0.0.0/0"}
		},
		"allowed host names and networks only": func(c *config.Config) {
			// (a trunk is needed: a source that may call must have somewhere to send a call to 911)
			c.Trunks = []config.Trunk{{Name: "pbx", Host: "pbx.example.com", Port: 5070, Transport: "tcp"}}
			c.Routes = nil
			c.Security.AllowedSources = []string{"psap.example.com", "10.0.0.0/8"}
		},
	}
	for name, mutate := range cases {
		c := base()
		mutate(&c)
		if out := checkWithKamailio(t, mustRender(t, c)); !strings.Contains(out, "config file ok") {
			t.Errorf("%s: kamailio refused it:\n%s", name, out)
		}
	}
}

func TestAnyoneCanBeAllowedWhenTheOperatorSaysSo(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.AllowedSources = []string{"0.0.0.0/0"} }
	if got := startSBCConfig(t, cfg, nil).probe("acl-invite"); !strings.Contains(got, "trunk=INVITE") {
		t.Fatalf("0.0.0.0/0 must accept any source, got %q", got)
	}
}

func TestOverTheTrustedAggregateCapEverySourceKeepsItsOwnLimit(t *testing.T) {
	cfg := func(c *config.Config) {
		c.Security.AllowedSources = []string{"127.0.0.1"}
		c.Security.Limits = config.Limits{UnknownInvitePerSec: 1, TrustedInvitePerSec: 5, GlobalInvitePerSec: 12}
	}
	scale := func(f Files) { weaken(t, f, "> 20000)", "> 3)") } // the cap, scaled down so a probe can reach it
	got := startSBCConfig(t, cfg, scale).probe("flood-cap")
	if got != "admitted=5 other_refused=false" {
		t.Fatalf("a flooding source must stay at its own limit of 5 and leave the others their share, got %q", got)
	}
}

func TestToTaggedRequestsFromUnknownSourcesAreCountedAndBanned(t *testing.T) {
	for _, sc := range []string{"to-tagged-options", "to-tagged-maxfwd"} {
		got := startSBC(t, nil).probe(sc)
		var n int
		if _, err := fmt.Sscanf(got, "answered=%d", &n); err != nil || n > 30 {
			t.Errorf("%s: 60 requests must end in a ban after a few answers (workers race, so not exactly 5), got %q", sc, got)
		}
	}
	if os.Getenv("OSBC_IT_TOPOLOGY") == "1" {
		return // a to-tagged OPTIONS is not answered by the SBC with the hiding on, so the weakened check shows nothing
	}
	w := startSBC(t, func(f Files) {
		weaken(t, f, "if (!is_known_dlg()) {\n\t\t\troute(STRANGER);", "if (!is_known_dlg()) {\n\t\t\t$var(unused) = 1;")
	})
	var n int
	if got := w.probe("to-tagged-options"); func() bool { _, err := fmt.Sscanf(got, "answered=%d", &n); return err != nil || n < 55 }() {
		t.Fatalf("probe failed to detect To-tagged requests not being counted, got answered=%d", n)
	}
}

func TestABannedAddressCannotDrainTheCountersThroughARingingCall(t *testing.T) {
	got := startSBC(t, nil).probe("banned-bye")
	if got != "answered=0" {
		t.Fatalf("a banned address that guesses a ringing call's Call-ID and From-tag must get silence, got %q", got)
	}
}

func TestARetransmissionBeforeTheTransactionExistsIsNotCounted(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.Limits = config.Limits{TrustedInvitePerSec: 5} }
	s := startSBCConfig(t, cfg, nil)
	s.signalRTPEngine("STOP")
	defer s.signalRTPEngine("CONT")
	if got := s.probeAsyncFor(90*time.Second, "retransmit-slow")(); got != "x_got_503=false" {
		t.Fatalf("a retransmission of an INVITE still being processed must not be refused, got %q", got)
	}
}

// ---- the emergency class ----------------------------------------------------------------

func emergencyCfg(limit, cap int, mode string, allowed ...string) func(*config.Config) {
	return func(c *config.Config) {
		c.Security.Limits = config.Limits{UnknownInvitePerSec: 1, TrustedInvitePerSec: limit, GlobalInvitePerSec: 1000}
		c.Security.AllowedSources = allowed
		// The per-source limit equals the cap here, so the tests that exercise the cap see the cap and nothing else.
		c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: cap, MaxPerSourcePerSec: cap, TrustedFrom: mode}
	}
}

func busyOf(got string) string {
	for _, f := range strings.Fields(got) {
		if v, ok := strings.CutPrefix(f, "busy="); ok {
			return v
		}
	}
	return "?"
}

func TestEmergencyConfigurationPassesKamailioCheck(t *testing.T) {
	c := emergencyConfig()
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	checkWithKamailio(t, f)
	c.Emergency.TrustedFrom = config.EmergencyFromTrunksAndAllowed
	c.Security.AllowedSources = []string{"192.0.2.0/24", "192.0.2.9"}
	if f, err = KamailioFor(c, nenaLicense()); err != nil {
		t.Fatal(err)
	}
	checkWithKamailio(t, f)
}

// Each marker form makes an INVITE from a trunk exempt from the per-source limit (8 a second here); each look-alike
// is limited like any other INVITE.
func TestEmergencyMarkersFromATrunkAreExemptFromTheLimit(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, ""), nil)
	for _, v := range []string{"urn", "urn-sub", "urn-upper", "urn-param", "rph", "rph-upper", "rph-list", "rph-emergency", "rph-second-header", "priority", "priority-upper", "priority-second", "number", "number-context"} {
		if got := s.probe("emerg-" + v); busyOf(got) != "0" {
			t.Errorf("marker %q: the INVITEs were limited (%s)", v, got)
		}
	}
	for _, v := range []string{"none", "urn-x", "urn-prefixed", "urn-in-user", "subject", "display-name", "rph-other", "rph-param", "rph-quoted", "priority-urgent", "priority-param", "number-near", "number-plus", "number-host", "bad-ruri"} {
		if got := s.probe("emerg-" + v); busyOf(got) == "0" || busyOf(got) == "?" {
			t.Errorf("look-alike %q was treated as an emergency marker (%s)", v, got)
		}
	}
}

func TestEmergencyCallsAndRegularCallsDoNotStarveEachOther(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, ""), nil)
	got := s.probe("emerg-starve")
	if got != "emergency_busy=0 regular_busy=0" {
		t.Fatalf("20 emergency INVITEs must not use up the regular limit of 8 (6 regular sent): %s", got)
	}
}

func TestEmergencyCallsHaveACapOfTheirOwn(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 10, ""), nil)
	got := s.probe("emerg-cap")
	b, _ := strconv.Atoi(busyOf(got))
	if b < 10 || !strings.Contains(got, "retryafter=true") {
		t.Fatalf("25 emergency INVITEs against a cap of 10 must be refused with Retry-After beyond it: %s", got)
	}
	if got := s.probe("normal-call"); got != "OK" {
		t.Fatalf("regular calls must still work after the emergency cap was hit: %s", got)
	}
}

func TestEmergencyMarkersFromANonTrunkAreIgnoredByDefault(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, "", "127.0.0.1"), nil)
	if got := s.probe("emerg-allowed-urn"); busyOf(got) == "0" || busyOf(got) == "?" {
		t.Fatalf("an allowed source is not a trunk: its marker must not exempt it (%s)", got)
	}
	w := startSBCConfig(t, emergencyCfg(8, 200, config.EmergencyFromTrunksAndAllowed, "127.0.0.1"), nil)
	if got := w.probe("emerg-allowed-urn"); busyOf(got) != "0" {
		t.Fatalf("with trusted_from=trunks_and_allowed an allowed source's marker must exempt it (%s)", got)
	}
}

func TestEmergencyMarkerFromAnUnknownSourceChangesNothing(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, ""), nil) // 127.0.0.1 is neither a trunk nor allowed
	got := s.probe("acl-invite")
	if !strings.Contains(got, "403") {
		t.Fatalf("an unknown source is refused as before: %s", got)
	}
}

func TestEmergencyDetectionIsTestedByMutation(t *testing.T) {
	cfg := emergencyCfg(8, 10, "")
	// the trunk check removed: an allowed source's marker would exempt it
	acfg := emergencyCfg(8, 200, "", "127.0.0.1")
	w := startSBCConfig(t, acfg, func(f Files) { weaken(t, f, "if ($var(esrc) == 0) {", "if (false) {") })
	if got := w.probe("emerg-allowed-urn"); busyOf(got) != "0" {
		t.Errorf("the eligibility test did not notice the source check being removed: %s", got)
	}
	// the exemption removed: markers no longer help
	x := startSBCConfig(t, cfg, func(f Files) { weaken(t, f, "if ($var(emerg) == 1) {", "if (false) {") })
	if got := x.probe("emerg-urn"); busyOf(got) == "0" {
		t.Errorf("the marker test did not notice the exemption being removed: %s", got)
	}
}

// The control for the marker test above: the same marker from an allowed source that is not a trunk must be limited,
// otherwise "not limited" could also mean "dropped before it was counted".
func TestEveryMarkerFromANonTrunkIsIgnored(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, "", "127.0.0.1"), nil)
	for _, v := range []string{"urn", "urn-sub", "rph", "rph-list", "rph-second-header", "priority", "priority-second"} {
		if got := s.probe("emerg-allowed-" + v); busyOf(got) == "0" || busyOf(got) == "?" {
			t.Errorf("marker %q from a non-trunk was honoured (%s)", v, got)
		}
	}
}

// A dialled 911 is not a marker: from any trusted source it is never held back by the limits of regular calls (docs/EMERGENCY.md, "A call to 911 is always routed").
func TestADialled911FromAnAllowedSourceIsNotLimited(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, "", "127.0.0.1"), nil)
	for _, v := range []string{"number", "number-context"} {
		if got := s.probe("emerg-allowed-" + v); busyOf(got) != "0" {
			t.Errorf("a call to 911 (%s) from an allowed source was refused by a limit (%s)", v, got)
		}
	}
	// by the guarantee, not as a call of the licensed class: this source may not mark calls
	if n := s.stat("emergency_admitted"); n != 0 {
		t.Errorf("%d calls of a source that may not mark calls were admitted to the emergency class", n)
	}
	w := startSBCConfig(t, emergencyCfg(8, 200, "", "127.0.0.1"), func(f Files) { weaken(t, f, "if ($var(g911) == 1) {\n\t\t$var(k)", "if (false) {\n\t\t$var(k)") })
	if got := w.probe("emerg-allowed-number"); busyOf(got) == "0" || busyOf(got) == "?" {
		t.Errorf("the probe does not see the guarantee removed: %s", got)
	}
}

// The number called is read from the text of the Request-URI (route[CDR_RUSER]); it is what Kamailio's parser gives, for every form the parser takes.
func TestTheRecordsNumberIsTheParsedOne(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(100, 200, ""), func(f Files) {
		weaken(t, f, "\troute(CDR_ENTRY);\n", "\troute(CDR_ENTRY);\n\tif (is_method(\"INVITE\") && $ru =~ \"^(sips?|tel):\") {\n\t\txlog(\"L_INFO\", \"RUSER uri=$ru parsed=$rU text=$var(cdr_oru) end\\n\");\n\t}\n")
	})
	if got := s.probe("emerg-quiet"); got != "sent" {
		t.Fatal(got)
	}
	time.Sleep(time.Second)
	log, err := os.ReadFile(filepath.Join(s.dir, "kamailio.log"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`RUSER uri=(\S+) parsed=(\S+) text=(\S*) end`).FindAllStringSubmatch(string(log), -1) {
		uri, want, got := m[1], m[2], m[3]
		if want == "<null>" { // no user: the whole URI is kept
			want = uri
		}
		if got != want {
			t.Errorf("%s: the record has %q, the parser %q", uri, got, want)
		}
		seen[got] = true
	}
	for _, want := range []string{"15551234567", "911", "sip:911;transport=udp", "912", "913", "914"} {
		if !seen[want] {
			t.Errorf("no INVITE to %q was read: %v", want, seen)
		}
	}
}

func TestOneEligibleSourceCannotUseUpTheCapOfTheOthers(t *testing.T) {
	cfg := func(c *config.Config) {
		emergencyCfg(8, 200, config.EmergencyFromTrunksAndAllowed, "127.0.0.1")(c)
		c.Emergency.MaxPerSourcePerSec = 10
	}
	s := startSBCConfig(t, cfg, nil)
	got := s.probe("emerg-persource")
	if !strings.Contains(got, "other_busy=0") || strings.Contains(got, "flooder_busy=0") {
		t.Fatalf("the flooding source must be limited to its own 10 a second and must not starve the other source: %s", got)
	}
	w := startSBCConfig(t, cfg, func(f Files) { weaken(t, f, "if ($var(cnt) > 10) {", "if (false) {") })
	if got := w.probe("emerg-persource"); !strings.Contains(got, "flooder_busy=0") {
		t.Errorf("the per-source test did not notice the sub-limit being removed: %s", got)
	}
}

func TestAnAllowedCIDRCanMarkEmergencyCallsWhenConfigured(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 200, config.EmergencyFromTrunksAndAllowed, "127.0.0.0/24"), nil)
	if got := s.probe("emerg-allowed-urn"); busyOf(got) != "0" {
		t.Fatalf("an allowed /24 that contains the sender must be eligible in trunks_and_allowed mode: %s", got)
	}
}

func TestEmergencyCountersAreVisible(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(8, 10, ""), nil)
	_ = s.probe("emerg-cap")
	admitted, err := s.exec("kamcmd", "htable.get", "stats", "emergency_admitted")
	if err != nil || !strings.Contains(admitted, "value: 10") {
		t.Errorf("emergency_admitted = %q (%v), want 10 (the cap)", admitted, err)
	}
	refused, err := s.exec("kamcmd", "htable.get", "stats", "emergency_refused_source")
	if err != nil || !strings.Contains(refused, "value: 15") {
		t.Errorf("emergency_refused_source = %q (%v), want 15 (the per-source limit equals the cap here)", refused, err)
	}
}

// The cap is shared by all sources: two eligible sources, each under its own sub-limit, are together over it.
func TestTheEmergencyCapIsSharedByAllSources(t *testing.T) {
	cfg := func(c *config.Config) {
		emergencyCfg(8, 6, config.EmergencyFromTrunksAndAllowed, "127.0.0.1")(c)
		c.Emergency.MaxPerSourcePerSec = 5
	}
	s := startSBCConfig(t, cfg, nil)
	if got := s.probe("emerg-pair"); busyOf(got) != "4" {
		t.Fatalf("10 emergency INVITEs against a cap of 6 must leave exactly 4 refused: %s", got)
	}
	w := startSBCConfig(t, cfg, func(f Files) { weaken(t, f, "if ($var(cnt) > 6) {", "if (false) {") })
	if got := w.probe("emerg-pair"); busyOf(got) != "0" {
		t.Errorf("the cap test did not notice the cap being removed: %s", got)
	}
}

// Kamailio logs an ERROR for a transformation applied to a header that is not there, and for the parsed
// Request-URI of a message it cannot parse, on every packet, before any rate limit. The marker route must be silent
// for plain INVITEs, markers and look-alikes alike.
func TestTheMarkerRouteLogsNoScriptErrors(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(100, 200, ""), nil)
	if got := s.probe("emerg-quiet"); got != "sent" {
		t.Fatal(got)
	}
	_, _ = s.exec("sh", "-c", `for d in /proc/[0-9]*; do read -r c < $d/comm; [ "$c" = kamailio ] && kill -TERM ${d#/proc/}; done; true`)
	time.Sleep(2 * time.Second)
	log, err := os.ReadFile(filepath.Join(s.dir, "kamailio.log"))
	if err != nil {
		t.Fatal(err)
	}
	var bad []string
	for _, l := range strings.Split(string(log), "\n") {
		if strings.Contains(l, "ERROR") || strings.Contains(l, "lval_") || strings.Contains(l, "rval_") || strings.Contains(l, "non existing") || strings.Contains(l, "failed to parse the R-URI") {
			bad = append(bad, l)
		}
	}
	if len(bad) > 0 {
		t.Fatalf("%d script error lines, first: %s", len(bad), bad[0])
	}
	if !strings.Contains(string(log), "emergency INVITE") {
		t.Errorf("the markers were never seen: the test proves nothing without them")
	}
}

// The image installs the license texts of what it ships (the Kamailio package installs none, and the Duktape engine
// compiled into its JavaScript module requires its MIT notice to accompany copies).
func TestTheImageCarriesItsLicenseTexts(t *testing.T) {
	want := map[string]string{
		"kamailio-COPYING":        "The GPL applies to this copy of Kamailio software",
		"duktape-LICENSE.txt":     "Permission is hereby granted, free of charge",
		"rtpengine-LICENSE":       "Version 3, 29 June 2007",
		"LICENSE":                 "GNU AFFERO GENERAL PUBLIC LICENSE",
		"NOTICE":                  "support@tftsr.com",
		"THIRD_PARTY_LICENSES.md": "Duktape",
		"README.md":               "Kamailio",
	}
	for file, marker := range want {
		out, err := run(60*time.Second, ".", nil, "docker", "run", "--rm", "--network=none", "--cap-drop=ALL", "--read-only", "--entrypoint", "cat", testimage.SBC(), "/usr/share/licenses/osbc/"+file)
		if err != nil {
			t.Errorf("%s is not in the image: %v: %s", file, err, out)
			continue
		}
		if !strings.Contains(out, marker) {
			t.Errorf("%s in the image does not contain %q", file, marker)
		}
	}
}

// The probe above must be able to fail: with the exemption for an INVITE whose call slot already holds its branch
// taken out, the retransmission is counted as a seventh INVITE in the second and refused, and the probe has to say so.
func TestProbeDetectsARetransmissionBeingCounted(t *testing.T) {
	cfg := func(c *config.Config) { c.Security.Limits = config.Limits{TrustedInvitePerSec: 5} }
	s := startSBCConfig(t, cfg, func(f Files) {
		weaken(t, f, `if ($via0(branch) != $null && $sht(calls=>$var(fk)) != $null && $sht(calls=>$var(fk)) == $via0(branch)) {`, `if (false) {`)
	})
	s.signalRTPEngine("STOP")
	defer s.signalRTPEngine("CONT")
	if got := s.probeAsyncFor(90*time.Second, "retransmit-slow")(); got != "x_got_503=true" {
		t.Fatalf("probe failed to detect a retransmission being counted against the limit, got %q", got)
	}
}

// The SDP in a multipart the media relay cannot read by itself (multipart/alternative, multipart/related, a multipart inside the top-level one) is anchored all the same,
// in the request and in the answer, and every byte outside the SDP part crosses as it was sent (the parts, their headers, the boundaries, the Content-Type).
func TestNestedMultipartSDPIsAnchoredAndTheRestOfTheBodyKeptByteForByte(t *testing.T) {
	for _, shape := range []string{"mixed", "alt", "related", "mixed-alt"} {
		got := startSBC(t, nil).probe("nested-" + shape)
		for _, want := range []string{"trunk=INVITE", "cl=true", "anchored=true", "kept=true", "ct=true", "answer_anchored=true", "answer_kept=true", "answer_ct=true"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", shape, got, want)
			}
		}
	}
}

// An early answer (a 183 with the SDP in a multipart) is anchored and kept in the same way as the final one.
func TestNestedMultipartSDPInA183IsAnchoredAndTheRestOfTheBodyKept(t *testing.T) {
	for _, shape := range []string{"p183-alt", "p183-related", "p183-mixed-alt"} {
		got := startSBC(t, nil).probe("nested-" + shape)
		for _, want := range []string{"trunk=INVITE", "answer_anchored=true", "answer_kept=true", "answer_ct=true"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", shape, got, want)
			}
		}
	}
}

// What the SBC does not read with certainty is refused as before: more multiparts than it follows, and two SDP parts.
func TestNestedMultipartThatIsTooDeepOrCarriesTwoSDPsIsRefused(t *testing.T) {
	for _, shape := range []string{"deep", "two-sdp", "pre-leak", "pre-cand"} {
		got := startSBC(t, nil).probe("nested-" + shape)
		if !strings.Contains(got, "trunk=none") || (!strings.Contains(got, "SIP/2.0 488") && !strings.Contains(got, "SIP/2.0 503")) {
			t.Errorf("%s: %q", shape, got)
		}
	}
}

// Mutation: without the step that hands the relay the SDP alone, a multipart/alternative is refused as it was, so the probe above does see the difference.
func TestProbeDetectsNestedMultipartNotBeingHandedOverAlone(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "route(MP_FLATTEN);\n\t\t\tif ($var(mpbad) == 0 && rtpengine_manage(\"$var(rtpflags)\")) {", "if (rtpengine_manage(\"$var(rtpflags)\")) {")
	})
	if got := s.probe("nested-alt"); !strings.Contains(got, "trunk=none") {
		t.Fatalf("probe failed to detect the SDP not being handed over alone, got %q", got)
	}
}

// A part beside the SDP crosses as it was sent, an address or a candidate in it included (owner decision 2026-12-16): at the start of a call and inside it.
func TestAnAddressInAnotherPartCrossesWithOnlyTheSDPRewritten(t *testing.T) {
	s := startSBC(t, nil)
	for _, shape := range []string{"alt-cand"} {
		for probe, wants := range map[string][]string{
			"nested-reinvite:" + shape: {"trunk=INVITE", "anchored=true", "kept=true"},
			"nested-lateack:" + shape:  {"trunk=ACK", "anchored=true", "kept=true"},
		} {
			got := s.probe(probe)
			for _, want := range wants {
				if !strings.Contains(got, want) {
					t.Errorf("%s: %q lacks %q", probe, got, want)
				}
			}
		}
	}
	for _, shape := range []string{"alt-cand"} {
		got := startSBC(t, nil).probe("nested-" + shape)
		if !strings.Contains(got, "trunk=INVITE cl=true anchored=true kept=true ct=true") || !strings.Contains(got, "answer_anchored=true answer_kept=true") {
			t.Errorf("%s: %q", shape, got)
		}
	}
}

// A part with a connection line is the exception: a far side could take it for the SDP, so it is still refused.
func TestAConnectionLineInAnotherPartIsStillRefused(t *testing.T) {
	for _, shape := range []string{"alt-leak", "alt-nbsp", "alt-vt"} {
		got := startSBC(t, nil).probe("nested-reinvite:" + shape)
		if !strings.Contains(got, "trunk=none") || !strings.Contains(got, "SIP/2.0 488") {
			t.Errorf("%s: %q", shape, got)
		}
	}
}

// An address (or a candidate) outside the SDP and the other parts does not cross in an answer either: the caller is given a media-less SDP (or none), never the address.
func TestAnAddressInThePreambleOfAnAnswerDoesNotReachTheCaller(t *testing.T) {
	got := startSBC(t, nil).probe("nested-reply-leak")
	// the caller is given a 200 with a media-less SDP (the answer is not relayed as it came), and never the address
	if !strings.Contains(got, "trunk=INVITE") || !strings.Contains(got, "answer_leak=false") || !strings.Contains(got, "answer_anchored=false") {
		t.Fatalf("%q", got)
	}
}

// The same holds inside a call: a re-INVITE and an UPDATE that carry the SDP in a nested multipart are anchored in the request and in the answer, and every
// byte outside the SDP part crosses as sent. (The initial INVITE is tested above.)
func TestNestedMultipartSDPInAReinviteAndAnUpdateIsAnchoredAndKept(t *testing.T) {
	for _, method := range []string{"reinvite", "update"} {
		s := startSBC(t, nil)
		for _, shape := range []string{"alt", "related", "mixed-alt", "mixed"} {
			got := s.probe("nested-" + method + ":" + shape)
			for _, want := range []string{"trunk=", "cl=true", "anchored=true", "kept=true", "ct=true", "answer_anchored=true", "answer_kept=true", "answer_ct=true"} {
				if !strings.Contains(got, want) {
					t.Errorf("%s %s: %q lacks %q", method, shape, got, want)
				}
			}
			if method == "update" && !strings.Contains(got, "trunk=UPDATE") || method == "reinvite" && !strings.Contains(got, "trunk=INVITE") {
				t.Errorf("%s %s: wrong request on the trunk side: %q", method, shape, got)
			}
		}
	}
}

// What is refused at the start of a call is refused inside it too, before the relay has applied the new offer: the call's media session and its endpoint stay as
// they were (the re-INVITE offers another port, 40010, which must never reach the relay).
func TestNestedMultipartInADialogThatIsAmbiguousIsRefusedAndTheRelayIsUntouched(t *testing.T) {
	s := startSBC(t, nil)
	// shape: the answer the SBC gives (the ones that are too deep to follow are a 503 by the relay, the others a 488)
	for shape, want := range map[string]string{"two-sdp": "SIP/2.0 488", "deep": "SIP/2.0 503", "pre-leak": "SIP/2.0 488", "pre-cand": "SIP/2.0 488", "pre-nbsp": "SIP/2.0 488", "pre-vt": "SIP/2.0 488"} {
		for _, method := range []string{"reinvite", "update"} {
			got := s.probe("nested-" + method + ":" + shape)
			if !strings.Contains(got, "trunk=none") || !strings.Contains(got, "media=alive") || !strings.Contains(got, "moved=false") || !strings.Contains(got, want) {
				t.Errorf("%s %s: %q", method, shape, got)
			}
		}
	}
}

// Mutation: without the step that hands the relay the SDP alone, the re-INVITE with a multipart/alternative is refused, so the probe sees the difference.
func TestProbeDetectsNestedMultipartInAReinviteNotBeingHandedOverAlone(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weaken(t, f, "route(MP_FLATTEN);\n\t\t\tif ($var(mpbad) == 0 && rtpengine_manage(\"$var(rtpflags)\")) {", "if (rtpengine_manage(\"$var(rtpflags)\")) {")
	})
	if got := s.probe("nested-reinvite:alt"); !strings.Contains(got, "trunk=none") {
		t.Fatalf("probe failed to detect the SDP not being handed over alone in a re-INVITE, got %q", got)
	}
}

// Mutation: when the check of the bytes around the SDP is switched off, a connection line in another part reaches the relay (the offer is applied) and is refused
// only after it, so the probe sees the relay moved. Without the mutation it never does.
func TestProbeDetectsTheRelayTakingAnOfferThatIsRefusedAfterIt(t *testing.T) {
	s := startSBC(t, func(f Files) {
		weakenJS(t, f, "if (edgeBad(mpScreened(body, 0, r.pre.length, extra)) || edgeBad(mpScreened(body, end, body.length, extra))) {", "if (false) {")
	})
	if got := s.probe("nested-reinvite:pre-leak"); !strings.Contains(got, "moved=true") {
		t.Fatalf("probe failed to detect the relay applying a refused offer, got %q", got)
	}
}

// A late-offer call: the trunk's 200 carries the offer and the caller's ACK carries the answer, here in a nested multipart. The ACK's SDP is the caller's real
// media address: it must reach the relay (which learns the caller's port) and the trunk as the relay's address, with the rest of the body kept byte for byte.
func TestNestedMultipartSDPInTheACKOfALateOfferCallIsAnchoredAndKept(t *testing.T) {
	s := startSBC(t, nil)
	for _, shape := range []string{"alt", "related", "mixed-alt", "mixed"} {
		got := s.probe("nested-lateack:" + shape)
		for _, want := range []string{"trunk=ACK", "moved40000=true", "cl=true", "anchored=true", "kept=true", "ct=true"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", shape, got, want)
			}
		}
	}
}

// What is refused in an offer or an answer is refused in the ACK of a late-offer call too: it does not reach the trunk and the relay is not given the caller's
// address (not even for a moment: a check after the relay would still leave the relay moved). The ACK gets no reply, so the media being alive and the relay
// not moved are the evidence; the same SBC run answers the good shapes above.
func TestAnAmbiguousNestedBodyInTheACKOfALateOfferCallIsNotRelayedAndTheRelayIsUntouched(t *testing.T) {
	s := startSBC(t, nil)
	for _, shape := range []string{"two-sdp", "deep", "pre-leak", "pre-cand", "pre-nbsp", "pre-vt"} {
		got := s.probe("nested-lateack:" + shape)
		for _, want := range []string{"trunk=none", "media=alive", "moved40000=false", "moved40002=false"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", shape, got, want)
			}
		}
	}
}

// The same in the PRACK of a reliable 183 that carried the offer (a late-offer call with 100rel); a PRACK is answered, so the refusal is checked too.
func TestNestedMultipartSDPInAPRACKIsAnchoredAndKeptAndAnAmbiguousOneIsNotRelayed(t *testing.T) {
	s := startSBC(t, nil)
	for _, shape := range []string{"alt", "related", "mixed-alt", "mixed"} {
		got := s.probe("nested-prack:" + shape)
		for _, want := range []string{"trunk=PRACK", "moved40000=true", "cl=true", "anchored=true", "kept=true", "ct=true"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", shape, got, want)
			}
		}
	}
	for _, shape := range []string{"two-sdp", "deep", "pre-leak", "pre-cand", "pre-nbsp", "pre-vt"} {
		got := s.probe("nested-prack:" + shape)
		for _, want := range []string{"trunk=none", "media=alive", "moved40000=false", "moved40002=false"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", shape, got, want)
			}
		}
		if !strings.Contains(got, `caller="SIP/2.0 488`) && !strings.Contains(got, `caller="SIP/2.0 503`) {
			t.Errorf("%s: the PRACK was not refused with a 488 or a 503: %q", shape, got)
		}
	}
}

// The configuration of a node of a pair, with the replication of calls, is accepted by the real Kamailio.
func TestRenderedConfigOfANodeOfAPairPassesKamailioCheck(t *testing.T) {
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	checkWithKamailio(t, f)
}

// shortNoACK brings back a timer for a missing ACK, which the shipped script has none of: what is left of a dialog that the timer of the dialog module ends.
func shortNoACK(t *testing.T) func(Files) {
	return func(f Files) {
		weaken(t, f, `modparam("dialog", "noack_timeout", 315360000)`, `modparam("dialog", "noack_timeout", 60)`)
	}
}

// An answered call whose ACK never comes is not ended by the SBC: the side that answered sends a BYE itself (RFC 3261 13.3.1.4), and until then its media stays.
func TestACallWithoutAnACKIsNotEndedByTheSBC(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about three minutes")
	}
	s := startSBC(t, nil)
	result := s.probeAsyncFor(260*time.Second, "lateoffer-noack")
	s.waitFor("answered", 20*time.Second)
	time.Sleep(175 * time.Second)
	if n := len(s.dialogStates()); n != 1 || s.callSlots() != 1 {
		t.Errorf("%d dialogs, %d slots", n, s.callSlots())
	}
	s.signal("go")
	if got := result(); got != "calls=1" {
		t.Errorf("the media of the call: %q", got)
	}
}
