// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
)

func me(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func stopped(string, ...string) ([]byte, error) { return []byte("ActiveState=inactive\n"), nil }

func TestTheHelperQuiescesWhatTheSpoolAsksAndSaysSoInTheJournal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, state := t.TempDir(), t.TempDir()
	args := []string{"run", "-spool", dir, "-owner", me(t), "-root", root, "-state-dir", state}
	done := make(chan error, 1)
	go func() {
		done <- (&applyspool.Client{Dir: dir, Timeout: 2 * time.Minute, Poll: 5 * time.Millisecond}).Quiesce(486)
	}()
	var out, errs bytes.Buffer
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, applyspool.RequestFile)); err == nil {
			if code := run(args, &out, &errs, stopped); code != 0 {
				t.Fatalf("%d %s", code, errs.String())
			}
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if code, err := deploy.ReadMaintenance(root); err != nil || code != 486 {
		t.Errorf("%d %v", code, err)
	}
	if !strings.Contains(out.String(), "quiesce 486 done") {
		t.Errorf("journal: %q", out.String())
	}
}

func TestBadUsageIsRefused(t *testing.T) {
	for _, args := range [][]string{nil, {"run"}, {"run", "-spool", "x"}, {"run", "-owner", "x"}, {"other"}} {
		var out, errs bytes.Buffer
		if code := run(args, &out, &errs, stopped); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func asRoot(t *testing.T, uid int) {
	t.Helper()
	old := geteuid
	geteuid = func() int { return uid }
	t.Cleanup(func() { geteuid = old })
}

// A resume on the host waits for a quiesce that is still being made: one that went ahead could be undone by it a moment later.
func TestAResumeOnTheHostWaitsForAQuiesceThatIsRunning(t *testing.T) {
	asRoot(t, 0)
	root, state := t.TempDir(), t.TempDir()
	unlock, err := deploy.LockPair(root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		var out, errs bytes.Buffer
		done <- run([]string{"resume", "-root", root, "-state-dir", state}, &out, &errs, stopped)
	}()
	// longer than the 10 s a request from the spool waits
	select {
	case <-done:
		t.Fatal("did not wait")
	case <-time.After(11 * time.Second):
	}
	unlock()
	if code := <-done; code != 0 {
		t.Errorf("%d", code)
	}
}

func TestTheResumeOnTheHostIsForRoot(t *testing.T) {
	asRoot(t, 1000)
	var out, errs bytes.Buffer
	if code := run([]string{"resume", "-root", t.TempDir(), "-state-dir", t.TempDir()}, &out, &errs, stopped); code != 1 || !strings.Contains(errs.String(), "root") {
		t.Errorf("%d %q", code, errs.String())
	}
}

// The helper answers before its unit is killed, and the management service waits longer than that.
func TestTheLimitsOfTheHelperAreInOrder(t *testing.T) {
	m := regexp.MustCompile(`(?m)^TimeoutStartSec=(\d+)$`).FindStringSubmatch(shipped(t, "osbc-maint.service"))
	if m == nil {
		t.Fatal("no limit")
	}
	limit, _ := strconv.Atoi(m[1])
	// two requests can be handled in one start, each at most about 100 s
	if limit < 240 || time.Duration(limit)*time.Second >= applyspool.MaintTimeout {
		t.Errorf("the unit allows %d s, the service waits %s", limit, applyspool.MaintTimeout)
	}
}

// Root on the host can end a quiesce without the management service, which may be what is broken.
func TestRootCanResumeWithoutTheManagementService(t *testing.T) {
	asRoot(t, 0)
	root, state := t.TempDir(), t.TempDir()
	if err := deploy.SetMaintenance(root, 503); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := run([]string{"resume", "-root", root, "-state-dir", state}, &out, &errs, stopped); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	if code, err := deploy.ReadMaintenance(root); err != nil || code != 0 || !strings.Contains(out.String(), "resume done") {
		t.Errorf("%d %v %q", code, err, out.String())
	}
}

func shipped(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "sbc", name)) //nolint:gosec // a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// What the image needs for the helper to be reachable and able to do its two things, and no more.
func TestTheImageShipsTheHelper(t *testing.T) {
	unit := shipped(t, "osbc-maint.service")
	for _, want := range []string{
		"ExecStart=/usr/sbin/osbc-maint run -spool /var/spool/osbc-maint -owner osbc\n",
		"SupplementaryGroups=osbc kamailio\n",                                                                   // the spool and the control socket
		"ReadWritePaths=-/etc/kamailio/dbtext /var/spool/osbc-maint -/var/lib/osbc-maint -/run/osbc-shutdown\n", // a resume must start even if one is gone
		"IPAddressAllow=127.0.0.0/8\n", "RestrictNetworkInterfaces=lo\n",                                        // the local loopback, for the relay, and no other network
		"CapabilityBoundingSet=\n", "NoNewPrivileges=yes\n", "IPAddressDeny=any\n", "ProtectSystem=strict\n", "RestrictAddressFamilies=AF_UNIX AF_INET\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("the unit lacks %q", want)
		}
	}
	if p := shipped(t, "osbc-maint.path"); !strings.Contains(p, "PathExists=/var/spool/osbc-maint/request.json\n") {
		t.Errorf("%s", p)
	}
	tmp := shipped(t, "osbc-tmpfiles.conf")
	for _, want := range []string{"\nd /etc/kamailio/dbtext 0755 root root -\n", "\nd /var/spool/osbc-maint 2770 osbc osbc -\n", "\nd /var/lib/osbc-maint 0755 root root -\n"} {
		if !strings.Contains(tmp, want) {
			t.Errorf("tmpfiles lacks %q", want)
		}
	}
	c, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"./cmd/osbc-maint", "/out/osbc-maint", "packaging/sbc/osbc-maint.service", "packaging/sbc/osbc-maint.path",
		"/usr/sbin/osbc-maint", "/usr/lib/systemd/system/osbc-maint.service", "/usr/lib/systemd/system/osbc-maint.path"} {
		if !strings.Contains(c, want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
}

func TestTheHelperKnowsWhoseStatusFileTheHAServiceWrites(t *testing.T) {
	// the user does not exist on a test host: the answer is an error, and the helper then refuses to quiesce a node of a pair
	if _, err := haOwner(); err == nil {
		t.Skip("a user osbc-ha exists on this host")
	}
}

// The console of the SBC refuses new calls with it, also when the management service is broken.
func TestRootCanQuiesceWithoutTheManagementService(t *testing.T) {
	asRoot(t, 0)
	root, state := t.TempDir(), t.TempDir()
	if err := deploy.SetMaintenance(root, 0); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := run([]string{"quiesce", "-code", "480", "-root", root, "-state-dir", state}, &out, &errs, stopped); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	if code, err := deploy.ReadMaintenance(root); err != nil || code != 480 {
		t.Errorf("%d %v", code, err)
	}
	for _, args := range [][]string{{"quiesce", "-code", "200"}, {"quiesce", "-code", "x"}, {"quiesce", "now"}, {"resume", "-code", "503"}} {
		if code := run(append(args, "-root", root, "-state-dir", state), &out, &errs, stopped); code == 0 {
			t.Errorf("%q was taken", args)
		}
	}
	asRoot(t, 1000)
	if code := run([]string{"quiesce", "-root", root, "-state-dir", state}, &out, &errs, stopped); code != 1 {
		t.Errorf("%d", code)
	}
}
