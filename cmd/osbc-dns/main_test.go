// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if f := os.Getenv("OSBC_DNS_TEST_FILE"); f != "" { // this binary as the program, for TestARunThatHangsIsGivenUp
		limit = 300 * time.Millisecond
		os.Exit(run([]string{"run", f}))
	}
	os.Exit(m.Run())
}

// The one timer process waits for the program: a run that hangs (here on a file nobody writes to) ends by itself.
func TestARunThatHangsIsGivenUp(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "osbc-dns.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, os.Args[0]) //nolint:gosec // this test itself
	c.Env = append(os.Environ(), "OSBC_DNS_TEST_FILE="+fifo)
	out, err := c.CombinedOutput()
	if ctx.Err() != nil || c.ProcessState.ExitCode() != 1 {
		t.Errorf("%v %v: %s", ctx.Err(), err, out)
	}
	if limit != 150*time.Second {
		t.Errorf("the limit is %v: the timer process gives up after 170 s", limit)
	}
}

// Two services on one host (kamailio@NAME) must not take each other's names out of one file or fill each other's tables, and a name of an instance never leaves the
// directories.
func TestEachInstanceHasItsOwnFilesAndSocket(t *testing.T) {
	const disk, run = "/var/lib/osbc-dns/", "/run/kamailio"
	for instance, want := range map[string]paths{
		"":          {disk + "addresses.json", run + "/osbc-dns.json", "unix:" + run + "/kamailio_ctl"},
		"two":       {disk + "instance-two/addresses.json", run + "-two/osbc-dns.json", "unix:" + run + "-two/kamailio_ctl"},
		"../../etc": {disk + "instance-etc/addresses.json", run + "-etc/osbc-dns.json", "unix:" + run + "-etc/kamailio_ctl"},
		"..":        {disk + "instance-../addresses.json", run + "-../osbc-dns.json", "unix:" + run + "-../kamailio_ctl"},
	} {
		if got := pathsOf(instance); got != want {
			t.Errorf("%q: %+v", instance, got)
		}
	}
}

func TestAWrongCallEndsAtOnce(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "osbc-dns.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want int
	}{{nil, 2}, {[]string{"run"}, 2}, {[]string{"look", bad}, 2}, {[]string{"run", bad}, 1}, {[]string{"run", bad + ".none"}, 1}} {
		if got := run(c.args); got != c.want {
			t.Errorf("%v: %d, want %d", c.args, got, c.want)
		}
	}
}

func TestTheAddressesOfTheHostAreKnown(t *testing.T) {
	if got := own(); !slices.Contains(got, netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("%v", got)
	}
}
