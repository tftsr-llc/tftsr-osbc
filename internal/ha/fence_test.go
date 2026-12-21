// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

const testGUID = "1111aaaa-bbbb-cccc-dddd-eeeeffff0000"

type fakeIPMI struct {
	calls   [][]string
	extras  []*os.File
	guid    string // what "mc guid" answers; testGUID when empty
	guidErr error
	status  []string // what "power status" answers, in turn; the last one repeats
	offErr  error
	statErr error
}

func (f *fakeIPMI) run(_ context.Context, argv []string, extra *os.File) (string, error) {
	f.calls = append(f.calls, argv)
	f.extras = append(f.extras, extra)
	switch {
	case contains2(argv, "mc"):
		if f.guidErr != nil {
			return "", f.guidErr
		}
		g := f.guid
		if g == "" {
			g = testGUID
		}
		return "System GUID  : " + g + "\n", nil
	case contains2(argv, "off"):
		return "Chassis Power Control: Down/Off", f.offErr
	case contains2(argv, "status"):
		if f.statErr != nil {
			return "", f.statErr
		}
		s := f.status[0]
		if len(f.status) > 1 {
			f.status = f.status[1:]
		}
		return s, nil
	}
	return "", errors.New("unexpected")
}

func contains2(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func credFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	d := t.TempDir()
	p := filepath.Join(d, "bmc")
	if err := os.WriteFile(p, []byte("s3cret\n"), mode); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, mode)
	return p
}

func newFencer(t *testing.T, f *fakeIPMI) *Fencer {
	return &Fencer{Address: netip.MustParseAddr("192.0.2.50"), User: "fence", CredentialsFile: credFile(t, 0o600), SystemGUID: testGUID, Run: f.run, Pause: func(context.Context) error { return nil }}
}

func TestFencePowersTheNodeOffAndConfirmsItIsOff(t *testing.T) {
	f := &fakeIPMI{status: []string{"Chassis Power is on", "Chassis Power is on", "Chassis Power is off"}}
	fe := newFencer(t, f)
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err)
	}
	base := []string{"ipmitool", "-I", "lanplus", "-C", "17", "-L", "OPERATOR", "-H", "192.0.2.50", "-U", "fence", "-E", "-N", "2", "-R", "2"}
	if !reflect.DeepEqual(f.calls[0], append(append([]string{}, base...), "mc", "guid")) {
		t.Errorf("%q", f.calls[0])
	}
	if !reflect.DeepEqual(f.calls[1], append(append([]string{}, base...), "chassis", "power", "off")) {
		t.Errorf("%q", f.calls[1])
	}
	if !reflect.DeepEqual(f.calls[2], append(append([]string{}, base...), "chassis", "power", "status")) {
		t.Errorf("%q", f.calls[2])
	}
	for i, e := range f.extras {
		if e == nil {
			t.Errorf("call %d got no password file", i)
		}
	}
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), "s3cret") {
			t.Errorf("the password is on a command line: %q", c)
		}
	}
	if len(f.calls) != 5 { // the identity, the power off, then the status until it says off
		t.Errorf("%d calls", len(f.calls))
	}
}

func TestFenceFailsWhenThePowerStaysOnOrTheCommandFails(t *testing.T) {
	stuck := &fakeIPMI{status: []string{"Chassis Power is on"}}
	if err := newFencer(t, stuck).Fence(context.Background()); err == nil {
		t.Error("a node that stayed on was taken for fenced")
	}
	if len(stuck.calls) > 2+fenceChecks {
		t.Errorf("%d calls: the confirmation must be bounded", len(stuck.calls))
	}
	// the status decides: a power off whose answer was lost, or a chassis that was off already, is a fence; a power off that "worked" is not one if the status is on
	if err := newFencer(t, &fakeIPMI{offErr: errors.New("timeout"), status: []string{"Chassis Power is off"}}).Fence(context.Background()); err != nil {
		t.Errorf("a chassis that is confirmed off was not taken for fenced: %v", err)
	}
	if err := newFencer(t, &fakeIPMI{statErr: errors.New("no route"), status: []string{"x"}}).Fence(context.Background()); err == nil {
		t.Error("a status that cannot be read was taken for fenced")
	}
	for _, odd := range []string{"", "Chassis Power is off or maybe not", "Error: Unable to establish IPMI v2 / RMCP+ session", "power is off"} {
		if err := newFencer(t, &fakeIPMI{status: []string{odd}}).Fence(context.Background()); err == nil {
			t.Errorf("%q was taken for off", odd)
		}
	}
}

func TestAFenceThatIsNotSetUpRightIsRefusedBeforeAnythingRuns(t *testing.T) {
	ok := func() *Fencer { return newFencer(t, &fakeIPMI{status: []string{"Chassis Power is off"}}) }
	for name, mut := range map[string]func(*Fencer){
		"no address":          func(f *Fencer) { f.Address = netip.Addr{} },
		"unspecified":         func(f *Fencer) { f.Address = netip.MustParseAddr("0.0.0.0") },
		"loopback":            func(f *Fencer) { f.Address = netip.MustParseAddr("127.0.0.1") },
		"multicast":           func(f *Fencer) { f.Address = netip.MustParseAddr("224.0.0.1") },
		"a zone":              func(f *Fencer) { f.Address = netip.MustParseAddr("fe80::1%eth0") },
		"a bad user":          func(f *Fencer) { f.User = "-x" },
		"an empty user":       func(f *Fencer) { f.User = "" },
		"a user with a space": func(f *Fencer) { f.User = "a b" },
		"no run":              func(f *Fencer) { f.Run = nil },
		"group readable":      func(f *Fencer) { f.CredentialsFile = credFile(t, 0o640) },
		"world readable":      func(f *Fencer) { f.CredentialsFile = credFile(t, 0o644) },
		"a missing file":      func(f *Fencer) { f.CredentialsFile = filepath.Join(t.TempDir(), "none") },
		"an empty file": func(f *Fencer) {
			p := filepath.Join(t.TempDir(), "e")
			_ = os.WriteFile(p, nil, 0o600)
			f.CredentialsFile = p
		},
		"a relative file": func(f *Fencer) { f.CredentialsFile = "bmc" },
		"a directory":     func(f *Fencer) { f.CredentialsFile = t.TempDir() },
		"a big file": func(f *Fencer) {
			p := filepath.Join(t.TempDir(), "b")
			_ = os.WriteFile(p, make([]byte, 5000), 0o600)
			f.CredentialsFile = p
		},
		"a symlink": func(f *Fencer) {
			d := t.TempDir()
			_ = os.WriteFile(filepath.Join(d, "real"), []byte("x\n"), 0o600)
			_ = os.Symlink(filepath.Join(d, "real"), filepath.Join(d, "link"))
			f.CredentialsFile = filepath.Join(d, "link")
		},
		"an unclean path": func(f *Fencer) {
			d := filepath.Dir(f.CredentialsFile)
			f.CredentialsFile = d + "/../" + filepath.Base(d) + "/bmc"
		},
	} {
		rec := &fakeIPMI{status: []string{"Chassis Power is off"}}
		f := ok()
		f.Run = rec.run
		mut(f)
		if err := f.Fence(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(rec.calls) != 0 {
			t.Errorf("%s: a command ran: %q", name, rec.calls)
		}
	}
}

func TestFenceStopsWhenTheContextEnds(t *testing.T) {
	f := &fakeIPMI{status: []string{"Chassis Power is on"}}
	fe := newFencer(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	fe.Pause = func(context.Context) error { cancel(); return ctx.Err() }
	if err := fe.Fence(ctx); err == nil {
		t.Error("no error")
	}
}

func TestTheFenceResultForTheArbiter(t *testing.T) {
	if FenceResult(nil) != FenceDone || FenceResult(errors.New("x")) != FenceFailed {
		t.Error("the result is not mapped")
	}
}

// A BMC that is not the peer's must never decide: its "off" would put two nodes in charge.
func TestAFenceIsRefusedWhenTheBMCIsNotThePeers(t *testing.T) {
	for _, g := range []string{"99999999-bbbb-cccc-dddd-eeeeffff0000", "not a guid", "00000000-0000-0000-0000-000000000000"} {
		f := &fakeIPMI{guid: g, status: []string{"Chassis Power is off"}}
		if err := newFencer(t, f).Fence(context.Background()); err == nil {
			t.Errorf("%q: fenced a BMC with another identity", g)
		}
		for _, c := range f.calls {
			if contains2(c, "off") || contains2(c, "status") {
				t.Errorf("%q: the power was touched before the identity matched: %q", g, c)
			}
		}
	}
	f := &fakeIPMI{guid: strings.ToUpper(testGUID), status: []string{"Chassis Power is off"}}
	if err := newFencer(t, f).Fence(context.Background()); err != nil {
		t.Errorf("the same GUID in capitals: %v", err)
	}
	f = &fakeIPMI{guidErr: errors.New("no session"), status: []string{"Chassis Power is off"}}
	if err := newFencer(t, f).Fence(context.Background()); err == nil {
		t.Error("an identity that could not be read was taken for a match")
	}
}

func TestMoreFencesThatAreNotSetUpRight(t *testing.T) {
	for name, mut := range map[string]func(*Fencer){
		"no guid":                 func(f *Fencer) { f.SystemGUID = "" },
		"a bad guid":              func(f *Fencer) { f.SystemGUID = "1234" },
		"link local v4":           func(f *Fencer) { f.Address = netip.MustParseAddr("169.254.1.2") },
		"link local v6":           func(f *Fencer) { f.Address = netip.MustParseAddr("fe80::1") },
		"a password with a space": func(f *Fencer) { f.CredentialsFile = credFileWith(t, "pass word\n") },
		"a password of 21":        func(f *Fencer) { f.CredentialsFile = credFileWith(t, strings.Repeat("a", 21)+"\n") },
		"two lines":               func(f *Fencer) { f.CredentialsFile = credFileWith(t, "a\nb\n") },
		"a tab":                   func(f *Fencer) { f.CredentialsFile = credFileWith(t, "a\tb") },
		"only a newline":          func(f *Fencer) { f.CredentialsFile = credFileWith(t, "\n") },
		"a group writable dir": func(f *Fencer) {
			_ = os.Chmod(filepath.Dir(f.CredentialsFile), 0o770) //nolint:gosec // the test
		},
		"a zone on a global address": func(f *Fencer) { f.Address = netip.MustParseAddr("2001:db8::1%eth0") },
	} {
		rec := &fakeIPMI{status: []string{"Chassis Power is off"}}
		f := newFencer(t, rec)
		mut(f)
		if err := f.Fence(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(rec.calls) != 0 {
			t.Errorf("%s: a command ran: %q", name, rec.calls)
		}
	}
	rec := &fakeIPMI{status: []string{"Chassis Power is off"}}
	f := newFencer(t, rec)
	f.CredentialsFile = credFileWith(t, strings.Repeat("a", 20)) // exactly twenty, no newline
	if err := f.Fence(context.Background()); err != nil {
		t.Errorf("a password of twenty: %v", err)
	}
}

func credFileWith(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bmc")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The whole fence has a time of its own, and so does each command: a BMC that does not answer cannot hold the standby for ever.
func TestAFenceEndsWithinItsOwnTimeEvenWhenACommandBlocks(t *testing.T) {
	fe := newFencer(t, &fakeIPMI{})
	fe.Run = func(ctx context.Context, _ []string, _ *os.File) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}
	fe.CommandTime = 50 * time.Millisecond
	fe.TotalTime = 400 * time.Millisecond
	start := time.Now()
	if err := fe.Fence(context.Background()); err == nil {
		t.Error("no error")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestTheDefaultRunnerNeedsAnIpmitoolInAFixedDirectory(t *testing.T) {
	if _, err := lookTool("ipmitool"); err == nil {
		t.Skip("ipmitool is installed here")
	}
	fe := newFencer(t, &fakeIPMI{})
	fe.Run = nil
	if err := fe.Fence(context.Background()); err == nil {
		t.Error("ran without ipmitool")
	}
}

func TestOnlyStdoutIsReadAndTheStatusMustBeTheOnlyLine(t *testing.T) {
	out, err := runStdout(context.Background(), []string{"/bin/sh", "-c", "echo 'warning: something' >&2; echo 'Chassis Power is off'"}, nil)
	if err != nil || strings.TrimSpace(out) != "Chassis Power is off" {
		t.Errorf("%q %v", out, err)
	}
	if _, err := runStdout(context.Background(), []string{"/bin/sh", "-c", "echo 'Chassis Power is off'; exit 1"}, nil); err == nil {
		t.Error("a failing command's output was taken")
	}
}

func TestEachOfTheTwoTimesEndsTheFenceOnItsOwn(t *testing.T) {
	block := func(ctx context.Context, _ []string, _ *os.File) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}
	for name, set := range map[string]func(*Fencer){
		"the total":   func(f *Fencer) { f.TotalTime, f.CommandTime = 300*time.Millisecond, time.Hour },
		"the command": func(f *Fencer) { f.TotalTime, f.CommandTime = time.Hour, 100*time.Millisecond },
	} {
		fe := newFencer(t, &fakeIPMI{})
		fe.Run = block
		set(fe)
		done := make(chan error, 1)
		go func() { done <- fe.Fence(context.Background()) }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: no error", name)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the fence did not end", name)
		}
	}
}

// The password reaches ipmitool as descriptor 3 and not on any command line.
func TestThePasswordFileIsHandedOverAsADescriptor(t *testing.T) {
	pw := credFileWith(t, "s3cret\n")
	f, err := openPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out, err := runStdout(context.Background(), []string{"/bin/sh", "-c", "cat <&3"}, f)
	if err != nil || out != "s3cret\n" {
		t.Errorf("%q %v", out, err)
	}
}

func TestGuidOfReadsTheSystemGUIDLineOnly(t *testing.T) {
	for in, want := range map[string]string{
		"System GUID  : aaaa\n": "aaaa",
		"System GUID          : bbbb\nGUID Encoding : x\nTimestamp : y\n": "bbbb",
		"Device GUID : no\nSystem GUID : cccc\n":                          "cccc",
		"System GUID : first\nSystem GUID : second\n":                     "first",
		"":                            "",
		"Device GUID : only\n":        "",
		"System GUID without colon\n": "",
	} {
		if got := guidOf(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// ipmitool refuses /dev/fd/N as a password file (it looks at the link, not the file), so the password reaches it in its environment (-E), never on the command
// line, and every call reads it from the start of the checked file.
func TestEachCallPassesThePasswordInTheEnvironmentOfIpmitool(t *testing.T) {
	var seen []string
	fe := newFencer(t, &fakeIPMI{})
	fe.Run = func(ctx context.Context, argv []string, pw *os.File) (string, error) {
		for _, a := range argv {
			if strings.Contains(a, "s3cret") || a == "-f" || a == "-P" {
				t.Errorf("the password or a password option is on the command line: %q", argv)
			}
		}
		out, err := runIPMI(ctx, []string{"/bin/sh", "-c", "printf %s \"$IPMI_PASSWORD\""}, pw)
		seen = append(seen, out)
		if err != nil {
			return "", err
		}
		switch argv[len(argv)-1] {
		case "guid":
			return "System GUID : " + testGUID + "\n", nil
		case "status":
			return "Chassis Power is off\n", nil
		}
		return "", nil
	}
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 {
		t.Fatalf("%d calls", len(seen))
	}
	for i, s := range seen {
		if s != "s3cret" {
			t.Errorf("call %d read %q", i, s)
		}
	}
}

// ipmitool gets nothing but a fixed PATH, LC_ALL and the password: no variable of the service (and no IPMITOOL_PASSWORD from outside, which it reads first).
func TestIpmitoolRunsWithAnEnvironmentOfThreeVariables(t *testing.T) {
	t.Setenv("IPMITOOL_PASSWORD", "from-outside")
	fe := newFencer(t, &fakeIPMI{})
	pw, err := openPassword(fe.CredentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pw.Close() }()
	out, err := runIPMI(context.Background(), []string{"/usr/bin/env"}, pw)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		got = append(got, strings.SplitN(l, "=", 2)[0])
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"IPMI_PASSWORD", "LC_ALL", "PATH"}) {
		t.Errorf("environment: %q", got)
	}
}

// The file is checked when it is opened; a file rewritten in place afterwards must not reach ipmitool unchecked.
func TestAPasswordRewrittenAfterTheCheckIsRefused(t *testing.T) {
	fe := newFencer(t, &fakeIPMI{})
	pw, err := openPassword(fe.CredentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pw.Close() }()
	for _, bad := range []string{"this password is far too long for ipmitool\n", "has space\n", "nul\x00byte\n", "\n"} {
		if err := os.WriteFile(fe.CredentialsFile, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runIPMI(context.Background(), []string{"/usr/bin/env"}, pw); err == nil {
			t.Errorf("%q reached ipmitool", bad)
		}
	}
}

func TestTheFenceUsesTheCipherSuiteOfTheConfiguration(t *testing.T) {
	for cs, want := range map[int]string{0: "17", 17: "17", 3: "3"} {
		fe := &Fencer{Address: netip.MustParseAddr("192.0.2.50"), User: "fence", CipherSuite: cs}
		argv := fe.base()
		if argv[3] != "-C" || argv[4] != want {
			t.Errorf("cipher suite %d: %q", cs, argv)
		}
	}
	r := &RuntimeFence{Method: "ipmi", Address: netip.MustParseAddr("192.0.2.50"), User: "fence", CipherSuite: 3}
	if got := ipmiFencerFor(r).CipherSuite; got != 3 {
		t.Errorf("FenceFor dropped the cipher suite: %d", got)
	}
}
