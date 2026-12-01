// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func conf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "chrony.conf")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	return p
}

const shipped = `# comment
server time.google.com iburst
pool 2.rhel.pool.ntp.org iburst maxsources 3

rtcsync
makestep 1.0 -1
driftfile /var/lib/chrony/drift
logdir /var/log/chrony
port 0
bindcmdaddress 127.0.0.1
bindcmdaddress ::1
`

// The file that ships is the one that is judged fine (not a copy of it).
func TestTheFileThatShipsIsTheRequiredConfiguration(t *testing.T) {
	if ts := CheckTimeSources(filepath.Join("..", "..", "packaging", "sbc", "chrony.conf")); ts.State != TimeSourcesOK {
		t.Errorf("%+v", ts)
	}
}

func TestTheShippedChronyConfigurationIsTheRequiredOne(t *testing.T) {
	ts := CheckTimeSources(conf(t, shipped))
	if ts.State != TimeSourcesOK || len(ts.Offending) != 0 {
		t.Errorf("%+v", ts)
	}
	// the same with other spellings of what is allowed: case, the other pool names, a trailing dot, a source line with other options
	for _, body := range []string{
		"SERVER TIME.GOOGLE.COM iburst prefer\n",
		"pool 0.rhel.pool.ntp.org iburst\npool 3.rhel.pool.ntp.org iburst\n",
		"server time.google.com.\n",
		"server   time.google.com   iburst   # a comment\n",
	} {
		if ts := CheckTimeSources(conf(t, body)); ts.State != TimeSourcesOK {
			t.Errorf("%q: %+v", body, ts)
		}
	}
}

func TestAnyOtherSourceOrWayToGetOneIsNamed(t *testing.T) {
	for name, c := range map[string]struct{ body, offender string }{
		"another server":      {shipped + "server ntp.example.net iburst\n", "server"},
		"another pool":        {shipped + "pool 2.pool.ntp.org iburst\n", "pool"},
		"a lookalike host":    {"server time.google.com.evil.example\n", "server"},
		"a lookalike pool":    {"pool 2.rhel.pool.ntp.org.evil.example\n", "pool"},
		"another pool zone":   {"pool 2.centos.pool.ntp.org\n", "pool"},
		"a peer":              {shipped + "peer 192.0.2.1\n", "peer"},
		"a reference clock":   {shipped + "refclock SHM 0\n", "refclock"},
		"a local clock":       {shipped + "local stratum 10\n", "local"},
		"a source directory":  {shipped + "sourcedir /run/chrony-dhcp\n", "sourcedir"},
		"a configuration dir": {shipped + "confdir /etc/chrony.d\n", "confdir"},
		"an include":          {shipped + "include /etc/other.conf\n", "include"},
		"an ip address":       {"server 216.239.35.0\n", "server"},
		"a step at start":     {shipped + "initstepslew 10 ntp.example.net\n", "initstepslew"},
		"a manual clock":      {shipped + "manual\n", "manual"},
	} {
		ts := CheckTimeSources(conf(t, c.body))
		if ts.State != TimeSourcesUnexpected || len(ts.Offending) == 0 || ts.Offending[0] != c.offender {
			t.Errorf("%s: %+v", name, ts)
		}
	}
}

func TestMissingSourcesAndAMissingFileAreTold(t *testing.T) {
	if ts := CheckTimeSources(conf(t, "rtcsync\nmakestep 1.0 -1\n")); ts.State != TimeSourcesMissing {
		t.Errorf("a configuration with no source: %+v", ts)
	}
	if ts := CheckTimeSources(filepath.Join(t.TempDir(), "none.conf")); ts.State != TimeSourcesNotChecked {
		t.Errorf("no chrony configuration (another time daemon): %+v", ts)
	}
	// a device is not opened
	if ts := CheckTimeSources("/dev/null"); ts.State != TimeSourcesNotChecked {
		t.Errorf("%+v", ts)
	}
	// a directory, a link and a huge file are not read
	dir := t.TempDir()
	if ts := CheckTimeSources(dir); ts.State != TimeSourcesNotChecked {
		t.Errorf("%+v", ts)
	}
	big := conf(t, strings.Repeat("# x\n", 100000))
	if ts := CheckTimeSources(big); ts.State != TimeSourcesNotChecked {
		t.Errorf("a file over the limit: %+v", ts)
	}
	link := filepath.Join(t.TempDir(), "l.conf")
	if err := os.Symlink(conf(t, shipped), link); err != nil {
		t.Fatal(err)
	}
	if ts := CheckTimeSources(link); ts.State != TimeSourcesNotChecked {
		t.Errorf("a link was followed: %+v", ts)
	}
}

// What is printed about an offending line is its directive and nothing the file author chose.
func TestTheOffendingNamesAreTheDirectivesOnlyAndAreBounded(t *testing.T) {
	body := "server \x1b[2Jevil\x07\n" + strings.Repeat("peer 192.0.2.1\n", 200) + "refclock\x1b[31m SHM\n"
	ts := CheckTimeSources(conf(t, body))
	if ts.State != TimeSourcesUnexpected || len(ts.Offending) > 8 {
		t.Fatalf("%+v", ts)
	}
	for _, o := range ts.Offending {
		if o != printableName(o) || len(o) > 16 {
			t.Errorf("%q", o)
		}
	}
	seen := map[string]bool{}
	for _, o := range ts.Offending {
		if seen[o] {
			t.Errorf("%q twice", o)
		}
		seen[o] = true
	}
}

func TestTimeSourcesAreOnlyCheckedForALicenseThatDependsOnTheClock(t *testing.T) {
	bad := TimeSources{State: TimeSourcesUnexpected, Offending: []string{"server"}}
	term := Status{State: StateActive, Entitlements: Entitlements{Edition: EditionBusiness, MaxSessions: 5}}
	perp := Status{State: StateActive, Entitlements: Entitlements{Version: 2, Edition: EditionPSAP, Perpetual: true, Unlimited: true, MaxSessions: UnlimitedSessions}}
	if PublishedTimeSourcesOf(term, bad) == nil {
		t.Error("a term license is told")
	}
	if PublishedTimeSourcesOf(perp, bad) != nil || PublishedTimeSourcesOf(Status{State: StateFree, Entitlements: Free()}, bad) != nil {
		t.Error("a perpetual license, or none, is not")
	}
	if PublishedTimeSourcesOf(term, TimeSources{State: TimeSourcesOK}) != nil {
		t.Error("a host that is fine says nothing")
	}
	// a perpetual license in build grace is judged by the clock
	if PublishedTimeSourcesOf(Status{State: StateBuildGrace, Entitlements: perp.Entitlements}, bad) == nil {
		t.Error("a perpetual license in build grace is told")
	}
}

func TestTheTimeSourcesNoticeSaysWhatIsWrongAndWhatIsRequired(t *testing.T) {
	n := TimeSourcesNotice(&PublishedTimeSources{State: TimeSourcesUnexpected, Offending: []string{"server", "pool"}})
	for _, want := range []string{"time.google.com", "rhel.pool.ntp.org", "server, pool", "subscription"} {
		if !strings.Contains(n, want) {
			t.Errorf("lacks %q: %s", want, n)
		}
	}
	if m := TimeSourcesNotice(&PublishedTimeSources{State: TimeSourcesMissing}); !strings.Contains(m, "no time source") {
		t.Errorf("%s", m)
	}
	if m := TimeSourcesNotice(&PublishedTimeSources{State: TimeSourcesNotChecked}); !strings.Contains(m, "cannot be checked") {
		t.Errorf("%s", m)
	}
	if TimeSourcesNotice(nil) != "" {
		t.Error("nothing to say")
	}
}
