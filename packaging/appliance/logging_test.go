// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// At 6,000 calls the media relay's default level (info) wrote thousands of lines a second: an in-memory journal held about five
// minutes of them and dropped over 100,000 messages every 30 seconds. The relay logs warnings and errors only.
func TestTheRelayLogsWarningsAndErrorsOnly(t *testing.T) {
	b, err := os.ReadFile("../rtpengine/rtpengine.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^log-level\s*=\s*(\d+)\s*$`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("rtpengine.conf sets no log-level: the relay logs at info")
	}
	if n, _ := strconv.Atoi(m[1]); n > 4 {
		t.Errorf("log-level = %d: above 4 (warning) the relay logs every call", n)
	}
}

// The journal of the appliance is kept on disk with a size cap, so a reboot or a busy hour does not take the history of an emergency
// call with it.
func TestTheJournalIsKeptOnDiskWithACap(t *testing.T) {
	b, err := os.ReadFile("journald-osbc-appliance.conf")
	if err != nil {
		t.Fatal(err)
	}
	conf := string(b)
	for _, want := range []string{"Storage=persistent", "SystemMaxUse=", "SystemKeepFree=", "MaxRetentionSec="} {
		if !strings.Contains(conf, "\n"+want) {
			t.Errorf("journald-osbc-appliance.conf lacks %s", want)
		}
	}
	if !strings.Contains(conf, "[Journal]") {
		t.Error("no [Journal] section")
	}
}

func TestTheJournalDropInIsInstalled(t *testing.T) {
	b, err := os.ReadFile("Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "COPY appliance/journald-osbc-appliance.conf /usr/lib/systemd/journald.conf.d/50-osbc-appliance.conf") {
		t.Error("the Containerfile does not install the journal drop-in")
	}
	if !strings.Contains(string(b), "install -d -m 2755 -o root -g systemd-journal /var/log/journal") {
		t.Error("the Containerfile does not make /var/log/journal (the journal stays in memory without it on a first boot)")
	}
}

// The age limit of the journal is 30 days in the image; osbc-render writes the configured one as a drop-in that is read after it (61 after 50).
func TestTheImagesJournalRetentionIsThirtyDays(t *testing.T) {
	b, err := os.ReadFile("journald-osbc-appliance.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^MaxRetentionSec=30day$`).Match(b) {
		t.Error("the image's baseline is not MaxRetentionSec=30day")
	}
}

func nonComment(t *testing.T, file string) []string {
	t.Helper()
	b, err := os.ReadFile(file) //nolint:gosec // a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// The journal is for root. Rocky 9's /usr/lib/tmpfiles.d/systemd.conf (systemd 252) gives the groups adm and wheel read access to the journal with ACLs
// (a+ lines for /run/log/journal and /var/log/journal), which let the administrator, who is in wheel, read it without sudo. The image's own file of
// the same name takes the place of the vendor's, without those lines.
func TestTheJournalIsNotReadableByTheAdmAndWheelGroups(t *testing.T) {
	c, _ := os.ReadFile("Containerfile")
	if !strings.Contains(string(c), "COPY appliance/tmpfiles-systemd-osbc-appliance.conf /etc/tmpfiles.d/systemd.conf") {
		t.Fatal("the Containerfile does not install the override of /usr/lib/tmpfiles.d/systemd.conf")
	}
	lines := nonComment(t, "tmpfiles-systemd-osbc-appliance.conf")
	have := map[string]bool{}
	for _, l := range lines {
		f := strings.Fields(l)
		if strings.HasPrefix(f[0], "a") || strings.HasPrefix(f[0], "A") {
			t.Errorf("an ACL line is left: %s", l)
		}
		if regexp.MustCompile(`\b(adm|wheel)\b`).MatchString(l) {
			t.Errorf("a line names the group adm or wheel: %s", l)
		}
		have[l] = true
	}
	// the rest of the vendor's file is kept: the journal directories belong to root:systemd-journal, and the other directories stay
	for _, want := range []string{
		"z /var/log/journal 2755 root systemd-journal - -", "z /var/log/journal/%m 2755 root systemd-journal - -",
		"z /var/log/journal/%m/system.journal 0640 root systemd-journal - -", "z /run/log/journal 2755 root systemd-journal - -",
		"Z /run/log/journal/%m ~2750 root systemd-journal - -", "d /var/lib/systemd/coredump 0755 root root 2w", "d /run/user 0755 root root -",
		"F! /run/utmp 0664 root utmp -",
	} {
		if !have[want] {
			t.Errorf("the vendor's line is missing: %s", want)
		}
	}
}

// What an image or a machine has already: the ACLs on the directory are removed at the build (an empty or a missing directory does not fail it).
func TestTheBuildRemovesTheACLsThatAreOnTheJournal(t *testing.T) {
	b, _ := os.ReadFile("Containerfile")
	c := string(b)
	for _, want := range []string{
		"setfacl -R -b /var/log/journal", "setfacl -R -b /run/log/journal",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
	// guarded: with no directory (or no ACL) the build goes on
	if !regexp.MustCompile(`\[ ! -d /var/log/journal \] \|\| setfacl -R -b /var/log/journal`).MatchString(c) {
		t.Error("the removal of the ACLs is not guarded against a missing directory")
	}
	if l, err := os.ReadFile("../rpms.list"); err != nil || !strings.Contains(string(l), "\nappliance acl\n") {
		t.Error("setfacl (the package acl) is not installed explicitly")
	}
	// after the directory is made and before the image is closed
	if strings.Index(c, "setfacl -R -b /var/log/journal") < strings.Index(c, "install -d -m 2755 -o root -g systemd-journal /var/log/journal") {
		t.Error("the ACLs are removed before the directory is made")
	}
}

// The administrator is in the group wheel (sudo) and in no group that reads the journal: cloud-init replaces the list of groups of its default user, it
// does not add to it (verified with cloud-init of Rocky 9, whose own default is adm and systemd-journal).
func TestTheAdministratorReadsTheJournalWithSudoOnly(t *testing.T) {
	lines := nonComment(t, "cloud-init-osbc-appliance.cfg")
	joined := "\n" + strings.Join(lines, "\n") + "\n"
	if !strings.Contains(joined, "\ngroups: [wheel]\n") {
		t.Error("the groups of the default user are not exactly [wheel]")
	}
	for _, bad := range []string{"adm", "systemd-journal"} {
		if regexp.MustCompile(`\b` + bad + `\b`).MatchString(joined) {
			t.Errorf("the default user is in %s", bad)
		}
	}
	if !strings.Contains(joined, `sudo: ["ALL=(ALL) NOPASSWD:ALL"]`) {
		t.Error("the administrator has no sudo")
	}
}

// check-appliance.sh checks the image for these as well.
func TestTheApplianceCheckLooksAtTheJournal(t *testing.T) {
	b, _ := os.ReadFile("check-appliance.sh")
	for _, want := range []string{"journal_sealed_on_disk", "journal_has_no_group_acls", "journal_retention_unit", "journal_acl_unit_enabled"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("check-appliance.sh lacks %s", want)
		}
	}
}
