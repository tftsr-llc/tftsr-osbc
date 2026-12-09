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
	if !strings.Contains(string(b), "COPY journald-osbc-appliance.conf /usr/lib/systemd/journald.conf.d/50-osbc-appliance.conf") {
		t.Error("the Containerfile does not install the journal drop-in")
	}
	if !strings.Contains(string(b), "install -d -m 2755 -o root -g systemd-journal /var/log/journal") {
		t.Error("the Containerfile does not make /var/log/journal (the journal stays in memory without it on a first boot)")
	}
}
