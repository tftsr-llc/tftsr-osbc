// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const (
	warnLine = "WARNING: No route and no routing rule is written for 911."
	doLine   = "  What to do: Add a route"
)

func shows(t *testing.T, name, out string, want bool) {
	t.Helper()
	if n := strings.Count(out, warnLine); (n == 1) != want || n > 1 || strings.Contains(out, doLine) != want {
		t.Errorf("%s: the warning is there %d times, wanted %v:\n%s", name, n, want, out)
	}
}

func TestTheWarningsAreShownWhereAConfigurationIsSavedReviewedCommittedAndRead(t *testing.T) {
	var warnings func() []config.Warning
	e := newEnvWith(t, func(d *api.Deps) {
		d.ConfigWarnings = func() []config.Warning { return warnings() }
	})
	warnings = func() []config.Warning { return config.Config{Trunks: twoTrunks}.Warnings() }
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"esinet","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`, `append trunks {"name":"chs","host":"203.0.113.6","port":5060,"transport":"udp","media_from_sip_addresses":true}`)
	step := func(cmd string, want bool) {
		t.Helper()
		out.Reset()
		run(t, s, cmd)
		shows(t, cmd, out.String(), want)
	}
	step("save", true)
	step("diff", true)
	step("commit", true)
	run(t, s, `append routes {"name":"sos","prefix":"911","trunk":"chs"}`)
	step("save", false)
	step("diff", false)
	step("commit", false)
	step("rollback 1", true)
	run(t, s, "exit")
	step("show config running", true)
	step("show config running trunks[0].port", false)
	step("show status", true)
	out.Reset()
	run(t, s, "show config running")
	for _, l := range strings.Split(out.String(), "\n") {
		if (strings.Contains(l, "WARNING") || strings.Contains(l, "What to do")) && !strings.HasPrefix(l, "# ") {
			t.Errorf("the lines before the document are marked as no part of it: %q", l)
		}
	}
	run(t, s, "configure", "set trunks[0].port 5070", "save", "exit")
	step("show config candidate", true)
	step("show config diff", true)

	run(t, s, "configure")
	doc := filepath.Join(t.TempDir(), "doc.json")
	if err := os.WriteFile(doc, []byte(`{"format":"osbc-config","version":1,"sections":["routes"],"config":{"routes":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, s, "exit")
	step("config import "+doc+" dry-run", true)

	warnings = func() []config.Warning { return nil }
	step("show status", false)
}

var twoTrunks = []config.Trunk{{Name: "esinet", Host: "203.0.113.5", Port: 5060, Transport: "udp", MediaFromSIP: true}, {Name: "chs", Host: "203.0.113.6", Port: 5060, Transport: "udp", MediaFromSIP: true}}

// A server that is not ours, or a name in a warning, must not write to the terminal.
func TestAWarningCannotWriteToTheTerminal(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.ConfigWarnings = func() []config.Warning {
			return []config.Warning{{Level: config.LevelWarning, Text: "a\x1b[2Jb", Do: "c\nd"}}
		}
	})
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "show status")
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "c\nd") {
		t.Errorf("%q", out)
	}
}

// At a terminal the warnings come before the question, with the change they are about, and are not said again after it.
func TestTheWarningsComeBeforeTheQuestionOfACommit(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"esinet","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`, `append trunks {"name":"chs","host":"203.0.113.6","port":5060,"transport":"udp","media_from_sip_addresses":true}`, "save")
	out.Reset()
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	fails(t, s, "commit", "cancelled")
	shows(t, "before the question", out.String(), true)
	if strings.Index(out.String(), warnLine) > strings.Index(out.String(), "Type yes") {
		t.Errorf("the question came first: %q", out)
	}
	out.Reset()
	s.In = bufio.NewReader(strings.NewReader("yes\n"))
	run(t, s, "commit")
	shows(t, "commit at a terminal", out.String(), true)
}

// The short dead time of a pair is shown at save and at diff, before a commit.
func TestAShortDeadTimeOfThePairIsShownBeforeTheCommit(t *testing.T) {
	e := newEnvWith(t, func(*api.Deps) {})
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "configure", "set listen.address 192.0.2.20", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["192.0.2.20"]`,
		`append trunks {"name":"chs","host":"203.0.113.6","port":5060,"transport":"udp","media_from_sip_addresses":true}`,
		`append interfaces {"name":"eno1","kind":"ethernet","role":"management","addresses":["10.0.0.5/24"],"allowed_sources":["10.0.0.0/24"]}`,
		`append interfaces {"name":"eno2","kind":"ethernet","role":"service","addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","default_route":true}`,
		`append interfaces {"name":"eno3","kind":"ethernet","role":"ha","addresses":["172.16.0.1/30"]}`,
		`set ha {"node_id":1,"link":{"local":"172.16.0.1","peer":"172.16.0.2"},"second":{"local":"10.0.0.5","peer":"10.0.0.6"},"vips":["192.0.2.20/24"],"gateway":"192.0.2.1","on_fence_failure":"hold"}`,
		"set ha.heartbeat_ms 200")
	for _, cmd := range []string{"save", "diff", "commit"} {
		out.Reset()
		run(t, s, cmd)
		if o := out.String(); !strings.Contains(o, "ha.dead_ms is left out, which is 1200") || !strings.Contains(o, "Set ha.dead_ms to 1800 or more") {
			t.Errorf("%s: %s", cmd, o)
		}
	}
}
