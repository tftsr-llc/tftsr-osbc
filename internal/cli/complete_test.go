// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"io"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func completions(s *Shell, before string) (int, []string) {
	start, c := s.Complete(before)
	sort.Strings(c)
	return start, c
}

func TestCompletingCommandWords(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	cases := map[string]struct {
		before string
		start  int
		want   []string
	}{
		"a word":                       {"he", 0, []string{"help"}},
		"the second word":              {"show c", 5, []string{"config"}},
		"every second word":            {"show ", 5, []string{"alarms", "audit", "config", "mib", "status", "tokens", "users", "version", "whoami"}},
		"the third word":               {"show config ", 12, []string{"candidate", "diff", "running", "versions"}},
		"an abbreviation before":       {"sh config r", 10, []string{"running"}},
		"abbreviations all the way":    {"sh co ru", 6, []string{"running"}},
		"audit has two commands":       {"show audit ", 11, []string{"verify"}},
		"a command that is a word too": {"config ", 7, []string{"export", "import"}},
		"upper case is the same":       {"SHOW STA", 5, []string{"status"}},
		"nothing begins so":            {"zzz", 0, nil},
	}
	for name, c := range cases {
		start, got := completions(s, c.before)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if start != c.start || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q -> start %d %q, want start %d %q", name, c.before, start, got, c.start, c.want)
		}
	}
	// the first word: every command's first word, once
	_, first := completions(s, "")
	for _, w := range []string{"help", "login", "show", "user", "token", "configure", "config"} {
		found := false
		for _, f := range first {
			if f == w {
				found = true
			}
		}
		if !found {
			t.Errorf("%q is not offered as a first word: %q", w, first)
		}
	}
	seen := map[string]bool{}
	for _, f := range first {
		if seen[f] {
			t.Errorf("%q is offered twice", f)
		}
		seen[f] = true
	}
}

func TestCompletingInTheConfigurationModeUsesItsOwnCommands(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	run(t, s, "configure")
	if _, got := completions(s, "com"); !reflect.DeepEqual(got, []string{"commit"}) {
		t.Errorf("%q", got)
	}
	if _, got := completions(s, "commit "); !reflect.DeepEqual(got, []string{"confirm"}) {
		t.Errorf("%q", got)
	}
	if _, got := completions(s, "commit confirm "); len(got) != 0 {
		t.Errorf("%q", got)
	}
	if _, got := completions(s, "lo"); !reflect.DeepEqual(got, []string{"load"}) {
		t.Errorf("%q", got)
	}
	if _, got := completions(s, "load "); !reflect.DeepEqual(got, []string{"running"}) {
		t.Errorf("%q", got)
	}
	// the top-level commands are not offered while editing
	if _, got := completions(s, "log"); len(got) != 0 {
		t.Errorf("%q", got)
	}
}

func TestCompletingRolesAndKeywords(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	roles := []string{"admin", "auditor", "operator", "viewer"}
	for _, before := range []string{"user create bob ", "user role bob ", "token create ci "} {
		if start, got := completions(s, before); start != len(before) || !reflect.DeepEqual(got, roles) {
			t.Errorf("%q: %d %q", before, start, got)
		}
	}
	if _, got := completions(s, "user role bob a"); !reflect.DeepEqual(got, []string{"admin", "auditor"}) {
		t.Errorf("%q", got)
	}
	if _, got := completions(s, "user create "); len(got) != 0 {
		t.Errorf("a name is not completed: %q", got)
	}
	if _, got := completions(s, "user create bob admin "); len(got) != 0 {
		t.Errorf("%q", got)
	}
	// config import / export
	if _, got := completions(s, "config import f.json "); !reflect.DeepEqual(got, []string{"dry-run", "host-bound"}) {
		t.Errorf("%q", got)
	}
	if _, got := completions(s, "config import f.json dry-run "); !reflect.DeepEqual(got, []string{"host-bound"}) {
		t.Errorf("an option is offered once: %q", got)
	}
	if _, got := completions(s, "config import f.json host-bound dry-run "); len(got) != 0 {
		t.Errorf("%q", got)
	}
	if _, got := completions(s, "config import "); len(got) != 0 {
		t.Errorf("a file name is not completed: %q", got)
	}
	if _, got := completions(s, "config export f.json "); !reflect.DeepEqual(got, []string{"candidate", "capture", "cdr", "classification", "emergency", "ha", "i3_logging", "interfaces", "listen", "logging", "lost", "monitoring", "msrp", "number_rules", "proxy_sets", "routes", "routing", "rtpengine", "running", "security", "siprec", "snmp", "timers", "tls_contexts", "topology_hiding", "trunks"}) {
		t.Errorf("%q", got)
	}
	if _, got := completions(s, "config export f.json candidate "); !reflect.DeepEqual(got, []string{"capture", "cdr", "classification", "emergency", "ha", "i3_logging", "interfaces", "listen", "logging", "lost", "monitoring", "msrp", "number_rules", "proxy_sets", "routes", "routing", "rtpengine", "security", "siprec", "snmp", "timers", "tls_contexts", "topology_hiding", "trunks"}) {
		t.Errorf("%q", got)
	}
	start, got := completions(s, "config export f.json trunks,r")
	if start != len("config export f.json ") || !reflect.DeepEqual(got, []string{"trunks,routes", "trunks,routing", "trunks,rtpengine"}) {
		t.Errorf("a comma list goes on from its last section: %d %q", start, got)
	}
}

func TestCompletingPathsOfTheDocumentBeingEdited(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	run(t, s, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222",
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`,
		`append trunks {"name":"carrier-b","host":"203.0.113.6","port":5060,"transport":"udp","media_from_sip_addresses":true}`,
		`append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`)
	cases := map[string]struct {
		before string
		start  int
		want   []string
	}{
		"an object":                    {"show li", 5, []string{"listen."}},
		"a key inside":                 {"set listen.a", 4, []string{"listen.address"}},
		"keys inside":                  {"show listen.", 5, []string{"listen.address", "listen.udp_port"}},
		"a list is opened":             {"show tr", 5, []string{"trunks["}},
		"two lists":                    {"show r", 5, []string{"routes[", "rtpengine."}},
		"an index and a name":          {"show trunks[", 5, []string{"trunks[0]", "trunks[1]", "trunks[name=carrier-a]", "trunks[name=carrier-b]"}},
		"a name begun":                 {"show trunks[name=carrier-a", 5, []string{"trunks[name=carrier-a]"}},
		"a key of an element by index": {"set trunks[0].po", 4, []string{"trunks[0].port"}},
		"a key of an element by name":  {"set trunks[name=carrier-b].h", 4, []string{"trunks[name=carrier-b].host"}},
		"an element with a dot inside": {"show trunks[host=203.0.113.5].t", 5, []string{"trunks[host=203.0.113.5].transport"}},
		"unset and append work too":    {"unset rou", 6, []string{"routes["}},
		"append":                       {"append tr", 7, []string{"trunks["}},
		"a leaf has nothing below":     {"show listen.address.", 5, nil},
		"a key that is not there":      {"show nope.", 5, nil},
		"a selector that matches none": {"show trunks[name=zzz].", 5, nil},
		"not a list":                   {"show listen[", 5, nil},
	}
	for name, c := range cases {
		start, got := completions(s, c.before)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if start != c.start || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q -> start %d %q, want start %d %q", name, c.before, start, got, c.start, c.want)
		}
	}
	// a value is not a path: nothing is offered after the path of a set
	if _, got := completions(s, "set listen.address 19"); len(got) != 0 {
		t.Errorf("%q", got)
	}
	// outside the configuration mode `show config running` has no document to look in
	run(t, s, "exit")
	if _, got := completions(s, "show config running li"); len(got) != 0 {
		t.Errorf("%q", got)
	}
}

// Keys and names come from the server's document: whatever is not plain text is not offered.
func TestCompletionNeverOffersATextWithControlCharacters(t *testing.T) {
	s := &Shell{cfg: &editor{doc: map[string]any{
		"listen":          map[string]any{"address": "x"},
		"evil\x1b[2J":     map[string]any{},
		"bad\u202ename":   1,
		"zero\u200bwidth": 1,
		"trunks":          []any{map[string]any{"name": "ok"}, map[string]any{"name": "bad\x1b[31m"}, map[string]any{"name": 5}},
		"list\u202e":      []any{},
	}}}
	_, got := completions(s, "show ")
	for _, g := range got {
		if safe(g) != g {
			t.Errorf("%q is offered", g)
		}
	}
	if !reflect.DeepEqual(got, []string{"listen.", "trunks["}) {
		t.Errorf("%q", got)
	}
	_, got = completions(s, "show trunks[")
	if !reflect.DeepEqual(got, []string{"trunks[0]", "trunks[1]", "trunks[2]", "trunks[name=ok]"}) {
		t.Errorf("only plain names are offered: %q", got)
	}
}

type fakeEditor struct {
	prompts []string
	lines   []string
}

func (f *fakeEditor) ReadLine(prompt string) (string, error) {
	f.prompts = append(f.prompts, prompt)
	if len(f.lines) == 0 {
		return "", io.EOF
	}
	l := f.lines[0]
	f.lines = f.lines[1:]
	return l, nil
}

func TestTheShellReadsItsCommandsFromTheEditorAtATerminal(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	fe := &fakeEditor{lines: []string{"show whoami", "configure", "set listen.address 192.0.2.10", "exit"}}
	s.Editor = fe
	s.Interactive = true
	if err := s.Run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	want := []string{"osbc# ", "osbc# ", "osbc(config)# ", "osbc(config)* # ", "osbc# "}
	if !reflect.DeepEqual(fe.prompts, want) {
		t.Errorf("the prompts: %q, want %q", fe.prompts, want)
	}
	if !strings.Contains(out.String(), "alice") {
		t.Errorf("the commands ran: %q", out)
	}
	if strings.Contains(out.String(), "osbc# ") {
		t.Errorf("the shell drew the prompt itself as well as the editor: %q", out)
	}
	// no editor, or no terminal: the shell reads its input as before
	s2, _, _ := e.loggedIn("alice")
	s2.Editor = &fakeEditor{lines: []string{"exit"}}
	s2.Interactive = false
	s2.In = bufio.NewReader(strings.NewReader("show whoami\n"))
	if err := s2.Run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(s2.Editor.(*fakeEditor).prompts) != 0 {
		t.Error("a script was read through the editor")
	}
}
