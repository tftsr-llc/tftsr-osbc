// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func TestTheTableIsSound(t *testing.T) {
	seen := map[string]bool{}
	groups := map[string]bool{}
	for _, g := range Groups {
		groups[g.Name] = true
	}
	for _, c := range Table {
		if seen[c.Name] {
			t.Errorf("%s is there twice", c.Name)
		}
		seen[c.Name] = true
		w := strings.Fields(c.Name)
		if len(w) > maxNameWords || strings.Join(w, " ") != c.Name {
			t.Errorf("%q cannot be found", c.Name)
		}
		if len(w) > 1 && !groups[w[0]] && byName[w[0]] == nil { // help restart shows restart cancel too
			t.Errorf("%s: its group is not in help", c.Name)
		}
		if c.Help == "" || c.Perm == "" || !auth.RoleAdmin.Has(c.Perm) {
			t.Errorf("%s has no help, or an administrator may not use it", c.Name)
		}
		optional := false
		for _, p := range c.Params {
			if p.Kind != "" && kinds[p.Kind].check == nil {
				t.Errorf("%s: there is no kind %s", c.Name, p.Kind)
			}
			if p.Word == "" && optional {
				t.Errorf("%s: a required argument after an optional one", c.Name)
			}
			optional = optional || p.Word != ""
			if p.Word == "confirm" {
				t.Errorf("%s: confirm is taken", c.Name)
			}
		}
	}
}

// What a role may do in the console is what it may do in the web interface.
func TestRoles(t *testing.T) {
	may := func(r auth.Role) (out []string) {
		for _, c := range Table {
			if c.Allowed(r) {
				out = append(out, c.Name)
			}
		}
		return out
	}
	if n := len(may(auth.RoleAdmin)); n != len(Table) {
		t.Errorf("an administrator may use %d of %d commands", n, len(Table))
	}
	if got := may(auth.Role("nobody")); len(got) != 0 {
		t.Errorf("an unknown role may use %v", got)
	}
	auditor := may(auth.RoleAuditor)
	for _, c := range auditor {
		if !slices.Contains([]string{"help", "exit", "show version", "show notices", "maintenance status", "media sessions", "certificate show", "audit verify", "audit segments", "audit anchor"}, c) {
			t.Errorf("an auditor may use %s", c)
		}
	}
	for _, r := range []auth.Role{auth.RoleViewer, auth.RoleOperator, auth.RoleAuditor} {
		for _, c := range []string{"restart", "poweroff", "service restart", "net scan", "net capture", "ha leave", "ha takeover", "ha key show", "upgrade apply usb", "network set-address", "console key add", "backup create", "user reset", "maintenance quiesce", "config rollback", "show logs"} {
			if slices.Contains(may(r), c) {
				t.Errorf("a user with the role %s may use %s", r, c)
			}
		}
	}
	for _, c := range []string{"net ping", "net port-check", "net sip-check host", "net sip-check trunk"} {
		if slices.Contains(may(auth.RoleViewer), c) || !slices.Contains(may(auth.RoleOperator), c) {
			t.Errorf("%s is for operators and administrators", c)
		}
	}
}

func TestComplete(t *testing.T) {
	for before, want := range map[string]string{
		"show st": "status", "service restart sig": "signalling", "show logs api fol": "follow", "net sip-check t": "trunk", "ha sw": "switchover", "help ha ta": "takeover", "poweroff c": "confirm",
	} {
		if _, got := Complete(before, auth.RoleAdmin); !slices.Contains(got, want) {
			t.Errorf("%q gives %v", before, got)
		}
	}
	if _, got := Complete("power", auth.RoleViewer); len(got) != 0 {
		t.Errorf("a viewer is offered %v", got)
	}
}

// The table in the document is the one of the program, line by line.
func TestTheDocumentHasEveryCommand(t *testing.T) {
	b, err := os.ReadFile("../../docs/CONSOLE.md")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, c := range Table {
		role := "viewer"
		for _, r := range []auth.Role{auth.RoleViewer, auth.RoleAuditor, auth.RoleOperator, auth.RoleAdmin} {
			if role = string(r); c.Allowed(r) {
				break
			}
		}
		if c.Allowed(auth.RoleViewer) {
			role = "everybody"
		} else if c.Allowed(auth.RoleAuditor) && c.Allowed(auth.RoleOperator) {
			role = "auditor, operator, admin"
		} else if c.Allowed(auth.RoleAuditor) {
			role = "auditor, admin"
		} else if c.Allowed(auth.RoleOperator) {
			role = "operator, admin"
		}
		ask := ""
		if c.Warning != "" {
			ask = "yes"
		}
		want = append(want, "| `"+c.Usage()+"` | "+c.Help+" | "+role+" | "+ask+" |")
	}
	if !strings.Contains(string(b), strings.Join(want, "\n")+"\n") {
		t.Errorf("docs/CONSOLE.md does not have this table of commands:\n%s", strings.Join(want, "\n"))
	}
}
