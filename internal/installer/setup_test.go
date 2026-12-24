// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Answers for the set-up of a virtual machine come from the login program, which has no rights: they are checked again.
func TestAnswersOfAnotherProgramAreChecked(t *testing.T) {
	if _, err := answers(t).Check(); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*Answers){
		"a host name with a line end":   func(a *Answers) { a.Hostname = "a\nb" },
		"no host name":                  func(a *Answers) { a.Hostname = "" },
		"a name server that is a text":  func(a *Answers) { a.DNS = []string{"10.0.0.2\nsearch=x"} },
		"an administrator with a slash": func(a *Answers) { a.Admin = "../x" },
		"a short password":              func(a *Answers) { a.Password = "short" },
		"a second account":              func(a *Answers) { a.Password = goodPassword + "\nroot:" + goodPassword },
		"a key with a command":          func(a *Answers) { a.SSHKey = `command="/bin/sh" ` + goodKey },
		"two keys":                      func(a *Answers) { a.SSHKey = goodKey + "\n" + goodKey },
		"a link by path":                func(a *Answers) { a.Links[0].Name = "../../etc/passwd" },
		"no management link": func(a *Answers) {
			for i := range a.Links {
				a.Links[i].Role = config.RoleService
			}
		},
	} {
		a := answers(t)
		spoil(&a)
		if _, err := a.Check(); err == nil {
			t.Errorf("%s was taken", name)
		}
		if err := (Env{Target: t.TempDir()}).Settings(a); err == nil {
			t.Errorf("%s was written", name)
		}
	}
	if _, err := AskSetup(&Console{}, nil); err == nil || !strings.Contains(err.Error(), "network port") {
		t.Error(err)
	}
}
