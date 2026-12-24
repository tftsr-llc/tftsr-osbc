// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
)

// setup makes a node of a machine that was started from the virtual machine image. The answers come from the login program, which asks the questions of the installation; they
// are checked here again, as if a stranger had sent them.
func setup(ctx context.Context, j *job) error {
	if j.exists(apiConf) {
		return errors.New("this SBC is set up already. Change it in the web interface, or install it again")
	}
	var a installer.Answers
	d := json.NewDecoder(strings.NewReader(j.paste))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return errors.New("the answers cannot be read")
	}
	if _, err := a.Check(); err != nil {
		return err
	}
	old, err := j.adminKeys()
	if err != nil {
		return err
	}
	step := func(p Proc) error {
		p.Out, p.Limit = j.out, 5*time.Minute
		return j.Run(ctx, p)
	}
	done := false
	defer func() {
		if !done { // the management service does not start with half of it, and setup can be run again
			_ = os.Remove(j.path(apiConf))
		}
	}()
	if err := (installer.Env{Target: j.Root, Chown: j.chownPath}).Settings(a); err != nil {
		return err
	}
	if b, err := j.readFile(apiConf, 64<<10); err == nil {
		if err := j.writeIssue(string(b)); err != nil {
			return err
		}
	}
	if err := j.dropSeedNetwork(); err != nil { // the links of the SBC take the place of what the hypervisor gave
		return err
	}
	if a.SSHKey != "" { // the keys the machine was started with stay
		l := AdminKeyLines(a.SSHKey + "\n" + adminLines(old))
		if len(l) == 0 {
			return errors.New("the SSH key cannot be used")
		}
		if u := j.keyUser(l[0]); u != "" {
			return fmt.Errorf("the SSH key belongs to %s, a user of the web interface: a key opens the console for one person", u)
		}
		if err := j.setAdminKeys("the installation", l); err != nil {
			return err
		}
	}
	if err := j.SyncKeys(); err != nil {
		return err
	}
	for _, p := range []Proc{
		{Prog: "chpasswd", Stdin: AdminUser + ":" + a.Password + "\n"},
		{Prog: "osbc-audit", Args: []string{"keygen"}, User: "osbc"},
		{Prog: "osbc-api", Args: []string{"user", "create", "-name", a.Admin, "-role", "admin"}, Stdin: a.Password + "\n", User: "osbc", Actor: j.who.plain},
		{Prog: "systemctl", Args: []string{"enable", "osbc-firstboot.service", "osbc-apply.path", "osbc-api.service"}},
	} {
		if p.Prog == "osbc-audit" && j.exists("/var/lib/osbc/audit.key") {
			continue // from a set-up that did not end
		}
		if err := step(p); err != nil {
			return err
		}
	}
	done = true
	j.say("The SBC is set up and restarts now. Then open https://%s in a browser.", webHost(a))
	return j.run(ctx, "systemctl", "--no-block", "reboot")
}

func webHost(a installer.Answers) string {
	c, err := a.Config()
	if err != nil || c.Management() == nil || len(c.Management().Addresses) == 0 {
		return a.Hostname
	}
	h, _, _ := strings.Cut(c.Management().Addresses[0], "/")
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return h + ":8443"
}
