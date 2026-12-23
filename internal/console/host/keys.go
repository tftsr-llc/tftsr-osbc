// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

// The SSH keys. sshd reads one file, written by root, in which every key opens the console and nothing else. The file only says which key opens it: what the person may do
// is looked up at every command, so an old file lets nobody in who has lost the right.
const (
	keysDir     = "/etc/osbc-console"
	adminKeys   = keysDir + "/osbcadmin.keys"
	sshdKeys    = keysDir + "/authorized_keys"
	maxAdminKey = 20

	// adminMeta is what the web interface shows of the keys of osbcadmin: no key can be made of it.
	adminMeta = "/var/lib/osbc-console/admin-keys.json"
)

// AdminKeyLines are the keys of osbcadmin in a file, one a line, each read and written again; what is no key, or has options, is left out.
func AdminKeyLines(b string) []sshkey.Key {
	var out []sshkey.Key
	for l := range strings.SplitSeq(b, "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, err := sshkey.Parse(l); err == nil && len(out) < maxAdminKey && !slices.ContainsFunc(out, func(o sshkey.Key) bool { return o.Fingerprint() == k.Fingerprint() }) {
			out = append(out, k)
		}
	}
	return out
}

func forced(arg, line string) string {
	return fmt.Sprintf("restrict,pty,command=\"%s %s\" %s\n", console.Program, arg, line)
}

func (e *Env) adminKeys() ([]sshkey.Key, error) {
	b, err := e.readFile(adminKeys, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return AdminKeyLines(string(b)), nil
}

func (e *Env) writeAdminKeys(l []sshkey.Key) error {
	var b strings.Builder
	for _, k := range l {
		s := k.Line()
		if c := sshkey.CleanComment(k.Comment); c != "" {
			s += " " + c
		}
		b.WriteString(s + "\n")
	}
	return e.writeFile(adminKeys, []byte(b.String()), 0o600, "")
}

// SyncKeys writes the file of sshd from the keys of osbcadmin and of the users. When the users cannot be read their keys are left out: the console of osbcadmin stays, to
// repair what is broken.
func (e *Env) SyncKeys() error {
	free, err := e.lockWait("keys")
	if err != nil {
		return err
	}
	defer free()
	l, err := e.adminKeys()
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# written by the SBC from the keys of osbcadmin and of the users of the web interface; a change made here is lost\n")
	seen := map[string]bool{}
	for _, k := range l {
		seen[k.Fingerprint()] = true
		b.WriteString(forced(console.ArgInstaller, k.Line()))
	}
	users, uerr := e.Users()
	for _, u := range users {
		if uerr != nil || u.MustChange || !u.Role.Valid() {
			continue
		}
		for _, s := range u.Keys {
			k, err := sshkey.Parse(s.Key)
			if err != nil || k.Fingerprint() != s.Fingerprint || !sshkey.ValidFingerprint(s.Fingerprint) || seen[s.Fingerprint] {
				continue
			}
			seen[s.Fingerprint] = true
			b.WriteString(forced(console.ArgKey+" "+s.Fingerprint, k.Line()))
		}
	}
	if old, err := e.readFile(sshdKeys, 8<<20); err == nil && string(old) == b.String() {
		return ignoreMissing(uerr)
	}
	if err := e.writeFile(sshdKeys, []byte(b.String()), 0o640, "root:"+AdminUser); err != nil {
		return err
	}
	return ignoreMissing(uerr)
}

func ignoreMissing(err error) error { // an SBC that is not set up has no users
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (e *Env) lockWait(name string) (func(), error) {
	for range 100 {
		if free, err := e.lock(name); err == nil {
			return free, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errors.New("another change of the keys does not end")
}

func consoleKeyList(_ context.Context, j *job) error {
	l, err := j.adminKeys()
	if err != nil {
		return err
	}
	if len(l) == 0 {
		j.say("osbcadmin has no SSH key.")
	}
	uses := spool.ReadLastUse(j.path(spool.LastUseFile))
	for i, k := range l {
		used := "not used yet"
		if u, ok := uses[k.Fingerprint()]; ok {
			used = "last used " + u.At.Format("2006-01-02 15:04 UTC") + " from " + u.From
		}
		j.say("%2d  %-28s %s  %s  %s", i+1, k.Type, k.Fingerprint(), sshkey.CleanComment(k.Comment), used)
	}
	return nil
}

func consoleKeyAdd(_ context.Context, j *job) error {
	k, err := sshkey.Parse(strings.TrimSpace(j.paste))
	if err != nil {
		return err
	}
	l, err := j.adminKeys()
	if err != nil {
		return err
	}
	for _, o := range l {
		if o.Fingerprint() == k.Fingerprint() {
			return errors.New("osbcadmin has this key already")
		}
	}
	users, uerr := j.Users()
	if uerr == nil {
		for _, u := range users {
			for _, o := range u.Keys {
				if o.Fingerprint == k.Fingerprint() {
					return errors.New("this key belongs to a user of the web interface")
				}
			}
		}
	}
	if len(l) >= maxAdminKey {
		return fmt.Errorf("osbcadmin has %d keys already: remove one first", maxAdminKey)
	}
	if err := j.writeAdminKeys(append(l, k)); err != nil {
		return err
	}
	j.say("Added: %s", k.Fingerprint())
	return j.SyncKeys()
}

func consoleKeyRemove(_ context.Context, j *job) error {
	l, err := j.adminKeys()
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(j.args["number"])
	if err != nil || n < 1 || n > len(l) {
		return errors.New("there is no key of this number: console key list")
	}
	gone := l[n-1]
	if err := j.writeAdminKeys(slices.Delete(l, n-1, n)); err != nil {
		return err
	}
	j.say("Removed: %s", gone.Fingerprint())
	return j.SyncKeys()
}

func adminLines(l []sshkey.Key) string {
	var b strings.Builder
	for _, k := range l {
		b.WriteString(k.Line() + " " + sshkey.CleanComment(k.Comment) + "\n")
	}
	return b.String()
}
