// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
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

	adminMeta = spool.AdminKeysFile
	byInstall = "the installation" // whoever is not known: the installer, the drive of the hypervisor, an upgrade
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

// changeAdminKeys changes the keys of osbcadmin and writes the file of sshd. by is who does it.
func (e *Env) changeAdminKeys(by string, change func([]sshkey.Key) ([]sshkey.Key, error)) error {
	free, err := e.lockWait("keys")
	if err != nil {
		return err
	}
	defer free()
	l, err := e.adminKeys()
	if err != nil {
		return err
	}
	if l, err = change(l); err != nil {
		return err
	}
	var b strings.Builder
	for _, k := range l {
		s := k.Line()
		if c := sshkey.CleanComment(k.Comment); c != "" {
			s += " " + c
		}
		b.WriteString(s + "\n")
	}
	if err := e.writeFile(adminKeys, []byte(b.String()), 0o600, ""); err != nil {
		return err
	}
	return e.syncKeys(by, nil)
}

// setAdminKeys puts these keys in the place of those there are.
func (e *Env) setAdminKeys(by string, l []sshkey.Key) error {
	return e.changeAdminKeys(by, func([]sshkey.Key) ([]sshkey.Key, error) { return l, nil })
}

// SyncKeys writes the file of sshd from the keys of osbcadmin and of the users, after it has done what the web interface asked for. When the users cannot be read their keys
// are left out: the console of osbcadmin stays, to repair what is broken.
func (e *Env) SyncKeys() error {
	asked := e.removeAsked()
	free, err := e.lockWait("keys")
	if err != nil {
		return err
	}
	defer free()
	return e.syncKeys(byInstall, asked)
}

// removeAsked takes a key away that an administrator removed in the web interface, once, and gives the answer for them.
func (e *Env) removeAsked() *spool.AdminKeys {
	uid, _, err := e.UID("osbc")
	if err != nil {
		return nil
	}
	r, err := spool.ReadRemoveKey(e.path(spool.RemoveKeyFile), uid)
	if err != nil || !requestID.MatchString(r.ID) || !sshkey.ValidFingerprint(r.Fingerprint) {
		return nil
	}
	old := e.keyList()
	age := e.Now().Sub(r.At)
	if old.Answer == r.ID || age > spool.RemoveKeyLife || age < -time.Minute {
		return nil
	}
	err = e.changeAdminKeys(byInstall, func(l []sshkey.Key) ([]sshkey.Key, error) {
		i := slices.IndexFunc(l, func(k sshkey.Key) bool { return k.Fingerprint() == r.Fingerprint })
		if i < 0 {
			return nil, errors.New("osbcadmin has no such key any more")
		}
		return e.without(l, i)
	})
	out := &spool.AdminKeys{Answer: r.ID}
	if err != nil {
		out.Error = console.CleanLine(err.Error(), 200)
	}
	return out
}

// without takes one key out of the list, unless nobody could log in as osbcadmin then.
func (e *Env) without(l []sshkey.Key, i int) ([]sshkey.Key, error) {
	if len(l) == 1 && !e.hasPassword() {
		return nil, errors.New("this is the only key of osbcadmin, and they have no password for the screen: add another key first, or set a password with console password")
	}
	return slices.Delete(l, i, i+1), nil
}

var requestID = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

func (e *Env) keyList() spool.AdminKeys {
	uid, _, err := e.UID("root")
	if err != nil {
		return spool.AdminKeys{}
	}
	l, _ := spool.ReadAdminKeys(e.path(adminMeta), uid) // without it the keys are as old as today
	return l
}

// syncKeys writes the file of sshd, and the list for the web interface. The caller holds the lock. A key that is with osbcadmin and with a user too opens the console as
// osbcadmin: a user adds a public key without a proof, and must not take the login of osbcadmin away with it.
func (e *Env) syncKeys(by string, answer *spool.AdminKeys) error {
	l, err := e.adminKeys()
	if err != nil {
		return err
	}
	admins := map[string]bool{}
	for _, k := range l {
		admins[k.Fingerprint()] = true
	}
	owner := map[string]string{}
	var theirs strings.Builder
	users, uerr := e.Users()
	for _, u := range users {
		if uerr != nil {
			break
		}
		for _, s := range u.Keys {
			k, err := sshkey.Parse(s.Key)
			if err != nil || k.Fingerprint() != s.Fingerprint || !sshkey.ValidFingerprint(s.Fingerprint) || owner[s.Fingerprint] != "" {
				continue
			}
			owner[s.Fingerprint] = u.Name
			if !admins[s.Fingerprint] && !u.MustChange && u.Role.Valid() {
				theirs.WriteString(forced(console.ArgKey+" "+s.Fingerprint, k.Line()))
			}
		}
	}
	list := e.keyList()
	known := map[string]spool.AdminKey{}
	for _, k := range list.Keys {
		known[k.Fingerprint] = k
	}
	now := spool.AdminKeys{Keys: []spool.AdminKey{}, Answer: list.Answer, Error: list.Error}
	if answer != nil {
		now.Answer, now.Error = answer.Answer, answer.Error
	}
	var b strings.Builder
	b.WriteString("# written by the SBC from the keys of osbcadmin and of the users of the web interface; a change made here is lost\n")
	for _, k := range l {
		m, ok := known[k.Fingerprint()]
		if !ok {
			m = spool.AdminKey{Added: e.Now().UTC().Truncate(time.Second), By: by}
		}
		m.Fingerprint, m.Type, m.Comment, m.User = k.Fingerprint(), k.Type, sshkey.CleanComment(k.Comment), owner[k.Fingerprint()]
		now.Keys = append(now.Keys, m)
		b.WriteString(forced(console.ArgInstaller+" "+m.Fingerprint, k.Line()))
		if m.User != "" {
			_, _ = fmt.Fprintf(os.Stderr, "osbc-console: the SSH key %s is with osbcadmin and with the user %s: it opens as osbcadmin\n", m.Fingerprint, m.User)
		}
	}
	b.WriteString(theirs.String())
	if old, err := e.readFile(sshdKeys, 8<<20); err != nil || string(old) != b.String() {
		if err := e.writeFile(sshdKeys, []byte(b.String()), 0o640, "root:"+AdminUser); err != nil {
			return err
		}
	}
	j, err := json.MarshalIndent(now, "", "  ")
	if err != nil {
		return err
	}
	if old, err := e.readFile(adminMeta, 64<<10); err != nil || string(old) != string(j) {
		if err := os.MkdirAll(filepath.Dir(e.path(adminMeta)), 0o755); err != nil { //nolint:gosec // the web interface reads in it
			return err
		}
		if err := e.writeFile(adminMeta, j, 0o644, ""); err != nil {
			return err
		}
	}
	return ignoreMissing(uerr)
}

// keyUser is the user of the web interface who has the key.
func (e *Env) keyUser(k sshkey.Key) string {
	users, _ := e.Users()
	for _, u := range users {
		if slices.ContainsFunc(u.Keys, func(o auth.SSHKey) bool { return o.Fingerprint == k.Fingerprint() }) {
			return u.Name
		}
	}
	return ""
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
		return nil
	}
	uses := spool.ReadLastUse(j.path(spool.LastUseFile))
	known := j.keyList().Keys
	for i, k := range l {
		used, added := "not used yet", ""
		if u, ok := uses[k.Fingerprint()]; ok {
			used = "last used " + u.At.Format("2006-01-02 15:04 UTC") + " from " + u.From
		}
		if n := slices.IndexFunc(known, func(m spool.AdminKey) bool { return m.Fingerprint == k.Fingerprint() }); n >= 0 {
			added = ", added " + known[n].Added.UTC().Format("2006-01-02 15:04 UTC") + " by " + known[n].By
		}
		j.say("%2d  %-28s %s  %s  %s%s", i+1, k.Type, k.Fingerprint(), sshkey.CleanComment(k.Comment), used, added)
		if u := j.keyUser(k); u != "" {
			j.say("    ALSO A KEY OF THE USER %s: it opens as osbcadmin, with every right, and not as %s. Remove it here or there.", u, u)
		}
	}
	return nil
}

func consoleKeyAdd(_ context.Context, j *job) error {
	k, err := sshkey.Parse(strings.TrimSpace(j.paste))
	if err != nil {
		return err
	}
	if u := j.keyUser(k); u != "" {
		return fmt.Errorf("this key belongs to %s, a user of the web interface: a key opens the console for one person", u)
	}
	if err := j.changeAdminKeys(j.who.plain, func(l []sshkey.Key) ([]sshkey.Key, error) {
		if slices.ContainsFunc(l, func(o sshkey.Key) bool { return o.Fingerprint() == k.Fingerprint() }) {
			return nil, errors.New("osbcadmin has this key already")
		}
		if len(l) >= maxAdminKey {
			return nil, fmt.Errorf("osbcadmin has %d keys already: remove one first", maxAdminKey)
		}
		return append(l, k), nil
	}); err != nil {
		return err
	}
	j.say("Added: %s", k.Fingerprint())
	return nil
}

func consoleKeyRemove(_ context.Context, j *job) error {
	var gone sshkey.Key
	if err := j.changeAdminKeys(j.who.plain, func(l []sshkey.Key) ([]sshkey.Key, error) {
		n, err := strconv.Atoi(j.args["number"])
		if err != nil || n < 1 || n > len(l) {
			return nil, errors.New("there is no key of this number: console key list")
		}
		gone = l[n-1]
		return j.without(l, n-1)
	}); err != nil {
		return err
	}
	j.say("Removed: %s", gone.Fingerprint())
	return nil
}

func adminLines(l []sshkey.Key) string {
	var b strings.Builder
	for _, k := range l {
		b.WriteString(k.Line() + " " + sshkey.CleanComment(k.Comment) + "\n")
	}
	return b.String()
}
