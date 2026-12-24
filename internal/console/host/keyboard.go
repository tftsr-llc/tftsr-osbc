// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
)

const (
	keymapDir = "/usr/lib/kbd/keymaps"
	vconsole  = "/etc/vconsole.conf"
)

// keymaps are the layouts of the system that a PC keyboard can have.
func (e *Env) keymaps() []string {
	var out []string
	_ = filepath.WalkDir(e.path(keymapDir), func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // what cannot be read is not offered
		}
		if d.IsDir() && slices.Contains([]string{"amiga", "atari", "mac", "ppc", "sun", "include"}, d.Name()) {
			return filepath.SkipDir
		}
		if n, ok := strings.CutSuffix(d.Name(), ".map.gz"); ok {
			out = append(out, n)
		}
		return nil
	})
	slices.Sort(out)
	return slices.Compact(out)
}

func (e *Env) keymap() string {
	b, err := e.readFile(vconsole, 4096)
	if err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "KEYMAP="); ok {
				return strings.Trim(v, `"`)
			}
		}
	}
	return "us"
}

func keyboardList(_ context.Context, j *job) error {
	l := j.keymaps()
	if len(l) == 0 {
		return errors.New("the system has no keyboard layouts")
	}
	j.say("In use: %s", j.keymap())
	for i := 0; i < len(l); i += 8 {
		j.say("  %s", strings.Join(l[i:min(i+8, len(l))], "  "))
	}
	return nil
}

func keyboardSet(ctx context.Context, j *job) error {
	n := j.args["layout"]
	if !slices.Contains(j.keymaps(), n) {
		return errors.New("there is no such layout: see console keyboard list")
	}
	var keep []string
	old, err := j.readFile(vconsole, 4096)
	if err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(old)), "\n") {
			if l != "" && !strings.HasPrefix(l, "KEYMAP=") {
				keep = append(keep, l)
			}
		}
	}
	if err := j.writeFile(vconsole, []byte(strings.Join(append(keep, "KEYMAP="+n), "\n")+"\n"), 0o644, ""); err != nil {
		return err
	}
	if err := j.run(ctx, "systemctl", "restart", "systemd-vconsole-setup.service"); err != nil {
		if old == nil {
			old = []byte("KEYMAP=us\n")
		}
		_ = j.writeFile(vconsole, old, 0o644, "")
		return errors.New("the layout could not be loaded: the earlier one stays")
	}
	j.say("The keyboard is %s. Try the keys of your password at the prompt before you log out.", n)
	return nil
}
