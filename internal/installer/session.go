// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
)

// Session is one console on which the installation is offered.
type Session struct {
	Console *Console
	Env     Env
	Version string
	Key     string // the id of the key the new system will trust for upgrades
	Test    bool   // the medium is a test medium
	// Claim takes the installation for this console; false: another console has it.
	Claim func() (bool, error)
	Find  func() (Host, error)
	End   func(how string) error // "reboot" or "poweroff"
}

// Go offers the installation until the machine is restarted or switched off.
func (s Session) Go(ctx context.Context) error {
	c := s.Console
	c.Say("\nOSBC installer %s", clean(s.Version))
	c.Say("This puts the Session Border Controller on a disk of this machine. Nothing is changed before you have seen a summary and confirmed it.")
	if s.Test {
		c.Say("TEST MEDIUM: it can carry the keys of development, so that others can get into what it installs. It is not for an SBC in service.")
	}
	if s.Key != "" {
		c.Say("Its packages are signed with the release key %s.", clean(s.Key))
	}
	if _, err := ask(c, "Press Enter to install from this console", func(string) (string, error) { return "", nil }); err != nil {
		return err
	}
	ok, err := s.Claim()
	if err != nil {
		return err
	}
	if !ok {
		c.Say("The installation runs on the other console of this machine.")
		return errors.New("the installation runs on another console")
	}
	for {
		a, err := s.once(ctx)
		if err == nil {
			s.done(a)
			if _, err := ask(c, "Remove the medium and press Enter to restart", func(string) (string, error) { return "", nil }); err != nil {
				return err
			}
			return s.End("reboot")
		}
		c.Say("\n%s", clean(err.Error()))
		how, err := ask(c, "Type again, restart or off", func(w string) (string, error) {
			how, ok := map[string]string{"again": "", "restart": "reboot", "off": "poweroff"}[w]
			if !ok {
				return "", errors.New("one of the three words")
			}
			return how, nil
		})
		if err != nil {
			return err
		}
		if how != "" {
			return s.End(how)
		}
	}
}

func (s Session) once(ctx context.Context) (Answers, error) {
	h, err := s.Find()
	if err != nil {
		return Answers{}, err
	}
	a, err := Ask(s.Console, h)
	if err != nil {
		return Answers{}, err
	}
	s.Console.Say("")
	return a, Install(ctx, s.Env, a, func(step string) {
		s.Console.begun = true
		s.Console.Say("%s ...", step)
	})
}

func (s Session) done(a Answers) {
	s.Console.Say("\nThe system is installed.")
	conf, err := a.Config()
	if err != nil {
		return
	}
	if m := conf.Management(); m != nil {
		if p, err := netip.ParsePrefix(m.Addresses[0]); err == nil {
			s.Console.Say("After the restart the web interface is at https://%s, for the user %s. Its certificate is signed by itself until you install yours.",
				net.JoinHostPort(p.Addr().String(), strconv.Itoa(m.HTTPSPortOrDefault())), a.Admin)
		}
	}
	s.Console.Say("The user osbcadmin has the same password on this console, which takes the commands of the SBC only: type help.")
}
