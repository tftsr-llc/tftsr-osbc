// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"errors"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
)

// The set-up of an SBC that was started from the virtual machine image: the questions of the installation without the disk, and the same files (docs/CONSOLE.md, "setup").

// FindNICs is the network ports of this machine, for AskSetup.
func FindNICs() ([]NIC, error) { return findNICs("/sys/class/net") }

// AskSetup asks everything but the disk.
func AskSetup(c *Console, nics []NIC) (Answers, error) {
	if len(nics) == 0 {
		return Answers{}, errors.New("this machine has no network port that the SBC knows")
	}
	for {
		a, err := questions(c, Host{NICs: nics, setup: true})
		if err != nil {
			return Answers{}, err
		}
		summary(c, a)
		w, err := ask(c, "\nThe SBC restarts with this. Type setup, change or cancel", func(s string) (string, error) {
			if !slices.Contains([]string{"setup", "change", "cancel"}, s) {
				return "", errors.New("one of the three words")
			}
			return s, nil
		})
		if err != nil {
			return Answers{}, err
		}
		switch w {
		case "setup":
			return a, nil
		case "cancel":
			return Answers{}, errors.New("the set-up was cancelled: nothing was changed")
		}
	}
}

// Product is what the SBC calls itself at every login.
const Product = "OSBC Session Border Controller"

// Issue is what the screen of the SBC shows above the login; the login program puts the host name in the place of \n. when says how sure the address is. The version follows it, from
// a file of the package osbc.
func Issue(listen, when string) string {
	return "\n" + Product + "\nHost name       \\n\nWeb interface   https://" + listen + " (" + when + ")\n"
}

// Check judges answers that come from another program as if they had been typed here, and gives the configuration they make.
func (a Answers) Check() (config.Config, error) {
	if !hostRe.MatchString(a.Hostname) {
		return config.Config{}, errors.New("the host name is not valid")
	}
	if dns, err := nameServers(strings.Join(a.DNS, ",")); err != nil || !slices.Equal(dns, a.DNS) {
		return config.Config{}, errors.New("the name servers are not valid")
	}
	if err := auth.CheckName(a.Admin); err != nil {
		return config.Config{}, err
	}
	if err := auth.CheckPassword(a.Admin, a.Password); err != nil {
		return config.Config{}, err
	}
	if strings.ContainsAny(a.Password, "\r\n\x00") {
		return config.Config{}, errors.New("the password is not valid")
	}
	if k, err := publicKey(a.SSHKey); err != nil || k != a.SSHKey {
		return config.Config{}, errors.New("the SSH key is not valid")
	}
	c, err := a.Config()
	if err != nil {
		return c, err
	}
	if c.Management() == nil {
		return c, errors.New("there is no management link")
	}
	_, err = hostnet.Keyfiles(c.NetworkLinks())
	return c, err
}

// Settings writes the files of the node into Target. Without a key in the answers the ones that are there stay.
func (e Env) Settings(a Answers) error {
	c, err := a.Check()
	if err != nil {
		return err
	}
	return e.files(a, c)
}
