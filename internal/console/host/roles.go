// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgradeweb"
)

// The parts of the helper that run as the user of a service: what a service would do, with no more rights than it has.

const haControl = "/run/osbc-ha-sync/control.sock"

// AsAPI is what the management service asks of others: the pair to switch over, and the helper of the upgrade to work on the uploaded image.
func AsAPI(ctx context.Context, what, phrase string, out io.Writer) error {
	ask := func(op string) error {
		s := &upgradeweb.Stager{Dir: uploadSpool}
		m, err := s.Medium()
		if err != nil {
			return errors.New("no release was uploaded: use the page Upgrade of the web interface, or a USB medium")
		}
		r := upgradeweb.Request{Op: op, SHA256: m.SHA256}
		if op == upgradeweb.OpApply {
			r.ForceAccepted = phrase
			if phrase != "" { // the console that started this program says who it is for
				r.ForceBy, r.ForceFrom = os.Getenv("SUDO_USER"), os.Getenv("OSBC_SOURCE")
			}
			r.DrainWaitSeconds = 1800
		}
		id, err := s.Ask(r)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, id)
		return err
	}
	switch what {
	case "switchover":
		uid, _, err := lookup("osbc-ha")
		if err != nil {
			return err
		}
		if phrase != "" {
			return ha.AskSwitchoverConfirmed(ctx, haControl, uid, phrase)
		}
		return ha.AskSwitchover(ctx, haControl, uid)
	case "upgrade-verify":
		return ask(upgradeweb.OpVerify)
	case "upgrade-apply":
		return ask(upgradeweb.OpApply)
	}
	return errors.New("this is not something the console asks")
}

var keyText = base32.StdEncoding.WithPadding(base32.NoPadding)

// keyWords writes the key of the pair to be typed on another screen: groups of four, with a check of two bytes at the end that finds a mistake.
func keyWords(k []byte) string {
	sum := sha256.Sum256(k)
	s := keyText.EncodeToString(append(append([]byte{}, k...), sum[:2]...))
	var out []string
	for ; len(s) > 4; s = s[4:] {
		out = append(out, s[:4])
	}
	return strings.Join(append(out, s), "-")
}

func readKeyWords(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\r", "", "\n", "", "0", "O", "1", "I").Replace(s))
	b, err := keyText.DecodeString(s)
	if err != nil || len(b) != ha.KeySize+2 {
		return nil, errors.New("this is not a key of a pair: type all of what ha key show prints on the other node")
	}
	sum := sha256.Sum256(b[:ha.KeySize])
	if b[ha.KeySize] != sum[0] || b[ha.KeySize+1] != sum[1] {
		return nil, errors.New("there is a mistake in the key: compare it with what ha key show prints on the other node")
	}
	return b[:ha.KeySize], nil
}

// AsHA works on the key of the pair as the user of the HA service, who owns it.
func AsHA(dir, what string, in io.Reader, out io.Writer) error {
	path, tmp := dir+"/key", dir+"/.key.new"
	switch what {
	case "show":
		k, err := ha.LoadKey(path)
		if err != nil {
			return errors.New("this node has no key of a pair, or it cannot be read: ha key create makes one")
		}
		_, err = fmt.Fprintln(out, keyWords(k))
		return err
	case "create":
		_ = os.Remove(tmp)
		if _, err := ha.GenerateKey(tmp); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "The key is made. Show it with ha key show, and type it on the other node with ha key enter.")
		return err
	case "enter":
		b, err := io.ReadAll(io.LimitReader(in, 1024))
		if err != nil {
			return err
		}
		k, err := readKeyWords(string(b))
		if err != nil {
			return err
		}
		_ = os.Remove(tmp)
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the folder of the key
		if err != nil {
			return err
		}
		_, err = f.Write(k)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp, path)
		}
		if err != nil {
			_ = os.Remove(tmp)
			return err
		}
		_, err = fmt.Fprintln(out, "The key is in place.")
		return err
	}
	return errors.New("this is not something the console asks")
}
