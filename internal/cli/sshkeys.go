// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

const maxKeyFile = 16 << 10

// readPublicKey reads the file of a public key. A private key is refused here: it never leaves this computer.
func readPublicKey(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // the user's own path
	if err != nil {
		return "", fmt.Errorf("the key cannot be opened: %w", err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxKeyFile {
		return "", fmt.Errorf("%s is not a file of a public key", safe(path))
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile))
	if err != nil {
		return "", fmt.Errorf("the key cannot be read: %w", err)
	}
	k, err := sshkey.Parse(string(b))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(k.Line() + " " + k.Comment), nil
}

// ownPassword asks for the caller's password when name is their own account, which the server wants for a change of their keys.
func (s *Shell) ownPassword(ctx context.Context, name string) (string, error) {
	var me api.MeResponse
	if _, err := s.get(ctx, "/v1/me", &me); err != nil {
		return "", err
	}
	if me.Name != name {
		return "", nil
	}
	return s.lastPassword("Your password: ")
}

func (s *Shell) userKeyList(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 1, "user key list NAME"); err != nil {
		return err
	}
	if err := checkName(args[0]); err != nil {
		return err
	}
	var l api.SSHKeysResponse
	raw, err := s.get(ctx, "/v1/users/"+seg(args[0])+"/ssh-keys", &l)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tFINGERPRINT\tADDED\tBY\tLAST LOGIN ON THIS NODE")
	for _, k := range l.Keys {
		used := "never"
		if k.LastUse != nil {
			used = ts(*k.LastUse)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", safe(k.Name), safe(k.Fingerprint), ts(k.Added), safe(k.AddedBy), used)
	}
	return w.Flush()
}

func (s *Shell) userKeyAdd(ctx context.Context, args []string, _ string) error {
	if len(args) != 2 && len(args) != 3 {
		return errors.New("usage: user key add NAME FILE [LABEL]")
	}
	if err := checkName(args[0]); err != nil {
		return err
	}
	key, err := readPublicKey(args[1])
	if err != nil {
		return err
	}
	req := api.SSHKeyAddRequest{Key: key}
	if len(args) == 3 {
		req.Name = args[2]
	}
	if req.Password, err = s.ownPassword(ctx, args[0]); err != nil {
		return err
	}
	var k api.SSHKeyInfo
	if err := s.Client.Do(ctx, "POST", "/v1/users/"+seg(args[0])+"/ssh-keys", req, &k, nil); err != nil {
		return err
	}
	s.outf("%s has the key %s (%s)\n", safe(args[0]), safe(k.Name), safe(k.Fingerprint))
	return nil
}

func (s *Shell) userKeyRemove(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 2, "user key remove NAME FINGERPRINT"); err != nil {
		return err
	}
	if err := checkName(args[0]); err != nil {
		return err
	}
	pw, err := s.ownPassword(ctx, args[0])
	if err != nil {
		return err
	}
	return s.Client.Do(ctx, "POST", "/v1/users/"+seg(args[0])+"/ssh-keys/remove", api.SSHKeyRemoveRequest{Fingerprint: args[1], Password: pw}, nil, nil)
}
