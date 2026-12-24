// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

const supportMakeUsage = "support make [HOURS] [call-id ID] [note TEXT]"

// supportPoll is how often the state of a bundle that is being made is asked for.
var supportPoll = 2 * time.Second

func (s *Shell) supportState(ctx context.Context) (api.SupportState, error) {
	var st api.SupportState
	_, err := s.get(ctx, "/v1/support/bundle", &st)
	return st, err
}

func (s *Shell) supportList(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "support list"); err != nil {
		return err
	}
	st, err := s.supportState(ctx)
	if err != nil {
		return err
	}
	s.outf("a support bundle of %s holds (* telephone numbers and locations of callers):\n", safe(st.Host))
	for _, p := range st.Contents {
		mark := " "
		if p.Callers {
			mark = "*"
		}
		s.outf("%s %s: %s\n", mark, safe(p.Title), safe(p.Holds))
	}
	s.outf("never in it: %s\n", safe(strings.Join(st.NeverIn, ", ")))
	return nil
}

func (s *Shell) supportShow(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "support show"); err != nil {
		return err
	}
	st, err := s.supportState(ctx)
	if err != nil {
		return err
	}
	s.printBundle(st)
	return nil
}

func (s *Shell) printBundle(x api.SupportState) {
	st := x.Status
	if st.State != support.StateDone {
		s.outf("%s: %s %s\n", safe(x.Host), safe(st.State), safe(strings.TrimSpace(st.Part+" "+st.Detail)))
		return
	}
	s.outf("%s: %s, %d bytes, of %s to %s\n", safe(x.Host), safe(st.Name), st.Size, ts(st.From), ts(st.To))
	s.outf("SHA-256 %s\nit is deleted at %s\n", safe(st.SHA256), ts(st.Expires))
	if x.Refused != nil {
		s.outf("a newer one, asked for by %s at %s, was not made: %s\n", safe(x.Refused.By), ts(x.Refused.At), safe(x.Refused.Detail))
	}
	if st.TestKey {
		s.outln("WARNING: a development build made it: anybody can open it")
	}
	for _, p := range st.Parts {
		for _, n := range p.Notes {
			s.outf("  %s: %s\n", safe(p.ID), safe(n))
		}
	}
}

func (s *Shell) supportMake(ctx context.Context, args []string, _ string) error {
	to := time.Now().UTC()
	from := to.Add(-support.DefaultWindow)
	req := api.SupportRequest{}
	if len(args) > 0 && args[0] != "call-id" && args[0] != "note" {
		n, err := parseInt(args[0], 1, int(support.MaxWindow/time.Hour), "HOURS")
		if err != nil {
			return err
		}
		from = to.Add(-time.Duration(n) * time.Hour)
		req.From, req.To = &from, &to
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "call-id" {
		if len(args) < 2 {
			return errors.New("usage: " + supportMakeUsage)
		}
		req.CallID, args = args[1], args[2:]
	}
	if len(args) > 0 {
		if args[0] != "note" || len(args) < 2 {
			return errors.New("usage: " + supportMakeUsage)
		}
		req.What = strings.Join(args[1:], " ")
	}
	var asked api.SupportAsked
	if err := s.Client.Do(ctx, http.MethodPost, "/v1/support/bundle", req, &asked, nil); err != nil {
		return err
	}
	if st, err := s.supportState(ctx); err == nil && st.TestKey {
		s.outln("WARNING: a test or development build: anybody can open its bundles")
	}
	s.outln("it holds telephone numbers and locations of callers, and only the support of the maker can open it; it is being made (calls are not disturbed)")
	for last := ""; ; {
		st, err := s.supportState(ctx)
		if err != nil {
			return err
		}
		if st.Refused != nil && st.Refused.ID == asked.ID {
			return fmt.Errorf("the bundle was not made: %s. The one before it stays", safe(st.Refused.Detail))
		}
		if st.Status.ID == asked.ID && st.Status.State == support.StateFailed {
			return fmt.Errorf("the bundle was not made: %s", safe(st.Status.Detail))
		}
		if st.Status.ID == asked.ID && st.Status.State == support.StateDone {
			s.printBundle(st)
			return nil
		}
		if st.Status.State == support.StateWaiting && st.Status.Detail != "" {
			return errors.New(safe(st.Status.Detail))
		}
		if p := st.Status.Part; p != "" && p != last {
			last = p
			s.outf("  %s\n", safe(p))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(supportPoll):
		}
	}
}

func (s *Shell) supportDelete(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "support delete"); err != nil {
		return err
	}
	if err := s.Client.Do(ctx, http.MethodDelete, "/v1/support/bundle", nil, nil, nil); err != nil {
		return err
	}
	s.outln("the bundle is being deleted")
	return nil
}

func (s *Shell) supportDownload(ctx context.Context, args []string, _ string) error {
	if len(args) > 1 {
		return errors.New("usage: support download [FILE]")
	}
	st, err := s.supportState(ctx)
	if err != nil {
		return err
	}
	if st.Status.State != support.StateDone {
		return errors.New("there is no finished bundle: support make makes one")
	}
	name := st.Status.Name
	if len(args) == 1 {
		name = args[0]
	} else if !support.ValidFileName(name) || strings.Contains(name, "/") { // the server's word: not a path
		return errors.New("the server gave no proper name for the file: name one")
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the user's own path
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists: a download never replaces a file, choose a new name", safe(name))
	}
	if err != nil {
		return fmt.Errorf("the file cannot be created: %w", err)
	}
	h := sha256.New()
	err = s.Client.Fetch(ctx, "/v1/support/bundle/download", io.MultiWriter(f, h), support.MaxBundle)
	if err == nil && hex.EncodeToString(h.Sum(nil)) != st.Status.SHA256 {
		err = errors.New("the file is not the one the server named: it was replaced, or damaged on its way")
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(name)
		return err
	}
	s.outf("%s\nSHA-256 %s\n", safe(name), safe(st.Status.SHA256))
	return nil
}

// Fetch copies the body of a file the server has to w, at most max bytes.
func (c *Client) Fetch(ctx context.Context, path string, w io.Writer, max int64) error {
	u := *c.Base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the server: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
		return &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err != nil {
		return fmt.Errorf("the download was cut off: %w", err)
	}
	if n > max {
		return errors.New("the file is larger than any the server makes")
	}
	return nil
}
