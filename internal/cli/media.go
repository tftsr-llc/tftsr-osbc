// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// The sessions of the media relay without a dialog that the SBC does not release by itself (docs/MAINTENANCE.md): listed, and released one at a time by a
// person at a terminal, who types the phrase.

func (s *Shell) heldSessions(ctx context.Context) (api.HeldSessionsResponse, error) {
	var res api.HeldSessionsResponse
	err := s.Client.Do(ctx, "GET", "/v1/media/sessions", nil, &res, nil)
	return res, err
}

func (s *Shell) sessionLines(h api.HeldSessionInfo) {
	ports := make([]string, len(h.Ports))
	for i, p := range h.Ports {
		ports[i] = strconv.Itoa(p)
	}
	kind, packet := "", "never"
	if h.Emergency {
		kind = "  EMERGENCY (911)"
	}
	if h.QuietSeconds != nil {
		packet = (time.Duration(*h.QuietSeconds) * time.Second).String() + " ago (as listed)"
	}
	s.outf("%s%s\n    made %s ago, last packet %s, ports %s\n", safe(h.CallID), kind, time.Duration(h.AgeSeconds)*time.Second, packet, strings.Join(ports, ","))
}

func (s *Shell) mediaSessions(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "media sessions"); err != nil {
		return err
	}
	res, err := s.heldSessions(ctx)
	if err != nil {
		return err
	}
	for _, h := range res.Sessions {
		s.sessionLines(h)
	}
	s.outf("%d sessions without a dialog that stay, %d listed; %d the relay could not be asked about.\n", res.Total, len(res.Sessions), res.NotJudged)
	s.outln(relay.NoMarkWarning)
	return nil
}

func (s *Shell) mediaRelease(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 1, "media release CALL-ID"); err != nil {
		return err
	}
	if !s.Interactive {
		return errors.New("a release is confirmed by a person at a terminal (a script gives the phrase itself: api media sessions release)")
	}
	res, err := s.heldSessions(ctx)
	if err != nil {
		return err
	}
	var h *api.HeldSessionInfo
	for i := range res.Sessions {
		if res.Sessions[i].CallID == args[0] {
			h = &res.Sessions[i]
		}
	}
	if h == nil {
		return fmt.Errorf("%q is not in the list of the sessions that stay (media sessions)", safe(args[0]))
	}
	s.sessionLines(*h)
	s.outln("Releasing it cuts the audio of this session if it is still in use.")
	phrase := relay.ConfirmRelease
	if h.Emergency {
		phrase = relay.ConfirmReleaseEmergency
		s.outln(relay.EmergencyWarning)
	} else {
		s.outln(relay.NoMarkWarning)
	}
	s.distrust()
	if s.Editor != nil { // as for confirm: only what is typed now answers
		if s.In != nil {
			_, _ = s.In.Discard(s.In.Buffered())
		}
		if s.FlushInput != nil {
			s.FlushInput()
		}
	}
	_, _ = fmt.Fprintf(s.Out, "Type %q to release it: ", phrase)
	line, rerr := ReadAnswer(s.In)
	if rerr != nil && line == "" {
		s.outln()
		return errors.New("cancelled")
	}
	if err := s.behind(AnswerCalm); err != nil {
		return err
	}
	if line = strings.TrimSpace(line); line == "" {
		return errors.New("cancelled")
	}
	var out api.ReleaseSessionResponse
	if err := s.Client.Do(ctx, "POST", "/v1/media/sessions/release", api.ReleaseSessionRequest{CallID: h.CallID, Confirm: line, Seen: h.Seen}, &out, nil); err != nil {
		return err
	}
	last := "never"
	if out.LastPacketAt != nil {
		last = max(time.Since(*out.LastPacketAt), 0).Truncate(time.Second).String() + " ago"
	}
	s.outf("released %s; last packet at the release: %s\n", safe(out.Released), last)
	return nil
}
