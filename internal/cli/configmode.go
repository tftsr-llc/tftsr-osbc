// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The configuration mode edits the candidate as a JSON document by path. The server checks what is stored (strictly: an unknown field at
// any depth, a value that does not pass the configuration's own validation, is refused with the reason), so the CLI needs no copy of the
// schema and cannot disagree with the API about it.

func (s *Shell) cmdConfigure(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "configure"); err != nil {
		return err
	}
	e, err := s.loadEditor(ctx)
	if err != nil {
		return err
	}
	s.cfg = e
	if e.present {
		s.outf("editing the stored candidate (revision %d)\n", e.rev)
	} else {
		s.outf("no candidate stored: editing a copy of the running configuration (revision %d)\n", e.rev)
	}
	return nil
}

// loadEditor reads the stored candidate, or the running configuration when there is none.
func (s *Shell) loadEditor(ctx context.Context) (*editor, error) {
	var cand struct {
		Revision int              `json:"revision"`
		Present  bool             `json:"present"`
		Warnings []config.Warning `json:"warnings"`
	}
	raw, err := s.get(ctx, "/v1/config/candidate", &cand)
	if err != nil {
		return nil, err
	}
	e := &editor{rev: cand.Revision, present: cand.Present, warnings: cand.Warnings}
	if cand.Present {
		if e.doc, err = decodeEnvelope(raw, &cand); err != nil {
			return nil, err
		}
		return e, nil
	}
	e.doc, err = s.runningDoc(ctx)
	return e, err
}

// runningDoc is the running configuration, or an empty document when nothing was ever committed.
func (s *Shell) runningDoc(ctx context.Context) (map[string]any, error) {
	raw, err := s.get(ctx, "/v1/config", nil)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == 404 {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	var skip any
	return decodeEnvelope(raw, &skip)
}

func (s *Shell) cfgShow(_ context.Context, args []string, _ string) error {
	return s.part(s.cfg.doc, args)
}

// splitPathValue takes the path and the rest of the line as the value: a value may hold spaces.
func splitPathValue(rest string) (path, value string, err error) {
	path, value, ok := strings.Cut(strings.TrimSpace(rest), " ")
	value = strings.TrimSpace(value)
	if !ok || path == "" || value == "" {
		return "", "", errors.New("usage: set PATH VALUE")
	}
	return path, value, nil
}

func (s *Shell) cfgSet(_ context.Context, _ []string, rest string) error {
	path, value, err := splitPathValue(rest)
	if err != nil {
		return err
	}
	if err := Set(s.cfg.doc, path, ParseValue(value)); err != nil {
		return err
	}
	s.cfg.dirty = true
	return nil
}

func (s *Shell) cfgAppend(_ context.Context, _ []string, rest string) error {
	path, value, err := splitPathValue(rest)
	if err != nil {
		return errors.New("usage: append PATH VALUE")
	}
	if err := Append(s.cfg.doc, path, ParseValue(value)); err != nil {
		return err
	}
	s.cfg.dirty = true
	return nil
}

func (s *Shell) cfgUnset(_ context.Context, args []string, _ string) error {
	if err := usage(args, 1, "unset PATH"); err != nil {
		return err
	}
	if err := Unset(s.cfg.doc, args[0]); err != nil {
		return err
	}
	s.cfg.dirty = true
	return nil
}

// outWarnings prints what the server finds worth a look in a configuration, each with what to do; prefix is put before every line.
func (s *Shell) outWarnings(prefix string, ws []config.Warning) {
	for _, w := range ws {
		head := "WARNING"
		if w.Level != config.LevelWarning {
			head = "NOTE"
		}
		s.outf("%s%s: %s\n%s  What to do: %s\n", prefix, head, safe(w.Text), prefix, safe(w.Do))
	}
}

// save stores the document as the candidate when it differs from the stored one (or none is stored).
func (s *Shell) save(ctx context.Context) error {
	e := s.cfg
	if !e.dirty && e.present {
		return nil
	}
	var res api.RevisionResponse
	err := s.Client.Do(ctx, "PUT", "/v1/config/candidate", map[string]any{"revision": e.rev, "config": e.doc}, &res, nil)
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == "conflict" {
		return errors.New("the candidate was changed by someone else since you read it: `exit`, `configure` again (your edits here are lost)")
	}
	if err != nil {
		return err
	}
	e.rev, e.present, e.dirty, e.warnings = res.Revision, true, false, res.Warnings
	return nil
}

func (s *Shell) cfgSave(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "save"); err != nil {
		return err
	}
	if err := s.save(ctx); err != nil {
		return err
	}
	s.outf("candidate stored (revision %d)\n", s.cfg.rev)
	s.outWarnings("", s.cfg.warnings)
	return nil
}

func (s *Shell) cfgDiff(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "diff"); err != nil {
		return err
	}
	if err := s.save(ctx); err != nil {
		return err
	}
	return s.showDiff(ctx, nil, "")
}

func (s *Shell) cfgDiscard(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "discard"); err != nil {
		return err
	}
	e := s.cfg
	if e.present {
		if err := s.Client.Do(ctx, "DELETE", fmt.Sprintf("/v1/config/candidate?revision=%d", e.rev), nil, nil, nil); err != nil {
			return err
		}
	}
	n, err := s.loadEditor(ctx)
	if err != nil {
		return err
	}
	s.cfg = n
	s.outln("candidate dropped; editing a copy of the running configuration")
	return nil
}

func (s *Shell) cfgLoadRunning(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "load running"); err != nil {
		return err
	}
	doc, err := s.runningDoc(ctx)
	if err != nil {
		return err
	}
	s.cfg.doc, s.cfg.dirty = doc, true
	return nil
}

func (s *Shell) cfgCommit(ctx context.Context, args []string, _ string) error {
	confirm := 0
	switch {
	case len(args) == 0:
	case len(args) == 2 && strings.HasPrefix("confirm", strings.ToLower(args[0])):
		n, err := parseInt(args[1], 10, 3600, "SECONDS")
		if err != nil {
			return err
		}
		confirm = n
	default:
		return errors.New("usage: commit [confirm SECONDS]")
	}
	if err := s.save(ctx); err != nil {
		return err
	}
	if s.Interactive {
		// the question comes with the change it is about, and the price of it
		if err := s.showDiff(ctx, nil, ""); err != nil {
			return err
		}
		if err := s.confirm(s.impact(ctx, "")); err != nil {
			return err
		}
	}
	var res api.CommitResponse
	if err := s.allowCuts(func(audio, ringing string) error {
		return s.Client.Do(ctx, "POST", "/v1/config/commit", api.CommitRequest{Revision: s.cfg.rev, ConfirmSeconds: confirm, ConfirmAudio: audio, ConfirmRinging: ringing}, &res, nil)
	}); err != nil {
		return err
	}
	s.cfg.present, s.cfg.dirty = false, false
	s.outf("committed as version %d\n", res.Version.N)
	s.outCalls(res.CallsText)
	if res.ConfirmBy != nil {
		s.outf("NOTICE: it reverts by itself at %s unless you run `confirm`\n", ts(*res.ConfirmBy))
	}
	s.commitWarning(res)
	if !s.Interactive { // at a terminal they were shown before the question
		s.outWarnings("", res.Warnings)
	}
	return nil
}

// impact is what a commit (or, with a query, a rollback) does to the calls, for the question before it. A service that cannot say it does not keep the
// change from being made.
func (s *Shell) impact(ctx context.Context, query string) string {
	var res api.ImpactResponse
	if err := s.Client.Do(ctx, "GET", "/v1/config/impact"+query, nil, &res, nil); err != nil || len(res.Text) == 0 {
		return "What this does to the calls is not known: it can restart the signalling service."
	}
	return safe(strings.Join(res.Text, " "))
}

// outCalls prints what the restart did to the calls.
func (s *Shell) outCalls(lines []string) {
	for _, l := range lines {
		s.outln("  " + safe(l))
	}
}

func (s *Shell) cfgConfirm(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "confirm"); err != nil {
		return err
	}
	if err := s.Client.Do(ctx, "POST", "/v1/config/confirm", nil, nil, nil); err != nil {
		return err
	}
	s.outln("kept")
	return nil
}

func (s *Shell) cfgRollback(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 1, "rollback VERSION"); err != nil {
		return err
	}
	n, err := parseInt(args[0], 1, 1<<30, "VERSION")
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("Version %d becomes the running configuration. %s", n, s.impact(ctx, fmt.Sprintf("?version=%d", n)))); err != nil {
		return err
	}
	var res api.CommitResponse
	if err := s.allowCuts(func(audio, ringing string) error {
		return s.Client.Do(ctx, "POST", "/v1/config/rollback", api.RollbackRequest{Version: n, ConfirmAudio: audio, ConfirmRinging: ringing}, &res, nil)
	}); err != nil {
		return err
	}
	s.outf("version %d is running again, as version %d\n", n, res.Version.N)
	s.outCalls(res.CallsText)
	s.commitWarning(res)
	s.outWarnings("", res.Warnings)
	return nil
}

func (s *Shell) commitWarning(res api.CommitResponse) {
	if res.Warning != "" {
		s.outf("WARNING: %s\n", safe(res.Warning))
	}
}

func (s *Shell) cfgExit(_ context.Context, args []string, _ string) error {
	if err := usage(args, 0, "exit"); err != nil {
		return err
	}
	if s.cfg.dirty {
		s.outln("edits that were not saved are dropped")
	}
	s.cfg = nil
	return nil
}
