// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
)

// config export writes the configuration as a versioned document (see internal/configdoc) and config import loads such a document into the
// candidate. Both only call the API, so the roles, the validation and the audit record are the server's.

const exportUsage = "config export FILE|- [running|candidate] [SECTIONS]"

func (s *Shell) cmdExport(ctx context.Context, args []string, _ string) error {
	if len(args) < 1 || len(args) > 3 {
		return fmt.Errorf("usage: %s", exportUsage)
	}
	file, source, sections := args[0], "running", ""
	seenSource, seenSections := false, false
	for _, a := range args[1:] {
		switch w := strings.ToLower(a); {
		case (w == "running" || w == "candidate") && !seenSource:
			source, seenSource = w, true
		case !seenSections && w != "running" && w != "candidate":
			sections, seenSections = a, true
		default:
			return fmt.Errorf("usage: %s", exportUsage)
		}
	}
	q := url.Values{"source": {source}}
	if seenSections {
		q.Set("sections", sections)
	}
	// the server answers before any file is made, so a refusal leaves nothing behind
	raw, err := s.get(ctx, "/v1/config/export?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		return errors.New("the server's answer is not a document")
	}
	pretty.WriteByte('\n')
	if file == "-" {
		s.printRaw(raw)
		return nil
	}
	if err := writeNewFile(file, pretty.Bytes()); err != nil {
		return err
	}
	s.outf("the %s configuration was written to %s\n", source, safe(file))
	return nil
}

// writeNewFile creates path (mode 0600) and writes data to it. It never replaces a file, follows a link or leaves a partly written file.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the user's own path
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists: an export never replaces a file, choose a new name", safe(path))
	}
	if err != nil {
		return fmt.Errorf("the file cannot be created: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("the file cannot be written: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("the file cannot be written: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("the file cannot be written: %w", err)
	}
	return nil
}

// readDocument reads a document file: a regular file, not a link, within the size an import takes.
func readDocument(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the user's own path
	if err != nil {
		return nil, fmt.Errorf("the document cannot be opened: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", safe(path))
	}
	if fi.Size() > configdoc.MaxBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", safe(path), configdoc.MaxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, configdoc.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("the document cannot be read: %w", err)
	}
	if len(b) > configdoc.MaxBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", safe(path), configdoc.MaxBytes)
	}
	return b, nil
}

const importUsage = "config import FILE [dry-run] [host-bound]"

func (s *Shell) cmdImport(ctx context.Context, args []string, _ string) error {
	if len(args) < 1 || len(args) > 3 {
		return fmt.Errorf("usage: %s", importUsage)
	}
	dry, host := false, false
	for _, a := range args[1:] {
		switch strings.ToLower(a) {
		case "dry-run":
			if dry {
				return fmt.Errorf("usage: %s", importUsage)
			}
			dry = true
		case "host-bound":
			if host {
				return fmt.Errorf("usage: %s", importUsage)
			}
			host = true
		default:
			return fmt.Errorf("usage: %s", importUsage)
		}
	}
	doc, err := readDocument(args[0])
	if err != nil {
		return err
	}
	var cand api.CandidateResponse
	if _, err := s.get(ctx, "/v1/config/candidate", &cand); err != nil {
		return err
	}
	req := api.ImportRequest{Revision: cand.Revision, Document: doc, DryRun: dry, IncludeHostBound: host}
	if s.Interactive && !dry {
		// the question comes with the change it is about
		pre := req
		pre.DryRun = true
		res, _, err := s.postImport(ctx, pre)
		if err != nil {
			return err
		}
		s.showImport(res)
		if err := s.confirm("This replaces what the document names in the stored candidate (the running configuration is not touched)."); err != nil {
			return err
		}
		final, raw, err := s.postImport(ctx, req)
		if err != nil {
			return err
		}
		if s.JSON {
			s.printRaw(raw)
			return nil
		}
		if final.Diff != res.Diff || !equalLists(final.Cleared, res.Cleared) || !equalLists(final.Skipped, res.Skipped) {
			// what runs was changed between the preview and the answer (a rollback does not touch the candidate's revision)
			s.outln("NOTE: the change differs from the one shown; what is stored is:")
			s.showImport(final)
		}
		s.outStored(final)
		return nil
	}
	res, raw, err := s.postImport(ctx, req)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	s.showImport(res)
	if dry {
		s.outln("dry run: nothing was stored")
		return nil
	}
	s.outStored(res)
	return nil
}

func (s *Shell) postImport(ctx context.Context, req api.ImportRequest) (api.ImportResponse, []byte, error) {
	var res api.ImportResponse
	var raw []byte
	if err := s.Client.Do(ctx, "POST", "/v1/config/import", req, &res, &raw); err != nil {
		return res, nil, err
	}
	return res, raw, nil
}

// showImport prints the change an import makes against the running configuration, and the sections it left alone.
func (s *Shell) showImport(res api.ImportResponse) {
	if res.Changed {
		s.outln(safeLines(res.Diff))
	} else {
		s.outln("no changes: the result is the running configuration")
	}
	if len(res.Skipped) > 0 {
		s.outf("left alone: %s (host-bound: add host-bound to take them)\n", safe(strings.Join(res.Skipped, ", ")))
	}
	if len(res.Cleared) > 0 {
		s.outf("empties: %s (they have content now and the document leaves them empty)\n", safe(strings.Join(res.Cleared, ", ")))
	}
	s.outWarnings("", res.Warnings)
}

func equalLists(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Shell) outStored(res api.ImportResponse) {
	s.outf("candidate stored (revision %d); nothing is running until you `configure` and `commit`\n", res.Revision)
}
