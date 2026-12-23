// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"net/url"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
)

func (s *Shell) listMIBs(ctx context.Context) error {
	var l api.MIBsResponse
	raw, err := s.get(ctx, "/v1/mibs", &l)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	for _, m := range l.MIBs {
		s.outf("%s: %s (%s)\n", safe(m.Name), safe(m.Title), safe(m.Enterprise))
	}
	for _, m := range l.MIBs {
		if !m.Registered {
			s.outln("the enterprise number is the one reserved for documentation: this is not a release, and the OIDs will change")
			break
		}
	}
	return nil
}

// showMIB lists the modules, or prints one as it is, so that the output can be saved as the file.
func (s *Shell) showMIB(ctx context.Context, args []string, _ string) error {
	if len(args) == 0 {
		return s.listMIBs(ctx)
	}
	if len(args) > 2 {
		return errors.New("usage: show mib [NAME [CHANNEL]]")
	}
	path := "/v1/mibs/" + url.PathEscape(args[0])
	if len(args) == 2 {
		path += "?channel=" + url.QueryEscape(args[1])
	}
	raw, err := s.get(ctx, path, nil)
	if err != nil {
		return err
	}
	s.outln(safeLines(string(raw)))
	return nil
}
