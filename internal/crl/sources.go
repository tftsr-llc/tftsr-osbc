// SPDX-License-Identifier: AGPL-3.0-only

package crl

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Where things are on the SBC. Staging belongs to the fetcher (the process that talks to the network), Final to root and the signalling service.
const (
	StagingDir = "/var/lib/osbc-crl-staging"
	FinalDir   = "/var/lib/osbc-crl"
	// SourcesDir is where root leaves, for the fetcher to read, where each context's lists come from and a copy of its authorities (public certificates): the
	// fetcher can read it and cannot write it, and root never writes into a directory the fetcher owns.
	SourcesDir  = "/var/lib/osbc-crl-sources"
	SourcesFile = "sources.json"
	maxSources  = 1 << 20
)

// SourcesDoc is what osbc-apply leaves when it makes a configuration live: where the lists of each context come from, and which contexts the profile it rendered
// names a list for. The installer reads the copy in FinalDir (root's); the fetcher reads the copy in SourcesDir, which root writes and it can only read.
type SourcesDoc struct {
	Sources  []Source `json:"sources"`
	Rendered []string `json:"rendered"`
}

// ReadSources reads a sources file strictly. A file that is not there has no sources (nil, nil).
func ReadSources(path string) ([]Source, []string, error) {
	f, err := os.Open(path) //nolint:gosec // a file under a directory checked by the caller
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, errors.New("the sources cannot be read")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSources+1))
	if err != nil || len(b) > maxSources {
		return nil, nil, errors.New("the sources cannot be read")
	}
	var d SourcesDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil || len(d.Sources) > 64 {
		return nil, nil, errors.New("the sources file is not valid")
	}
	for _, s := range d.Sources {
		if !nameRe.MatchString(s.Context) || len(s.URLs) == 0 || len(s.URLs) > MaxLists {
			return nil, nil, errors.New("the sources file is not valid")
		}
	}
	return d.Sources, d.Rendered, nil
}

// WriteSources writes the sources file into dir (made 0750 when it is not there).
func WriteSources(dir string, srcs []Source, rendered []string) error {
	b, err := json.Marshal(SourcesDoc{Sources: srcs, Rendered: rendered})
	if err != nil {
		return err
	}
	return writeAtomic(dir, SourcesFile, b)
}

// WritePrivateSources is WriteSources for the installer's copy, which root alone reads: its directory can be entered by the MSRP relay's user.
func WritePrivateSources(dir string, srcs []Source, rendered []string) error {
	if err := WriteSources(dir, srcs, rendered); err != nil {
		return err
	}
	return os.Chmod(filepath.Join(dir, SourcesFile), 0o600)
}

// PublishJSON writes a status file (world readable: it holds no path and nothing secret).
func PublishJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Dir(path), filepath.Base(path), b)
}

// WriteFile writes a file into dir the way the lists are written: under a name that is new, then renamed over the old one (a link left by someone else in the
// directory is replaced, never written through).
func WriteFile(dir, name string, b []byte) error { return writeAtomic(dir, name, b) }
