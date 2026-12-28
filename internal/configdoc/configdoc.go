// SPDX-License-Identifier: AGPL-3.0-only

// Package configdoc is the exchange format of the SBC configuration: a versioned envelope around the configuration that can be exported,
// kept, carried to another SBC and imported again.
//
//	{
//	  "format": "osbc-config",
//	  "version": 1,
//	  "exported_at": "2026-11-30T12:00:00Z",
//	  "sections": ["listen", "rtpengine", "trunks", ...],
//	  "host_bound": ["listen", "rtpengine"],
//	  "config": { "listen": {...}, ... }
//	}
//
// The envelope is for export and import only: osbc-render and the configuration store keep reading the bare configuration. `sections`
// lists the parts the document carries, and every part it lists has an entry in `config` (an empty one is written out: `"emergency": null`,
// `"tls_contexts": []`), so a trimmed or truncated document cannot silently empty a section: an entry that is missing is refused. A part the
// document does not name is never touched by an import, and an import reports the sections it empties (Result.Cleared). An import is strict (the rules of
// config.Parse for the configuration, plus an exact envelope), validates the result and returns it: it applies nothing by itself.
//
// The configuration holds paths to key files and no key material, so a plain export holds no secret. TestNoConfigurationFieldCanHoldASecret
// fails when a field that could hold one is added without a decision about the export.
package configdoc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Format names the kind of document; Version is the newest document version this build reads and writes.
const (
	Format  = "osbc-config"
	Version = 1
)

// Sections are the top-level parts of the configuration that can be exported and imported on their own, in the order a document lists them.
// A test keeps them equal to the fields of config.Config.
var Sections = []string{"listen", "rtpengine", "trunks", "proxy_sets", "routes", "timers", "security", "classification", "routing", "number_rules", "tls_contexts", "interfaces", "emergency", "lost", "msrp", "siprec", "i3_logging", "capture", "topology_hiding", "ha", "logging", "monitoring", "cdr", "snmp"}

// HostBound are the sections whose values belong to one host (its addresses, ports and media relay socket). An import leaves them alone unless
// asked, so a configuration cloned for another SBC does not take over the first one's addresses.
var HostBound = []string{"listen", "rtpengine", "interfaces", "ha"}

// MaxBytes bounds a document read by Import: room for the largest configuration written with indentation, and for the envelope.
//
// It is one limit for everything that moves a document: the API's import route takes a body of this size plus room for the request's own
// fields, and the CLI reads a file of this size, so a document one of them takes is never refused by another. The configuration inside is
// still bounded by config.MaxConfigBytes when it is read.
const MaxBytes = 2 * config.MaxConfigBytes

// current is the version Export writes and Import migrates to; migrations step a document from one version to the next.
var current = Version

type doc struct {
	Sections []string
	Config   map[string]json.RawMessage
}

// A migration turns a document of version n into one of version n+1.
type migration func(*doc) error

// migrations[n] steps a version n document to n+1. There must be one for every released version below the current one.
var migrations = map[int]migration{}

// emptyValue is what a section holds when the configuration's encoding leaves it out, and nullable are the sections whose value may be null
// (an absent block, or a list that was never set); the others are always objects.
var (
	emptyValue = map[string]string{"emergency": "null", "lost": "null", "msrp": "null", "siprec": "null", "i3_logging": "null", "capture": "null", "topology_hiding": "null", "ha": "null", "logging": "null", "monitoring": "null", "cdr": "null", "snmp": "null", "proxy_sets": "[]", "classification": "[]", "routing": "[]", "number_rules": "[]", "tls_contexts": "[]", "interfaces": "[]"}
	nullable   = map[string]bool{"emergency": true, "lost": true, "msrp": true, "siprec": true, "i3_logging": true, "capture": true, "topology_hiding": true, "ha": true, "logging": true, "monitoring": true, "cdr": true, "snmp": true, "proxy_sets": true, "classification": true, "routing": true, "number_rules": true, "tls_contexts": true, "interfaces": true, "trunks": true, "routes": true}
)

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// envelope is the document as it is read; the version is kept raw so that only a plain whole number is taken.
type envelope struct {
	Format     *string                    `json:"format"`
	Version    json.RawMessage            `json:"version"`
	ExportedAt string                     `json:"exported_at"`
	Sections   []string                   `json:"sections"`
	HostBound  []string                   `json:"host_bound"` // informational: an import uses its own list
	Config     map[string]json.RawMessage `json:"config"`
}

// Document is an exported configuration: what Build makes, what Export writes and what the management API's export route returns.
type Document struct {
	Format     string                     `json:"format"`
	Version    int                        `json:"version"`
	ExportedAt string                     `json:"exported_at"`
	Sections   []string                   `json:"sections"`
	HostBound  []string                   `json:"host_bound,omitempty"`
	Config     map[string]json.RawMessage `json:"config"`
}

// Export is Build written as indented JSON with a final newline: the same configuration and time give the same bytes.
func Export(c config.Config, sections []string, now time.Time) ([]byte, error) {
	d, err := Build(c, sections, now)
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Build makes the document of the configuration (or only the chosen sections; none chosen means all). The sections come out in the
// canonical order whatever the order asked for.
func Build(c config.Config, sections []string, now time.Time) (Document, error) {
	want := map[string]bool{}
	for _, s := range sections {
		if !contains(Sections, s) {
			return Document{}, fmt.Errorf("unknown section %q (the sections are %s)", s, strings.Join(Sections, ", "))
		}
		if want[s] {
			return Document{}, fmt.Errorf("section %q is named twice", s)
		}
		want[s] = true
	}
	whole, err := json.Marshal(c)
	if err != nil {
		return Document{}, err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(whole, &all); err != nil {
		return Document{}, err
	}
	out := Document{Format: Format, Version: current, ExportedAt: now.UTC().Format(time.RFC3339), Config: map[string]json.RawMessage{}}
	for _, s := range Sections {
		if len(want) > 0 && !want[s] {
			continue
		}
		out.Sections = append(out.Sections, s)
		if contains(HostBound, s) {
			out.HostBound = append(out.HostBound, s)
		}
		if v, ok := all[s]; ok {
			out.Config[s] = v
		} else {
			out.Config[s] = json.RawMessage(emptyValue[s]) // omitted by the configuration's own encoding when empty: written out here
		}
	}
	return out, nil
}

// Result is what an import produced.
type Result struct {
	// Config is the base with the document's sections in place of its own: validated, and not applied to anything.
	Config config.Config
	// Applied and Skipped are the document's sections that were taken and the host-bound ones that were left alone, in canonical order.
	Applied, Skipped []string
	// Cleared are the applied sections that were not empty and that the document empties (no trunks, no emergency block ...).
	Cleared []string
	// FromVersion is the version the document had before it was migrated.
	FromVersion int
}

// ImportOptions control an import.
type ImportOptions struct {
	// IncludeHostBound takes the host-bound sections from the document too (a restore on the same host, or a deliberate copy of its addresses).
	IncludeHostBound bool
}

var versionRe = regexp.MustCompile(`^[0-9]{1,6}$`)

// Parsed is a document that was read and checked on its own (everything that does not depend on a base configuration), and migrated to the
// current version. It is read-only: Merge may be called on it any number of times.
type Parsed struct {
	version int
	d       *doc
	named   map[string]bool
}

// Import reads a document and returns base with the document's sections in place of base's own: Decode, then Merge. A caller that holds a lock
// while it merges decodes first, outside the lock.
func Import(raw []byte, base config.Config, opt ImportOptions) (Result, error) {
	p, err := Decode(raw)
	if err != nil {
		return Result{}, err
	}
	return p.Merge(base, opt)
}

// Decode reads a document on its own and migrates it to the current version. It refuses a document that is not exactly ours: an unknown or
// repeated key, a wrong type in any section it carries, a version newer than this build reads, an unknown or repeated section, a named section
// that is missing from config, a host_bound list that disagrees with the sections, anything over MaxBytes. It takes no base configuration and
// does not validate one: Merge merges and validates.
func Decode(raw []byte) (*Parsed, error) {
	if len(raw) > MaxBytes {
		return nil, fmt.Errorf("the document is larger than %d bytes", MaxBytes)
	}
	if err := config.CheckKeys(raw); err != nil {
		return nil, fmt.Errorf("not a configuration document: %w", err)
	}
	var e envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("not a configuration document: %w", err)
	}
	if _, err := dec.Token(); err == nil || !errors.Is(err, io.EOF) {
		return nil, errors.New("not a configuration document: data after the document")
	}
	if e.Format == nil || *e.Format != Format {
		return nil, fmt.Errorf("not a configuration document: the format must be %q", Format)
	}
	if !versionRe.Match(e.Version) {
		return nil, errors.New("the document's version must be a whole number of 1 or more")
	}
	version, _ := strconv.Atoi(string(e.Version))
	if version < 1 {
		return nil, errors.New("the document's version must be a whole number of 1 or more")
	}
	if version > current {
		return nil, fmt.Errorf("the document is version %d, newer than this build reads (up to version %d): upgrade OSBC before importing it", version, current)
	}
	if e.ExportedAt != "" {
		if _, err := time.Parse(time.RFC3339, e.ExportedAt); err != nil {
			return nil, errors.New("exported_at is not an RFC 3339 time")
		}
	}
	if e.Config == nil {
		return nil, errors.New("the document has no config")
	}
	if version == current && e.HostBound != nil {
		if err := checkHostBound(e.Sections, e.HostBound); err != nil {
			return nil, err
		}
	}
	d := &doc{Sections: e.Sections, Config: e.Config}
	for v := version; v < current; v++ {
		m := migrations[v]
		if m == nil {
			return nil, fmt.Errorf("no way to bring a version %d document up to version %d", version, current)
		}
		if err := m(d); err != nil {
			return nil, fmt.Errorf("bringing the document from version %d to %d: %w", v, v+1, err)
		}
	}
	named := map[string]bool{}
	for _, s := range d.Sections {
		if !contains(Sections, s) {
			return nil, fmt.Errorf("unknown section %q (the sections are %s)", s, strings.Join(Sections, ", "))
		}
		if named[s] {
			return nil, fmt.Errorf("section %q is named twice", s)
		}
		named[s] = true
	}
	if len(named) == 0 {
		return nil, errors.New("the document names no section")
	}
	for k := range d.Config {
		if !named[k] {
			return nil, fmt.Errorf("config has %q, which the sections do not name", k)
		}
	}
	for _, s := range Sections {
		if !named[s] {
			continue
		}
		v, ok := d.Config[s]
		if !ok {
			return nil, fmt.Errorf("section %q is named but missing from config: a document lists only what it carries, and writes an empty section out", s)
		}
		if string(bytes.TrimSpace(v)) == "null" && !nullable[s] {
			return nil, fmt.Errorf("section %q is null: it is never empty", s)
		}
	}
	// every section the document carries is read by the configuration's own strict rules, those that are left alone as well
	carried, err := json.Marshal(d.Config)
	if err != nil {
		return nil, err
	}
	if _, err := config.Parse(bytes.NewReader(carried)); err != nil {
		return nil, fmt.Errorf("the configuration in the document: %w", err)
	}

	return &Parsed{version: version, d: d, named: named}, nil
}

// Merge returns base with the sections of the document in place of base's own, validated. base is never changed.
func (p *Parsed) Merge(base config.Config, opt ImportOptions) (Result, error) {
	version, d, named := p.version, p.d, p.named
	whole, err := json.Marshal(base)
	if err != nil {
		return Result{}, err
	}
	var merged map[string]json.RawMessage
	if err := json.Unmarshal(whole, &merged); err != nil {
		return Result{}, err
	}
	res := Result{FromVersion: version}
	for _, s := range Sections {
		if !named[s] {
			continue
		}
		if contains(HostBound, s) && !opt.IncludeHostBound {
			res.Skipped = append(res.Skipped, s)
			continue
		}
		res.Applied = append(res.Applied, s)
		if isEmpty(d.Config[s]) && !isEmpty(merged[s]) {
			res.Cleared = append(res.Cleared, s)
		}
		merged[s] = d.Config[s]
	}
	out, err := json.Marshal(merged)
	if err != nil {
		return Result{}, err
	}
	c, err := config.Parse(bytes.NewReader(out))
	if err != nil {
		return Result{}, fmt.Errorf("the configuration in the document: %w", err)
	}
	if err := c.Validate(); err != nil {
		if len(res.Skipped) > 0 {
			return Result{}, fmt.Errorf("the configuration is not valid (the host-bound sections %s were left alone: take them too when restoring on the same host): %w", strings.Join(res.Skipped, ", "), err)
		}
		return Result{}, fmt.Errorf("the configuration is not valid: %w", err)
	}
	res.Config = c
	return res, nil
}

// isEmpty says whether a section's value is absent, null or an empty list.
func isEmpty(v json.RawMessage) bool {
	t := string(bytes.TrimSpace(v))
	return t == "" || t == "null" || t == "[]"
}

// checkHostBound refuses a host_bound list that is not what the sections imply (the document says which of its sections are host-bound; an
// import goes by its own list, so a document that disagrees is one that was edited or is not ours).
func checkHostBound(sections, got []string) error {
	var want []string
	for _, s := range Sections {
		if contains(sections, s) && contains(HostBound, s) {
			want = append(want, s)
		}
	}
	if len(got) != len(want) {
		return fmt.Errorf("host_bound must list exactly the host-bound sections the document carries (%s)", strings.Join(want, ", "))
	}
	for i := range want {
		if got[i] != want[i] {
			return fmt.Errorf("host_bound must list exactly the host-bound sections the document carries (%s)", strings.Join(want, ", "))
		}
	}
	return nil
}
