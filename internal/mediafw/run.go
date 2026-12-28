// SPDX-License-Identifier: AGPL-3.0-only

package mediafw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
)

const (
	// StatusPath is what the last run saw, for the API's alarms. StatePath keeps the addresses of the names over a restart.
	StatusPath = "/run/osbc-mediafw/status.json"
	StatePath  = "/var/lib/osbc-mediafw/addresses.json"

	namesFile = "hosts.nft"
	window    = 60 // seconds of the count of dropped packets
)

// Status is what a run saw.
type Status struct {
	At         int64    `json:"at"`                   // unix seconds of the run
	Dropped    uint64   `json:"dropped"`              // media packets refused in the last minute
	Unresolved []string `json:"unresolved,omitempty"` // names with no address: no audio is taken from them
	Failed     string   `json:"failed,omitempty"`     // why the sets or the count could not be made current
	// NoFilterSince is since when the loaded rules have had no table or no counter of ours, 0 while they have both.
	NoFilterSince int64    `json:"no_filter_since,omitempty"`
	Samples       []Sample `json:"samples,omitempty"`
}

// Sample is a reading of the rules' counter.
type Sample struct {
	At      int64  `json:"at"`
	Packets uint64 `json:"packets"`
}

// ReadStatus reads the file of a run.
func ReadStatus(path string) (Status, error) {
	var s Status
	b, err := os.ReadFile(path) //nolint:gosec // a fixed path, or the one an operator of the program named
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// Runner does one run.
type Runner struct {
	Config   Config
	Own      []netip.Addr
	State    string
	Shared   []string // the copies of what the resolver of the signalling service knows (hostdns.StatePath, RunPath)
	NamesDir string
	Status   string
	Lookup   func(ctx context.Context, name string, family int) hostdns.Result
	Nft      func(args ...string) ([]byte, error)
	Now      func() hostdns.Clock
	Say      func(string)
}

// Run looks the names up, writes their sets for the next load of the rules, loads them into the rules that are there, and reads the count of dropped packets.
func (r *Runner) Run(ctx context.Context) Status {
	now := r.Now().Wall
	before, _ := ReadStatus(r.Status)
	s := Status{At: now}
	var failed []string
	addrs, err := r.resolve(ctx)
	if err != nil {
		failed = append(failed, err.Error())
	}
	names := slices.Concat(r.Config.Names4, r.Config.Names6)
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > 0 {
		// what the signalling service takes calls from is let in too: a name this program has no answer for yet, or has not seen for long, is as trusted here
		shared, err := hostdns.Cached(r.Now(), names, r.Own, r.Shared...)
		if err != nil {
			failed = append(failed, "the addresses the signalling service trusts cannot be read: "+err.Error())
		}
		for n, a := range shared {
			addrs[n] = append(addrs[n], a...)
		}
	}
	var file strings.Builder
	served := map[string]bool{} // names with an address in one of their sets
	for _, f := range []struct {
		names []string
		v6    bool
		typ   string
	}{{r.Config.Names4, false, "ipv4_addr"}, {r.Config.Names6, true, "ipv6_addr"}} {
		for _, name := range f.names {
			var of []string
			for _, a := range addrs[name] {
				if a.Is6() == f.v6 {
					of = append(of, a.String())
				}
			}
			slices.Sort(of)
			of = slices.Compact(of)
			set := Table + " " + SetName(name, f.v6)
			fmt.Fprintf(&file, "add set inet %s { type %s; }\nflush set inet %s\n", set, f.typ, set)
			if len(of) > 0 {
				served[name] = true
				fmt.Fprintf(&file, "add element inet %s { %s }\n", set, strings.Join(of, ", "))
			}
		}
	}
	for _, name := range names {
		if !served[name] {
			s.Unresolved = append(s.Unresolved, name)
		}
	}
	path := filepath.Join(r.NamesDir, namesFile)
	if err := write(path, []byte(file.String()), 0o600); err != nil {
		failed = append(failed, err.Error())
	}
	filtering := false
	// only a table that is not there is no fault (the rules are not loaded yet, and their load reads the file): anything else nft refuses is said
	tables, err := r.Nft("list", "tables")
	switch {
	case err != nil:
		failed = append(failed, "the firewall rules cannot be read: "+err.Error())
	case slices.Contains(strings.Split(string(tables), "\n"), "table inet "+Table):
		if file.Len() > 0 {
			if _, err := r.Nft("-f", path); err != nil {
				failed = append(failed, "the addresses were not loaded: "+err.Error())
			}
		}
		n, ok, err := r.count()
		if err != nil {
			failed = append(failed, "the count of refused packets cannot be read: "+err.Error())
		}
		filtering = ok || err != nil
		if ok {
			for _, o := range before.Samples {
				if now-o.At <= window && o.At <= now {
					s.Samples = append(s.Samples, o)
				}
			}
			s.Samples = append(s.Samples, Sample{now, n})
		}
	}
	if !filtering && err == nil {
		if s.NoFilterSince = before.NoFilterSince; s.NoFilterSince == 0 {
			s.NoFilterSince = now
		}
	}
	for i := 1; i < len(s.Samples); i++ {
		if was, is := s.Samples[i-1].Packets, s.Samples[i].Packets; is >= was {
			s.Dropped += is - was
		} else {
			s.Dropped += is
		}
	}
	s.Failed = strings.Join(failed, "; ")
	b, err := json.Marshal(s)
	if err == nil {
		err = write(r.Status, b, 0o644)
	}
	if err != nil {
		r.Say("the status cannot be written: " + err.Error())
	}
	return s
}

// count reads the rules' counter; ok is false, with no error, when the loaded rules have none.
func (r *Runner) count() (packets uint64, ok bool, err error) {
	out, err := r.Nft("-j", "list", "table", "inet", Table)
	if err != nil {
		return 0, false, err
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string      `json:"name"`
				Packets json.Number `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return 0, false, err
	}
	for _, o := range doc.Nftables {
		if o.Counter != nil && o.Counter.Name == Counter {
			n, err := strconv.ParseUint(o.Counter.Packets.String(), 10, 64)
			return n, err == nil, err
		}
	}
	return 0, false, nil
}

// resolve gives the addresses of each name, with the trust rules of the SIP side (internal/hostdns): 24 hours while the name servers are silent, 1 hour
// after an answer that no longer has the address.
func (r *Runner) resolve(ctx context.Context) (map[string][]netip.Addr, error) {
	addrs := map[string][]netip.Addr{}
	names := slices.Concat(r.Config.Names4, r.Config.Names6)
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) == 0 {
		return addrs, nil
	}
	var families []int
	if len(r.Config.Names4) > 0 {
		families = append(families, 4)
	}
	if len(r.Config.Names6) > 0 {
		families = append(families, 6)
	}
	h := &hostdns.Runner{
		Config: hostdns.Config{Bind: names, Families: families, Own: r.Own}, State: r.State, Now: r.Now, Say: r.Say, Lookup: r.Lookup,
		RPC: func(method string, args ...any) ([]any, error) {
			if method == "htable.setxs" && len(args) > 1 && args[0] == hostdns.TableBind {
				name, address, ok := strings.Cut(fmt.Sprint(args[1]), "::")
				if a, err := netip.ParseAddr(address); ok && err == nil {
					addrs[name] = append(addrs[name], a)
				}
			}
			return nil, nil
		},
	}
	if h.Run(ctx) == "failed" {
		return addrs, errors.New("the addresses of the names could not be kept")
	}
	return addrs, nil
}

// write puts a file in place as a whole.
func write(path string, b []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the directory of the status is read by the API
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(b)
	err = errors.Join(err, f.Chmod(mode), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
