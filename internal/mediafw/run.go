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
	Samples    []Sample `json:"samples,omitempty"`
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
	var file strings.Builder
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
			set := Table + " " + SetName(name, f.v6)
			fmt.Fprintf(&file, "add set inet %s { type %s; }\nflush set inet %s\n", set, f.typ, set)
			if len(of) > 0 {
				fmt.Fprintf(&file, "add element inet %s { %s }\n", set, strings.Join(of, ", "))
			} else if !slices.Contains(s.Unresolved, name) {
				s.Unresolved = append(s.Unresolved, name)
			}
		}
	}
	path := filepath.Join(r.NamesDir, namesFile)
	if err := write(path, []byte(file.String()), 0o600); err != nil {
		failed = append(failed, err.Error())
	}
	// no table: the rules are not loaded (yet), and their load reads the file
	if _, err := r.Nft("list", "table", "inet", Table); err == nil {
		if file.Len() > 0 {
			if _, err := r.Nft("-f", path); err != nil {
				failed = append(failed, "the addresses were not loaded: "+err.Error())
			}
		}
		if n, ok := r.count(); ok {
			for _, o := range before.Samples {
				if now-o.At <= window && o.At <= now {
					s.Samples = append(s.Samples, o)
				}
			}
			s.Samples = append(s.Samples, Sample{now, n})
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

// count reads the rules' counter; none when nothing is closed.
func (r *Runner) count() (uint64, bool) {
	out, err := r.Nft("-j", "list", "counter", "inet", Table, Counter)
	if err != nil {
		return 0, false
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets json.Number `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return 0, false
	}
	for _, o := range doc.Nftables {
		if o.Counter != nil {
			n, err := strconv.ParseUint(o.Counter.Packets.String(), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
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
