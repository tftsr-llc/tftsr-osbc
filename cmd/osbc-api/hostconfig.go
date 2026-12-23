// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
)

// hostConfirm is the time to confirm of a change of the network made on the host. It is confirmed as soon as the host has it: who types it there sees what it does.
const hostConfirm = 10 * time.Minute

// configCommand is the configuration for the console of the SBC (docs/CONSOLE.md). export and versions read beside the service. The others own the store and the audit log for
// as long as they run, so the service is stopped meanwhile; they go through the checks and the root helper of a commit in the web interface.
func configCommand(args []string, stdin io.Reader, stdout, stderr io.Writer, usage func() int) int {
	if len(args) == 0 {
		return usage()
	}
	sub := args[0]
	fl := flag.NewFlagSet("osbc-api config "+sub, flag.ContinueOnError)
	fl.SetOutput(stderr)
	h := hostConfig{stdin: stdin, stdout: stdout}
	fl.StringVar(&h.state, "state-dir", defaultStateDir, "the directory of the user store and the audit log")
	fl.StringVar(&h.key, "audit-key-file", audit.DefaultKeyFile, "the audit log's key file")
	fl.StringVar(&h.dir, "config-dir", defaultConfigDir, "the directory of the configuration store")
	fl.StringVar(&h.spool, "apply-spool", defaultSpoolDir, "the directory in which requests are left for the root helper")
	fl.StringVar(&h.haFile, "ha-status", "/run/osbc-ha/status.json", "the status file of the pair")
	fl.StringVar(&h.haUser, "ha-user", "osbc-ha", "the user of the pair's service")
	hostToo := fl.Bool("host-settings", false, "import: take the addresses of the document too")
	version := fl.Int("version", 0, "rollback: the version")
	link := fl.String("link", "", "set-address: the management link")
	address := fl.String("address", "", "set-address: the address with its prefix length")
	gateway := fl.String("gateway", "", "set-address: the gateway")
	sources := fl.String("sources", "", "web-allow: the networks, separated by commas")
	if err := fl.Parse(args[1:]); err != nil || fl.NArg() != 0 {
		return usage()
	}
	var err error
	switch sub {
	case "export":
		err = h.export()
	case "versions":
		err = h.versions()
	case "import":
		err = h.importDoc(*hostToo)
	case "rollback":
		err = h.commit("rollback", strconv.Itoa(*version), func(cs *cfgstore.Store, _ config.Config) (config.Config, error) { return cs.VersionConfig(*version) })
	case "set-address":
		err = h.commit("set-address", *link+" "+*address, func(_ *cfgstore.Store, c config.Config) (config.Config, error) {
			return withAddress(c, *link, *address, *gateway)
		})
	case "web-allow":
		err = h.commit("web-allow", *sources, func(_ *cfgstore.Store, c config.Config) (config.Config, error) {
			return withSources(c, strings.Split(*sources, ","))
		})
	default:
		return usage()
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, strings.TrimPrefix(err.Error(), "cfgstore: "))
		return 1
	}
	return 0
}

type hostConfig struct {
	state, key, dir, spool, haFile, haUser string
	stdin                                  io.Reader
	stdout                                 io.Writer
}

var errNoConfig = errors.New("this SBC has no configuration yet")

func (h hostConfig) export() error {
	run, _, err := cfgstore.ReadOnly(h.dir)
	if err != nil {
		return err
	}
	if run == nil {
		return errNoConfig
	}
	b, err := configdoc.Export(*run, nil, time.Now())
	if err != nil {
		return err
	}
	_, err = h.stdout.Write(b)
	return err
}

func (h hostConfig) versions() error {
	_, vs, err := cfgstore.ReadOnly(h.dir)
	if err != nil {
		return err
	}
	if len(vs) == 0 {
		return errNoConfig
	}
	for i, v := range vs {
		mark := ""
		if i == len(vs)-1 {
			mark = "  in force"
		}
		_, _ = fmt.Fprintf(h.stdout, "%6d  %s  %s  %s%s\n", v.N, v.Time.UTC().Format("2006-01-02 15:04 UTC"), v.Actor, v.Note, mark)
	}
	return nil
}

func (h hostConfig) importDoc(hostToo bool) error {
	raw, err := io.ReadAll(io.LimitReader(h.stdin, configdoc.MaxBytes+1))
	if err != nil || len(raw) > configdoc.MaxBytes {
		return errors.New("the document is too large")
	}
	p, err := configdoc.Decode(raw)
	if err != nil {
		return err
	}
	return h.commit("import", "", func(_ *cfgstore.Store, c config.Config) (config.Config, error) {
		r, err := p.Merge(c, configdoc.ImportOptions{IncludeHostBound: hostToo})
		return r.Config, err
	})
}

// commit makes a new configuration of the running one and puts it into force.
func (h hostConfig) commit(what, target string, change func(cs *cfgstore.Store, running config.Config) (config.Config, error)) (err error) {
	st, err := openStores(h.state, h.key)
	if err != nil {
		return err
	}
	defer st.close()
	ev := audit.Event{Actor: hostActor(), Source: "local", Action: "cli.config." + what, Target: audit.SafeText(target, 200), Result: audit.ResultOK}
	if err := errors.Join(st.log.Ready(), audit.Check(ev)); err != nil {
		return err
	}
	ap, err := firstApplier(h.spool)
	if err != nil {
		return err
	}
	cs, err := cfgstore.Open(h.dir, ap)
	if err != nil {
		return holdHint(err)
	}
	defer func() { _ = cs.Close() }()
	// the gates of the service: the shared part of a standby comes from its active node, and nothing changes while the two nodes have different releases
	cs.SetStandby(newStandbyGate(newReplicationRole(replicationOpts{statusFile: h.haFile, haUser: h.haUser, uidOf: uidOf})))
	gate := freeze.New(buildinfo.Version, func() bool { return freeze.FileThere(freeze.File) }, time.Now, filepath.Join(h.state, "peer-release.json"))
	cs.SetFrozen(func(paired bool) bool { return gate.State(paired).Frozen })
	run, ok := cs.Running()
	if !ok {
		return errNoConfig
	}
	v, err := put(cs, ev.Actor, run, change)
	if err != nil {
		ev.Result, ev.Detail = audit.ResultError, map[string]string{"reason": audit.SafeText(err.Error(), 200)}
	} else {
		ev.Detail = map[string]string{"version": strconv.Itoa(v.N)}
	}
	if _, aerr := st.log.Append(ev); aerr != nil {
		err = errors.Join(err, fmt.Errorf("the audit log did not take the record: %w", aerr))
	}
	if err == nil {
		_, _ = fmt.Fprintf(h.stdout, "The configuration is in force as version %d.\n", v.N)
	}
	return err
}

func put(cs *cfgstore.Store, actor string, run config.Config, change func(*cfgstore.Store, config.Config) (config.Config, error)) (cfgstore.Version, error) {
	c, err := change(cs, run)
	if err != nil {
		return cfgstore.Version{}, err
	}
	if cfgstore.Digest(c) == cfgstore.Digest(run) {
		return cfgstore.Version{}, errors.New("this is the configuration in force already: nothing was changed")
	}
	rev, err := cs.SetCandidate(actor, cs.CandidateRevision(), c)
	if err != nil {
		return cfgstore.Version{}, err
	}
	v, err := cs.Commit(actor, rev, hostConfirm)
	if err != nil {
		return v, errors.Join(err, dropCandidate(cs, actor, rev))
	}
	return v, cs.Confirm(actor)
}

// dropCandidate leaves no half-done change for the next person in the web interface.
func dropCandidate(cs *cfgstore.Store, actor string, rev int) error {
	if _, _, ok := cs.Candidate(); !ok {
		return nil
	}
	if err := cs.DiscardCandidate(actor, rev); err != nil && !errors.Is(err, cfgstore.ErrConflict) && !errors.Is(err, cfgstore.ErrNoCandidate) {
		return err
	}
	return nil
}

func managementLink(c config.Config) (config.Config, int, error) {
	c.Interfaces = slices.Clone(c.Interfaces)
	i := slices.IndexFunc(c.Interfaces, func(n config.Interface) bool { return n.Role == config.RoleManagement })
	if i < 0 {
		return c, 0, errors.New("the configuration has no management link: its network is not made by the SBC")
	}
	return c, i, nil
}

func withAddress(c config.Config, link, address, gateway string) (config.Config, error) {
	c, i, err := managementLink(c)
	if err != nil {
		return c, err
	}
	n := &c.Interfaces[i]
	if n.Name != link {
		return c, fmt.Errorf("the management link is %s", n.Name)
	}
	p, err := netip.ParsePrefix(address)
	if err != nil {
		return c, errors.New("this is not an address with its prefix length")
	}
	// the address of the same kind goes, and one of the other kind stays
	keep := []string{p.String()}
	for _, a := range n.Addresses {
		if o, err := netip.ParsePrefix(a); err == nil && o.Addr().Is4() != p.Addr().Is4() {
			keep = append(keep, a)
		}
	}
	n.Addresses = keep
	if p.Addr().Is4() {
		n.Gateway = gateway
		n.DefaultRoute = n.DefaultRoute && (gateway != "" || n.Gateway6 != "")
	} else {
		n.Gateway6 = gateway
		n.DefaultRoute = n.DefaultRoute && (gateway != "" || n.Gateway != "")
	}
	if gateway != "" && !slices.ContainsFunc(c.Interfaces, func(o config.Interface) bool { return o.DefaultRoute }) {
		n.DefaultRoute = true
	}
	return c, nil
}

func withSources(c config.Config, sources []string) (config.Config, error) {
	c, i, err := managementLink(c)
	if err != nil {
		return c, err
	}
	c.Interfaces[i].AllowedSources = sources
	return c, nil
}
