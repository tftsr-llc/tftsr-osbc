// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// hostConfirm is the time to confirm of a change of the network made on the host. It is confirmed as soon as the host has it: who types it there sees what it does.
const hostConfirm = 10 * time.Minute

// hostUIDOf finds the user of the pair's service (a variable for the tests).
var hostUIDOf = uidOf

// hostFiles is the file helper, which says what machine this is (a variable for the tests).
var hostFiles = filesClientOf

// configCommand is the configuration for the console of the SBC (docs/CONSOLE.md). export and versions read beside the service. The others own the store and the audit log for
// as long as they run, so the service is stopped meanwhile; they go through the checks and the root helper of a commit in the web interface.
func configCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, usage func() int) int {
	if len(args) == 0 {
		return usage()
	}
	sub := args[0]
	fl := flag.NewFlagSet("osbc-api config "+sub, flag.ContinueOnError)
	fl.SetOutput(stderr)
	h := hostConfig{stdin: stdin, stdout: stdout, stderr: stderr}
	fl.StringVar(&h.state, "state-dir", defaultStateDir, "the directory of the user store and the audit log")
	fl.StringVar(&h.key, "audit-key-file", audit.DefaultKeyFile, "the audit log's key file")
	fl.StringVar(&h.dir, "config-dir", defaultConfigDir, "the directory of the configuration store")
	fl.StringVar(&h.spool, "apply-spool", defaultSpoolDir, "the directory in which requests are left for the root helper")
	fl.StringVar(&h.files, "files-spool", "/var/spool/osbc-files", "the directory in which requests are left for the root helper that says what machine this is")
	fl.StringVar(&h.haFile, "ha-status", "/run/osbc-ha/status.json", "the status file of the pair")
	fl.StringVar(&h.haUser, "ha-user", "osbc-ha", "the user of the pair's service")
	fl.StringVar(&h.haCtl, "ha-control-socket", "/run/osbc-ha-sync/control.sock", "the socket on which osbc-ha answers")
	fl.StringVar(&h.sigFile, "signalling-status", sigstatus.DefaultFile, "the status file of the signalling service, for the number of calls")
	fl.BoolVar(&h.wait, "wait", false, "a change of the network waits for config confirm, and goes back without it")
	fl.BoolVar(&h.cut, "cut-ringing", false, "the change may cut a 911 call that is still ringing: the person at the console typed the phrase for it")
	fl.BoolVar(&h.left, "restart-left-over", false, "rollback, import: restart also what an earlier change left on other files; the person at the console was asked about the audio")
	fl.StringVar(&h.root, "run-root", "/", "the root of the file that says what was left on other files")
	check := fl.Bool("check", false, "import: say only whether the document would be taken")
	port := fl.Int("port", 0, "set-web: the port")
	hostToo := fl.Bool("host-settings", false, "import: take the addresses of the document too")
	version := fl.Int("version", 0, "rollback: the version")
	link := fl.String("link", "", "set-address: the management link")
	address := fl.String("address", "", "set-address: the address with its prefix length; set-web: the address")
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
		err = h.importDoc(ctx, *hostToo, *check)
	case "state":
		err = h.printState()
	case "confirm":
		err = h.settle(ctx, "confirm", func(cs *cfgstore.Store, actor string) error { return cs.Confirm(actor) })
	case "back":
		err = h.settle(ctx, "back", func(cs *cfgstore.Store, _ string) error { return cs.RevertNow(h.options()...) })
	case "load-tls":
		err = h.loadTLS(ctx)
	case "rollback":
		err = h.commit(ctx, "rollback", strconv.Itoa(*version), func(cs *cfgstore.Store, _ config.Config) (config.Config, error) { return cs.VersionConfig(*version) })
	case "set-address":
		err = h.commit(ctx, "set-address", *link+" "+*address, func(_ *cfgstore.Store, c config.Config) (config.Config, error) {
			return withAddress(c, *link, *address, *gateway)
		})
	case "set-web":
		err = h.commit(ctx, "set-web", net.JoinHostPort(*address, strconv.Itoa(*port)), func(_ *cfgstore.Store, c config.Config) (config.Config, error) {
			return withWeb(c, *address, *port)
		})
	case "web-allow":
		err = h.commit(ctx, "web-allow", *sources, func(_ *cfgstore.Store, c config.Config) (config.Config, error) {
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
	state, key, dir, spool, files, haFile, haUser, haCtl, sigFile string
	wait, dry, cut                                                bool
	left                                                          bool
	root                                                          string
	stdin                                                         io.Reader
	stdout, stderr                                                io.Writer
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

func (h hostConfig) importDoc(ctx context.Context, hostToo, check bool) error {
	h.dry = check
	raw, err := io.ReadAll(io.LimitReader(h.stdin, configdoc.MaxBytes+1))
	if err != nil || len(raw) > configdoc.MaxBytes {
		return errors.New("the document is too large")
	}
	p, err := configdoc.Decode(raw)
	if err != nil {
		return err
	}
	return h.commit(ctx, "import", "", func(_ *cfgstore.Store, c config.Config) (config.Config, error) {
		r, err := p.Merge(c, configdoc.ImportOptions{IncludeHostBound: hostToo})
		return r.Config, err
	})
}

// hostState is what the console asks about the configuration in force: where the web interface has to listen and for whom, and whether a change waits for its confirmation.
type hostState struct {
	Version   int       `json:"version"`
	Digest    string    `json:"digest"`
	Addresses []string  `json:"addresses"` // of the management link; none: the SBC does not make its network
	Port      int       `json:"port"`
	Allow     []string  `json:"allow"`
	Pending   bool      `json:"pending"`
	Deadline  time.Time `json:"deadline,omitzero"`
	By        string    `json:"by"`                 // who made the version in force
	Reverted  []int     `json:"reverted,omitempty"` // the versions that nobody confirmed, and that were taken back
	Files     []string  `json:"files,omitempty"`    // under /etc/osbc/tls that it names
	// Unfinished is a change that was started and is not recorded: the services may run it until the management service puts them back on the version in force
	Unfinished bool `json:"unfinished,omitempty"`
}

var tlsNamed = regexp.MustCompile(`"(/etc/osbc/tls/[^"\\]+)"`)

func (h hostConfig) printState() error {
	run, vs, err := cfgstore.ReadOnly(h.dir)
	if err != nil {
		return err
	}
	if run == nil || len(vs) == 0 {
		return errNoConfig
	}
	p, err := cfgstore.ReadPending(h.dir)
	if err != nil {
		return err
	}
	last := vs[len(vs)-1]
	left, err := cfgstore.ReadUnfinished(h.dir)
	if err != nil {
		return err
	}
	st := hostState{Unfinished: left, Version: last.N, By: last.Actor, Reverted: cfgstore.Reverted(vs), Digest: cfgstore.Digest(*run)}
	b, err := json.Marshal(run)
	if err != nil {
		return err
	}
	for _, m := range tlsNamed.FindAllSubmatch(b, -1) {
		if f := string(m[1]); !slices.Contains(st.Files, f) {
			st.Files = append(st.Files, f)
		}
	}
	if _, i, err := managementLink(*run); err == nil {
		m := run.Interfaces[i]
		st.Port, st.Allow = m.HTTPSPortOrDefault(), m.AllowedSources
		for _, a := range m.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				st.Addresses = append(st.Addresses, p.Addr().String())
			}
		}
	}
	if p != nil {
		st.Pending, st.Deadline = true, p.Deadline
	}
	return json.NewEncoder(h.stdout).Encode(st)
}

// open opens the audit log and the store in the place of the service, with every gate that the service has.
func (h hostConfig) open(ctx context.Context, what, target string) (st *stores, cs *cfgstore.Store, ev audit.Event, err error) {
	if st, err = openStores(h.state, h.key); err != nil {
		return nil, nil, ev, err
	}
	defer func() {
		if err != nil {
			st.close()
		}
	}()
	ev = audit.Event{Actor: hostActor(), Source: "local", Action: "cli.config." + what, Target: audit.SafeText(target, 200), Result: audit.ResultOK}
	if err = errors.Join(st.log.Ready(), audit.Check(ev)); err != nil {
		return nil, nil, ev, err
	}
	ap, err := firstApplier(h.spool)
	if err != nil {
		return nil, nil, ev, err
	}
	if cs, err = cfgstore.Open(h.dir, ap); err != nil {
		return nil, nil, ev, holdHint(err)
	}
	setGates(ctx, cs, replicationOpts{statusFile: h.haFile, ctlSock: h.haCtl, haUser: h.haUser, uidOf: hostUIDOf, logf: func(f string, a ...any) { _, _ = fmt.Fprintf(h.stderr, f+"\n", a...) },
		freeze: freeze.New(buildinfo.Version, func() bool { return freeze.FileThere(freeze.File) }, time.Now, filepath.Join(h.state, "peer-release.json"))})
	if own := ownUUIDOf(hostFiles(h.files)); own != nil {
		cs.SetOwnUUID(sync.OnceValues(own)) // asked before the commit and in it
	}
	return st, cs, ev, nil
}

func record(st *stores, ev audit.Event, detail map[string]string, err error) error {
	ev.Detail = detail
	if err != nil {
		ev.Result, ev.Detail = audit.ResultError, map[string]string{"reason": audit.SafeText(err.Error(), 200)}
		maps.Copy(ev.Detail, detail)
	}
	if _, aerr := st.log.Append(ev); aerr != nil {
		err = errors.Join(err, fmt.Errorf("the audit log did not take the record: %w", aerr))
	}
	return err
}

// settle confirms the change that waits, or takes it back.
func (h hostConfig) settle(ctx context.Context, what string, do func(cs *cfgstore.Store, actor string) error) error {
	st, cs, ev, err := h.open(ctx, what, "")
	if err != nil {
		return err
	}
	defer st.close()
	defer func() { _ = cs.Close() }()
	var d map[string]string
	if h.cut {
		d = map[string]string{"confirmed_911": keepcalls.CutRingingPhrase}
	}
	if err := record(st, ev, d, do(cs, ev.Actor)); err != nil {
		return ringingHint(ev.Action, err)
	}
	if r := cs.LastRestart(); r != nil {
		h.say(r.Lines())
	}
	_, _ = fmt.Fprintln(h.stdout, map[string]string{"confirm": "The change is confirmed: it stays.", "back": "The change is taken back."}[what])
	return nil
}

func (h hostConfig) say(lines []string) {
	for _, l := range lines {
		_, _ = fmt.Fprintln(h.stdout, l)
	}
}

func isStale(root string) bool {
	is, _ := keepcalls.Stale(root)
	return is
}

// sayImpact says what the change does to the calls, and how many there are now. It refuses nothing.
func (h hostConfig) sayImpact(from, to config.Config, relayLeft bool) {
	i, err := cfgstore.ImpactOf(from, to)
	if err != nil { // the commit says why, when it fails for that
		h.say([]string{"What this does to the calls is not known: it can restart the signalling service."})
		return
	}
	api.LeftOver(&i, relayLeft && render.LocalRelay(to))
	var n *keepcalls.Now
	if st, err := sigstatus.Read(h.sigFile, time.Now()); err == nil {
		n = st.Calls
	}
	h.say(api.ImpactText(i, n))
}

// loadTLS has the signalling service read the certificates and keys of the running configuration again. Nothing is applied and nothing restarts, so no call is lost; files that do
// not belong together are refused, and the service keeps those it has.
func (h hostConfig) loadTLS(ctx context.Context) error {
	st, cs, ev, err := h.open(ctx, "load-tls", "")
	if err != nil {
		return err
	}
	defer st.close()
	defer func() { _ = cs.Close() }()
	run, ok := cs.Running()
	if !ok {
		return errNoConfig
	}
	if p, err := render.TLSProfile(run, render.Runtime{}); err == nil && p == "" {
		_, _ = fmt.Fprintln(h.stdout, "The signalling service uses no certificate.")
		return nil
	}
	done, err := cs.Reapply("the files of the certificates changed")
	if err == nil && !done {
		err = cfgstore.ErrPending
	}
	if err := record(st, ev, nil, err); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(h.stdout, "The signalling service uses the certificates. No call was ended for it.")
	return nil
}

// ringingHint adds how the console goes on when a change was refused for a ringing 911 call. Not every command of the console takes the word anyway.
func ringingHint(action string, err error) error {
	var ringing *keepcalls.RingingError
	if !errors.As(err, &ringing) {
		return err
	}
	const typed = "end the command with the word anyway, and type that phrase when it asks (after the phrase for the audio and \"; \", when that is asked too)"
	switch strings.TrimPrefix(action, "cli.config.") {
	case "import", "rollback":
		return fmt.Errorf("%w\nIn the console of the SBC: "+typed, err)
	case "back":
		return fmt.Errorf("%w\nIn the console of the SBC, for network revert: "+typed, err)
	}
	return fmt.Errorf("%w\nThis command of the console cannot cut it: give it again once the call is answered or over", err)
}

// options are how the person at the console has a change made.
func (h hostConfig) options() []cfgstore.Option {
	if h.cut {
		return []cfgstore.Option{cfgstore.CutRinging()}
	}
	return nil
}

// commit makes a new configuration of the running one and puts it into force.
func (h hostConfig) commit(ctx context.Context, what, target string, change func(cs *cfgstore.Store, running config.Config) (config.Config, error)) error {
	st, cs, ev, err := h.open(ctx, what, target)
	if err != nil {
		return err
	}
	defer st.close()
	defer func() { _ = cs.Close() }()
	run, ok := cs.Running()
	if !ok {
		return errNoConfig
	}
	c, err := change(cs, run)
	same := err == nil && cfgstore.Digest(c) == cfgstore.Digest(run)
	var relayLeft bool // the media relay was left on other files: this command, which asked about the audio, restarts it
	if h.left {
		_, relayLeft = keepcalls.Stale(h.root)
	}
	// a rollback to the version in force is how what was left is restarted, so it is made
	restarts := same && h.left && strings.HasSuffix(ev.Action, "rollback") && isStale(h.root)
	if err == nil && !same {
		err = cs.MayCommit(c)
	}
	switch {
	case err == nil && h.dry:
		_, _ = fmt.Fprintln(h.stdout, "The configuration would be taken.")
		return nil
	case err == nil && same && !restarts:
		_, _ = fmt.Fprintln(h.stdout, "This is in force already: the configuration was not changed.")
		return nil
	case err != nil:
		return record(st, ev, nil, err)
	}
	h.sayImpact(run, c, relayLeft)
	wait := h.wait && !cfgstore.SameNetwork(c, run)
	opts := h.options()
	if h.left {
		opts = append(opts, cfgstore.RestartLeftOver())
	}
	var v cfgstore.Version
	var warn string
	if restarts {
		n, _ := strconv.Atoi(target)
		v, err = cs.Rollback(ev.Actor, n, opts...)
	} else {
		v, warn, err = put(cs, ev.Actor, c, wait, opts...)
	}
	d := map[string]string{}
	if h.cut {
		d["confirmed_911"] = keepcalls.CutRingingPhrase
	}
	if v.N != 0 {
		d["version"] = strconv.Itoa(v.N)
		if wait {
			d["confirm"] = "waits"
		}
		if v.HAPathsUnchecked {
			d["ha_paths"] = "unchecked"
		}
		if v.FenceUnchecked {
			d["fence"] = "not_checked"
		}
	}
	if err := record(st, ev, d, err); err != nil {
		if v.N != 0 {
			err = fmt.Errorf("the configuration is in force as version %d, but: %w", v.N, err)
		}
		return ringingHint(ev.Action, err)
	}
	_, _ = fmt.Fprintf(h.stdout, "The configuration is in force as version %d.\n", v.N)
	if v.Restart != nil {
		h.say(v.Restart.Lines())
	}
	if cs.LostRole() {
		h.say([]string{api.LostRoleText})
	}
	if v.FenceUnchecked {
		_, _ = fmt.Fprintln(h.stdout, api.FenceUncheckedText)
	}
	if warn != "" {
		_, _ = fmt.Fprintln(h.stdout, warn)
	}
	return nil
}

// put commits c. What somebody is editing in the web interface is put back afterwards.
func put(cs *cfgstore.Store, actor string, c config.Config, wait bool, opts ...cfgstore.Option) (v cfgstore.Version, warn string, err error) {
	edit, rev, had := cs.Candidate()
	if rev, err = cs.SetCandidate(actor, rev, c); err != nil {
		return v, "", err
	}
	v, err = cs.Commit(actor, rev, hostConfirm, opts...)
	if err != nil {
		err = errors.Join(err, dropCandidate(cs, actor, rev))
	} else if !wait {
		err = cs.Confirm(actor)
	}
	if !had {
		return v, "", err
	}
	if _, serr := cs.SetCandidate(actor, cs.CandidateRevision(), edit); serr != nil {
		return v, "The unfinished edit in the web interface is lost: " + strings.TrimPrefix(serr.Error(), "cfgstore: "), err
	}
	return v, "Somebody has an unfinished edit in the web interface. It is still there, and it was made before this change: a commit of it would take this change back. Look at its differences first.", err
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

// withWeb moves the web interface to another address or port of the management link. The port is in the configuration because the firewall opens it.
func withWeb(c config.Config, address string, port int) (config.Config, error) {
	c, i, err := managementLink(c)
	if err != nil {
		return c, err
	}
	n := &c.Interfaces[i]
	a, err := netip.ParseAddr(address)
	if err != nil || !slices.ContainsFunc(n.Addresses, func(s string) bool { p, err := netip.ParsePrefix(s); return err == nil && p.Addr() == a }) {
		return c, fmt.Errorf("the web interface listens only on the management link %s, which has %s: use network set-address to change that", n.Name, strings.Join(n.Addresses, " and "))
	}
	if port != n.HTTPSPortOrDefault() {
		n.HTTPSPort = port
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
