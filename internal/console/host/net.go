// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/nettool"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

// ToolUser runs the network tools: it owns nothing, and its one right is to use raw packets.
const ToolUser = "osbc-console"

const (
	captureDir  = spool.CaptureDir
	maxCaptures = 10
	// captureRoom is what has to be free on the disk before a capture is saved: the logs and the calls come first.
	captureRoom = 1 << 30
)

// free is the room on the disk of a folder.
func (e *Env) free(dir string) (uint64, error) {
	if e.Free != nil {
		return e.Free(dir)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil //nolint:gosec,unconvert // a size of blocks; its type is another one on other systems
}

// Clean deletes what is over its time, also when nobody looks at the captures. Its timer runs it.
func (e *Env) Clean() error {
	_, err := e.captures()
	_, berr := e.kept(spool.BackupDir)
	return errors.Join(err, berr)
}

func (j *job) request(tool string) nettool.Request {
	a := j.args
	num := func(s string) int { n, _ := strconv.Atoi(s); return n } // checked by the table; 0 is the default of the tool
	return nettool.Request{Tool: tool, Host: a["host"] + a["name"] + a["target"], Link: a["link"], Count: num(a["count"]), Port: num(a["port"]), Ports: a["ports"],
		UDP: a["udp"] != "", TLS: a["tls"] != "", SIP: a["sip"] != "", Record: a["type"], Server: a["server"], Transport: a["transport"], Protocol: a["protocol"], Seconds: num(a["seconds"])}
}

// running is the configuration in force. Without one the tools still work: they only know no trunk.
func (j *job) running(ctx context.Context) (config.Config, error) {
	var b bytes.Buffer
	if err := j.Run(ctx, Proc{Prog: "osbc-api", Args: []string{"config", "export"}, Out: &capped{w: &b, left: 2 * configdoc.MaxBytes}, User: "osbc", Limit: time.Minute}); err != nil {
		return config.Config{}, errors.New("the configuration of this SBC cannot be read")
	}
	p, err := configdoc.Decode(b.Bytes())
	if err != nil {
		return config.Config{}, err
	}
	r, err := p.Merge(config.Config{}, configdoc.ImportOptions{IncludeHostBound: true})
	if err != nil {
		return config.Config{}, err
	}
	return r.Config, nil
}

// know tells the tool who the peers are, so that no datagram goes to a port that has the audio of a call, and on which ports SIP is spoken.
func know(q *nettool.Request, c config.Config) {
	add := func(port int) {
		if port != 0 && !slices.Contains(q.SIPPorts, port) {
			q.SIPPorts = append(q.SIPPorts, port)
		}
	}
	add(c.Listen.UDPPort)
	add(c.Listen.TCPPort)
	add(c.Listen.TLSPort)
	q.Peers = append(q.Peers, c.Listen.All()...)
	q.Peers = append(q.Peers, c.RTPEngine.MediaAddresses...)
	for _, t := range c.Trunks {
		add(t.Port)
		q.Peers = append(q.Peers, t.Host)
		for _, a := range c.WithDestinations(t).Alternates {
			add(a.Port)
			q.Peers = append(q.Peers, a.Host)
		}
		q.Peers = append(q.Peers, t.Sources...)
		for _, m := range c.Members(t) {
			switch {
			case m.Host != "":
				q.Peers = append(q.Peers, m.Host)
			case m.Single() != "":
				q.Peers = append(q.Peers, m.Single())
			default:
				q.Peers = append(q.Peers, m.Network.String())
			}
		}
	}
}

// lastKnown are the last known addresses of the names that do not resolve now, the one the calls go to first.
func lastKnown(st sigstatus.Status) map[string][]string {
	out := map[string][]string{}
	for name, d := range st.DNS {
		if d.State != sigstatus.DNSLastKnown {
			continue
		}
		for _, a := range append([]string{d.Use, d.Old}, d.Addrs...) {
			if a != "" && !slices.Contains(out[name], a) {
				out[name] = append(out[name], a)
			}
		}
	}
	return out
}

func (j *job) tool(ctx context.Context, q nettool.Request, limit time.Duration, file *os.File) error {
	if st, err := sigstatus.Read(j.path(sigstatus.DefaultFile), j.Now()); err == nil {
		q.Known = lastKnown(st)
	}
	b, err := json.Marshal(q)
	if err != nil {
		return err
	}
	return j.Run(ctx, Proc{Prog: "helper", Args: []string{"net"}, Stdin: string(b), Out: j.out, User: ToolUser, NetRaw: true, File: file, Limit: limit})
}

func netTool(name string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		q := j.request(name)
		if q.UDP || name == "sip-check" {
			c, err := j.running(ctx)
			switch {
			case err == nil:
				know(&q, c)
			case q.UDP && j.exists(apiConf):
				return errors.New("which hosts are peers cannot be read now, and udp to a peer could reach a call: nothing was sent")
			case j.exists(apiConf):
				q.NoPeers = true
			}
		}
		return j.tool(ctx, q, 45*time.Minute, nil)
	}
}

// sipCheckTrunk asks every address of a trunk, from the service address that the SBC uses for it, and shows what the signalling service's own probes know.
func sipCheckTrunk(ctx context.Context, j *job) error {
	c, err := j.running(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(c.Trunks, func(t config.Trunk) bool { return t.Name == j.args["trunk"] })
	if i < 0 {
		return errors.New("the configuration has no trunk of this name")
	}
	t := c.WithDestinations(c.Trunks[i]) // every address calls are sent to
	if st, pair, err := j.haNode(); pair && (err != nil || st.Role != "active") {
		other := ""
		if c.HA != nil {
			other = " (" + c.HA.Second.Peer + ")"
		}
		return errors.New("only the active node has the address that the trunk knows, and this node is not the active one: every trunk would seem dead. Ask on the other node" + other)
	}
	ca := ""
	if t.Transport == "tls" {
		if k := slices.IndexFunc(c.TLSContexts, func(x config.TLSContext) bool { return x.Name == t.TLSContext }); k >= 0 {
			if b, err := j.readFile(c.TLSContexts[k].CAFile, 1<<20); err == nil {
				ca = string(b)
			}
		}
		if ca == "" {
			return errors.New("the CA file of the trunk cannot be read")
		}
	}
	type at struct {
		host string
		port int
	}
	list := []at{{t.Host, t.Port}}
	for _, a := range t.Alternates {
		list = append(list, at{a.Host, a.Port})
	}
	st, serr := sigstatus.Read(j.path(sigstatus.DefaultFile), j.Now())
	alone := len(list) == 1
	if d := st.DNS[strings.TrimSuffix(strings.ToLower(t.Host), ".")]; serr == nil && d.Old != "" {
		j.say("The name %s moved from %s to %s shortly before the name servers stopped answering: a call that the new address does not take goes to the old one, so both are asked.", t.Host, d.Old, d.Use)
		list = append(list, at{d.Old, t.Port})
	}
	key := func(a at) string { // under which the signalling service keeps that an address of a TLS trunk is good
		if alone && a.host != t.Host {
			host := a.host
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			return t.Name + "|" + host
		}
		return tlsKey(t.Name, a.host, a.port, alone)
	}
	for _, a := range list {
		if t.Transport == "tls" && serr == nil && st.TLSKnown {
			known := "has no good answer to its last probes: no call goes there now"
			if slices.Contains(st.TLSOK, key(a)) {
				known = "is good, with the right certificate"
			}
			j.say("The signalling service: %s %s", t.Name, known)
		}
		q := nettool.Request{Tool: "sip-check", Host: a.host, Port: a.port, Transport: t.Transport, From: t.Local(c.Listen), CA: ca, Name: t.TLSServerName}
		if q.Name == "" {
			q.Name = t.Host
		}
		know(&q, c)
		if err := j.tool(ctx, q, time.Minute, nil); err != nil && !errors.Is(err, errExit) {
			return err
		}
	}
	if t.Transport != "tls" && len(t.Alternates) == 0 {
		j.say("The signalling service does not probe this trunk itself: only trunks with TLS or with more than one address are probed.")
	}
	return nil
}

// tlsKey is the name under which the signalling service keeps that an address of a TLS trunk is good.
func tlsKey(trunk, host string, port int, alone bool) string {
	if alone {
		return trunk
	}
	return trunk + "|" + net.JoinHostPort(host, strconv.Itoa(port))
}

// ---- captures ------------------------------------------------------------------------------------

func (e *Env) captures() ([]os.FileInfo, error) { return e.kept(captureDir) }

// halfFile is the end of the name of a file that is being written. What is left of one that was cut off goes after a day, like the others.
const halfFile = ".part"

// kept are the files that a folder keeps for a day. Older ones are deleted here.
func (e *Env) kept(dir string) ([]os.FileInfo, error) {
	d, err := os.ReadDir(e.path(dir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var out []os.FileInfo
	for _, f := range d {
		fi, err := f.Info()
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if e.Now().Sub(fi.ModTime()) > spool.FileLife {
			_ = os.Remove(filepath.Join(e.path(dir), f.Name()))
			continue
		}
		out = append(out, fi)
	}
	return out, nil
}

func capture(ctx context.Context, j *job) error {
	q := j.request("capture")
	if c, err := j.running(ctx); err == nil {
		know(&q, c)
	}
	q.Peers = nil
	if j.args["save"] == "" {
		return j.tool(ctx, q, 15*time.Minute, nil)
	}
	name := j.fileName("capture", ".pcap")
	return j.keep(captureDir, "captures", func(dir string) error {
		path := filepath.Join(j.path(dir), name)
		f, err := os.OpenFile(path+halfFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // a name made here, in a folder of root's
		if err != nil {
			return err
		}
		q.Save = true
		err = j.tool(ctx, q, 15*time.Minute, f)
		if cerr := f.Close(); cerr != nil || err != nil && ctx.Err() == nil {
			_ = os.Remove(path + halfFile)
			return errors.Join(err, cerr)
		}
		// the management service reads what is finished
		if werr := errors.Join(os.Chmod(path+halfFile, 0o640), j.chownPath(path+halfFile, "root:osbc"), os.Rename(path+halfFile, path)); werr != nil { //nolint:gosec // the group is the service's
			_ = os.Remove(path + halfFile)
			return werr
		}
		j.say("Saved as %s for a day: an administrator downloads it in the web interface, on the page Maintenance, or copies it with net capture-export %s", name, name)
		return err
	})
}

// keep has write put a file into one of the folders whose files are kept for a day, when there is room for it.
func (j *job) keep(dir, what string, write func(dir string) error) error {
	l, err := j.kept(dir)
	if err != nil {
		return err
	}
	if len(l) >= maxCaptures {
		return fmt.Errorf("there are ten %s already: they go after a day, and captures with net capture-delete", what)
	}
	if err := os.MkdirAll(j.path(dir), 0o750); err != nil {
		return err
	}
	if err := errors.Join(os.Chmod(j.path(dir), 0o750), j.chownPath(j.path(dir), "root:osbc")); err != nil { //nolint:gosec // for the management service, whatever the umask is
		return err
	}
	if n, err := j.free(j.path(dir)); err != nil || n < captureRoom {
		return errors.New("there is too little room on the disk to save a file: see show disk")
	}
	return write(dir)
}

func captureList(_ context.Context, j *job) error {
	l, err := j.captures()
	if err != nil {
		return err
	}
	if len(l) == 0 {
		j.say("There is no saved capture.")
	}
	for _, f := range l {
		j.say("%-60s %6d KB", f.Name(), (f.Size()+1023)/1024)
	}
	return nil
}

func captureExport(ctx context.Context, j *job) error {
	name := j.args["file"]
	b, err := j.readFile(filepath.Join(captureDir, filepath.Base(name)), 64<<20)
	if err != nil {
		return err
	}
	return j.toUSB(ctx, name, bytes.NewReader(b), int64(len(b)), "")
}

func captureDelete(_ context.Context, j *job) error {
	if err := os.Remove(j.path(filepath.Join(captureDir, filepath.Base(j.args["file"])))); err != nil {
		return errors.New("there is no capture of this name")
	}
	j.say("The capture is deleted.")
	return nil
}

// The support bundle is made by a service of its own (docs/SUPPORT-BUNDLE.md), and is sealed for the support of the maker: the console asks for it in the name of the person, and
// never has its content.

func supportMake(ctx context.Context, j *job) error {
	args := []string{"make", "-by", j.who.plain}
	for _, a := range []string{"hours", "call-id"} {
		if v := j.args[a]; v != "" {
			args = append(args, "-"+a, v)
		}
	}
	begun := j.Now().Add(-time.Second)
	// the helper has 14 minutes
	if err := j.Run(ctx, Proc{Prog: "osbc-support", Args: args, Out: j.out, Actor: j.who.plain, Limit: 20 * time.Minute}); err != nil {
		if errors.Is(err, context.Canceled) { // Ctrl-C or a lost login: the helper goes on
			j.foundBundle(begun)
		}
		return err
	}
	j.foundBundle(begun)
	j.say("An administrator downloads it in the web interface, on the page Support bundle, or copies it to a USB medium with support export. A pair needs one of each node.")
	return nil
}

// foundBundle puts into the record what became of the bundle that this person asked for since begun.
func (j *job) foundBundle(begun time.Time) {
	st, err := j.bundles().Status()
	if err != nil {
		return
	}
	mine := func(by string, at time.Time) bool { return by == j.who.plain && at.After(begun) }
	switch st.State {
	case support.StateRunning:
		if mine(st.By, st.Started) {
			j.found("bundle", st.ID)
			j.found("left", "it was still being made")
			return
		}
	case support.StateWaiting:
		if r, ok := j.bundles().Pending(); ok && r.Action == support.ActionMake && mine(r.By, st.Started) {
			j.found("bundle", r.ID)
			j.found("left", "it was asked for and had not begun")
			return
		}
	}
	for _, e := range slices.Backward(st.Ends) { // another one can have followed at once
		if e.State == support.StateDone && mine(e.By, e.At) {
			j.found("bundle", e.ID)
			j.found("sha256", e.SHA256)
			return
		}
	}
}

func (j *job) bundles() support.Client {
	return support.Client{Spool: j.path(support.DefaultSpool), State: j.path(support.DefaultState), Run: j.path(support.DefaultRun), Now: j.Now}
}

func supportDelete(ctx context.Context, j *job) error {
	return j.run(ctx, "osbc-support", "delete", "-by", j.who.plain)
}

func supportExport(ctx context.Context, j *job) error {
	f, st, err := j.bundles().Open()
	if errors.Is(err, support.ErrNoBundle) {
		switch st.State {
		case support.StateRunning:
			return errors.New("the bundle is being made: export it when support status says that it is there")
		case support.StateWaiting:
			if r, ok := j.bundles().Pending(); ok && r.Action == support.ActionDelete {
				return errors.New("the bundle is being deleted: look at support status")
			}
			return errors.New("a bundle was asked for, and making it has not begun: export it when support status says that it is there")
		}
		return errors.New("there is no bundle: make one with support make")
	}
	if err != nil {
		return errors.New("the state of the support bundle cannot be read")
	}
	defer func() { _ = f.Close() }()
	j.found("bundle", st.ID)
	return j.toUSB(ctx, st.Name, f, st.Size, st.SHA256)
}
