// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
)

// A change of the configuration from the console, and what goes with it: the web interface listens where the configuration says, for whom it says, and a change that is made over
// SSH has to be confirmed from a new login.

const (
	apiConf = "/etc/osbc-api/osbc-api.conf"
	apiUnit = "osbc-api.service"
	// apiWait is how long the web interface has to answer after a start: it reads its settings, its users and the end of the audit log first.
	apiWait = 2 * time.Minute
)

var (
	listenRe = regexp.MustCompile(`(^|[ =])-listen (\S+)`)
	allowRe  = regexp.MustCompile(`(^|[ =])-allow (\S+)`)
)

// confState is what osbc-api config state prints.
type confState struct {
	Version   int       `json:"version"`
	Addresses []string  `json:"addresses"`
	Port      int       `json:"port"`
	Allow     []string  `json:"allow"`
	Pending   bool      `json:"pending"`
	Deadline  time.Time `json:"deadline"`
	By        string    `json:"by"`
	Reverted  []int     `json:"reverted"`
	Files     []string  `json:"files"` // under /etc/osbc/tls that it names
	// Unfinished is a change that was started and is not recorded: the signalling service may have its profile, until the management service puts this version in force again
	Unfinished bool `json:"unfinished"`
}

func (e *Env) confState(ctx context.Context) (confState, error) {
	var b bytes.Buffer
	var st confState
	if err := e.Run(ctx, Proc{Prog: "osbc-api", Args: []string{"config", "state"}, Out: &capped{w: &b, left: 1 << 20}, User: "osbc", Limit: time.Minute}); err != nil {
		return st, errors.New(console.CleanLine(b.String(), 300))
	}
	if err := json.Unmarshal(b.Bytes(), &st); err != nil {
		return st, errors.New("the configuration of this SBC cannot be read")
	}
	return st, nil
}

// follow gives the settings of the web interface for a configuration: it listens on the management link, on want when that is one of its addresses, otherwise where it listens
// now if that is still one, and lets in who may reach the link. A configuration without a management link leaves them alone.
func follow(conf string, st confState, want string) (string, error) {
	swap := func(re *regexp.Regexp, name, value string) error {
		if len(re.FindAllString(conf, -1)) != 1 {
			return fmt.Errorf("the settings of the web interface are not the ones the console knows (%s)", name)
		}
		conf = re.ReplaceAllLiteralString(conf, re.FindStringSubmatch(conf)[1]+name+" "+value)
		return nil
	}
	if len(st.Addresses) != 0 {
		now := ""
		if m := listenRe.FindStringSubmatch(conf); m != nil {
			now, _, _ = net.SplitHostPort(m[2])
		}
		at := st.Addresses[0]
		if i := slices.IndexFunc(st.Addresses, func(a string) bool { return strings.Contains(a, ":") == strings.Contains(now, ":") }); i >= 0 {
			at = st.Addresses[i]
		}
		for _, a := range []string{now, want} {
			if slices.Contains(st.Addresses, a) {
				at = a
			}
		}
		if err := swap(listenRe, "-listen", net.JoinHostPort(at, strconv.Itoa(st.Port))); err != nil {
			return "", err
		}
	}
	if len(st.Allow) != 0 {
		if err := swap(allowRe, "-allow", strings.Join(st.Allow, ",")); err != nil {
			return "", err
		}
	}
	return conf, nil
}

// answers says whether the web interface answers on the address of its settings.
func (e *Env) answers(ctx context.Context, conf string) error {
	m := listenRe.FindStringSubmatch(conf)
	if m == nil {
		return errors.New("the settings of the web interface have no address")
	}
	host, port, err := net.SplitHostPort(m[2])
	if err != nil {
		return err
	}
	if a, err := netip.ParseAddr(host); err == nil && a.IsUnspecified() {
		host = "127.0.0.1"
	}
	at := net.JoinHostPort(host, port)
	if e.Answers != nil {
		return e.Answers(ctx, at)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}).DialContext(ctx, "tcp", at) //nolint:gosec // it is asked whether it runs, and is told nothing
	if err != nil {
		return err
	}
	return c.Close()
}

// startAPI starts the web interface and waits until it answers. systemd calls it started before it has read its settings.
func (e *Env) startAPI(ctx context.Context, how, conf string, out io.Writer) error {
	if err := e.Run(ctx, Proc{Prog: "systemctl", Args: []string{how, apiUnit}, Out: out, Limit: restartLimit}); err != nil {
		return err
	}
	wait := e.apiWait
	if wait == 0 {
		wait = apiWait
	}
	t := time.NewTicker(min(500*time.Millisecond, wait/4))
	defer t.Stop()
	end := time.NewTimer(wait)
	defer end.Stop()
	for {
		err := e.answers(ctx, conf)
		if err == nil {
			return nil
		}
		if s, _ := e.output(ctx, "systemctl", "show", "--property=ActiveState", "--value", apiUnit); strings.TrimSpace(s) == "failed" {
			return errors.New("the web interface ended at once")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-end.C:
			return errors.New("the web interface does not answer")
		case <-t.C:
		}
	}
}

func (e *Env) stopAPI(ctx context.Context, out io.Writer) error {
	if err := e.Run(ctx, Proc{Prog: "systemctl", Args: []string{"stop", apiUnit}, Out: out, Limit: restartLimit}); err != nil {
		return errors.New("the web interface could not be stopped: nothing was changed")
	}
	return nil
}

func (e *Env) putAPIConf(s string) error {
	if err := e.writeFile(apiConf, []byte(s), 0o640, "root:osbc"); err != nil {
		return err
	}
	return e.writeIssue(s)
}

// useAPIConf writes the settings of the web interface and restarts it. When it does not answer, the old ones come back, and undo takes back what else was changed for them.
func (j *job) useAPIConf(ctx context.Context, s string, b []byte, undo func() error) error {
	err := j.putAPIConf(s)
	if err == nil {
		if err = j.startAPI(ctx, "restart", s, j.out); err == nil {
			return nil
		}
	}
	var back error
	if undo != nil {
		back = undo()
	}
	back = errors.Join(back, j.putAPIConf(string(b)))
	_ = j.startAPI(ctx, "restart", string(b), j.out)
	return errors.Join(fmt.Errorf("the web interface does not run with this (%w): its settings are the earlier ones again. show logs api says why", err), back)
}

// change is one change of the configuration.
type change struct {
	stdin   string
	args    []string // of osbc-api config
	web     string   // the address the web interface is wanted on ("": where it is)
	dry     []string // what is asked first, before the files are put in place
	files   []placed
	license []byte
}

// configChange makes a change in the place of the web interface, moves the web interface with it, and starts it again. When anything goes wrong on the way, or the web interface
// answers no more, everything goes back: the files, the configuration and its settings.
func (j *job) configChange(ctx context.Context, c change) error {
	made := false
	if j.left != nil {
		defer func() {
			if _, there, _ := j.journal(); !made && !there {
				if err := j.leftAgain(ctx, *j.left); err != nil {
					j.say("%v", err)
				}
			}
		}()
	}
	b, err := j.readFile(apiConf, 64<<10)
	if err != nil {
		return errors.New("this SBC is not set up yet: use setup")
	}
	old, err := j.confState(ctx)
	if err != nil {
		return err
	}
	if old.Pending {
		return errors.New("a change of the web interface waits for its confirmation: confirm it there, or take it back with network revert, first")
	}
	if old.Unfinished {
		return errUnfinished
	}
	conf, w := string(b), journal{Conf: string(b), Version: old.Version, Prior: j.left}
	worked := j.answers(ctx, conf) == nil
	if err := j.stopAPI(ctx, j.out); err != nil {
		return err
	}
	if c.dry != nil {
		if err := j.asService(ctx, c.stdin, commitLimit, "osbc-api", append([]string{"config"}, c.dry...)...); err != nil {
			return j.startAgain(ctx, conf, errors.New("this is refused: nothing was changed"))
		}
	}
	var paths []string
	for _, f := range c.files {
		paths = append(paths, f.path)
	}
	if c.license != nil {
		paths = append(paths, licenseFile)
	}
	if err := j.begin(ctx, &w, paths, j.out); err != nil {
		return j.startAgain(ctx, conf, fmt.Errorf("nothing was changed: %w", err))
	}
	st, conf, failed := j.makeChange(ctx, c, &w, old)
	if failed == nil {
		use := j.toUse(w, st.Version == old.Version, st.Pending)
		err := j.startAPI(ctx, "start", conf, j.out)
		if made = err == nil || !worked; made { // with a web interface that did not run before it is a repair that is not done yet: taking it back would help nobody
			if !st.Pending {
				if ferr := j.confirmed(ctx, w); ferr != nil {
					j.say("The journal of this change cannot be removed (%v): look at the disk, or the change is taken back.", ferr)
				}
			}
			if err != nil {
				return fmt.Errorf("the change is in force, and the web interface still does not run (%w): show logs api says why", err)
			}
			for _, l := range use {
				j.say("%s", l)
			}
			return nil
		}
		j.say("The web interface does not run with this (%v): everything goes back.", err)
		if err := j.stopAPI(ctx, j.out); err != nil {
			return errors.New("the web interface could not be stopped: the change is still in force")
		}
		failed = errors.New("the web interface did not answer with this change. show logs api says why")
	}
	j.cut, j.restartLeft = false, false // the way back is taken by the console itself: nobody has said that it may cut a ringing call, or audio
	conf, was, err := j.takeBack(ctx, w)
	switch {
	case err != nil:
		failed = errors.Join(failed, err)
	case was == never:
		failed = errors.Join(failed, errors.New("the configuration was not changed, and the files are the earlier ones"))
	default:
		failed = errors.Join(failed, errors.New("the change was taken back"))
	}
	return j.startAgain(ctx, conf, failed)
}

// makeChange does the work between the journal and the start of the web interface.
func (j *job) makeChange(ctx context.Context, c change, w *journal, old confState) (st confState, conf string, err error) {
	if err := j.aside(*w); err != nil {
		return old, "", err
	}
	if err := j.place(c.files); err != nil {
		return old, "", err
	}
	if c.license != nil {
		if err := j.takeLicense(ctx, c.license); err != nil {
			j.say("The license of the backup is refused on this machine, and is left out: put the right one in place with license install.")
		}
	}
	args := append([]string{"config"}, c.args...)
	if j.remote() {
		args = append(args, "-wait")
	}
	if err := j.asService(ctx, c.stdin, commitLimit, "osbc-api", args...); err != nil {
		return old, "", errors.New("the command did not succeed")
	}
	if st, err = j.confState(ctx); err != nil {
		return st, "", err
	}
	if st.Version == old.Version && len(j.changed(*w, tlsDir)) != 0 { // nothing was applied, so nothing has read them
		w.Loaded = true
		if err := j.keepJournal(*w); err != nil {
			return st, "", err
		}
		if err := j.useTLS(ctx); err != nil {
			return st, "", errors.New("the signalling service does not take the certificates")
		}
	}
	if conf, err = follow(w.Conf, st, c.web); err != nil {
		return st, "", err
	}
	if conf != w.Conf {
		if err := j.putAPIConf(conf); err != nil {
			return st, "", err
		}
	}
	if st.Pending {
		err = j.waitForNewLogin(w, st)
	}
	return st, conf, err
}

// toUse says what the operator has to do for files that no service reads by itself. same is a change that left the configuration as it was. While the change waits, a service that
// uses its files would have to be restarted once more when it is taken back.
func (j *job) toUse(w journal, same, waits bool) (l []string) {
	when := ""
	if waits {
		when = " Do that only after config confirm."
	}
	for _, u := range []struct{ dir, text string }{
		{haDir, "The key of the pair, or the password for the power-off of the peer, is another one now. The pair service uses it after service restart ha: use that when both nodes have the same key."},
		{"/etc/osbc-logfwd", "The files for the collector of the logs changed. They are used after service restart logfwd."},
		{"/etc/osbc-capture", "The password of a capture receiver changed. It is used from the next change of the configuration on."},
	} {
		if slices.ContainsFunc(j.changed(w, u.dir), func(f wasFile) bool { return same || !f.New && u.dir != "/etc/osbc-capture" }) {
			l = append(l, u.text+when)
		}
	}
	return l
}

// remote says that the operator is at the other end of the network that a change may cut.
func (j *job) remote() bool {
	_, err := netip.ParseAddr(j.source)
	return err == nil
}

// writeIssue puts the address of the web interface on the screen above the login. conf is the settings of the web interface.
func (e *Env) writeIssue(conf string) error {
	m := listenRe.FindStringSubmatch(conf)
	if m == nil {
		return nil
	}
	return e.putIssue(installer.Issue(m[2], "as of "+e.Now().UTC().Format("2006-01-02")))
}

// putIssue writes the screen above the login. The version comes after it, from a file of the package (/etc/issue.d): so it is right after an upgrade.
func (e *Env) putIssue(text string) error {
	if e.exists(TestMarker) {
		text += "*** OSBC TEST IMAGE: root can log in. It must never carry real calls. ***\n"
	}
	return e.writeFile("/etc/issue", []byte(text), 0o644, "")
}
