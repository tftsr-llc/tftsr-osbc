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
	"os"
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
	// waitFile is a change that waits for its confirmation, for as long as it does. waitTimer looks after it, also after a restart of the machine.
	waitFile  = "/var/lib/osbc-console/waits.json"
	waitTimer = "osbc-console-wait.timer"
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
	if err := e.Run(ctx, Proc{Prog: "systemctl", Args: []string{how, apiUnit}, Out: out, Limit: 20 * time.Minute}); err != nil {
		return err
	}
	wait := e.APIWait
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
	if err := e.Run(ctx, Proc{Prog: "systemctl", Args: []string{"stop", apiUnit}, Out: out, Limit: 20 * time.Minute}); err != nil {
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
	back := j.putAPIConf(string(b))
	if undo != nil {
		back = errors.Join(back, undo())
	}
	_ = j.startAPI(ctx, "restart", string(b), j.out)
	return errors.Join(fmt.Errorf("the web interface does not run with this (%w): its settings are the earlier ones again. show logs api says why", err), back)
}

// change is one change of the configuration.
type change struct {
	stdin string
	args  []string // of osbc-api config
	web   string   // the address the web interface is wanted on ("": where it is)
	dry   []string // what is asked first, before place runs
	place func() (undo func() error, err error)
}

func none() error { return nil }

// configChange makes a change in the place of the web interface, moves the web interface with it, and starts it again. When it answers no more, everything goes back: the
// configuration, its settings and the files.
func (j *job) configChange(ctx context.Context, c change) error {
	b, err := j.readFile(apiConf, 64<<10)
	if err != nil {
		return errors.New("this SBC is not set up yet: use setup")
	}
	old, err := j.confState(ctx)
	if err != nil {
		return err
	}
	conf := string(b)
	worked := j.answers(ctx, conf) == nil
	if err := j.stopAPI(ctx, j.out); err != nil {
		return err
	}
	undo := none
	made := func() error {
		if c.dry != nil {
			if err := j.asService(ctx, c.stdin, commitLimit, "osbc-api", append([]string{"config"}, c.dry...)...); err != nil {
				return errors.New("this is refused: nothing was changed")
			}
		}
		if c.place != nil {
			u, err := c.place()
			if u != nil {
				undo = u
			}
			if err != nil {
				return errors.Join(err, undo())
			}
		}
		args := append([]string{"config"}, c.args...)
		if j.remote() {
			args = append(args, "-wait")
		}
		if err := j.asService(ctx, c.stdin, commitLimit, "osbc-api", args...); err != nil {
			return errors.Join(errors.New("the configuration was not changed"), undo())
		}
		return nil
	}()
	st := old
	if made == nil {
		if st, err = j.confState(ctx); err == nil {
			conf, err = follow(string(b), st, c.web)
		}
		if err == nil && conf != string(b) {
			err = j.putAPIConf(conf)
		}
		if err == nil && st.Pending {
			err = j.waitForNewLogin(ctx, st)
		}
		if err == nil {
			err = j.startAPI(ctx, "start", conf, j.out)
		}
		if err == nil {
			return nil
		}
		if !worked { // it is a repair that is not done yet: taking it back would help nobody
			return fmt.Errorf("the change is in force, and the web interface still does not run (%w): show logs api says why", err)
		}
		j.say("The web interface does not run with this (%v): everything goes back.", err)
		if err := j.stopAPI(ctx, j.out); err != nil {
			return errors.New("the web interface could not be stopped: the change is still in force")
		}
		made = errors.New("the web interface did not answer with this change, so it was taken back. show logs api says why")
		switch {
		case st.Pending:
			err = j.asService(ctx, "", commitLimit, "osbc-api", "config", "back")
			_ = os.Remove(j.path(waitFile))
		case st.Version != old.Version:
			err = j.asService(ctx, "", commitLimit, "osbc-api", "config", "rollback", "-version", strconv.Itoa(old.Version))
		default:
			err = nil
		}
		if err != nil {
			made = errors.New("the web interface did not answer with this change, and the change could not be taken back: use config rollback " + strconv.Itoa(old.Version))
		} else {
			made = errors.Join(made, undo())
		}
		made = errors.Join(made, j.putAPIConf(string(b)))
	}
	if err := j.startAPI(ctx, "start", string(b), j.out); err != nil {
		made = errors.Join(made, errors.New("the web interface did not start again: see show logs api"))
	}
	return made
}

// remote says that the operator is at the other end of the network that a change may cut.
func (j *job) remote() bool {
	_, err := netip.ParseAddr(j.source)
	return err == nil
}

// ---- a change that waits for a new login ---------------------------------------------------------

type waiting struct {
	Session  string    `json:"session"`
	Deadline time.Time `json:"deadline"`
}

func (j *job) waitForNewLogin(ctx context.Context, st confState) error {
	b, err := json.Marshal(waiting{j.Session, st.Deadline})
	if err == nil {
		err = j.writeFile(waitFile, b, 0o600, "")
	}
	if err == nil {
		err = j.Run(ctx, Proc{Prog: "systemctl", Args: []string{"start", waitTimer}, Out: j.out, Limit: time.Minute})
	}
	if err != nil {
		return err
	}
	j.say("THIS CHANGE WAITS. Log in again now, from where you will work, and use config confirm there. Without it the change is taken back at %s.", st.Deadline.UTC().Format("15:04 UTC"))
	return nil
}

func (e *Env) waits() (w waiting, ok bool) {
	b, err := e.readFile(waitFile, 4<<10)
	return w, err == nil && json.Unmarshal(b, &w) == nil
}

// noSession is what the kernel gives a process that belongs to no login.
const noSession = "4294967295"

func configConfirm(ctx context.Context, j *job) error {
	w, ok := j.waits()
	if !ok {
		return errors.New("no change of the console waits. One of the web interface is confirmed there")
	}
	if j.remote() && (j.Session == "" || j.Session == noSession || j.Session == w.Session) {
		return errors.New("this login was there before the change, so it does not show that you can still get in: log in again, and confirm there")
	}
	return j.settle(ctx, "confirm")
}

// networkRevert takes back the change that waits. With none in the store it is the one the host itself keeps, for a system whose management service does not run.
func networkRevert(ctx context.Context, j *job) error {
	if st, err := j.confState(ctx); err == nil && st.Pending {
		return j.settle(ctx, "back")
	}
	return j.run(ctx, "osbc-apply", "hostnet-revert")
}

func (j *job) settle(ctx context.Context, how string) error {
	b, err := j.readFile(apiConf, 64<<10)
	if err != nil {
		return err
	}
	if err := j.stopAPI(ctx, j.out); err != nil {
		return err
	}
	err = j.asService(ctx, "", commitLimit, "osbc-api", "config", how)
	conf := string(b)
	if err == nil {
		_ = os.Remove(j.path(waitFile))
		if st, serr := j.confState(ctx); serr == nil {
			if c, ferr := follow(conf, st, ""); ferr == nil && c != conf && j.putAPIConf(c) == nil {
				conf = c
			}
		}
	}
	if serr := j.startAPI(ctx, "start", conf, j.out); serr != nil {
		err = errors.Join(err, errors.New("the web interface did not start again: see show logs api"))
	}
	return err
}

// Waits is what the timer runs while a change waits: when it was confirmed, or was taken back in time, the web interface goes where the configuration says; and a change whose
// time is over is taken back here when the management service did not do it.
func (e *Env) Waits(ctx context.Context, out io.Writer) error {
	stop := func() error {
		return e.Run(ctx, Proc{Prog: "systemctl", Args: []string{"stop", waitTimer}, Out: out, Limit: time.Minute})
	}
	w, ok := e.waits()
	if !ok {
		return stop()
	}
	free, err := e.lock(lockChange)
	if err != nil {
		return nil //nolint:nilerr // a command is at work: the timer comes again
	}
	defer free()
	st, err := e.confState(ctx)
	if err != nil {
		return err
	}
	j := &job{Env: e, out: out, who: who{plain: AdminUser}}
	if st.Pending {
		if e.Now().Before(w.Deadline.Add(time.Minute)) {
			return nil
		}
		return j.settle(ctx, "back")
	}
	b, err := e.readFile(apiConf, 64<<10)
	if err != nil {
		return err
	}
	conf, err := follow(string(b), st, "")
	if err != nil {
		return err
	}
	if conf != string(b) {
		if err := e.putAPIConf(conf); err != nil {
			return err
		}
		if err := e.startAPI(ctx, "restart", conf, out); err != nil {
			return err // the timer comes again
		}
	}
	if err := os.Remove(e.path(waitFile)); err != nil {
		return err
	}
	return stop()
}

// writeIssue puts the address of the web interface on the screen above the login. conf is the settings of the web interface.
func (e *Env) writeIssue(conf string) error {
	m := listenRe.FindStringSubmatch(conf)
	if m == nil {
		return nil
	}
	text := installer.Issue(m[2], "as of "+e.Now().UTC().Format("2006-01-02"))
	if e.exists(TestMarker) {
		text += "*** OSBC TEST IMAGE: root can log in. It must never carry real calls. ***\n\n"
	}
	return e.writeFile("/etc/issue", []byte(text), 0o644, "")
}
