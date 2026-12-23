// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

// AdminUser is the account of the local console and of the installation's key.
const AdminUser = "osbcadmin"

// TestMarker is there on a test image only: such a system has a root login and is never released.
const TestMarker = "/etc/osbc/TEST-IMAGE"

// who is the person behind a request.
type who struct {
	name  string // as the audit log has it
	plain string // the name alone
	role  auth.Role
	key   string
}

// errEnded is the answer to a login whose right is gone. It does not say why.
var errEnded = errors.New("this login is not valid any more: the user, the key or the role was changed, or the password has to be changed in the web interface first")

// identify finds the person now, not at the login: a user who was deleted, whose key was removed or whose role is lower has lost the right at their next command.
func (e *Env) identify(key string) (who, error) {
	if key == "" {
		return who{name: "host:" + AdminUser, plain: AdminUser, role: auth.RoleAdmin}, nil
	}
	if !sshkey.ValidFingerprint(key) {
		return who{}, errEnded
	}
	users, err := e.Users()
	if err != nil {
		return who{}, errEnded
	}
	for _, u := range users {
		for _, k := range u.Keys {
			if k.Fingerprint == key && !u.MustChange && u.Role.Valid() {
				return who{name: u.Name, plain: u.Name, role: u.Role, key: key}, nil
			}
		}
	}
	return who{}, errEnded
}

// job is a command that runs.
type job struct {
	*Env
	args   map[string]string
	secret string
	paste  string
	who    who
	out    io.Writer
}

func (j *job) say(format string, a ...any) { _, _ = fmt.Fprintf(j.out, format+"\n", a...) }

// run starts a program that writes to the operator.
func (j *job) run(ctx context.Context, prog string, args ...string) error {
	return j.Run(ctx, Proc{Prog: prog, Args: args, Out: j.out, Actor: j.who.plain})
}

// asService runs a program of the management service as its user.
func (j *job) asService(ctx context.Context, stdin string, limit time.Duration, prog string, args ...string) error {
	return j.Run(ctx, Proc{Prog: prog, Args: args, Stdin: stdin, Out: j.out, User: "osbc", Actor: j.who.plain, Limit: limit})
}

// action is what a command does. lock names what only one command at a time may do. first commands are not kept from running by a log that takes no record: they are how an
// SBC that refuses calls takes them again.
type action struct {
	do    func(ctx context.Context, j *job) error
	lock  string
	first bool
}

// replies writes the answer. What the reader does not take any more is thrown away, so that a command that must end does.
type replies struct {
	mu   sync.Mutex
	enc  *json.Encoder
	gone bool
	part []byte
}

const maxLine = 4096

func (r *replies) send(v console.Reply) {
	if r.gone {
		return
	}
	if err := r.enc.Encode(v); err != nil {
		r.gone = true
	}
}

// Write sends whole lines, made safe for the terminal and without what looks like a secret.
func (r *replies) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.part = append(r.part, p...)
	for {
		i := bytes.IndexByte(r.part, '\n')
		if i < 0 && len(r.part) < maxLine {
			return len(p), nil
		}
		if i < 0 {
			i = maxLine - 1
		}
		r.send(console.Reply{Text: console.Clean(redact(string(bytes.TrimSuffix(r.part[:i+1], []byte("\n"))))) + "\n"})
		r.part = r.part[i+1:]
	}
}

func (r *replies) end(code int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.part) > 0 {
		r.send(console.Reply{Text: console.Clean(redact(string(r.part))) + "\n"})
		r.part = nil
	}
	r.send(console.Reply{End: true, Code: code})
}

var secretRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|credentials?|community))("?\s*[=:]\s*"?)[^\s",;]+`),
	regexp.MustCompile(`(?i)\b((?:proxy-)?authorization)(\s*[=:]\s*).+`),
	regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)\b(inline)(:)[A-Za-z0-9+/=|:]+`),
	regexp.MustCompile(`\b(osbc)(_)[A-Za-z0-9_-]{16,}`),
}

// redact hides what looks like a secret in a line of a log. The programs of the SBC write none; this is for what others put there.
func redact(s string) string {
	for _, re := range secretRes {
		s = re.ReplaceAllString(s, "${1}${2}***")
	}
	return s
}

var sourceRe = regexp.MustCompile(`^(console|serial)( tty[A-Za-z0-9]{1,10}| hvc[0-9]{1,2})?$`)

// cleanSource is where the login came from, as the login program says: an address, or the console.
func cleanSource(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	if sourceRe.MatchString(s) {
		return s
	}
	return "unknown"
}

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
	exitDenied = 3
	exitEnded  = 4
)

// ExitEnded is the code that ends the login.
const ExitEnded = exitEnded

// Serve answers the one request of a connection. peer is the user at the other end; ok says who may ask.
func (e *Env) Serve(ctx context.Context, conn net.Conn, peer int) error {
	uid, _, err := e.UID(AdminUser)
	if err != nil || uid <= 0 || peer != uid {
		return errors.New("a user who is not osbcadmin asked: refused")
	}
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	q, err := console.ReadRequest(conn)
	if err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Time{})
	out := &replies{enc: json.NewEncoder(conn)}
	// nothing more comes from the login program: the end of its side is the end of the login
	gone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		close(gone)
	}()
	code := e.answer(ctx, gone, q, out)
	out.end(code)
	return nil
}

func (e *Env) answer(ctx context.Context, gone <-chan struct{}, q console.Request, out *replies) int {
	w, werr := e.identify(q.Key)
	source := cleanSource(q.Source)
	ev := audit.Event{Actor: w.name, Role: string(w.role), Source: source, Action: "console.login", Result: audit.ResultOK, Detail: map[string]string{"at": e.Now().UTC().Format(time.RFC3339)}}
	if q.Key != "" {
		ev.Detail["ssh"] = audit.SafeText(q.Key, 60)
	}
	if werr != nil {
		ev.Actor, ev.Result = "unknown", audit.ResultDenied
		e.note(ev)
		_, _ = fmt.Fprintln(out, werr)
		return exitEnded
	}
	if q.Who {
		if q.Key != "" {
			e.lastUse(q.Key, source)
		}
		e.note(ev)
		out.mu.Lock()
		out.send(console.Reply{Name: w.plain, Role: string(w.role), Test: e.exists(TestMarker)})
		out.mu.Unlock()
		return exitOK
	}
	call, err := console.ParseWords(q.Words)
	if q.Refused || err != nil || call.Command.Local {
		ev.Action, ev.Result = "console.refused", audit.ResultDenied
		// what was typed may be a password in the wrong place: only its length and, when it is one, the command that was meant are kept
		ev.Detail["words"] = strconv.Itoa(len(q.Words))
		var ue *console.UsageError
		switch {
		case errors.As(err, &ue) && ue.Command != nil:
			ev.Target = ue.Command.Name
		case err == nil:
			ev.Target = call.Command.Name
		}
		e.note(ev)
		if err != nil {
			_, _ = fmt.Fprintln(out, err)
		}
		return exitUsage
	}
	c := call.Command
	ev.Action, ev.Target = "console."+strings.ReplaceAll(c.Name, " ", "."), audit.SafeText(call.Words(), audit.MaxField)
	refuse := func(why string, code int) int {
		ev.Result = audit.ResultDenied
		ev.Detail["reason"] = audit.SafeText(why, 200)
		e.note(ev)
		_, _ = fmt.Fprintln(out, why)
		return code
	}
	act, ok := actions[c.Name]
	switch {
	case !ok:
		return refuse("this command is not in this release", exitFailed)
	case !c.Allowed(w.role):
		return refuse(fmt.Sprintf("the role %s may not do this", w.role), exitDenied)
	case c.Warning != "" && !q.Confirmed && !call.Confirmed:
		return refuse("this command has to be confirmed: add the word confirm at the end", exitUsage)
	case c.Asks == console.AskNothing && q.Secret != "", c.Asks != console.AskNothing && q.Secret == "", !c.Paste && q.Paste != "", c.Paste && q.Paste == "":
		return refuse("the request of the login program does not fit the command", exitUsage)
	}
	if act.lock != "" {
		free, err := e.lock(act.lock)
		if err != nil {
			return refuse("another command of this kind is running: wait until it is done", exitFailed)
		}
		defer free()
	}
	changes := c.Warning != "" || c.Asks != "" || c.Paste
	if changes { // the record comes first: a restart, or an upgrade, may be the last thing this process does
		first := ev
		first.Detail = map[string]string{"stage": "begin"}
		for k, v := range ev.Detail {
			first.Detail[k] = v
		}
		if err := e.Record(first); err != nil && !act.first {
			_, _ = fmt.Fprintln(out, "the command was not run, because the audit log does not take its record: look at show disk")
			return exitFailed
		}
		ev.Detail["stage"] = "end"
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if c.WithLogin {
		go func() {
			select {
			case <-gone:
				cancel()
			case <-ctx.Done():
			}
		}()
		if q.Key != "" {
			go e.watch(ctx, q.Key, cancel)
		}
	} else {
		ctx = context.WithoutCancel(ctx) // an upgrade or a commit goes on to its end when the login is lost
	}
	err = act.do(ctx, &job{Env: e, args: call.Args, secret: q.Secret, paste: q.Paste, who: w, out: out})
	code := exitOK
	if ended := c.WithLogin && errors.Is(err, context.Canceled); err != nil && !ended {
		ev.Result, code = audit.ResultError, exitFailed
		ev.Detail["reason"] = audit.SafeText(redact(err.Error()), 200)
		_, _ = fmt.Fprintf(out, "%s: %s\n", c.Name, console.CleanLine(redact(err.Error()), 1000))
	}
	e.note(ev)
	return code
}

// lastUse remembers when a key was last used, for the list of the keys. It is best effort.
func (e *Env) lastUse(fingerprint, source string) {
	uses := spool.ReadLastUse(e.path(spool.LastUseFile))
	uses[fingerprint] = spool.Use{At: e.Now().UTC(), From: source}
	for len(uses) > 2000 {
		oldest := ""
		for k, u := range uses {
			if oldest == "" || u.At.Before(uses[oldest].At) {
				oldest = k
			}
		}
		delete(uses, oldest)
	}
	b, err := json.Marshal(uses)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(e.path(spool.LastUseFile)), 0o755) //nolint:gosec // read by the management service; nothing secret
	}
	if err == nil {
		_ = e.writeFile(spool.LastUseFile, b, 0o644, "")
	}
}

// watch ends a command that runs for long when its user loses the right to it.
func (e *Env) watch(ctx context.Context, key string, cancel func()) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := e.identify(key); err != nil {
				cancel()
				return
			}
		}
	}
}

// note writes a record and says on the journal of the helper when it cannot.
func (e *Env) note(ev audit.Event) {
	if err := e.Record(ev); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "osbc-console: a record did not reach the audit log:", err)
	}
}

func (e *Env) lock(name string) (func(), error) {
	dir := e.path("/run/osbc-console")
	if _, err := os.Lstat(dir); err != nil { // the socket is in it, and osbcadmin has to reach that
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // the files in it are root's alone
			return nil, err
		}
		if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // whatever the umask is
			return nil, err
		}
	}
	f, err := os.OpenFile(filepath.Join(dir, name+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // names of this package
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits an int
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
