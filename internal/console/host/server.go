// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// AdminUser is the account of the local console and of the installation's key.
const AdminUser = "osbcadmin"

// TestMarker is there on a test image only: such a system has a root login and is never released.
const TestMarker = spool.TestImageFile

// who is the person behind a request.
type who struct {
	name  string // as the audit log has it
	plain string // the name alone
	role  auth.Role
	key   string
}

// errEnded is the answer to a login whose right is gone. It does not say why.
var errEnded = errors.New("this login is not valid any more: the user, the key or the role was changed, or the password has to be changed in the web interface first")

// identify finds the person now, not at the login: a user who was deleted, whose key was removed or whose role is lower has lost the right at their next command, and so has
// whoever came with a key that osbcadmin has no more.
func (e *Env) identify(key string, installer bool) (who, error) {
	admin := who{name: "host:" + AdminUser, plain: AdminUser, role: auth.RoleAdmin, key: key}
	if key == "" && !installer {
		return admin, nil
	}
	if !sshkey.ValidFingerprint(key) {
		return who{}, errEnded
	}
	if installer {
		l, err := e.adminKeys()
		if err != nil || !slices.ContainsFunc(l, func(k sshkey.Key) bool { return k.Fingerprint() == key }) {
			return who{}, errEnded
		}
		return admin, nil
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
	source string // where the login comes from: an address, or the screen
	out    io.Writer
	left   *journal          // an earlier change that could not be taken back, and that this command may repair
	more   map[string]string // what the record at the end says besides
	// cut: the person typed keepcalls.CutRingingPhrase for this command, so what it changes may cut a 911 call that is still ringing.
	cut bool
	// restartLeft: the command asked about the audio, so the change it makes also restarts what an earlier one left on other files (keepcalls.StaleFile).
	restartLeft bool
}

// found puts what the command found into its record at the end.
func (j *job) found(what, is string) {
	if j.more == nil {
		j.more = map[string]string{}
	}
	j.more[what] = is
}

func (j *job) say(format string, a ...any) { _, _ = fmt.Fprintf(j.out, format+"\n", a...) }

// run starts a program that writes to the operator.
func (j *job) run(ctx context.Context, prog string, args ...string) error {
	return j.Run(ctx, Proc{Prog: prog, Args: args, Out: j.out, Actor: j.who.plain})
}

// asService runs a program of the management service as its user.
func (j *job) asService(ctx context.Context, stdin string, limit time.Duration, prog string, args ...string) error {
	if j.cut && prog == "osbc-api" && len(args) > 1 && args[0] == "config" {
		args = append(slices.Clone(args), "-cut-ringing")
	}
	if j.restartLeft && prog == "osbc-api" && len(args) > 1 && args[0] == "config" {
		args = append(slices.Clone(args), "-restart-left-over")
	}
	return j.Run(ctx, Proc{Prog: prog, Args: args, Stdin: stdin, Out: j.out, User: "osbc", Actor: j.who.plain, Limit: limit})
}

// action is what a command does. lock names what only one command at a time may do. first commands are not kept from running by a log that takes no record: they are how an
// SBC that refuses calls takes them again.
type action struct {
	do    func(ctx context.Context, j *job) error
	lock  string
	first bool
	// during is an action that may run while a change waits for its confirmation, and repairs one that may run after a change that could not be taken back.
	during, repairs bool
	// apart is an action that has nothing to do with the files of a change: one that could not be taken back does not hold it up, nor does a damaged journal. upgrades is one that
	// brings another release, which may be what the way back needs: it runs once the change was given up.
	apart, upgrades bool
	// takes says that it hands out data of callers or a secret without changing the SBC: it needs its record like a change.
	takes bool
	// plain is a document that is taken as it is: a line of it with *** in the place of a value would be another document.
	plain bool
}

// changes says whether the action changes the SBC. What only looks shares no lock with what changes, except the two that stop a service to look (user list) or use a medium.
func (a action) changes() bool { return a.first || a.lock == lockChange || a.lock == lockMaint }

// replies sends the answer. It has a queue of its own, so that a reader who stands still (a terminal that was stopped, a line that broke) holds up no command that changes the
// SBC: what does not fit is left out then. One who takes nothing for replyWait is gone.
type replies struct {
	conn    net.Conn
	changes bool // the command changes the SBC: it never waits for its reader
	plain   bool // a document that is taken as it is: nothing in it is hidden
	wait    time.Duration

	mu    sync.Mutex
	cond  *sync.Cond
	queue []console.Reply
	bytes int
	lost  bool // something was left out
	ended bool
	gone  bool
	part  []byte
	done  chan struct{}
}

const (
	maxLine   = 4096
	maxQueue  = 1 << 20
	replyWait = 30 * time.Second
)

func newReplies(conn net.Conn, wait time.Duration) *replies {
	r := &replies{conn: conn, wait: wait, done: make(chan struct{})}
	r.cond = sync.NewCond(&r.mu)
	go r.deliver()
	return r
}

func (r *replies) deliver() {
	defer close(r.done)
	enc := json.NewEncoder(r.conn)
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		for len(r.queue) == 0 && !r.ended {
			r.cond.Wait()
		}
		if len(r.queue) == 0 {
			return
		}
		v := r.queue[0]
		r.queue, r.bytes = r.queue[1:], r.bytes-len(r.queue[0].Text)
		r.mu.Unlock()
		_ = r.conn.SetWriteDeadline(time.Now().Add(r.wait))
		err := enc.Encode(v)
		r.mu.Lock()
		r.cond.Broadcast()
		if err != nil {
			r.gone, r.queue, r.bytes = true, nil, 0
			return
		}
	}
}

// send puts a reply into the queue. The caller holds r.mu.
func (r *replies) send(v console.Reply) {
	for r.bytes > maxQueue && !r.gone && !r.changes {
		r.cond.Wait()
	}
	switch {
	case r.gone:
		return
	case r.bytes > maxQueue && !v.End:
		r.lost = true
		return
	}
	if r.lost {
		r.lost = false
		r.queue = append(r.queue, console.Reply{Text: "(some lines are left out here: this terminal did not take them)\n"})
	}
	r.queue, r.bytes = append(r.queue, v), r.bytes+len(v.Text)
	r.cond.Broadcast()
}

func (r *replies) line(b []byte) {
	if r.gone || r.changes && r.bytes > maxQueue {
		r.lost = true
		return
	}
	s := string(b)
	if !r.plain {
		s = redact(s)
	}
	r.send(console.Reply{Text: console.Clean(s) + "\n"})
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
		r.line(bytes.TrimSuffix(r.part[:i+1], []byte("\n")))
		r.part = r.part[i+1:]
	}
}

// end sends the end of the answer and waits until the reader has it, or is gone.
func (r *replies) end(code int) {
	r.mu.Lock()
	if len(r.part) > 0 {
		r.line(r.part)
		r.part = nil
	}
	r.send(console.Reply{End: true, Code: code})
	r.ended = true
	r.cond.Broadcast()
	r.mu.Unlock()
	<-r.done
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
	out := newReplies(conn, e.replyWait())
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
	if q.Check {
		return exitOK
	}
	w, werr := e.identify(q.Key, q.Installer)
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
	if !q.Refused {
		free, err := e.slot(q.Key, q.Installer, source)
		if err != nil {
			ev.Action, ev.Result = "console.refused", audit.ResultDenied
			ev.Detail["reason"] = "too many commands at once"
			e.note(ev)
			_, _ = fmt.Fprintln(out, err)
			return exitFailed
		}
		defer free()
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
		if err != nil && !q.Refused { // the login program has said it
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
	said, cut := q.Phrase, false
	if call.Args["anyway"] != "" {
		said, cut = ringingPhrase(q.Phrase)
	}
	if cut {
		ev.Detail["confirmed_911"] = keepcalls.CutRingingPhrase
	}
	loss := e.audioLoss(ctx, call)
	if !loss.None() {
		audioDetail(ev.Detail, loss)
		if call.Args["anyway"] == "" || !loss.Confirmed(said) {
			return refuse(fmt.Sprintf("%s\nTo do that here: %s, and type the phrase when it asks.", loss.Refusal(), anywayLine(call)), exitFailed)
		}
		if ha.IsAudioPhrase(said) { // anything else can be a password in the wrong place
			ev.Detail["confirmed"] = said
		}
	}
	if forcedUpgrade(call) {
		if q.Phrase != upgrade.ForcePhrase { // what was typed is not recorded: it can be a password in the wrong place
			ev.Result = audit.ResultDenied
			ev.Detail["reason"] = "the risks of a forced upgrade were not accepted"
			e.note(ev)
			_, _ = fmt.Fprintf(out, "nothing was done. %s\nTo do that here: %s, and type the phrase when it asks: confirm with %q\n", upgrade.ForceRisks(), anywayLine(call), upgrade.ForcePhrase)
			return exitFailed
		}
		ev.Detail["forced"], ev.Detail["force_confirmed"] = "true", q.Phrase
	}
	if act.lock != "" {
		free, err := e.lock(act.lock)
		if err != nil {
			return refuse("another command of this kind is running: wait until it is done", exitFailed)
		}
		defer free()
	}
	out.mu.Lock()
	out.changes, out.plain = act.changes(), act.plain
	out.mu.Unlock()
	if act.changes() || act.takes { // the record comes first: a restart, or an upgrade, may be the last thing this process does
		first := ev
		first.Detail = map[string]string{"stage": "begin"}
		for k, v := range ev.Detail {
			first.Detail[k] = v
		}
		if err := e.Record(first); err != nil && !act.first {
			hint := "look at show disk and show alarms"
			if errors.Is(err, spool.ErrFull) {
				hint = "too many records wait for the management service: look at show alarms, and use service restart api"
			}
			_, _ = fmt.Fprintln(out, "the command was not run, because the audit log does not take its record: "+hint)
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
			go e.watch(ctx, q.Key, q.Installer, c, cancel)
		}
	} else {
		ctx = context.WithoutCancel(ctx) // an upgrade or a commit goes on to its end when the login is lost
	}
	j := &job{Env: e, args: call.Args, secret: q.Secret, paste: q.Paste, who: w, source: source, out: out, cut: cut}
	switch c.Name { // those that commit or roll back, and ask for the phrase when calls would lose their audio (audio.go)
	case "config rollback", "config import paste", "config import usb", "backup restore":
		j.restartLeft = true
	}
	if j.left, err = j.ready(ctx, act); err == nil {
		err = act.do(ctx, j)
	}
	maps.Copy(ev.Detail, j.more)
	code := exitOK
	if ended := c.WithLogin && errors.Is(err, context.Canceled); err != nil && !ended {
		ev.Result, code = audit.ResultError, exitFailed
		ev.Detail["reason"] = audit.SafeText(redact(err.Error()), 200)
		_, _ = fmt.Fprintf(out, "%s: %s\n", c.Name, console.CleanLine(redact(err.Error()), 1000))
	}
	e.note(ev)
	return code
}

// ringingPhrase takes the phrase for a ringing 911 call out of what was typed at the one question for a phrase: it stands alone, or after the phrase for the audio
// and "; ". rest is what is left for the other question.
func ringingPhrase(typed string) (rest string, cut bool) {
	if typed == keepcalls.CutRingingPhrase {
		return "", true
	}
	if rest, cut = strings.CutSuffix(typed, "; "+keepcalls.CutRingingPhrase); cut {
		return rest, true
	}
	return typed, false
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
func (e *Env) watch(ctx context.Context, key string, installer bool, c *console.Command, cancel func()) {
	every := e.watchEvery
	if every == 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if w, err := e.identify(key, installer); err != nil || !c.Allowed(w.role) {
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

func (e *Env) replyWait() time.Duration {
	if e.replyIn != 0 {
		return e.replyIn
	}
	return replyWait
}

// How many commands run at once. systemd starts at most 32 helpers (osbc-console.socket): what is left over is for the screen of the SBC, where a repair must always be possible.
const (
	keySlots   = 4  // for one user
	userSlots  = 16 // for all users
	adminSlots = 8  // for osbcadmin over SSH
)

// slot takes one of the places for a command, and gives it back when the command has ended (or its process, however it ends).
func (e *Env) slot(key string, installer bool, source string) (func(), error) {
	take := func(name string, n int) (func(), error) {
		for i := range n {
			if free, err := e.lock(name + "-" + strconv.Itoa(i)); err == nil {
				return free, nil
			}
		}
		return nil, errors.New("too many commands run at once: end one first")
	}
	if installer {
		return take("run-admin", adminSlots)
	}
	if key == "" {
		if source == "unknown" || strings.HasPrefix(source, "console") || strings.HasPrefix(source, "serial") {
			return func() {}, nil
		}
		return take("run-admin", adminSlots)
	}
	sum := sha256.Sum256([]byte(key))
	one, err := take("run-"+hex.EncodeToString(sum[:8]), keySlots)
	if err != nil {
		return nil, err
	}
	all, err := take("run-user", userSlots)
	if err != nil {
		one()
		return nil, err
	}
	return func() { all(); one() }, nil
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
