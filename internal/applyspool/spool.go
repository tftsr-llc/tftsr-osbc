// SPDX-License-Identifier: AGPL-3.0-only

// Package applyspool is how the management service, which runs without privileges, asks for a configuration to be made live without
// being able to make anything live itself. The service writes a request (a configuration document and a random id) into a spool
// directory it owns; a small helper that runs as root (cmd/osbc-apply, started by a systemd path unit) takes the request, parses the
// document again with the strict reader, renders and installs the Kamailio files, runs the check, restarts the service, and writes
// the answer next to the request for the service to read. The helper never installs anything the renderer would not produce from a
// valid configuration, so a service that is taken over can at most make the SBC run a valid configuration, which an administrator
// can do anyway; it cannot write other files, run commands or reach systemd.
//
// The spool directory belongs to the service user (mode 2770, the helper runs in its group and has no capability), so everything in it is untrusted by the helper: it is opened as a root
// (os.Root: no name inside it can lead out of it), a request must be a regular file of the service user's, not writable by others, of
// a bounded size, and is removed before it is acted on, so that a request is never run twice.
package applyspool

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

const (
	// RequestFile is the one place the service puts a request.
	RequestFile = "request.json"
	// MaxRequest bounds a request: a configuration is at most config.MaxConfigBytes, in a small envelope.
	MaxRequest   = config.MaxConfigBytes + 4096
	resultPrefix = "result-"
	maxResult    = 64 << 10
	sweepAge     = time.Hour
	// DefaultTimeout is how long the service waits for the answer. It is longer than the helper's own limit (osbc-apply.service:
	// TimeoutStartSec=1800), so that a helper that is slow answers before the service gives up on it.
	DefaultTimeout = 31 * time.Minute
	// MaintTimeout is how long it waits for a quiesce or a resume: longer than the helper's own limit (osbc-maint.service).
	MaintTimeout = 6 * time.Minute
	// SNMPTimeout is how long it waits for the SNMPv3 agent to be set up (the set-up itself has 35 s).
	SNMPTimeout = 2 * time.Minute
)

// ErrNoRequest is what Handle returns when there is nothing to do. ErrSpool marks a fault of the spool itself (its directory is not what
// it must be, a file cannot be taken): not the fault of one request, so a helper that meets it must not just try again at once.
var (
	ErrNoRequest = errors.New("applyspool: no request")
	ErrSpool     = errors.New("applyspool: the spool is not usable")
)

// TimeoutError is the service's error when the helper did not answer in time. Uncertain says whether the helper had already taken the
// request: then the configuration may still go live, and the store must not record the commit as failed.
type TimeoutError struct {
	After time.Duration
	Taken bool
}

func (e *TimeoutError) Error() string {
	if e.Taken {
		return fmt.Sprintf("applyspool: the helper took the request but did not answer within %s: the configuration may still be applied", e.After)
	}
	return fmt.Sprintf("applyspool: the helper did not answer within %s (is osbc-apply.path active?)", e.After)
}

// Uncertain is true when the outcome of the request is not known.
func (e *TimeoutError) Uncertain() bool { return e.Taken }

// Applier is the root helper's side: what makes a configuration live (cfgstore.SystemApplier).
type Applier interface {
	Apply(config.Config) error
}

// Request is the document the service writes.
type Request struct {
	ID string `json:"id"`
	// Op is empty for an apply of Config, OpSNMP to set up the SNMPv3 agent alone from Config, or OpConfirmNetwork for the confirmation of the change of the host's network with the tag Tag (the
	// digest of its configuration); the two never mix.
	Op     string          `json:"op,omitempty"`
	Tag    string          `json:"tag,omitempty"`
	Config json.RawMessage `json:"config,omitempty"`
	// Confirm is what a person typed to release a relay session (OpRelease), Seen the session as they were shown it (relay.SeenMark).
	Confirm string `json:"confirm,omitempty"`
	Seen    string `json:"seen,omitempty"`
	// CutRinging: a person has typed keepcalls.CutRingingPhrase, so the apply may cut a 911 call that is still ringing.
	CutRinging bool `json:"cut_ringing,omitempty"`
	// RestartLeftOver: a person asks for the change, so what an earlier one left on other files is restarted too (keepcalls.StaleFile).
	RestartLeftOver bool `json:"restart_left_over,omitempty"`
}

// OpConfirmNetwork is the operation that confirms the change of the host's network that waits for it.
const OpConfirmNetwork = "confirm-network"

// OpSNMP is the operation that makes the SNMPv3 agent what Config and the password files say, and touches nothing else.
const OpSNMP = "snmp"

// SNMPApplier is what the helper's Applier offers when it can set up the agent alone (cfgstore.SystemApplier).
type SNMPApplier interface {
	ApplySNMP(config.Config) error
}

// OpQuiesce (Tag: the refusal), OpResume and OpForce (end the calls that are left) are the operations of maintenance (docs/MAINTENANCE.md). They have a spool of their own,
// so that they never wait behind an apply.
const (
	OpQuiesce   = "quiesce"
	OpResume    = "resume"
	OpForce     = "force"
	OpEndCall   = "end-call"   // Tag: the Call-ID of the call a person ends
	OpEndSource = "end-source" // Tag: the source address whose ringing calls a person ends
	// OpRelease (Tag: the Call-ID, Confirm: what was typed) releases one session of the media relay that has no dialog.
	OpRelease = "release-session"
	// OpLeftovers asks how many sessions of the media relay without a dialog carry audio now (relay.CountLeftovers). It changes nothing.
	OpLeftovers = "leftover-audio"
)

// OpReapply asks for the TLS profile of the configuration in the request to be loaded again, without a restart.
const OpReapply = "reapply"

// Reapplier is what the helper's Applier offers for it (cfgstore.SystemApplier).
type Reapplier interface {
	Reapply(c config.Config) error
}

// Maintainer is what the maintenance helper offers (internal/maint).
type Maintainer interface {
	Quiesce(code int) error
	Resume() error
	Force() error
	EndCall(callID string) error
	EndSource(addr string) error
	ReleaseSession(callID, confirm, seen string) (time.Time, error)
	Leftovers() (relay.Leftovers, error)
}

// ErrRefused marks an operation the helper will not do on this host (rather than one that failed).
var ErrRefused = errors.New("applyspool: refused")

type refusedError struct{ text string }

func (e *refusedError) Error() string        { return e.text }
func (e *refusedError) Is(target error) bool { return target == ErrRefused }

// NetworkConfirmer is what the helper's Applier offers when it manages the host's network (cfgstore.SystemApplier).
type NetworkConfirmer interface {
	ConfirmNetwork(tag string) error
}

var tagRE = regexp.MustCompile(`^[0-9a-f]{16,128}$`)

// Result is the answer.
type Result struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Digest names the configuration (the first 16 hex digits of the SHA-256 of its canonical form), for the helper's journal: a record
	// of what was applied that the service, which writes the audit log, cannot forge.
	Digest string `json:"digest,omitempty"`
	// NotLicensed is set when the configuration was refused because it uses a feature the host's license does not carry: the service tells
	// that apart from other refusals (402, not 422).
	NotLicensed bool `json:"not_licensed,omitempty"`
	// Refused is set for ErrRefused (409, not 500).
	Refused bool `json:"refused,omitempty"`
	// LastPacket is when the last media packet of a released relay session had come, in Unix seconds (0: never).
	LastPacket int64 `json:"last_packet,omitempty"`
	// Leftovers is the answer to OpLeftovers.
	Leftovers *relay.Leftovers `json:"leftovers,omitempty"`
	// JournalRestartFailed is set when the configuration is live but journald did not take a new log retention (the audit record of the change says so).
	JournalRestartFailed bool `json:"journal_restart_failed,omitempty"`
	// Restart is what the restart of the signalling service did to the calls, when there was one and it is known.
	Restart *keepcalls.Report `json:"restart,omitempty"`
	// Ringing is set when nothing was changed because 911 calls still ring: how many, -1 when that is not known.
	Ringing *int `json:"ringing,omitempty"`
	// RingingLate goes with it when the calls were found after things had been changed (keepcalls.RingingError.Late).
	RingingLate bool `json:"ringing_late,omitempty"`
}

// CuttingApplier is what the helper's Applier offers to make a change although it cuts a ringing 911 call (cfgstore.SystemApplier).
type CuttingApplier interface {
	ApplyCutting(c config.Config) error
}

// LeftOverApplier is what the helper's Applier offers to restart what an earlier change left on other files (cfgstore.SystemApplier).
type LeftOverApplier interface {
	ApplyLeftOver(c config.Config, cut bool) error
}

// restartReporter is what the helper's Applier offers when it knows what its restart did to the calls (cfgstore.SystemApplier).
type restartReporter interface {
	TakeRestartReport() *keepcalls.Report
}

// TakeRestartReport is what the answer to the last apply said of the calls, and forgets it.
func (c *Client) TakeRestartReport() *keepcalls.Report { return c.restart.Swap(nil) }

// journalReporter is what the helper's Applier offers when it restarts journald for the log retention (cfgstore.SystemApplier).
type journalReporter interface {
	TakeJournalRestartFailed() bool
}

// TakeJournalRestartFailed says whether the answer to the last apply said that journald did not take the log retention, and forgets it.
func (c *Client) TakeJournalRestartFailed() bool { return c.journalFailed.Swap(false) }

// notLicensedError is the error of a refusal for want of a license, as it comes back through the spool: the helper's text, and
// errors.Is(err, render.ErrNotLicensed).
type notLicensedError struct{ text string }

func (e *notLicensedError) Error() string        { return e.text }
func (e *notLicensedError) Is(target error) bool { return target == render.ErrNotLicensed }

var idRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ---- the service's side --------------------------------------------------------------------------

// Client is the cfgstore.Applier of the unprivileged service: it asks the helper and waits for the answer.
type Client struct {
	Dir     string
	Timeout time.Duration // DefaultTimeout when zero
	Poll    time.Duration // 200 ms when zero

	journalFailed atomic.Bool
	restart       atomic.Pointer[keepcalls.Report]
}

// Apply writes a request for c and waits for the answer. It returns the helper's error as it was given, or an error that says the helper did not
// answer; in that case the request is withdrawn if the helper has not taken it, so it is not applied after the service has given up on it.
func (c *Client) Apply(cfg config.Config) error { return c.send("", cfg) }

// ApplyCutting is Apply for a change that a person makes knowing that it cuts a ringing 911 call.
func (c *Client) ApplyCutting(cfg config.Config) error {
	return c.sendConfig(Request{CutRinging: true}, cfg)
}

// ApplyLeftOver is Apply, or with cut ApplyCutting, for a person who asks, which also restarts what an earlier change left on other files.
func (c *Client) ApplyLeftOver(cfg config.Config, cut bool) error {
	return c.sendConfig(Request{CutRinging: cut, RestartLeftOver: true}, cfg)
}

// Reapply asks the helper to load the TLS profile of the running configuration again (Apply restarts the signalling service, which ends every call).
func (c *Client) Reapply(cfg config.Config) error { return c.send(OpReapply, cfg) }

func (c *Client) send(op string, cfg config.Config) error { return c.sendConfig(Request{Op: op}, cfg) }

func (c *Client) sendConfig(req Request, cfg config.Config) error {
	timeout, poll := c.Timeout, c.Poll
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if poll <= 0 {
		poll = 200 * time.Millisecond
	}
	doc, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("applyspool: %w", err)
	}
	req.Config = doc
	return c.do(req, timeout, poll)
}

// ApplySNMP asks the helper to set up the SNMPv3 agent alone.
func (c *Client) ApplySNMP(cfg config.Config) error {
	timeout, poll := c.Timeout, c.Poll
	if timeout <= 0 {
		timeout = SNMPTimeout
	}
	if poll <= 0 {
		poll = 200 * time.Millisecond
	}
	doc, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("applyspool: %w", err)
	}
	return c.do(Request{Op: OpSNMP, Config: doc}, timeout, poll)
}

// confirmNetworkTimeout is how long a confirmation of the host's network is waited for: a person waits for the answer, and the web server gives them a minute.
// The helper gives the confirmation itself 30 s. A variable for the tests.
var confirmNetworkTimeout = 35 * time.Second

// ConfirmNetwork asks the helper to confirm the change of the host's network that belongs to the configuration with this digest.
func (c *Client) ConfirmNetwork(tag string) error {
	timeout, poll := c.Timeout, c.Poll
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if poll <= 0 {
		poll = 200 * time.Millisecond
	}
	return c.do(Request{Op: OpConfirmNetwork, Tag: tag}, min(timeout, confirmNetworkTimeout), poll)
}

func (c *Client) do(req Request, timeout, poll time.Duration) error {
	_, err := c.exchange(req, timeout, poll)
	return err
}

// exchange is do, with the helper's answer.
func (c *Client) exchange(req Request, timeout, poll time.Duration) (Result, error) {
	id, err := newID()
	if err != nil {
		return Result{}, fmt.Errorf("applyspool: %w", err)
	}
	req.ID = id
	body, err := json.Marshal(req)
	if err != nil {
		return Result{}, fmt.Errorf("applyspool: %w", err)
	}
	if len(body) > MaxRequest {
		return Result{}, fmt.Errorf("applyspool: the configuration is too large to apply (%d bytes)", len(body))
	}
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return Result{}, fmt.Errorf("applyspool: the spool: %w", err)
	}
	defer func() { _ = root.Close() }()
	tmp := ".req-" + id
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640) // the helper reads it through the group
	if err != nil {
		return Result{}, fmt.Errorf("applyspool: %w", err)
	}
	if err = f.Chmod(0o640); err == nil { // whatever the umask of the service: the helper reads it through the group
		_, err = f.Write(body)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, RequestFile)
	}
	if err != nil {
		_ = root.Remove(tmp)
		return Result{}, fmt.Errorf("applyspool: %w", err)
	}
	name := resultPrefix + id + ".json"
	deadline := time.Now().Add(timeout)
	for {
		res, ok, err := readResult(root, name, id)
		if err != nil {
			return Result{}, err
		}
		if ok {
			_ = root.Remove(name)
			c.journalFailed.Store(res.OK && res.JournalRestartFailed)
			c.restart.Store(res.Restart)
			if !res.OK {
				if res.Ringing != nil {
					return res, &keepcalls.RingingError{Calls: *res.Ringing, Late: res.RingingLate}
				}
				if res.NotLicensed {
					return res, &notLicensedError{text: res.Error}
				}
				if res.Refused {
					return res, &refusedError{text: res.Error}
				}
				return res, errors.New(res.Error)
			}
			return res, nil
		}
		if time.Now().After(deadline) {
			return Result{}, &TimeoutError{After: timeout, Taken: !withdraw(root, id)}
		}
		time.Sleep(poll)
	}
}

// Quiesce asks the maintenance helper to refuse new calls with this code.
func (c *Client) Quiesce(code int) error {
	return c.short(Request{Op: OpQuiesce, Tag: strconv.Itoa(code)})
}

// Resume asks the maintenance helper to take calls again.
func (c *Client) Resume() error { return c.short(Request{Op: OpResume}) }

// Force asks for the calls that are left of a quiesce to be ended.
func (c *Client) Force() error { return c.short(Request{Op: OpForce}) }

// EndSource asks the helper to end every ringing call from this address.
func (c *Client) EndSource(addr string) error { return c.short(Request{Op: OpEndSource, Tag: addr}) }

// ReleaseSession asks the helper to release this session of the media relay, with what the person typed.
func (c *Client) ReleaseSession(callID, confirm, seen string) (time.Time, error) {
	res, err := c.shortResult(Request{Op: OpRelease, Tag: callID, Confirm: confirm, Seen: seen})
	if err != nil || res.LastPacket <= 0 {
		return time.Time{}, err
	}
	return time.Unix(res.LastPacket, 0), nil
}

// leftoverTimeout is how long the service waits to be told of the sessions without a dialog: a person waits for the answer.
const leftoverTimeout = 40 * time.Second

// Leftovers asks the maintenance helper how many sessions of the media relay without a dialog carry audio now.
func (c *Client) Leftovers() (relay.Leftovers, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = leftoverTimeout
	}
	res, err := (&Client{Dir: c.Dir, Timeout: timeout, Poll: c.Poll}).shortResult(Request{Op: OpLeftovers})
	if err == nil && res.Leftovers == nil {
		err = errors.New("applyspool: the answer does not name the sessions")
	}
	if err != nil {
		return relay.Leftovers{}, err
	}
	return *res.Leftovers, nil
}

// EndCall asks the helper to end the calls with this Call-ID.
func (c *Client) EndCall(callID string) error { return c.short(Request{Op: OpEndCall, Tag: callID}) }

func (c *Client) short(req Request) error {
	_, err := c.shortResult(req)
	return err
}

func (c *Client) shortResult(req Request) (Result, error) {
	timeout, poll := c.Timeout, c.Poll
	if timeout <= 0 {
		timeout = MaintTimeout
	}
	if poll <= 0 {
		poll = 100 * time.Millisecond
	}
	return c.exchange(req, timeout, poll)
}

// Check says whether the spool directory is one the service can use safely: a real directory of the user the service runs as, closed to others.
func (c *Client) Check() error {
	fi, err := os.Lstat(c.Dir)
	if err != nil {
		return fmt.Errorf("applyspool: the spool directory: %w", err)
	}
	if !fi.IsDir() || !ownedBy(fi, os.Geteuid()) || fi.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("applyspool: %s must be a real directory owned by the service user that others cannot reach (mode 2770: the helper joins its group)", c.Dir)
	}
	return nil
}

// readResult reads the answer if it is there.
func readResult(root *os.Root, name, id string) (Result, bool, error) {
	f, err := root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return Result{}, false, nil
	}
	if err != nil {
		return Result{}, false, fmt.Errorf("applyspool: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxResult+1))
	if err != nil || len(b) > maxResult {
		return Result{}, false, errors.New("applyspool: the answer cannot be read or is too large")
	}
	var res Result
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil || res.ID != id {
		return Result{}, false, errors.New("applyspool: the answer is not the answer to this request")
	}
	return res, true, nil
}

// withdraw removes the request if it is ours and the helper has not taken it; it returns whether it did.
func withdraw(root *os.Root, id string) bool {
	f, err := root.Open(RequestFile)
	if err != nil {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxRequest+1))
	_ = f.Close()
	if err == nil && bytes.Contains(b, []byte(`"id":"`+id+`"`)) {
		return root.Remove(RequestFile) == nil
	}
	return false
}

// ---- the helper's side ---------------------------------------------------------------------------

// Handle takes the request in the spool directory dir, if there is one, and acts on it with ap. owner is the user id of the service: the
// directory and the request must be its own. It returns the answer it gave (the id, whether the configuration is live, the error if not); ErrNoRequest when there is no request. A request that
// is not honest (a link, another owner, too large, not the document we expect) is removed and is an error; if its id can be read, the
// answer says why.
func Handle(dir string, ap Applier, owner int) (Result, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrSpool, err)
	}
	if !fi.IsDir() || !ownedBy(fi, owner) || fi.Mode().Perm()&0o007 != 0 {
		return Result{}, fmt.Errorf("%w: %s must be a directory of the service user that others cannot reach", ErrSpool, dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrSpool, err)
	}
	defer func() { _ = root.Close() }()
	sweep(root)
	// the request is taken out of the name the path unit watches before anything is read from it: a helper that is killed while it reads
	// does not find it again, and a file that is not a request cannot keep starting the helper
	id, err := newID()
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrSpool, err)
	}
	taken := ".taken-" + id
	if err := root.Rename(RequestFile, taken); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Result{}, ErrNoRequest
		}
		return Result{}, fmt.Errorf("%w: %w", ErrSpool, err)
	}
	defer func() { _ = root.Remove(taken) }()
	body, err := readRequest(root, taken, owner)
	if err != nil {
		return Result{}, err
	}
	var req Request
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Result{}, fmt.Errorf("applyspool: the request is not valid: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Result{}, errors.New("applyspool: the request has data after its document")
	}
	if !idRE.MatchString(req.ID) {
		return Result{}, errors.New("applyspool: the request has no valid id")
	}
	if req.Op == OpQuiesce || req.Op == OpResume || req.Op == OpForce || req.Op == OpEndCall || req.Op == OpEndSource || req.Op == OpRelease || req.Op == OpLeftovers {
		return handleMaintenance(root, ap, req)
	}
	if req.Op == OpSNMP {
		return handleSNMP(root, ap, req)
	}
	apply := ap.Apply
	if req.CutRinging || req.RestartLeftOver {
		if req.Op != "" || req.Tag != "" {
			return Result{}, errors.New("applyspool: the request is not a valid apply")
		}
		if a, ok := ap.(CuttingApplier); ok && req.CutRinging {
			apply = a.ApplyCutting
		}
		if a, ok := ap.(LeftOverApplier); ok && req.RestartLeftOver {
			apply = func(c config.Config) error { return a.ApplyLeftOver(c, req.CutRinging) }
		}
	}
	if req.Op == OpReapply && req.Tag == "" {
		apply = func(config.Config) error {
			return errors.New("this helper cannot load the TLS profile without a restart")
		} // never an apply in its place
		if r, ok := ap.(Reapplier); ok {
			apply = r.Reapply
		}
	} else if req.Op != "" && req.Op != OpReapply && req.Op != OpConfirmNetwork {
		return handleUnknown(root, req)
	} else if req.Op != "" || req.Tag != "" {
		return handleConfirm(root, ap, req)
	}
	cfg, perr := config.Parse(bytes.NewReader(req.Config))
	res := Result{ID: req.ID}
	var aerr error
	if perr == nil {
		if canon, err := json.Marshal(cfg); err == nil {
			sum := sha256.Sum256(canon)
			res.Digest = hex.EncodeToString(sum[:])[:16]
		}
		aerr = apply(cfg)
		if j, ok := ap.(journalReporter); ok {
			if failed := j.TakeJournalRestartFailed(); aerr == nil {
				res.JournalRestartFailed = failed
			}
		}
		if r, ok := ap.(restartReporter); ok {
			res.Restart = r.TakeRestartReport()
		}
	} else {
		aerr = perr
	}
	res.OK = aerr == nil
	if aerr != nil {
		res.Error = clip(aerr.Error())
		res.NotLicensed = errors.Is(aerr, render.ErrNotLicensed)
		var ringing *keepcalls.RingingError
		if errors.As(aerr, &ringing) {
			res.Ringing, res.RingingLate = &ringing.Calls, ringing.Late
		}
	}
	if err := writeResult(root, res); err != nil {
		return res, err
	}
	if perr != nil {
		return res, fmt.Errorf("applyspool: the configuration in the request is not valid: %w", perr)
	}
	return res, nil
}

// handleMaintenance answers a quiesce, a resume or a force. Only a code of render.DrainCodes, written the one way, is acted on.
func handleMaintenance(root *os.Root, ap Applier, req Request) (Result, error) {
	code := 0
	if req.Op == OpQuiesce {
		for _, c := range render.DrainCodes {
			if req.Tag == strconv.Itoa(c) {
				code = c
			}
		}
	}
	takesTag := req.Op == OpEndCall || req.Op == OpEndSource || req.Op == OpRelease
	if len(req.Config) != 0 || (req.Op == OpQuiesce && code == 0) || (req.Op != OpQuiesce && !takesTag && req.Tag != "") || (takesTag && req.Tag == "") || (req.Op != OpRelease && (req.Confirm != "" || req.Seen != "")) {
		return Result{}, errors.New("applyspool: the request is not a valid maintenance operation")
	}
	res := Result{ID: req.ID}
	m, ok := ap.(Maintainer)
	var err error
	switch {
	case !ok:
		err = errors.New("this helper does not do maintenance")
	case req.Op == OpQuiesce:
		err = m.Quiesce(code)
	case req.Op == OpForce:
		err = m.Force()
	case req.Op == OpRelease:
		var last time.Time
		if last, err = m.ReleaseSession(req.Tag, req.Confirm, req.Seen); err == nil && !last.IsZero() {
			res.LastPacket = last.Unix()
		}
	case req.Op == OpLeftovers:
		var l relay.Leftovers
		if l, err = m.Leftovers(); err == nil {
			res.Leftovers = &l
		}
	case req.Op == OpEndCall:
		err = m.EndCall(req.Tag)
	case req.Op == OpEndSource:
		err = m.EndSource(req.Tag)
	default:
		err = m.Resume()
	}
	res.OK = err == nil
	if err != nil {
		res.Error = clip(err.Error())
		res.Refused = errors.Is(err, ErrRefused)
	}
	if werr := writeResult(root, res); werr != nil {
		return res, werr
	}
	return res, nil
}

// handleSNMP answers a request for the agent alone. A helper that cannot do that says so: it never applies the whole configuration instead.
func handleSNMP(root *os.Root, ap Applier, req Request) (Result, error) {
	if req.Tag != "" {
		return Result{}, errors.New("applyspool: the request for the SNMPv3 agent is not valid")
	}
	res := Result{ID: req.ID}
	cfg, perr := config.Parse(bytes.NewReader(req.Config))
	err := perr
	if perr == nil {
		if a, ok := ap.(SNMPApplier); ok {
			err = a.ApplySNMP(cfg)
		} else {
			err = errors.New("this helper cannot set up the SNMPv3 agent alone")
		}
	}
	res.OK = err == nil
	if err != nil {
		res.Error = clip(err.Error())
	}
	if werr := writeResult(root, res); werr != nil {
		return res, werr
	}
	if perr != nil {
		return res, fmt.Errorf("applyspool: the configuration in the request is not valid: %w", perr)
	}
	return res, nil
}

var opRE = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// handleUnknown answers a request of a service that is newer than this helper. Nothing is done, and the service learns it at once: without an answer it would wait
// until its patience is at an end, and not know whether something was done.
func handleUnknown(root *os.Root, req Request) (Result, error) {
	if !opRE.MatchString(req.Op) {
		return Result{}, errors.New("applyspool: the request has no valid operation")
	}
	res := Result{ID: req.ID, Error: "this helper does not know the operation " + req.Op}
	if err := writeResult(root, res); err != nil {
		return res, err
	}
	return res, nil
}

// handleConfirm answers the confirmation of the host's network. A request that mixes it with a configuration, or names another operation, is not
// honest and is refused without being acted on.
func handleConfirm(root *os.Root, ap Applier, req Request) (Result, error) {
	if req.Op != OpConfirmNetwork || len(req.Config) != 0 || !tagRE.MatchString(req.Tag) {
		return Result{}, errors.New("applyspool: the request is not a valid confirmation")
	}
	res := Result{ID: req.ID}
	var err error
	if nc, ok := ap.(NetworkConfirmer); ok {
		err = nc.ConfirmNetwork(req.Tag)
	} else {
		err = errors.New("this host does not manage its network")
	}
	res.OK = err == nil
	if err != nil {
		res.Error = clip(err.Error())
	}
	if werr := writeResult(root, res); werr != nil {
		return res, werr
	}
	return res, nil
}

// readRequest reads the request (already moved to its private name) after checking the file that is read: a regular file of the service
// user's, not writable by others. It is opened without blocking, so that a FIFO is refused and not waited for.
func readRequest(root *os.Root, name string, owner int) ([]byte, error) {
	li, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("applyspool: %w", err)
	}
	if !li.Mode().IsRegular() {
		return nil, errors.New("applyspool: the request is not a regular file")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("applyspool: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(fi, li) || !fi.Mode().IsRegular() {
		return nil, errors.New("applyspool: the request changed while it was opened")
	}
	if !ownedBy(fi, owner) || fi.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("applyspool: the request is not the service user's, or others can write it")
	}
	if fi.Size() > MaxRequest {
		return nil, fmt.Errorf("applyspool: the request is larger than %d bytes", MaxRequest)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxRequest+1))
	if err != nil || len(b) > MaxRequest {
		return nil, errors.New("applyspool: the request cannot be read or is too large")
	}
	return b, nil
}

// writeResult writes the answer for the service to read: a temporary file made here and renamed. The helper needs no capability to hand it
// over: the spool directory is setgid, so the file is in the service's group, and mode 0640 lets the service read it.
func writeResult(root *os.Root, res Result) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	tmp := ".res-" + res.ID
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return fmt.Errorf("applyspool: %w", err)
	}
	if err = f.Chmod(0o640); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, resultPrefix+res.ID+".json")
	}
	if err != nil {
		_ = root.Remove(tmp)
		return fmt.Errorf("applyspool: %w", err)
	}
	return nil
}

// sweep removes answers nobody collected and temporary files a crash left.
func sweep(root *os.Root) {
	d, err := root.Open(".")
	if err != nil {
		return
	}
	ents, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, resultPrefix) && !strings.HasPrefix(n, ".res-") && !strings.HasPrefix(n, ".req-") && !strings.HasPrefix(n, ".taken-") {
			continue
		}
		fi, err := root.Lstat(n)
		if err == nil && !fi.IsDir() && time.Since(fi.ModTime()) > sweepAge { // whatever it is (a FIFO too): it is ours to remove
			_ = root.Remove(n)
		}
	}
}

func ownedBy(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// clip keeps an error text to a size that fits an answer and a line of the journal.
func clip(s string) string {
	if len(s) > 4000 {
		return strings.ToValidUTF8(s[:4000], "?")
	}
	return s
}
