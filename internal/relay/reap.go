// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Session is what the relay knows of one call: when it was made, when it last saw signalling for it and when it last saw a media packet.
type Session struct {
	Created    time.Time
	LastSignal time.Time
	LastPacket time.Time
	// PacketKnown says that the relay gave the last packet of every stream of the session: only then does a zero LastPacket say that none ever came.
	PacketKnown bool
	// Emergency says the session belongs to an emergency call (the signalling service labels it): such a session is never released here, because an
	// emergency call is not released by the network for being quiet; nothing releases it by time.
	Emergency bool
	// Ports are the ports the session holds here.
	Ports []int
}

// EmergencyLabel is the label the signalling service gives the relay session of an emergency call (rtpengine_manage "label=").
const EmergencyLabel = "osbc-emergency"

// Relay is the part of the relay's control protocol the reaper uses.
type Relay interface {
	List(ctx context.Context) ([]string, error)
	Query(ctx context.Context, callID string) (Session, error)
	Delete(ctx context.Context, callID string) error
	// Foreign is how many sessions the relay holds for the other node of a pair.
	Foreign(ctx context.Context) (int, error)
}

// listLimit is the most sessions asked for: well above what the port range can carry.
const listLimit = 20000

// List returns the call IDs of the sessions the relay holds (at most listLimit). The relay keeps an ended session, and lists it, for some seconds (delete-delay), and no answer
// tells the two apart. Only a table of its command line does, which must never be asked for: that answer is one string, and RTPEngine aborts on one of 100,000 bytes, with all audio.
func (c *Client) List(ctx context.Context) ([]string, error) {
	ans, err := c.Do(ctx, map[string]any{"command": "list", "limit": int64(listLimit)})
	if err != nil {
		return nil, err
	}
	raw, ok := ans["calls"].([]any)
	if !ok {
		return nil, errors.New("relay: the list of sessions is missing from the answer")
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("relay: a call id is not a string")
		}
		out = append(out, s)
	}
	return out, nil
}

// Uptime is how long the relay has been running, in whole seconds.
func (c *Client) Uptime(ctx context.Context) (time.Duration, error) {
	ans, err := c.Do(ctx, map[string]any{"command": "statistics"})
	if err != nil {
		return 0, err
	}
	stats, _ := ans["statistics"].(map[string]any)
	total, _ := stats["totalstatistics"].(map[string]any)
	if s, ok := total["uptime"].(string); ok {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
			return time.Duration(n) * time.Second, nil
		}
	} else if n, ok := number(total["uptime"]); ok && n >= 0 {
		return time.Duration(n) * time.Second, nil
	}
	return 0, errors.New("relay: the relay does not say how long it runs")
}

// Query returns the times of one session.
func (c *Client) Query(ctx context.Context, callID string) (Session, error) {
	ans, err := c.Do(ctx, map[string]any{"command": "query", "call-id": callID})
	if err != nil {
		return Session{}, err
	}
	return parseSession(ans)
}

// Delete releases a session and its ports, at once: a delete with a delay (the relay's delete-delay) is never carried out for a session that was loaded from the
// session database of a pair and is still the other node's to the relay.
func (c *Client) Delete(ctx context.Context, callID string) error {
	_, err := c.Do(ctx, map[string]any{"command": "delete", "call-id": callID, "delete-delay": int64(0)})
	return err
}

// CLI sends a command to the relay's command line and returns its answer. The answer comes as one string, and one of more than 99,999 bytes ends the relay: only
// commands with a short one may be sent, and never a list of sessions.
func (c *Client) CLI(ctx context.Context, body string) (string, error) {
	ans, err := c.Do(ctx, map[string]any{"command": "cli", "body": body})
	if err != nil {
		return "", err
	}
	s, _ := ans["response"].(string)
	return s, nil
}

var sessionCountRe = regexp.MustCompile(`(?m)^Current sessions (own|foreign):\s*([0-9]{1,20})$`)

// Counts asks how many sessions the relay owns, and how many it holds for the other node of a pair.
func Counts(ctx context.Context, cli func(context.Context, string) (string, error)) (own, foreign int, err error) {
	out, err := cli(ctx, "list numsessions")
	if err != nil {
		return 0, 0, err
	}
	n := map[string]int{}
	for _, m := range sessionCountRe.FindAllStringSubmatch(out, -1) {
		v, err := strconv.ParseUint(m[2], 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("relay: the count of the sessions: %w", err)
		}
		if v > 1<<31 { // its own sessions are all but the peer's, and while one is being loaded that is one less than none
			v = 0
		}
		n[m[1]] = int(v) //nolint:gosec // bounded above
	}
	if len(n) != 2 {
		return 0, 0, errors.New("relay: the count of the sessions cannot be read")
	}
	return n["own"], n["foreign"], nil
}

// Foreign is how many sessions the relay holds for the other node of a pair.
func (c *Client) Foreign(ctx context.Context) (int, error) {
	_, foreign, err := Counts(ctx, c.CLI)
	return foreign, err
}

func number(v any) (int64, bool) {
	n, ok := v.(int64)
	return n, ok && n >= 0
}

func unix(n int64) time.Time {
	if n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// parseSession reads the times of a query answer: the creation and last signalling of the call and the latest media packet of any of its streams.
func parseSession(ans map[string]any) (Session, error) {
	var s Session
	if n, ok := number(ans["created"]); !ok || n <= 0 {
		// no time is not "a long time ago": a relay that names its fields differently must not make every session look idle
		return Session{}, errors.New("relay: the answer has no creation time")
	}
	for key, dst := range map[string]*time.Time{"created": &s.Created, "last signal": &s.LastSignal} {
		v, present := ans[key]
		if !present {
			continue
		}
		n, ok := number(v)
		if !ok {
			return Session{}, fmt.Errorf("relay: %q in the answer is not a time", key)
		}
		*dst = unix(n)
	}
	if v, present := ans["created_us"]; present {
		us, ok := number(v)
		if !ok || us < 0 || us >= 1_000_000 {
			return Session{}, errors.New(`relay: "created_us" in the answer is not the microseconds of a time`)
		}
		s.Created = s.Created.Add(time.Duration(us) * time.Microsecond)
	}
	tags, _ := ans["tags"].(map[string]any)
	streamsSeen, unsaid := 0, 0
	for _, tv := range tags {
		tag, _ := tv.(map[string]any)
		if label, _ := tag["label"].(string); label == EmergencyLabel {
			s.Emergency = true
		}
		medias, _ := tag["medias"].([]any)
		for _, mv := range medias {
			media, _ := mv.(map[string]any)
			streams, _ := media["streams"].([]any)
			for _, sv := range streams {
				stream, _ := sv.(map[string]any)
				if n, ok := number(stream["local port"]); ok && n > 0 && n < 65536 {
					s.Ports = append(s.Ports, int(n))
				}
				streamsSeen++
				said := false
				for _, key := range []string{"last packet", "last user packet", "last kernel packet"} {
					if n, ok := number(stream[key]); ok {
						said = true
						if t := unix(n); t.After(s.LastPacket) {
							s.LastPacket = t
						}
					}
				}
				if !said {
					unsaid++
				}
			}
		}
	}
	s.PacketKnown = streamsSeen > 0 && unsaid == 0
	slices.Sort(s.Ports)
	s.Ports = slices.Compact(s.Ports)
	return s, nil
}

// plausible says the times of a session agree with each other and with the clock: a packet or a signal long before the creation, or a creation in the
// future, means the relay's times are not the ones assumed (another unit, another clock), and then idle is not known.
func (s Session) plausible(now time.Time) bool {
	if s.Created.After(now.Add(time.Minute)) {
		return false
	}
	for _, t := range []time.Time{s.LastSignal, s.LastPacket} {
		if !t.IsZero() && t.Before(s.Created.Add(-time.Minute)) {
			return false
		}
	}
	return true
}

// query asks about a session, and asks once more when the answer is an error: a query changes nothing, and a connection to the relay can be lost (the
// client then makes a new one). A session that cannot be asked about after that is left alone.
func query(ctx context.Context, rl Relay, id string) (Session, error) {
	s, err := rl.Query(ctx, id)
	if err != nil && ctx.Err() == nil {
		s, err = rl.Query(ctx, id)
	}
	return s, err
}

// skip counts a session that was not judged, and keeps the reason of the first.
func (r *Result) skip(id string, s Session, err error) {
	r.Skipped++
	if r.FirstSkip != "" {
		return
	}
	switch {
	case err != nil:
		r.FirstSkip = id + ": " + err.Error()
	case s.Created.IsZero():
		r.FirstSkip = id + ": no creation time"
	default:
		r.FirstSkip = fmt.Sprintf("%s: times that do not agree (created %s, signal %s, packet %s)", id, s.Created.UTC().Format(time.RFC3339), s.LastSignal.UTC().Format(time.RFC3339), s.LastPacket.UTC().Format(time.RFC3339))
	}
}

// last is the latest of the times of a session.
func (s Session) last() time.Time {
	last := s.Created
	for _, t := range []time.Time{s.LastSignal, s.LastPacket} {
		if t.After(last) {
			last = t
		}
	}
	return last
}

// Options are what a run of the reaper needs.
type Options struct {
	Relay Relay
	// Dialogs returns the call IDs of the dialogs the signalling service holds now.
	Dialogs func(ctx context.Context) (map[string]bool, error)
	Now     func() time.Time
	// Idle is how long a session without a dialog must have had no signalling and no media before it is released.
	Idle time.Duration
	// MaxDeletes bounds the sessions released in one run.
	MaxDeletes int
	// Since is since when the signalling service here would hold the dialog of every call that is up: it has run, and on a node of a pair the node has been the active
	// one, since before that. Only a session that was made after it is proven to be ended when it has no dialog. Zero: it is not known, and nothing is released.
	Since time.Time
}

// Result says what a run did.
type Result struct {
	Listed  int // sessions in the relay
	Orphans int // of them, without a dialog
	Active  int // orphans with signalling or media more recent than Idle: left alone
	Skipped int // orphans that could not be asked about (or that gave no time)
	// FirstSkip says why the first of them was skipped (for the log: a relay that answers badly is something to see).
	FirstSkip string
	Protected int // orphans of emergency calls: never released here
	Deferred  int // idle orphans left for the next run (the limit)
	Deleted   int
	Failed    int
	Foreign   int // sessions held for the other node of the pair: while there are any, nothing is released
	Stuck     int // released sessions the relay still has
	Kept      int // idle sessions without a dialog that stay, because nothing proves that their call has ended (Options.Since)
	// Held are the sessions without a dialog that no run releases by itself (held.go), whatever their idle time.
	Held []HeldSession
}

func (r *Result) hold(id string, s Session) {
	r.Held = append(r.Held, HeldSession{CallID: id, Created: s.Created, LastSignal: s.LastSignal, LastPacket: s.LastPacket, Ports: s.Ports, Emergency: s.Emergency})
}

// ProofMargin is allowed for between the times of the relay, of the services and of the two nodes of a pair when a session is proven to be newer or older than them.
const ProofMargin = 5 * time.Second

// Reap releases the relay's sessions that have no dialog and have been idle for Options.Idle.
//
// A session without a dialog is what a restart of the signalling service leaves, but also the call that was in progress when it restarted: its audio
// still runs, so a session with a recent media packet or signalling is left alone, and only one that has been quiet that long is released. It does
// nothing when it cannot list the dialogs (every session would look like an orphan) or the relay's sessions. It does nothing either on a relay that holds sessions
// for the other node of a pair: that is the standby, whose copy of a call in progress must be there when it takes over, whatever this node knows of the call. A
// node that becomes active owns all its sessions within seconds (internal/ha, MediaOwner).
func Reap(ctx context.Context, o Options) (Result, error) {
	var r Result
	dialogs, err := o.Dialogs(ctx)
	if err != nil {
		return r, fmt.Errorf("relay: the dialogs could not be listed, so no session is released: %w", err)
	}
	ids, err := o.Relay.List(ctx)
	if err != nil {
		return r, err
	}
	r.Listed = len(ids)
	if len(ids) == 0 {
		return r, nil
	}
	if r.Foreign, err = o.Relay.Foreign(ctx); err != nil || r.Foreign > 0 {
		return r, err
	}
	var gone []string
	now := o.Now()
	for _, id := range ids {
		if dialogs[id] {
			continue
		}
		r.Orphans++
		s, err := query(ctx, o.Relay, id)
		if err != nil || s.Created.IsZero() || !s.plausible(now) {
			if err == nil && !s.Created.IsZero() {
				r.hold(id, s)
			}
			r.skip(id, s, err)
			continue
		}
		unproven := o.Since.IsZero() || !s.Created.After(o.Since.Add(ProofMargin))
		if s.Emergency || unproven {
			r.hold(id, s)
		}
		if s.Emergency {
			r.Protected++
			continue
		}
		if now.Sub(s.last()) < o.Idle {
			r.Active++
			continue
		}
		if unproven { // no call is dropped but by a person or a BYE: in doubt it stays
			r.Kept++
			continue
		}
		if r.Deleted >= o.MaxDeletes {
			r.Deferred++
			continue
		}
		// asked again just before: a re-INVITE or a packet in the moment since the first look keeps the session
		s, err = o.Relay.Query(ctx, id)
		if err != nil || s.Created.IsZero() || !s.plausible(now) {
			r.skip(id, s, err)
			continue
		}
		if s.Emergency {
			r.Protected++
			continue
		}
		if now.Sub(s.last()) < o.Idle {
			r.Active++
			continue
		}
		if err := o.Relay.Delete(ctx, id); err != nil {
			r.Failed++
			continue
		}
		r.Deleted++
		gone = append(gone, id)
	}
	if len(gone) == 0 {
		return r, nil
	}
	// "ok" is not the end of a session: it is looked for once more
	ids, err = o.Relay.List(ctx)
	if err != nil {
		return r, err
	}
	have := make(map[string]bool, len(ids))
	for _, id := range ids {
		have[id] = true
	}
	for _, id := range gone {
		if have[id] {
			r.Stuck++
		}
	}
	return r, nil
}

// Usage is how many of the relay's ports are bound.
type Usage struct{ Used, Total int }

// Percent is the share of the range that is bound, rounded down.
func (u Usage) Percent() int {
	if u.Total <= 0 {
		return 0
	}
	return u.Used * 100 / u.Total
}

// PortsInUse counts the UDP ports of the range min..max that are bound, from the kernel's tables (/proc/net/udp and /proc/net/udp6). The relay keeps a
// pool of the range for each address it is told to use, so the use is that of the address with the most ports bound, and not the sum of all of them (two
// addresses with 70% each would be 140%, or 91% if added by port).
func PortsInUse(tables []string, lo, hi int) (Usage, error) {
	if lo < 1 || hi > 65535 || lo > hi {
		return Usage{}, fmt.Errorf("relay: %d-%d is not a port range", lo, hi)
	}
	perAddr := map[string]map[int]bool{}
	for _, path := range tables {
		f, err := os.Open(path) //nolint:gosec // a table of /proc
		if err != nil {
			return Usage{}, fmt.Errorf("relay: %w", err)
		}
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first { // the header
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 {
				continue
			}
			addr, port, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			n, err := strconv.ParseInt(port, 16, 32)
			if err == nil && int(n) >= lo && int(n) <= hi {
				if perAddr[addr] == nil {
					perAddr[addr] = map[int]bool{}
				}
				perAddr[addr][int(n)] = true
			}
		}
		err = sc.Err()
		_ = f.Close()
		if err != nil {
			return Usage{}, fmt.Errorf("relay: %w", err)
		}
	}
	most := 0
	for _, ports := range perAddr {
		if len(ports) > most {
			most = len(ports)
		}
	}
	return Usage{Used: most, Total: hi - lo + 1}, nil
}

// relayKeys reads the keys of the [rtpengine] section of the relay's configuration (what another section says is not the relay's).
func relayKeys(path string) (map[string]string, error) {
	f, err := os.Open(path) //nolint:gosec // the relay's configuration
	if err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	defer func() { _ = f.Close() }()
	keys := map[string]string{}
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "#"), line == "":
		case strings.HasPrefix(line, "["):
			in = line == "[rtpengine]"
		case in && strings.Contains(line, "="):
			k, v, _ := strings.Cut(line, "=")
			keys[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	return keys, nil
}

// PortRange reads the relay's port range from its configuration file (its own default is 30000 to 40000 when the file does not say).
func PortRange(path string) (int, int, error) {
	keys, err := relayKeys(path)
	if err != nil {
		return 0, 0, err
	}
	lo, hi := 30000, 40000
	if n, err := strconv.Atoi(keys["port-min"]); err == nil {
		lo = n
	}
	if n, err := strconv.Atoi(keys["port-max"]); err == nil {
		hi = n
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("relay: the port range %d-%d of the relay is not usable", lo, hi)
	}
	return lo, hi, nil
}

// ListenTCPNG reads the address of the relay's TCP control port from its configuration: the reaper talks to that one and no other.
func ListenTCPNG(path string) (string, error) {
	keys, err := relayKeys(path)
	if err != nil {
		return "", err
	}
	addr := keys["listen-tcp-ng"]
	if addr == "" {
		return "", errors.New("relay: the relay has no TCP control port (listen-tcp-ng)")
	}
	return addr, nil
}
