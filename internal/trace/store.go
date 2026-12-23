// SPDX-License-Identifier: AGPL-3.0-only

package trace

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The kinds of filter.
const (
	KindNumber = "number"
	KindCallID = "call_id"
	KindTrunk  = "trunk"
)

// Filter says which calls a trace takes, and for how long it runs.
type Filter struct {
	Kind    string `json:"filter"`
	Value   string `json:"value"`
	Minutes int    `json:"minutes"`
}

// MaxMinutes is the longest a trace runs.
const MaxMinutes = 60

var (
	numberRe = regexp.MustCompile(`^\+?[0-9]{3,15}$`)
	callIDRe = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)
	callKey  = regexp.MustCompile(`^[0-9a-f]{24}$`)
	trunkRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

// Validate checks the filter. Whether a trunk of the name exists is for the caller.
func (f Filter) Validate() error {
	if f.Minutes < 1 || f.Minutes > MaxMinutes {
		return fmt.Errorf("trace: the time is 1 to %d minutes", MaxMinutes)
	}
	switch f.Kind {
	case KindNumber:
		if !numberRe.MatchString(f.Value) {
			return errors.New("trace: a number is 3 to 15 digits, with or without a + before them")
		}
	case KindCallID:
		if !callIDRe.MatchString(f.Value) {
			return errors.New("trace: a Call-ID is 1 to 256 visible characters, with no space")
		}
	case KindTrunk:
		if !trunkRe.MatchString(f.Value) {
			return errors.New("trace: that is not the name of a trunk")
		}
	default:
		return errors.New("trace: the filter is number, call_id or trunk")
	}
	return nil
}

// Copy is one message as the signalling service queued it.
type Copy struct {
	Time     time.Time
	Out      bool   // sent by the SBC
	From, To string // proto:address:port
	CallID   string
	Text     string
}

var endRe = regexp.MustCompile(`^(udp|tcp|tls|ws|wss|sctp):(.+)$`)

func endpoint(s string) bool {
	m := endRe.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	_, err := netip.ParseAddrPort(m[2])
	return err == nil
}

// errOther is a copy of another trace, that was still in the queue.
var errOther = errors.New("trace: a message of another trace")

// ParseCopy reads the key the script gives a message: token|seconds.microseconds|in or out|from|to|Call-ID. The Call-ID is last because it can hold anything.
func ParseCopy(token, key, text string) (Copy, error) {
	t, key, _ := strings.Cut(key, "|")
	if token == "" || t != token {
		return Copy{}, errOther
	}
	bad := errors.New("trace: a message of the queue has a key that cannot be read")
	f := strings.SplitN(key, "|", 5)
	if len(f) != 5 || f[4] == "" || (f[1] != "in" && f[1] != "out") || !endpoint(f[2]) || !endpoint(f[3]) {
		return Copy{}, bad
	}
	sec, us, ok := strings.Cut(f[0], ".")
	s, err1 := strconv.ParseInt(sec, 10, 64)
	u, err2 := strconv.ParseInt(us, 10, 64)
	if !ok || err1 != nil || err2 != nil || s <= 0 || u < 0 || u > 999999 {
		return Copy{}, bad
	}
	return Copy{Time: time.Unix(s, u*1000).UTC(), Out: f[1] == "out", From: f[2], To: f[3], CallID: f[4], Text: text}, nil
}

// Limits bound what a trace keeps.
type Limits struct {
	Calls    int // calls
	Messages int // messages of a call
	Message  int // bytes of a message as it came
	Bytes    int // bytes of all that is kept
}

// DefaultLimits are those of docs/TRACE.md.
var DefaultLimits = Limits{Calls: 200, Messages: 500, Message: 16 << 10, Bytes: 32 << 20}

// Message is one step of a ladder.
type Message struct {
	Time    time.Time `json:"time"`
	Out     bool      `json:"out"`
	From    string    `json:"from"`
	To      string    `json:"to"`
	Summary string    `json:"summary"`
	Text    string    `json:"text"`
}

// CallInfo is a line of the list of calls.
type CallInfo struct {
	ID         string    `json:"id"`
	CallID     string    `json:"call_id"`
	Start      time.Time `json:"start"`
	Caller     string    `json:"caller"`
	Called     string    `json:"called"`
	Messages   int       `json:"messages"`
	LastStatus int       `json:"last_status,omitempty"`
}

// Call is a call with its ladder.
type Call struct {
	CallInfo
	Ladder []Message `json:"ladder"`
}

// Stats count what was kept and what was not.
type Stats struct {
	Calls           int `json:"calls"`
	Messages        int `json:"messages"`
	Bytes           int `json:"bytes"`
	DroppedCalls    int `json:"dropped_calls"`    // messages of calls over the limit
	DroppedMessages int `json:"dropped_messages"` // messages over the limit of their call
	DroppedLong     int `json:"dropped_long"`
	DroppedFull     int `json:"dropped_full"`
}

// Store holds the calls of one trace, in memory. Only what Redact lets through ever gets in.
type Store struct {
	mu    sync.Mutex
	lim   Limits
	calls map[string]*Call
	order []string
	st    Stats
}

// NewStore is an empty store.
func NewStore(l Limits) *Store { return &Store{lim: l, calls: map[string]*Call{}} }

const perMessage = 128 // what a message costs beside its texts, about

// Add cuts out what must not be kept and keeps the rest, within the limits.
func (s *Store) Add(m Copy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(m.Text) > s.lim.Message {
		s.st.DroppedLong++
		return
	}
	c := s.calls[m.CallID]
	switch {
	case c == nil && len(s.calls) >= s.lim.Calls:
		s.st.DroppedCalls++
		return
	case c != nil && len(c.Ladder) >= s.lim.Messages:
		s.st.DroppedMessages++
		return
	}
	text := Redact(m.Text)
	head := parseHead(text)
	x := Message{Time: m.Time, Out: m.Out, From: m.From, To: m.To, Summary: head.summary, Text: text}
	size := len(text) + len(x.From) + len(x.To) + len(x.Summary) + perMessage
	if c == nil {
		size += 2*len(m.CallID) + perMessage
	}
	if s.st.Bytes+size > s.lim.Bytes {
		s.st.DroppedFull++
		return
	}
	if c == nil {
		sum := sha256.Sum256([]byte(m.CallID))
		c = &Call{CallInfo: CallInfo{ID: hex.EncodeToString(sum[:12]), CallID: clean(m.CallID), Start: m.Time, Caller: head.from, Called: head.to}}
		s.calls[m.CallID] = c
		s.order = append(s.order, m.CallID)
		s.st.Calls++
	}
	c.Ladder = append(c.Ladder, x)
	c.Messages = len(c.Ladder)
	if head.status > 0 {
		c.LastStatus = head.status
	}
	s.st.Messages++
	s.st.Bytes += size
}

// Calls are the calls in the order they were first seen, without their messages.
func (s *Store) Calls() []CallInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CallInfo, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.calls[id].CallInfo)
	}
	return out
}

// Call is one call with its ladder, by the id of the list.
func (s *Store) Call(id string) (Call, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		if c.ID == id {
			x := *c
			x.Ladder = append([]Message(nil), c.Ladder...)
			return x, true
		}
	}
	return Call{}, false
}

// Stats are the counters.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}

type headInfo struct {
	summary, from, to string
	status            int
}

var (
	statusRe = regexp.MustCompile(`^SIP/2\.0 ([1-6][0-9]{2}) ?(.{0,64})`)
	methodRe = regexp.MustCompile(`^([A-Z]{1,20}) `)
	userRe   = regexp.MustCompile(`(?i)(?:sips?|tel):([^@;>\s]{1,64})`)
)

// parseHead reads what the list and the ladder show from a text that Redact made (one header a line).
func parseHead(text string) headInfo {
	var h headInfo
	first, rest, _ := strings.Cut(text, "\n")
	cseq := ""
	for _, l := range strings.Split(rest, "\n") {
		if l == "" {
			break
		}
		name, v, _ := strings.Cut(l, ": ")
		switch strings.ToLower(name) {
		case "from", "f":
			h.from = user(v)
		case "to", "t":
			h.to = user(v)
		case "cseq":
			if _, m, ok := strings.Cut(v, " "); ok && len(m) <= 20 {
				cseq = strings.TrimSpace(m)
			}
		}
	}
	switch {
	case statusRe.MatchString(first):
		m := statusRe.FindStringSubmatch(first)
		h.status, _ = strconv.Atoi(m[1])
		h.summary = strings.TrimSpace(m[1] + " " + strings.TrimSpace(m[2]))
		if cseq != "" {
			h.summary += " (" + cseq + ")"
		}
	case methodRe.MatchString(first):
		h.summary = methodRe.FindStringSubmatch(first)[1]
		if f := strings.Fields(first); len(f) == 3 { // where the call goes; To is what the caller wrote
			switch u := user(f[1]); {
			case u != "" && strings.Contains(f[1], "@") || strings.HasPrefix(strings.ToLower(f[1]), "tel:"):
				h.to = u
			case strings.HasPrefix(strings.ToLower(f[1]), "urn:service:"):
				h.to = f[1]
			}
		}
	default:
		h.summary = "not SIP"
	}
	return h
}

func user(v string) string {
	if m := userRe.FindStringSubmatch(v); m != nil {
		if strings.HasPrefix(m[1], "[") { // an IPv6 address
			ip, _, _ := strings.Cut(m[1], "]")
			return ip + "]"
		}
		u, _, _ := strings.Cut(m[1], ":") // no password
		return u
	}
	return ""
}
