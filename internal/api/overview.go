// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// ServiceView is the state of one service as the last published status shows it: up, down, or unknown (no current status).
type ServiceView struct {
	State string `json:"state"`
}

// HAView is the node's place in its pair and the pair's state as this node sees it. A node that is not in a pair has only Configured (false). Role is "active",
// "standby", another role the HA service gave, or "unknown" when it cannot be read now. Whatever the node cannot say now (the status of the HA service is old or
// cannot be read) is "unknown" or empty here, and never made up: the configuration's own values (the addresses, the policy) are always given.
type HAView struct {
	Configured bool   `json:"configured"`
	Role       string `json:"role,omitempty"`
	// NodeID is this node's id in the pair (1 or 2), Term the term it has (0 when unknown).
	NodeID *int    `json:"node_id,omitempty"`
	Term   *uint64 `json:"term,omitempty"`
	// ThisNode is what this node takes: whether it takes calls and whether an operator quiesced it.
	ThisNode *HAThisNode `json:"this_node,omitempty"`
	// Peer is the other node as this node hears it.
	Peer *HAPeer `json:"peer,omitempty"`
	// VIPs are the pair's service virtual addresses, ManagementVIP its management address (absent when it has none). HoldsVIPs says this node holds them: it is
	// the active node (as the HA service decided; it is false when that is not known).
	VIPs          []string `json:"vips,omitempty"`
	ManagementVIP string   `json:"management_vip,omitempty"`
	HoldsVIPs     *bool    `json:"holds_vips,omitempty"`
	// Fence is how the peer is powered off before this node takes over; OnFenceFailure ("hold" or "promote") what it does when it cannot.
	Fence          *HAFence `json:"fence,omitempty"`
	OnFenceFailure string   `json:"on_fence_failure,omitempty"`
	// Switchover is the operator's request to hand the role over: idle, in_progress or failed (idle too when the status is not known). Since is when it was
	// asked, or when it ended without a hand-over.
	Switchover *HASwitchover `json:"switchover,omitempty"`
	// Media is whether the standby has the media of every call that is up (complete, incomplete with the number of calls that would have no audio after a takeover, or
	// not_compared).
	Media *ha.PairMedia `json:"media,omitempty"`
	// Takeover is there on a node that waits for a person to take over by hand (offered), while it does (in_progress), and for ten minutes after it ended without the
	// role (failed, with the reason).
	Takeover *HATakeover `json:"takeover,omitempty"`
	// LastChange is the last change of role this node saw since its HA service started; absent when there was none.
	LastChange *HAChange `json:"last_change,omitempty"`
	// Accounts is what the pair does to the users this node had of its own; absent when there is nothing to tell.
	Accounts *HAAccounts `json:"accounts,omitempty"`
}

// HAAccounts tells that the users of a node are replaced by those of the active node of its pair. State is pending (this node is the standby and has not taken
// them yet) or taken: then Time is when, SetAside how many users that only this node had are gone, and Replaced how many of the same name are the
// active node's now, and Kept whether those set aside are in the file auth.json.dropped. The names are in the audit log only.
type HAAccounts struct {
	State    string     `json:"state"`
	Time     *time.Time `json:"time,omitempty"`
	SetAside int        `json:"set_aside"`
	Replaced int        `json:"replaced"`
	Kept     bool       `json:"kept"`
}

// HAThisNode is what this node takes: TakingCalls is the overview's own, Quiesced whether an operator quiesced it.
type HAThisNode struct {
	TakingCalls string `json:"taking_calls"`
	Quiesced    bool   `json:"quiesced"`
}

// HAPeer is the other node of the pair. State is online (both heartbeat paths are alive), degraded (one is), offline (none is) or unknown (the status is not
// known). Role is active, standby or unknown (a peer that is not heard, or is only taking over). TakingCalls is "no" for a peer that is quiesced, "yes" for one
// that is heard and is not, and "unknown" when that is not known (it is the quiesce state that is meant, not the state of its signalling service).
type HAPeer struct {
	Address     string       `json:"address"`
	State       string       `json:"state"`
	Paths       []HAPathView `json:"paths"`
	Role        string       `json:"role"`
	TakingCalls string       `json:"taking_calls"`
	Quiesced    bool         `json:"quiesced"`
}

// HAPathView is one heartbeat path: "link" (the HA link) or "second" (the management network), whether it is alive, and how long ago a heartbeat last arrived on
// it (absent when none has since the peer's process began).
type HAPathView struct {
	Name        string `json:"name"`
	Up          bool   `json:"up"`
	LastHeardMS *int64 `json:"last_heard_ms,omitempty"`
	// Unproven: the two nodes have not heard each other yet on the addresses this path has now, so this node does not take over by itself (docs/HA-REPLICATION.md).
	Unproven bool `json:"unproven,omitempty"`
}

// HAFence says whether a way to power the peer off is configured, and which.
type HAFence struct {
	Configured bool   `json:"configured"`
	Method     string `json:"method,omitempty"`
}

// HATakeover is the taking over by hand (docs/HA-REPLICATION.md).
type HATakeover struct {
	State  string     `json:"state"`
	Since  *time.Time `json:"since,omitempty"`
	Reason string     `json:"reason,omitempty"`
}

// HASwitchover is the state of the operator's request for a switchover.
type HASwitchover struct {
	State string     `json:"state"`
	Since *time.Time `json:"since,omitempty"`
}

// HAChange is the last change of role.
type HAChange struct {
	Time   time.Time `json:"time"`
	Reason string    `json:"reason"`
}

// HAInfo is what the host gives the overview of the pair: the configuration's values and the status of the HA service. Configured false is a node that is not in
// a pair. Role is "unknown" and Pair nil when the status cannot be read or is old.
type HAInfo struct {
	Configured      bool
	NodeID          int
	Role            string
	Term            uint64
	PeerAddress     string
	VIPs            []string
	ManagementVIP   string
	FenceConfigured bool
	FenceMethod     string
	OnFenceFailure  string
	Pair            *ha.PairStatus
}

// OverviewResponse is the state of this node at a glance, for the dashboard: what is running, whether it takes calls, how many are up, how full it is, and its
// place in its pair. A value that is not known is left out or says unknown; it is never made up.
type OverviewResponse struct {
	Signalling ServiceView `json:"signalling"`
	MediaRelay ServiceView `json:"media_relay"`
	// Calls is how many calls are up, when the dialogs were listed lately.
	Calls *int `json:"calls,omitempty"`
	// TakingCalls is yes, no, emergency_only (it waits for its calls before a restart), or unknown (the state of the quiesce is not published, or the signalling service is not known to run).
	TakingCalls string `json:"taking_calls"`
	// RefusingCode is the answer new calls get while the node is quiesced; absent when it takes calls (or that is not known).
	RefusingCode *int `json:"refusing_code,omitempty"`
	// Drained says, while the node is quiesced, whether the last call has ended (as GET /v1/maintenance decides it: no call counted is not enough); absent when it
	// takes calls or that is not known.
	Drained       *bool         `json:"drained,omitempty"`
	MemoryPercent *int          `json:"memory_percent,omitempty"`
	PortsPercent  *int          `json:"ports_percent,omitempty"`
	HA            HAView        `json:"ha"`
	Alarms        *AlarmSummary `json:"alarms,omitempty"`
	// ConfigWarnings are the warnings of the running configuration that ask for a change (its notes are not here); absent when there is none.
	ConfigWarnings []config.Warning `json:"config_warnings,omitempty"`
}

// configWarnings are the warnings of the running configuration that ask for a change.
func (s *Server) configWarnings() []config.Warning {
	if s.deps.ConfigWarnings == nil {
		return nil
	}
	var out []config.Warning
	for _, w := range s.deps.ConfigWarnings() {
		if w.Level == config.LevelWarning {
			out = append(out, w)
		}
	}
	return out
}

func (s *Server) overviewRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/overview", OperationID: "overview", Summary: "The state of this node at a glance: services, calls, load, place in the pair, alarms",
			Auth: AuthPermission, Permission: auth.PermStatusRead, Response: OverviewResponse{}, Handler: s.overview},
	}
}

func serviceState(known, present, active bool) string {
	switch {
	case !known:
		return "unknown"
	case !present:
		return "not here"
	case active:
		return "up"
	}
	return "down"
}

func (s *Server) overview(*Call) (any, error) {
	out := OverviewResponse{Signalling: ServiceView{State: "unknown"}, MediaRelay: ServiceView{State: "unknown"}, TakingCalls: "unknown"}
	if s.deps.Signalling != nil {
		if st, err := s.deps.Signalling(); err == nil {
			out.Signalling.State = serviceState(true, st.Kamailio.Present, st.Kamailio.Active)
			switch {
			case st.Kamailio.Changing && st.Kamailio.State == "deactivating":
				out.Signalling.State = "stopping"
			case st.Kamailio.Changing:
				out.Signalling.State = "starting"
			}
			out.MediaRelay.State = serviceState(true, st.Relay.Present, st.Relay.Active)
			if st.Dialogs != nil && st.Dialogs.Count >= 0 && s.deps.Now().Sub(st.Dialogs.Time) <= sigstatus.MaxDialogsAge {
				n := st.Dialogs.Count
				out.Calls = &n
			}
			switch {
			case st.Maintenance != nil && *st.Maintenance != 0:
				c := *st.Maintenance
				out.RefusingCode = &c
				out.TakingCalls = "no"
			case st.Maintenance != nil && out.Signalling.State == "stopping":
				out.TakingCalls = "emergency_only" // ordinary calls are told to come back in a moment
			case st.Maintenance != nil && st.Kamailio.Serves():
				out.TakingCalls = "yes"
			case st.Maintenance != nil:
				out.TakingCalls = "no"
			}
			if st.Shmem != nil {
				p := st.Shmem.Percent
				out.MemoryPercent = &p
			}
			if st.Ports != nil {
				p := st.Ports.Percent
				out.PortsPercent = &p
			}
		}
	}
	if out.RefusingCode != nil && s.deps.Maintenance != nil {
		if r, err := s.report(); err == nil {
			d := r.State == maint.Drained
			out.Drained = &d
		}
	}
	if s.deps.Role != nil {
		role, configured, err := s.deps.Role()
		out.HA.Configured = configured
		if configured {
			out.HA.Role = "unknown"
			if err == nil && role != "" {
				out.HA.Role = role
			}
		}
	}
	if s.deps.HAInfo != nil {
		if info := s.deps.HAInfo(); info.Configured {
			fillHA(&out, info)
			s.accountsOfThePair(&out.HA, out.HA.Role)
		}
	}
	if s.deps.Alarms != nil {
		out.Alarms = summarize(s.deps.Alarms.Active())
	}
	out.ConfigWarnings = s.configWarnings()
	return out, nil
}

func (s *Server) accountsOfThePair(h *HAView, role string) {
	switch j := s.deps.Auth.Joined(); {
	case j != nil && j.Own && role == "standby":
		h.Accounts = &HAAccounts{State: "pending"}
	case j != nil && !j.At.IsZero() && j.SetAside+j.Replaced > 0:
		h.Accounts = &HAAccounts{State: "taken", Time: &j.At, SetAside: j.SetAside, Replaced: j.Replaced, Kept: j.Kept}
	}
}

// fillHA puts the pair into the overview: the configuration's values as they are, the status as the HA service published it, and "unknown" where there is none.
func fillHA(out *OverviewResponse, in HAInfo) {
	h := &out.HA
	h.Configured = true
	h.Role = in.Role
	if h.Role == "" {
		h.Role = "unknown"
	}
	id, term := in.NodeID, in.Term
	h.NodeID, h.Term = &id, &term
	holds := h.Role == "active"
	h.HoldsVIPs = &holds
	h.VIPs, h.ManagementVIP = append([]string(nil), in.VIPs...), in.ManagementVIP
	h.Fence = &HAFence{Configured: in.FenceConfigured, Method: in.FenceMethod}
	h.OnFenceFailure = in.OnFenceFailure
	h.ThisNode = &HAThisNode{TakingCalls: out.TakingCalls, Quiesced: out.RefusingCode != nil}
	peer := &HAPeer{Address: in.PeerAddress, State: "unknown", Paths: []HAPathView{}, Role: "unknown", TakingCalls: "unknown"}
	h.Peer = peer
	h.Switchover = &HASwitchover{State: "idle"}
	if p := in.Pair; p != nil {
		h.ThisNode.Quiesced = h.ThisNode.Quiesced || p.Quiesced
		peer.Role = p.Peer.Role
		switch p.Peer.Quiesced {
		case "yes":
			peer.Quiesced, peer.TakingCalls = true, "no"
		case "no":
			peer.TakingCalls = "yes"
		}
		up := 0
		for _, pp := range p.Peer.Paths {
			peer.Paths = append(peer.Paths, HAPathView{Name: pp.Name, Up: pp.Up, LastHeardMS: pp.HeardAgoMS, Unproven: pp.Unproven})
			if pp.Up {
				up++
			}
		}
		switch {
		case len(p.Peer.Paths) == 0:
		case up == len(p.Peer.Paths):
			peer.State = "online"
		case up == 0:
			peer.State = "offline"
		default:
			peer.State = "degraded"
		}
		h.Switchover = &HASwitchover{State: p.Switchover.State, Since: p.Switchover.Since}
		h.Media = p.Media
		if t := p.Takeover; t != nil {
			h.Takeover = &HATakeover{State: t.State, Since: t.Since, Reason: t.Reason}
		}
		if c := p.LastChange; c != nil {
			h.LastChange = &HAChange{Time: c.Time, Reason: c.Reason}
		}
	}
}
