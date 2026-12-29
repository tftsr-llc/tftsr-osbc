// SPDX-License-Identifier: AGPL-3.0-only

// Package alarm is the persistent alarm engine of the management plane: a closed catalogue of alarms, raised and cleared by the
// conditions the services see, kept on disk across restarts (an alarm that vanishes with a restart hides the very thing a restart may
// have caused), acknowledged by a named user, and handed to the delivery channels as events that are kept until a channel has taken them.
package alarm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Severity of an alarm. The order is the order of importance.
type Severity string

// The severities.
const (
	Critical Severity = "critical"
	Major    Severity = "major"
	Minor    Severity = "minor"
	Warning  Severity = "warning"
	Info     Severity = "info"
)

// Bounds. A flood of conditions can fill none of them: what does not fit is refused with an error the caller logs.
const (
	MaxActive  = 500
	MaxHistory = 500
	MaxPending = 1000
	MaxDetail  = 512
	MaxKey     = 64
	// Repeat is how often a critical alarm that is still active is delivered again.
	Repeat = 24 * time.Hour
)

// Def is one alarm of the catalogue.
type Def struct {
	ID       string
	Severity Severity
	Title    string
}

// Catalogue is the closed set of alarms this build can raise. docs/ALARMS.md lists it, and a test keeps the two together.
var Catalogue = []Def{
	{"license.calls.full", Critical, "A hard limit of calls is reached (free tier, trial or lab license): the next call is refused, a 911 call included"},
	{"license.grace", Critical, "The license has expired: the system is in its grace period and is not operating under a valid license"},
	{"license.expired", Critical, "The license and its grace period have ended: 911 features and Enterprise capacity are off"},
	{"license.support_ended", Major, "Updates are no longer covered by the license"},
	{"license.build_grace", Major, "This build is not covered by the license and runs in its grace period"},
	{"license.build_not_covered", Critical, "This build is not covered by the license"},
	{"license.clock", Critical, "The system clock was found to have gone back, or the license clock guard is locked"},
	{"license.time_sources", Major, "The host's time sources are not the ones a subscription license requires"},
	{"auth.locked", Minor, "Logins were refused because too many had failed (a guess at a password, or a user locked out by someone else): the audit log has the source"},
	{"auth.users.changed", Major, "A user was made, deleted or given another role (the alarm says who did it and to whom)"},
	{"alarm.state.unsaved", Major, "The alarm state cannot be written to disk (a full disk?): alarms are held in memory and delivered, and are lost if the service restarts before it can be written"},
	{"auth.users.unchecked", Major, "Changes of users made on the host could not be checked because the audit log does not verify"},
	{"disk.high", Major, "A filesystem the SBC writes to is 85% full or more (its name is the key): the audit log, the alarms and the configuration need room"},
	{"disk.critical", Critical, "A filesystem the SBC writes to is 95% full or more: the audit log can no longer be written when it is full"},
	{"audit.forward.failing", Major, "The audit log cannot be forwarded to the collector"},
	{"audit.console.records", Major, "Records of what was done on the console did not reach the audit log: they were refused, or cannot be taken"},
	{"audit.rotation.failing", Major, "The audit log cannot be rotated"},
	{"trunk.tls", Major, "A TLS trunk has no address with a verified certificate that names it"},
	{"trunk.dns", Major, "The host name of a trunk does not resolve: calls go to its last known address, or are not sent to it when none is known"},
	{"source.dns", Major, "The host name of an allowed source does not resolve: calls from it are taken from its last known addresses, for a day at most"},
	{"dns.trust_ending", Critical, "Within 6 hours calls from a trunk or an allowed source, 911 included, will be refused: its host name does not resolve, and the last known addresses are not trusted for longer"},
	{"dns.trust_ended", Critical, "Calls from a trunk or an allowed source, 911 included, are refused: its host name has not resolved for too long"},
	{"dns.not_kept", Major, "The last known addresses of the host names cannot be written to the disk: after a restart of the host in an outage of DNS there are none, or old ones"},
	{"dns.stalled", Critical, "The resolver of the host names has not finished a run for more than 5 minutes: calls from their addresses are refused an hour after its last one"},
	{"signalling.down", Critical, "The signalling service is not running"},
	{"maintenance.quiesced", Critical, "The SBC is quiesced and refuses new calls"},
	{"signalling.restarting", Critical, "The signalling service keeps restarting"},
	{"media.relay.down", Critical, "The media relay is not running"},
	{"media.relay.crashed", Critical, "The media relay ended unexpectedly and was started again: every call that was up at that moment lost its audio"},
	{"tls.cert.expiring", Major, "A TLS certificate or CA file ends within 30 days"},
	{"tls.cert.expired", Critical, "A TLS certificate or CA file has ended"},
	{"tls.cert.notyet", Major, "A TLS certificate of the SBC (or every certificate of a CA file) is not valid yet by this host's clock: peers refuse it, or this host refuses theirs"},
	{"tls.cert.unreadable", Major, "A TLS certificate or CA file cannot be read, or holds no certificate"},
	{"tls.cert.pair", Critical, "A TLS certificate the signalling service uses and its private key do not match, or one of the files is missing or empty: the service runs on the pair it has loaded and will not start again"},
	{"system.boot.open", Major, "The boot menu of the SBC can be edited: whoever sits at the machine, or at its console in the hypervisor, can become root"},
	{"system.close.unchecked", Major, "The SBC is closed, but not all of it could be checked or closed again: show status in the console says what"},
	{"config.revert.waits", Major, "A commit that was not confirmed has not gone back yet, because a 911 call is ringing and the restart would cut it: it goes back when the call is answered or ends. Confirm the commit to keep it. For a change that did not come to its end (nothing to confirm), network revert anyway in the console of the SBC ends the wait"},
	{"config.services.stale", Major, "The signalling service (or the media relay) may not run the installed configuration: a restart failed, the files were put back, and it was not restarted on them, because a 911 call was ringing or that restart failed too. Nothing restarts it by itself. A commit or a rollback by a person does: roll back to the running version (config rollback VERSION in the console of the SBC). Where that restarts the media relay while calls are up, their audio is cut, and the phrase for that is asked (in the console: config rollback VERSION anyway). A start of the machine clears it"},
	{"config.takeback.failed", Major, "A change made in the console could not be taken back as a whole: the detail says what is as before, what is not, and what to do"},
	{"tls.cert.name", Minor, "The certificate of the web interface and the API on this node does not name the management address of the pair: clients that verify it refuse the connection there"},
	{"tls.cert.web.expiring", Major, "The certificate the web interface and the API serve ends within 30 days, or another one they send with it does or has ended"},
	{"tls.cert.web.expired", Critical, "The certificate the web interface and the API serve has ended: clients that verify it refuse the connection"},
	{"tls.crl.missing", Major, "A TLS context has addresses for revocation lists and no list is kept for it: its peers' certificates are not checked for revocation"},
	{"tls.crl.stale", Major, "The revocation list of a TLS context is running out (a quarter of its life is left) and the refresh has not brought a new one"},
	{"tls.crl.expired", Critical, "The revocation list of a TLS context has ended: while the profile still names it its peers are refused, and once it is dropped they are not checked for revocation"},
	{"tls.crl.fetch.failing", Major, "The revocation lists of a TLS context cannot be fetched (12 hours with no list, or no first list in an hour), or the fetcher does not report"},
	{"tls.crl.apply.failing", Major, "The TLS profile was loaded again several times for the revocation lists and still does not name the lists it should: no more attempts are made until the lists change"},
	{"tls.crl.status.unknown", Major, "The installer of the revocation lists does not report: a list that has ended would not be noticed"},
	{"tls.ocsp.revoked", Critical, "A pinned peer certificate is revoked according to the OCSP responder: the peer is refused"},
	{"tls.ocsp.expired", Critical, "The OCSP answer for a pinned peer certificate has ended and none has come since: the peer is refused"},
	{"tls.ocsp.stale", Major, "The OCSP answer for a pinned peer certificate is running out (a quarter of its life is left) and the refresh has not brought a new one"},
	{"tls.ocsp.missing", Major, "No OCSP answer is kept for a pinned peer certificate: the peer is not checked for revocation"},
	{"tls.ocsp.fetch.failing", Major, "The OCSP responder of a TLS context has not answered for 12 hours"},
	{"tls.ocsp.status.unknown", Major, "The installer of the OCSP answers does not report: a revoked certificate would not be noticed"},
	{"signalling.memory.high", Major, "80% or more of the signalling service's shared memory is in use: dialogs, transactions and tables live there, and at 100% calls fail"},
	{"signalling.memory.critical", Critical, "90% or more of the signalling service's shared memory is in use: new calls are about to fail"},
	{"signalling.calls.lost", Major, "Calls that were up when the signalling service was restarted could not be kept: their audio goes on, but nothing ends them and they have no record"},
	{"signalling.calls.silent", Major, "Calls that were up when the signalling service was restarted go on without audio: the media relay does not hold their sessions. Nothing ends them; the parties hang up, or a person ends them"},
	{"signalling.calls.uncopied", Minor, "The copy of the calls that are up is not made: if the signalling service is killed now, the calls are lost (a restart keeps them)"},
	{"media.dropped", Major, "Many media packets are refused: audio comes from addresses that no trunk lists (media_networks or proxy sets), and the calls that send it are silent in that direction"},
	{"media.filter", Major, "The media filter cannot keep the addresses of its host names current or does not report: audio from a name whose address it does not have is refused"},
	{"media.ports.high", Major, "70% or more of the media relay's ports are in use: a session that nothing released keeps its ports until the reaper or a person releases it, and at 100% every new call is refused. Sessions without a call: media sessions lists them, media release releases one"},
	{"media.ports.critical", Critical, "90% or more of the media relay's ports are in use: new calls, emergency calls too, are about to be refused. Sessions without a call: media sessions lists them, media release releases one"},
	{"media.source.unexpected", Major, "Audio of a call comes from an address the side is not allowed to send from (media_source learned or signalled), or, with a relay that lists RTP sources, from more than one source at once: a stranger may be sending into the call, or a party sends in a way its media_source does not fit"},
	{"media.source.changed", Warning, "The far media address of a call changed and nothing was signalled: a party that roams or a carrier that moved its media, or somebody who took over the audio"},
	{"media.source.changed.emergency", Major, "The far media address of an emergency call changed and nothing was signalled: somebody may have taken over the audio, and the caller may no longer hear the other side"},
	{"media.reaper.stalled", Major, "The dialogs of the signalling service have not been listed for some minutes, so no media relay session without a dialog is released"},
	{"media.sessions.stuck", Major, "Sessions of ended calls are still in the media relay after their release, with their ports: the relay says that it released them and has not. Take a support bundle and call support; a restart of the relay frees them and ends the audio of every call"},
	{"media.sessions.unproven", Minor, "Sessions of the media relay have no dialog and have been quiet for long, and nothing proves that their calls have ended: the signalling service was restarted, or the node took the calls over, after they began. They stay, with their ports: the relay releases no session by time. An administrator can list them (media sessions) and release one (media release), which cuts its audio if it is in use; a restart of the relay frees them all and ends the audio of every call"},
	{"signalling.counters.unknown", Major, "The signalling service is running but its counters cannot be read, so refused calls and TLS trunks are not watched"},
	{"signalling.status.unknown", Major, "The state of the signalling service is not known: its status is missing or out of date"},
	{"invite.refused", Major, "Calls were refused with a 503 over a trunk's call limit or rate of calls"},
	{"invite.ratelimited", Minor, "INVITEs were refused with a 503 over a source's rate or the global rate: a flood (a spoofed source can cause it), or a peer sending more than its limit"},
	{"lost.unreachable", Major, "The LoST sidecar does not answer, or every LoST server is unavailable: calls that need a mapping go to the default trunk"},
	{"i3log.status.unknown", Major, "The status of the i3 logging service is missing or not current: it may not be running, and events of emergency calls may not be recorded or delivered"},
	{"i3log.server_unreachable", Major, "A Logging Service cannot be reached: the events of calls wait in the spool, which has a limit of size and age"},
	{"i3log.events_lost", Critical, "Events of emergency calls were lost: the record at the Logging Service is incomplete"},
	{"i3log.events_refused", Major, "A Logging Service refused events (they are kept in the spool's quarantine for the operator)"},
	{"msrp.text.declined", Major, "A call that offered audio and text was carried without the text: the text could not be set up, or ended while the call went on"},
	{"msrp.status.unknown", Major, "The status of the MSRP relay is missing or not current: it may not be running, and emergency text may not be carried"},
	{"msrp.sessions.refused", Critical, "A text session was refused because the MSRP relay holds as many as it may"},
	{"msrp.sessions.high", Major, "90% or more of the MSRP relay's sessions are in use: at the limit new text sessions are refused"},
	{"msrp.connect.failed", Major, "The MSRP relay could not connect to a peer that waits for it: that session carries no text"},
	{"msrp.tls.refused", Minor, "The MSRP relay refused a secure connection whose certificate did not verify"},
	{"msrp.revocation.unchecked", Major, "The MSRP relay cannot read the revocation list of a TLS context: it keeps the one it read before until that ends, or checks nothing"},
	{"siprec.status.unknown", Major, "The status of the recording client is missing or not current: it may not be running, and calls may not be recorded"},
	{"siprec.unrecorded", Critical, "An emergency call went on with no recording because no recording server answered, the media relay gave no copy, there were no media ports for one, or its recording lost its audio (fail open)"},
	{"siprec.no_server", Major, "A recording was asked for and no recording server answered, the media relay gave no copy, the limit of recordings was reached, or a recording lost its audio: the call is not recorded"},
	{"siprec.calls.not_recorded", Major, "Calls that are to be recorded are up and are not recorded: every try failed, a recording lost its audio, the call could not be found as it is listed, or recording may take no more media ports; or the recording server did not take the codec a call uses"},
	{"siprec.ports.unknown", Minor, "The recording client cannot count the media ports in use: it does not see when few are left for calls (it still takes at most half of them)"},
	{"snmp.status.unknown", Minor, "The status of the SNMPv3 agent is missing or not current: it may not be running, and a monitoring system gets no answer"},
	{"snmp.address.unavailable", Minor, "The SNMPv3 agent cannot listen on a management address of this node"},
	{"snmp.users.missing", Minor, "A user of the SNMPv3 agent has no usable password files on this node, and cannot ask it"},
	{"snmp.setup.failed", Minor, "The SNMPv3 agent could not be set up with the configuration and the passwords of this SBC: a change is not in effect for it"},
	{"snmp.auth.failed", Warning, "The SNMPv3 agent refused messages of an allowed source: a user or a password that it does not know, or no encryption"},
	{"cdr.write.failing", Major, "The call detail record store cannot be written, or its queue cannot be read: finished calls are lost after two minutes (one with less than 128 MB of shared memory)"},
	{"cdr.records.lost", Major, "Call detail records were lost (calls that ended with no data of the call on this node after a takeover, a flood over the limit, records that waited too long in the queue, or queue entries that were not records): some calls have no record"},
	{"cdr.status.unknown", Major, "The status of the call detail record service is missing or not current: it may not be running, and finished calls may not be recorded"},
	{"lost.default_routing", Major, "Calls went to the default trunk because LoST could not answer (a timeout, an unreachable or failing server, a refusal, an overload, or no answer from the sidecar)"},
	{"lost.unmapped_uri", Major, "LoST answered with a mapping none of whose URIs is a configured trunk: calls went to the default trunk"},
	{"capture.feed_unreachable", Major, "A capture feed over tcp or tls cannot be reached or is too slow, or its password file is missing on this host, so its copy is dropped; calls are not affected"},
	{"capture.feed_dropping", Minor, "A capture feed drops copies because its queue is full, it is over its rate cap, a message is too large, or sends fail; calls are not affected"},
	{"calls.emergency.overlimit", Major, "An emergency call was let in over a trunk's limit of calls or the licensed number of calls"},
	{"calls.ringing.long", Minor, "Calls have rung for more than 10 minutes without an answer: they go on; if they are not real calls, end them by their source (calls end)"},
	{"calls.long", Minor, "A call has been up longer than max_call_seconds: it goes on; end it by its Call-ID (calls end) if it is dead"},
	{"emergency.refused", Critical, "An emergency call was refused (capacity, source, or a TLS trunk without a verified certificate)"},
	{"ha.peer.lost", Major, "The peer node cannot be heard on either heartbeat path: an active node is running with no standby; a standby will fence the peer or take over, or wait, as the site chose (see ha.fence.hold and ha.pair.unformed); after a start node 2 first leaves node 1 the time of a whole fence, counted while the gateway answers (the alarm then says how long)"},
	{"ha.path.lost", Minor, "One of the two heartbeat paths to the peer is lost (the other still works): a second fault would be taken for the loss of the peer"},
	{"ha.gateway.lost", Major, "This node cannot reach the upstream gateway: it never takes over while this lasts, and an active node hands over when its standby says, on both paths, that it reaches the gateway and can take over"},
	{"ha.failover", Major, "The active role changed from one node to the other: the node that took over and the reason are in the alarm text, with the result of the fence when there was one"},
	{"ha.split.brain", Critical, "Both nodes say they are active: the node with the higher term (then the lower node id) stays active and the other steps down, but calls and registrations may have been split in the meantime"},
	{"ha.replica.refused", Major, "The standby refused the configuration the active node pushed (the reason is in the alarm): the standby does not hold what the active node runs, and a failover now would run an older configuration"},
	{"ha.replica.behind", Major, "The standby has not taken the running configuration of the active node for a minute or more (it cannot be reached, or does not answer): a failover now would run an older configuration"},
	{"ha.replica.off", Major, "This node is in a pair but does not replicate (no service user for the HA service is set, or it is not one that can be trusted): it neither pushes its configuration and alarm state nor takes the other node's, so a failover would run what this node holds"},
	{"ha.calls.behind", Major, "The standby holds clearly fewer calls than the active node said it holds, for a minute or more: the copy of the dialogs and call slots is not keeping up, and a failover now would lose the calls it lacks"},
	{"ha.calls.lost", Major, "This node took over from the old active node and holds clearly fewer calls than the old active node had said it held (the detail says how many): those calls are gone. The alarm stays for 15 minutes"},
	{"ha.fence.hold", Major, "The standby has found the active node silent and is not taking over by itself: there is no fence, or the fence failed, and the site chose to hold. A fence that failed is tried again about every 30 seconds while the peer is silent. Otherwise a person decides: power the other node off, then take over by hand on this node (Maintenance, Take over by hand, or ha takeover in its console)"},
	{"ha.pair.unformed", Major, "This node does not power its silent peer off and does not take over by itself, because it is not known that the two nodes of this pair have heard each other on both heartbeat paths, with the addresses these have now (the other node is not installed yet, an address of ha.link or ha.second was changed on one node only or is wrong, a new key, another machine behind the fence, or a lost record; the reason is in the alarm). It is raised while the other node is heard on one path only, too: if that one goes silent then, this node waits. It is also raised, on the active node too, when that cannot be written to the disk; the alarm then says whether osbc-ha must not be restarted. That holds with either value of on_fence_failure, and with no fence too: two nodes that do not hear each other could both be active. It ends when they hear each other on both paths; if the other node is dead or not there yet and calls must run, power it off and take over by hand (Maintenance, Take over by hand, or ha takeover in its console)"},
	{"ha.fence.failed", Major, "The attempt to power off the peer through its BMC failed: the standby has not taken over (or has, if the site chose to promote on a failed fence, also when the BMC says that the peer is still on, with the risk of two active nodes)"},
	{"ha.send.failing", Major, "Heartbeats cannot be sent on a path to the peer: the route is gone or a firewall refuses them, and the peer sees this node as lost on it"},
	{"ha.heartbeat.refused", Minor, "The heartbeats that come from the address of the peer have been refused for half a minute or more, and none was authentic: the two nodes have different keys, or the same node id (the alarm says which), so they do not hear each other"},
	{"ha.service.crashed", Major, "The HA service of this node ended without being stopped and was started again (the alarm says how often in the last ten minutes, and stays for ten minutes after the last time). If this node was the active one, the other node takes the role when it runs, and calls that were being set up may have failed. A node that runs alone takes the role again itself after some seconds when the other one was confirmed powered off before the crash (by its controller, or by a person who took over by hand) or its controller confirms it now. Otherwise, with on_fence_failure: hold, nobody is active and a person has to take over by hand (ha.fence.hold). Once may be chance; when it happens again, take a support bundle and call support, and keep the other node active"},
	{"ha.sessions.unwritable", Major, "This node cannot write to the session database of its peer (the peer's address on the HA link does not answer, refuses the password, or refuses the write): the media sessions of calls made from now on do not reach the peer, so a failover would lose their media; the reason is in the alarm"},
	{"ha.media.owner", Major, "The media relay of this node does not follow the role of the node (the reason is in the alarm). On the active node the sessions of calls that were taken over keep their ports after the call, their recordings can go silent, and the next failover can lose them"},
	{"ha.sessions.missing.emergency", Critical, "Calls that are up, an emergency call among them (or it is not known that there is none), are not in the media relay of the standby and would have no audio after a takeover (the alarm says how many). The standby loads them again by itself every few seconds; when the alarm stays for a minute, do not switch over before the calls have ended, take a support bundle and call support"},
	{"ha.sessions.missing", Major, "Calls that are up are not in the media relay of the standby and would have no audio after a takeover (the alarm says how many). The standby loads them again by itself every few seconds; when the alarm stays for a minute, do not switch over before the calls have ended, take a support bundle and call support"},
	{"ha.sessions.unproven", Minor, "Sessions that the active node's media relay does not have stay on the standby, because nothing proves that their calls have ended (a signalling service of one of the nodes was restarted after they began, or does not list its calls). They hold ports there: the relay releases no session by time, and a release by hand (media release) is made on the active node only"},
	{"ha.settings.pending", Major, "A node of a pair still runs on the HA settings of before the last change: the active node takes new ones only after the standby holds the configuration and can take the role"},
	{"ha.active.quiesced", Critical, "The active node of a pair is quiesced and refuses new calls, 911 included: resume it, or switch over to the standby"},
	{"ha.standby.quiesced", Critical, "The standby of a pair is quiesced: it does not take over, so the pair has no failover until an operator resumes it"},
	{"ha.release.failed", Major, "A node could not remove the virtual addresses (as a standby, or to hand over to its peer): both nodes may answer for them until it succeeds; it keeps trying"},
	{"ha.status.unknown", Major, "The state of the HA service is unknown: its status file is old, missing or not right, so the service is not running or cannot publish; the pair may have no failover"},
	{"ha.key.invalid", Critical, "The shared key of the pair is missing, unreadable or unsafe: this node cannot authenticate its peer, it will not take over, and the peer sees it as lost"},
	{"alarm.delivery.failing", Major, "Alarms cannot be delivered to a destination"},
}

// Lookup returns the catalogue entry of an id.
func Lookup(id string) (Def, bool) {
	for _, d := range Catalogue {
		if d.ID == id {
			return d, true
		}
	}
	return Def{}, false
}

// Alarm is one alarm that was raised. Active alarms have no Cleared time.
type Alarm struct {
	Seq      uint64     `json:"seq"`
	ID       string     `json:"id"`
	Key      string     `json:"key,omitempty"`
	Severity Severity   `json:"severity"`
	Title    string     `json:"title"`
	Detail   string     `json:"detail,omitempty"`
	Raised   time.Time  `json:"raised"`
	Updated  time.Time  `json:"updated"`
	Sent     time.Time  `json:"sent"` // when the alarm was last handed to the channels (raised or repeated)
	Acked    bool       `json:"acked,omitempty"`
	AckedBy  string     `json:"acked_by,omitempty"`
	AckedAt  *time.Time `json:"acked_at,omitempty"`
	Cleared  *time.Time `json:"cleared,omitempty"`
}

// Event is what the delivery channels are given: an alarm was raised, repeated, acknowledged or cleared.
type Event struct {
	Seq   uint64    `json:"seq"`  // the event's number: a channel says up to which it has taken them
	Kind  string    `json:"kind"` // raised, repeated, acked, cleared
	Time  time.Time `json:"time"`
	Alarm Alarm     `json:"alarm"`
}

// Condition is a thing that is true now: an alarm that should be active.
type Condition struct {
	ID     string
	Key    string
	Detail string
}

type file struct {
	Version int    `json:"version"`
	Next    uint64 `json:"next"`
	NextEv  uint64 `json:"next_event"`
	// Cursors is, for each channel, the number of the newest event it has taken.
	Cursors map[string]uint64 `json:"cursors,omitempty"`
	Active  []Alarm           `json:"active"`
	History []Alarm           `json:"history"`
	Pending []Event           `json:"pending"`
	Dropped uint64            `json:"dropped"`
}

// Engine holds the alarms. It is safe for concurrent use.
type Engine struct {
	path string
	now  func() time.Time

	mu       sync.Mutex
	f        file
	logf     func(format string, args ...any)
	rejected map[string]uint64 // events skipped for good, by channel (since the service started)
	sinks    []string          // the channels that take the events: an event is kept until every one of them has taken it
	told     bool              // the first failure to write the state was logged
	unsaved  error             // why the state is not on disk (nil when it is)
	heldGate func() bool       // says whether this node is the standby: held acknowledgements are used only then
	heldAt   time.Time
	held     map[[2]string]AckNote // acknowledgements the active node of the pair holds (see Adopt); not kept on disk
}

var keyRe = regexp.MustCompile(`^[A-Za-z0-9_.:|\[\]-]{0,64}$`)

// ValidKey says whether the engine accepts a key.
func ValidKey(k string) bool { return keyRe.MatchString(k) }

// New opens the state file (made, mode 0600, when there is none). A file that cannot be read, is of another version, names an alarm that
// is not in the catalogue, or can be read by others is refused: the engine does not start from a state it cannot trust.
func New(path string, now func() time.Time) (*Engine, error) {
	if now == nil {
		now = time.Now
	}
	e := &Engine{path: path, now: now, f: file{Version: 1, Next: 1, NextEv: 1}, sinks: []string{""}}
	b, err := readState(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return e, nil
	case err != nil:
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e.f); err != nil {
		return nil, fmt.Errorf("alarm: the state file is damaged: %w", err)
	}
	if e.f.Version != 1 {
		return nil, fmt.Errorf("alarm: the state file is of version %d, this build reads 1", e.f.Version)
	}
	if e.f.Next == 0 {
		e.f.Next = 1
	}
	if e.f.NextEv == 0 {
		e.f.NextEv = 1
	}
	for _, list := range [][]Alarm{e.f.Active, e.f.History} {
		for i := range list {
			a := &list[i]
			d, ok := Lookup(a.ID)
			if !ok || !keyRe.MatchString(a.Key) {
				return nil, fmt.Errorf("alarm: the state file names an alarm this build does not know (%q)", a.ID)
			}
			a.Severity, a.Title = d.Severity, d.Title // what this build says, not what the file says
			a.Detail, a.AckedBy = clean(a.Detail), clean(a.AckedBy)
			if a.Seq >= e.f.Next {
				e.f.Next = a.Seq + 1
			}
		}
	}
	if len(e.f.Active) > MaxActive || len(e.f.History) > MaxHistory || len(e.f.Pending) > MaxPending {
		return nil, errors.New("alarm: the state file holds more than the bounds allow")
	}
	var lastEv uint64
	for name, c := range e.f.Cursors {
		if c >= e.f.NextEv && c != 0 {
			return nil, fmt.Errorf("alarm: the state file puts the channel %q beyond the events that exist", name)
		}
	}
	for i := range e.f.Pending {
		ev := &e.f.Pending[i]
		if ev.Seq == 0 || ev.Seq <= lastEv {
			return nil, errors.New("alarm: the events in the state file are not numbered in increasing order")
		}
		lastEv = ev.Seq
		switch ev.Kind {
		case "raised", "repeated", "acked", "cleared":
		default:
			return nil, fmt.Errorf("alarm: the state file holds an event of kind %q", ev.Kind)
		}
		d, ok := Lookup(ev.Alarm.ID)
		if !ok || !keyRe.MatchString(ev.Alarm.Key) {
			return nil, fmt.Errorf("alarm: the state file holds an event for an alarm this build does not know (%q)", ev.Alarm.ID)
		}
		ev.Alarm.Severity, ev.Alarm.Title = d.Severity, d.Title
		ev.Alarm.Detail, ev.Alarm.AckedBy = clean(ev.Alarm.Detail), clean(ev.Alarm.AckedBy)
		if ev.Seq >= e.f.NextEv {
			e.f.NextEv = ev.Seq + 1
		}
	}
	e.f.Next += seqMargin
	e.f.NextEv += seqMargin
	return e, nil
}

// readState reads the state file through one open descriptor that is not a link, and checks that very file: regular, readable by its owner
// only, of a sane size.
func readState(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // the engine's own state file, checked below
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("alarm: %s must be a regular file readable only by its owner", filepath.Base(path))
	}
	if fi.Size() > 8<<20 {
		return nil, errors.New("alarm: the state file is too large")
	}
	return io.ReadAll(io.LimitReader(f, 8<<20+1))
}

// save writes the state: a temporary file in the same directory, synced, then renamed over the old one. The caller holds e.mu.
// save writes the state and notes whether it is on disk (see SaveError): the reason is kept in a form that names no path and does not change from try to try,
// and the first failure is logged in full.
func (e *Engine) save() error {
	err := e.write()
	if err != nil {
		if e.unsaved == nil && e.logf != nil {
			e.told = true
			e.logf("alarm: the state could not be kept, alarms are held in memory until it can: %v", err)
		}
		if errors.Is(err, syscall.ENOSPC) {
			e.unsaved = errors.New("no space left on the device")
		} else {
			e.unsaved = errors.New("the state file could not be written")
		}
		return err
	}
	e.unsaved, e.told = nil, false
	return nil
}

// seqMargin is added to the numbers of alarms and events when the service starts: some may have been handed to the channels while the state could not be written,
// and a number that means one alarm to a receiver must not mean another after a restart. It covers one restart: a second one while the disk is still full
// starts from the same saved numbers. It is small because it is added at every start and the SNMP channel carries the number in 32 bits (about a million starts).
const seqMargin = 1 << 12

func (e *Engine) write() error {
	b, err := json.Marshal(e.f)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(e.path), ".alarms-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, e.path); err != nil {
		_ = os.Remove(name)
		return err
	}
	// the rename itself is made durable: without this a power loss can bring the old state back (an acknowledgement lost, a cleared alarm active)
	d, err := os.Open(filepath.Dir(e.path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		// the new state is the file on disk now: it is not "not kept". Only the durability of the rename is in doubt, and that is said.
		if e.logf != nil {
			e.logf("alarm: the directory of the state file could not be synced: %v", err)
		}
	}
	return nil
}

// clean makes a detail one line of printable text of at most MaxDetail bytes.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xfffd:
			// dropped
		default:
			b.WriteRune(r)
		}
		if b.Len() >= MaxDetail {
			break
		}
	}
	out := b.String()
	if len(out) > MaxDetail {
		out = strings.ToValidUTF8(out[:MaxDetail], "")
	}
	return out
}

func (e *Engine) find(id, key string) int {
	for i, a := range e.f.Active {
		if a.ID == id && a.Key == key {
			return i
		}
	}
	return -1
}

// queue adds an event for the channels. The oldest is dropped (and counted) when the queue is full. The caller holds e.mu.
func (e *Engine) queue(kind string, a Alarm) {
	if len(e.f.Pending) >= MaxPending {
		e.f.Pending = e.f.Pending[1:]
		e.f.Dropped++
	}
	seq := e.f.NextEv
	e.f.NextEv++
	if len(e.sinks) == 0 {
		return // no channel takes events: none is kept
	}
	e.f.Pending = append(e.f.Pending, Event{Seq: seq, Kind: kind, Time: e.now().UTC(), Alarm: a})
}

// snapshot copies the state, and commit saves it or, when the save fails, puts the copy back: a change that could not be kept is not
// shown, queued or reported as done.
func (e *Engine) snapshot() file {
	s := e.f
	s.Active = append([]Alarm(nil), s.Active...)
	s.History = append([]Alarm(nil), s.History...)
	s.Pending = append([]Event(nil), s.Pending...)
	return s
}

// keep saves the state after a change that follows from a condition (a raise, a clear, a repeat). When the state cannot be written the change is
// kept in memory all the same, delivered and shown: an alarm about a full disk must not depend on a disk that can be written, and the condition is
// re-derived at every sync anyway. The failure is reported, is itself an alarm (see SaveError) and the state is written at the next sync that can.
// The caller holds e.mu.
func (e *Engine) keep() { _ = e.save() }

// Flush writes the state when an earlier write failed, so that SaveError says what is true now.
func (e *Engine) Flush() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.unsaved != nil {
		_ = e.save()
	}
}

// SaveError is why the state is not on disk (nil when it is): the alarms are held in memory and delivered, and written at the next sync that can.
func (e *Engine) SaveError() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.unsaved
}

// commit saves the state of a change a user asked for (an acknowledgement); a change that cannot be kept is not shown, queued or reported as done.
func (e *Engine) commit(prev file) error {
	if err := e.save(); err != nil {
		e.f = prev
		return fmt.Errorf("alarm: the state could not be kept: %w", err)
	}
	return nil
}

// Raise makes the alarm active, or shows it was seen again (its detail and update time change; nothing is delivered). A new alarm is
// queued for the channels.
func (e *Engine) Raise(id, key, detail string) error {
	d, ok := Lookup(id)
	if !ok {
		return fmt.Errorf("alarm: %q is not in the catalogue", id)
	}
	if !keyRe.MatchString(key) {
		return fmt.Errorf("alarm: %q is not a valid key (at most %d of letters, digits and _ . : | [ ] -)", key, MaxKey)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now().UTC()
	detail = clean(detail)
	if i := e.find(id, key); i >= 0 {
		// seen again: the time is kept in memory; the file is written only when the detail changed (an alarm seen every 30 s must not wear the disk)
		e.f.Active[i].Updated = now
		if e.f.Active[i].Detail == detail {
			return nil
		}
		e.f.Active[i].Detail = detail
		e.keep()
		return nil
	}
	if len(e.f.Active) >= MaxActive {
		return fmt.Errorf("alarm: %d alarms are active, no more can be raised", MaxActive)
	}
	a := Alarm{Seq: e.f.Next, ID: id, Key: key, Severity: d.Severity, Title: d.Title, Detail: detail, Raised: now, Updated: now, Sent: now}
	if h, ok := e.heldFor(id, key, now); ok { // the alarm was acknowledged on the other node of the pair
		at := h.At
		a.Acked, a.AckedBy, a.AckedAt = true, h.By, &at
	}
	e.f.Next++
	e.f.Active = append(e.f.Active, a)
	e.queue("raised", a)
	e.keep()
	return nil
}

// Clear ends an active alarm and keeps it in the history. An alarm that is not active is nothing to clear.
func (e *Engine) Clear(id, key string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	i := e.find(id, key)
	if i < 0 {
		return nil
	}
	now := e.now().UTC()
	a := e.f.Active[i]
	a.Cleared = &now
	a.Updated = now
	e.f.Active = append(e.f.Active[:i], e.f.Active[i+1:]...)
	e.f.History = append(e.f.History, a)
	if len(e.f.History) > MaxHistory {
		e.f.History = e.f.History[len(e.f.History)-MaxHistory:]
	}
	e.queue("cleared", a)
	e.keep()
	return nil
}

// Sync makes the active alarms of the managed ids the ones of conds: those are raised (or seen again), the others of the managed ids are
// cleared. An alarm of another id is not touched, so a source owns the ids it names. A condition that cannot be raised does not stop
// the others; the errors are joined.
func (e *Engine) Sync(managed []string, conds []Condition) error {
	var errs []error
	e.Flush() // the state that could not be written is written as soon as it can be
	want := map[[2]string]bool{}
	for _, c := range conds {
		want[[2]string{c.ID, c.Key}] = true
		if err := e.Raise(c.ID, c.Key, c.Detail); err != nil {
			errs = append(errs, err)
		}
	}
	own := map[string]bool{}
	for _, id := range managed {
		own[id] = true
	}
	for _, a := range e.Active() {
		if own[a.ID] && !want[[2]string{a.ID, a.Key}] {
			if err := e.Clear(a.ID, a.Key); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// ErrNotActive says an alarm is not active: it was never raised, or it has cleared.
var ErrNotActive = errors.New("alarm: no such active alarm")

// Ack records that a user has seen an active alarm. The alarm stays active until its condition goes. A second acknowledgement of an alarm
// that is acknowledged changes nothing and queues nothing (it must not be a way to fill the queue of events).
func (e *Engine) Ack(seq uint64, by string) error {
	if strings.TrimSpace(by) == "" {
		return errors.New("alarm: an acknowledgement names who made it")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.f.Active {
		if e.f.Active[i].Seq != seq {
			continue
		}
		if e.f.Active[i].Acked {
			return nil
		}
		prev := e.snapshot()
		now := e.now().UTC()
		a := &e.f.Active[i]
		a.Acked, a.AckedBy, a.AckedAt, a.Updated = true, clean(by), &now, now
		e.queue("acked", *a)
		return e.commit(prev)
	}
	return ErrNotActive
}

// Tick queues the repeat of every critical alarm that is still active and was last delivered a day ago or more.
func (e *Engine) Tick() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now().UTC()
	changed := false
	for i := range e.f.Active {
		a := &e.f.Active[i]
		if a.Severity == Critical && now.Sub(a.Sent) >= Repeat {
			a.Sent = now
			e.queue("repeated", *a)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	e.keep()
	return nil
}

// Active returns the active alarms, the most severe first and the oldest first within a severity.
func (e *Engine) Active() []Alarm {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := append([]Alarm(nil), e.f.Active...)
	rank := map[Severity]int{Critical: 0, Major: 1, Minor: 2, Warning: 3, Info: 4}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] < rank[out[j].Severity]
		}
		return out[i].Seq < out[j].Seq
	})
	return out
}

// History returns the newest n cleared alarms, newest first.
func (e *Engine) History(n int) []Alarm {
	e.mu.Lock()
	defer e.mu.Unlock()
	h := e.f.History
	if n < len(h) {
		h = h[len(h)-n:]
	}
	out := make([]Alarm, len(h))
	for i, a := range h {
		out[len(h)-1-i] = a
	}
	return out
}

// Pending returns every event that is still kept (not yet taken by all the channels), oldest first.
func (e *Engine) Pending() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Event(nil), e.f.Pending...)
}

// PendingCount is how many events are kept.
func (e *Engine) PendingCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.f.Pending)
}

// Register says which channels take the events (by name): an event is kept until every one of them has taken it, and when there are none it is
// dropped as it is made. A channel that was not registered before starts with the oldest event that is still kept, so it is not left without
// the alarms that were raised just before it was set up; the cursor of one that is no longer registered is forgotten.
func (e *Engine) Register(names ...string) {
	e.mu.Lock()
	e.sinks = append([]string(nil), names...)
	if e.f.Cursors == nil {
		e.f.Cursors = map[string]uint64{}
	}
	keep := map[string]bool{}
	for _, n := range names {
		keep[n] = true
		if _, ok := e.f.Cursors[n]; !ok {
			start := e.f.NextEv - 1
			if len(e.f.Pending) > 0 {
				start = e.f.Pending[0].Seq - 1
			}
			e.f.Cursors[n] = start
		}
	}
	for n := range e.f.Cursors {
		if !keep[n] {
			delete(e.f.Cursors, n)
		}
	}
	_ = e.trimAndSave() // a failure is noted and logged by save
	e.mu.Unlock()
}

// PendingFor returns the events the channel has not taken yet, oldest first.
func (e *Engine) PendingFor(name string) []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.cursor(name)
	var out []Event
	for _, ev := range e.f.Pending {
		if ev.Seq > cur {
			out = append(out, ev)
		}
	}
	return out
}

func (e *Engine) cursor(name string) uint64 {
	if c, ok := e.f.Cursors[name]; ok {
		return c
	}
	return 0
}

// DoneFor says that the channel has taken the events up to and including the number seq. The events are gone from memory when every
// channel has taken them, even if the state cannot be written (they are then delivered again after a restart: at least once, not again on
// every cycle); the failure is reported.
func (e *Engine) DoneFor(name string, seq uint64) {
	e.mu.Lock()
	if e.f.Cursors == nil {
		e.f.Cursors = map[string]uint64{}
	}
	if seq <= e.f.Cursors[name] {
		e.mu.Unlock()
		return
	}
	e.f.Cursors[name] = seq
	_ = e.trimAndSave() // a failure is noted and logged by save (the cursors are then delivered again after a restart)
	e.mu.Unlock()
}

// trimAndSave drops the events every registered channel has taken, and saves. The caller holds e.mu.
func (e *Engine) trimAndSave() error {
	min := ^uint64(0)
	for _, n := range e.sinks {
		if c := e.cursor(n); c < min {
			min = c
		}
	}
	if len(e.sinks) == 0 {
		min = e.f.NextEv - 1 // nobody takes events: none is kept
	}
	n := 0
	for n < len(e.f.Pending) && e.f.Pending[n].Seq <= min {
		n++
	}
	e.f.Pending = e.f.Pending[n:]
	return e.save()
}

// NoteRejected counts an event a channel skipped because the server refused it for good.
func (e *Engine) NoteRejected(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rejected == nil {
		e.rejected = map[string]uint64{}
	}
	e.rejected[name]++
}

// Rejected is how many events each channel has skipped since the service started.
func (e *Engine) Rejected() map[string]uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]uint64, len(e.rejected))
	for k, v := range e.rejected {
		out[k] = v
	}
	return out
}

// SetLogf says where the engine's channel runner reports what it could not do.
func (e *Engine) SetLogf(f func(format string, args ...any)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logf = f
	if f != nil && e.unsaved != nil && !e.told {
		e.told = true
		f("alarm: the state could not be kept, alarms are held in memory until it can: %v", e.unsaved)
	}
}

func (e *Engine) report(format string, args ...any) {
	e.mu.Lock()
	f := e.logf
	e.mu.Unlock()
	if f != nil {
		f(format, args...)
	}
}

// Dropped is how many events were dropped because the queue was full.
func (e *Engine) Dropped() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.f.Dropped
}
