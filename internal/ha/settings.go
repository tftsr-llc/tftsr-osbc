// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The settings of a running node (the runtime file) change when a configuration with another ha section is applied. The service reads them when it starts, so it has
// to start again, and a restart of the active node hands the role over. If that happened as soon as the file changed, the standby would take the role with the
// configuration of before (the active node offers the new one only once the apply is done), be the owner of the configuration, and send the old one back: the
// operator's change would be lost. So nobody restarts the service from outside: it watches its file, and
//   - a standby whose peer is active starts again at once (nothing depends on it);
//   - an active node goes on with the settings it has until the management service says that the standby holds the configuration that runs (ApplySettings), then
//     hands the role over by the rules of a switchover, and starts again as the standby it then is;
//   - an active node that hears no peer has nobody to hand the role to and does not start again by itself: it would come back as a standby that has to take the
//     role past a silent peer, which can fail where it did not before (the peer's BMC is dead too, the new policy is to hold), and then no node is active. The
//     alarm says how an operator does it.

// ErrSettingsChanged ends Service.Run when the service has to start again to take its new settings. The program ends with a status of its own for it, which makes
// systemd start it again.
var ErrSettingsChanged = errors.New("ha: the settings changed: the service starts again to take them")

const (
	settingsEvery = time.Second // how often the file is read
	// settingsWait is how long a node that hears no active peer waits before it starts again by itself: the peer may be starting again on the same change.
	settingsWait = 30 * time.Second
	// settingsAlarmAfter is how long new settings may wait before that is an alarm: longer than the rest after a change of role (switchCooldown) and a hand-over.
	settingsAlarmAfter = 5 * time.Minute
	// settingsStand is how long a request for a hand-over for settings stands: it is carried out by the next step (at most MaxHeartbeatMS away) or not at all.
	// The management service holds commits back that long (SettingsHold), so that none is made on a node that is about to give the role away.
	settingsStand = 8 * time.Second
	// settingsPeerWait is how long a hand-over waits for the standby to start again on a shared change, from the first time it is asked for: it does within
	// seconds, unless it runs on it already and has no reason to.
	settingsPeerWait = time.Minute
	// SettingsHold is how long after "asked" the role may still move for it: the last step that takes the request may need all the time a release has.
	SettingsHold = settingsStand + stopTime + 2*time.Second
)

// Sum identifies the settings: the SHA-256 of the file the service reads.
func (r Runtime) Sum() (string, error) {
	b, err := r.Marshal()
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// sameShared says whether two settings agree in what is the same on both nodes of the pair (config.SharedHA; the interface of an address is the node's own).
func sameShared(a, b Runtime) bool {
	vips := func(r Runtime) (out []netip.Prefix) {
		for _, v := range r.HolderVIPs() {
			out = append(out, v.Prefix)
		}
		return out
	}
	return a.Gateway == b.Gateway && a.PolicyName == b.PolicyName && a.HeartbeatMS == b.HeartbeatMS && a.DeadMS == b.DeadMS &&
		(a.ManagementVIP == nil) == (b.ManagementVIP == nil) && slices.Equal(vips(a), vips(b))
}

// Settings watches the file of the settings for a change. It is used by the goroutine of Step.
type Settings struct {
	Path   string
	Loaded Runtime // what the service runs on

	next    time.Time
	lastErr string
}

// Look reads the file, at most once every settingsEvery, tells the node what waits in it, and says whether the service has to start again now.
func (s *Settings) Look(n *Node) bool {
	now := n.Now()
	if now.Before(s.next) {
		return false
	}
	s.next = now.Add(settingsEvery)
	rt, err := LoadRuntime(s.Path)
	var sum, loaded string
	if err == nil {
		sum, err = rt.Sum()
	}
	if err == nil {
		loaded, err = s.Loaded.Sum()
	}
	if err != nil { // the service goes on with what it has
		if msg := oneLine(err.Error()); msg != s.lastErr {
			s.lastErr = msg
			if n.Logf != nil {
				n.Logf("osbc-ha: the file of the settings cannot be read, so whether they changed is not known: %s", msg)
			}
		}
		n.settingsUnknown(now)
		return false
	}
	s.lastErr = ""
	if sum == loaded {
		n.settingsWaiting("", loaded, settingsChange{}, s.Loaded, now)
		return false
	}
	since := n.settingsWaiting(sum, loaded, settingsChange{link: rt.Link != s.Loaded.Link, second: rt.Second != s.Loaded.Second, shared: !sameShared(rt, s.Loaded)}, s.Loaded, now)
	return n.restartForSettings(now, since)
}

// otherPaths says whether the file has other addresses of the heartbeat paths than the service runs on: it starts again on them. A file that cannot be read says nothing.
func (s *Settings) otherPaths() bool {
	rt, err := LoadRuntime(s.Path)
	return err == nil && (rt.Link != s.Loaded.Link || rt.Second != s.Loaded.Second)
}

func (n *Node) settingsUnknown(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.setBadSince.IsZero() {
		n.setBadSince = now
	}
	n.setHeld = false
	n.dropSettingsAskLocked()
}

// dropSettingsAskLocked withdraws a request for a hand-over that was made for settings: they are not the ones in the file any more.
func (n *Node) dropSettingsAskLocked() {
	if n.setAsk != "" {
		n.setAsk, n.switchUntil = "", time.Time{}
	}
}

// settingsChange is what differs between the settings that wait and the ones the service runs on.
type settingsChange struct{ link, second, shared bool }

// settingsWaiting keeps which settings wait in the file (none: empty) and which the service runs on, and returns since when some wait.
func (n *Node) settingsWaiting(sum, loaded string, ch settingsChange, runs Runtime, now time.Time) time.Time {
	epoch := n.peerEpoch()
	n.mu.Lock()
	n.setBadSince, n.setLoaded = time.Time{}, loaded
	n.setRunLink, n.setRunSecond = runs.Link, runs.Second
	if sum != n.setSum {
		n.dropSettingsAskLocked()
		n.setFailed, n.setFailure, n.setWhy = "", nil, ""
		n.setLink, n.setSecond, n.setShared, n.setEpoch, n.setPeerAt = ch.link, ch.second, ch.shared, epoch, time.Time{}
	}
	fresh := sum != "" && n.setSince.IsZero()
	if sum == "" {
		n.setSince = time.Time{}
	} else if fresh {
		n.setSince = now
	}
	if n.setSum != sum {
		n.setHeld = false
	}
	n.setSum = sum
	since := n.setSince
	n.mu.Unlock() // the heartbeats need the lock: nothing is logged with it held
	if fresh && n.Logf != nil {
		n.Logf("osbc-ha: the settings changed: this node takes them when it can start again without giving up the role too early")
	}
	return since
}

// restartForSettings says whether the service may start again now for settings that have waited since the time. An active node never does: it hands over first.
func (n *Node) restartForSettings(now, since time.Time) bool {
	if n.role == Active || n.handedOver { // handed over: a node that starts again before the peer has the role wipes the news of it
		return false
	}
	p := n.Peers.Peer(now)
	if n.peerHeard && !n.hearsAfter(p) { // also while the peer is not heard or its service starts again: it may be healthy, and this node would come back deaf
		return false
	}
	return ((p.OnLink || p.OnSecond) && p.Role == Active) || now.Sub(since) >= settingsWait
}

// hearsAfter says whether the node will still hear its peer once it has started again on the settings that wait: no path changes, or it hears it now on the one that
// stays. A node that does not would wait for a person until it hears the peer on the new addresses, and the pair would have no standby until then.
func (n *Node) hearsAfter(p Peer) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch {
	case n.setLink && n.setSecond:
		return false
	case n.setLink:
		return p.OnSecond
	case n.setSecond:
		return p.OnLink
	}
	return true
}

// peerEpoch is the process of the peer, when what tracks it can say (0: it cannot, or none was heard).
func (n *Node) peerEpoch() uint64 {
	if e, ok := n.Peers.(interface{ PeerEpoch() uint64 }); ok {
		return e.PeerEpoch()
	}
	return 0
}

// switchSkips says which path the request that stands may do without: the one whose addresses the settings change, when it is made for settings.
func (n *Node) switchSkips() (link, second bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.setAsk == "" {
		return false, false
	}
	return n.setLink, n.setSecond
}

// settingsFailed notes that the hand-over for the settings did not end with an active peer, and why: it is not made again for the same settings by itself, or a peer that
// says it is ready and cannot take the addresses would make this node drop them every few minutes for ever.
func (n *Node) settingsFailed(sum string, why error) {
	if sum == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.setSum == sum {
		n.setFailed, n.setFailure = sum, why
	}
}

var (
	errSettingsUnread = errors.New("the settings in the file have not been read yet")
	errSettingsBad    = errors.New("the file of the settings cannot be read")
	errSettingsOther  = errors.New("the settings that wait are not the ones of that configuration")
	errSettingsPaths  = errors.New("the addresses of a heartbeat path are changed one path at a time, with the other one up: after a restart this node would not hear its healthy peer, and would not take over by itself until it does")
	errSettingsPeer   = errors.New("the standby has not started again on these settings yet")

	errSettingsNotReleased = errors.New("this node could not release the virtual addresses to hand the role over for these settings: look at the log of osbc-ha")
	errSettingsNotTaken    = errors.New("the peer did not take the role when it was handed over for these settings: look at the peer")
)

// restartHow is the command, for a person who is not root (the closed console of an appliance) and for one who is, on a host without that console.
const restartHow = "(console: service restart ha; without it: systemctl restart osbc-ha)"

// settingsAlarm is the detail of the alarm for settings that have waited too long; empty: none.
func (n *Node) settingsAlarm(now time.Time, p Peer) string {
	seen := p.OnLink || p.OnSecond
	n.mu.Lock()
	defer n.mu.Unlock()
	late := func(since time.Time) bool { return !since.IsZero() && now.Sub(since) >= settingsAlarmAfter }
	if late(n.setBadSince) {
		return fmt.Sprintf("node %d does not know whether its HA settings changed: %s", n.ID, errSettingsBad)
	}
	pending := func(why string) string {
		return fmt.Sprintf("node %d still runs on the HA settings of before the last change: %s", n.ID, why)
	}
	// held for the audio of calls while a path is down (the standby is on the new address): there is one path only until a person or the end of the calls lets it go on
	if n.setHeld && (n.setLink || n.setSecond) && seen && (!p.OnLink || !p.OnSecond) {
		return pending("the pair is on one heartbeat path until they are taken: " + n.setWhy)
	}
	if !late(n.setSince) {
		return ""
	}
	why := n.setWhy
	switch {
	case !seen && (n.setLink || n.setSecond):
		why = "the peer is not heard and the addresses of a heartbeat path changed: bring the peer or the network back, or change the addresses back. To take them at once restart the HA service " + restartHow + ", but this node then waits as a standby until it hears the peer on them or a person takes over by hand"
	case !seen:
		why = "the peer is not heard, and a restart could leave the pair with no active node: it is taken when the peer is back, or at once when you restart the HA service " + restartHow
	case (n.setLink && n.setSecond) || (n.setLink && !p.OnSecond) || (n.setSecond && !p.OnLink):
		why = errSettingsPaths.Error() + "; bring the other path back, or change one of the two back, and do not restart the HA service before"
	case n.setFailed != "":
		// a node that starts again forgets that it handed the role over, and with it the way to take it back from a peer that cannot take it
		why = n.setFailure.Error() + "; do not restart the HA service on this node; when the fault is put right, "
		switch { // a switchover needs both paths, and one may be down until the addresses are taken
		case n.setLink: // the replication uses the link: with the nodes on different addresses the standby cannot say what it holds
			return pending(why + "commit the addresses of before on both nodes, wait until ha.replica.behind has cleared, and then commit the new ones again, on the standby first")
		case n.setSecond:
			return pending(why + "commit the addresses of before and then the new ones again")
		}
		why += "ask for a switchover"
	case why == "":
		why = "the management service has not said that the standby holds the configuration (a commit that waits for its confirmation, or a standby that refuses it)"
	}
	if (n.setLink && !n.setSecond && p.OnSecond) || (n.setSecond && !n.setLink && p.OnLink) {
		why += "; when both nodes have the new addresses and no other change waits, restart the HA service on the standby, wait until it is heard again, and then restart it on this node " + restartHow
	}
	return pending(why)
}

// ApplySettings is the word of the management service that the standby holds the configuration that runs, whose settings are the ones with this sum. The active
// node then hands the role over, by the rules and with the refusals of a switchover, and starts again once its peer has it. done says that the node runs on those
// settings. Any goroutine may call it.
func (n *Node) ApplySettings(sum string) (done bool, err error) {
	left := n.leftovers()
	now := n.Now()
	p, epoch := n.Peers.Peer(now), n.peerEpoch()
	n.mu.Lock()
	defer n.mu.Unlock()
	switch {
	case !n.setBadSince.IsZero():
		return false, errSettingsBad
	case n.setSum == "" && n.setLoaded != "" && sum == n.setLoaded:
		return true, nil
	case n.setSum == "": // also a file that was written since it was last read
		return false, errSettingsUnread
	case n.setSum != sum:
		return false, errSettingsOther
	case n.setFailed == sum:
		return false, n.setFailure
	case n.setLink && n.setSecond:
		n.setWhy = errSettingsPaths.Error()
		return false, errSettingsPaths
	case n.setShared && epoch != 0 && epoch == n.setEpoch:
		// it says it is ready, but is about to end, and nobody would have the role until it is back; one that runs on them already is not waited for for ever
		if n.setPeerAt.IsZero() {
			n.setPeerAt = now
		}
		if now.Sub(n.setPeerAt) < settingsPeerWait {
			n.setWhy = errSettingsPeer.Error()
			return false, errSettingsPeer
		}
	}
	n.setHeld = false
	// The count of calls is as old as its last publication: it decides only where the standby cannot say, never against one that names calls it lacks.
	m, _ := n.media(Active)
	if err := n.mediaHolds("", left); err != nil && (m.State == MediaIncomplete || left != (relay.Leftovers{}) || !n.idle()) { // new settings are never a reason to cut audio: it waits until the standby has it all, or a person says so
		why := fmt.Errorf("%w (console: ha switchover anyway; web page: Maintenance, Pair switchover)", err)
		n.setHeld, n.setWhy = true, why.Error()
		return false, why
	}
	if err := n.askSwitchoverLocked(now, p, settingsStand, n.setLink, n.setSecond); err != nil {
		n.setWhy = err.Error()
		return false, err
	}
	n.setAsk, n.setWhy = sum, ""
	return false, nil
}

// idle says that no call is up on this node: there is no audio that a hand-over could cost.
func (n *Node) idle() bool {
	if n.CallsUp == nil {
		return false
	}
	calls, known := n.CallsUp()
	return known && calls == 0
}

// RunsOn says whether the service runs on the settings with this sum and no others wait. Any goroutine may call it.
func (n *Node) RunsOn(sum string) (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch {
	case !n.setBadSince.IsZero():
		return false, errSettingsBad
	case n.setLoaded == "":
		return false, errSettingsUnread
	}
	return n.setSum == "" && n.setLoaded == sum, nil
}

// ErrStarting is the answer of a service that runs and has not had the time to hear its peer. It ends within a dead time.
var ErrStarting = errors.New("ha: the HA service has just started and has not had the time to hear its peer")

// PathsMayChange says whether the addresses of the heartbeat paths may become these: not when the node, once it started again on them, would hear its healthy peer on no
// path that it hears it on now. It goes by the addresses the service uses, whatever waits in the file, so a way back is always open; and with no peer heard on any path
// nothing is lost. An error means that it cannot be said yet. Any goroutine may call it.
func (n *Node) PathsMayChange(link, second RuntimePath) (bool, error) {
	now := n.Now()
	p := n.Peers.Peer(now)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.setLoaded == "" {
		return false, errSettingsUnread
	}
	sameLink, sameSecond := link == n.setRunLink, second == n.setRunSecond
	switch {
	case sameLink && sameSecond:
		return true, nil
	case p.OnLink || p.OnSecond:
		return (sameLink && p.OnLink) || (sameSecond && p.OnSecond), nil
	case now.Sub(n.start) < n.Dead:
		return false, ErrStarting
	}
	return true, nil
}

// ctlSettings starts the request that says the standby holds the configuration whose settings have the sum that follows.
const ctlSettings = "settings "

// ctlRunsOn starts the question whether the node runs on the settings whose sum follows.
const ctlRunsOn = "runs-on "

// ctlPaths starts the question whether the addresses of the heartbeat paths may become the four that follow: the local one and the peer's of the link, and of the second.
const ctlPaths = "paths "

var settingsSumRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// The answers to it.
const (
	settingsNone  = "none"
	settingsAsked = "asked"
	settingsYes   = "yes"
	settingsNo    = "no"
	settingsWaits = "starting"
)

// settingsNode is a node that takes the word of the management service on its settings.
type settingsNode interface {
	ApplySettings(sum string) (done bool, err error)
	RunsOn(sum string) (bool, error)
	PathsMayChange(link, second RuntimePath) (bool, error)
}

// settingsRequest answers a request for the settings; ok says whether it is one.
func settingsRequest(n any, req string) (answer []byte, ok bool, err error) {
	sn, can := n.(settingsNode)
	yes := func(ok bool, err error) ([]byte, bool, error) {
		switch {
		case errors.Is(err, ErrStarting):
			return []byte(settingsWaits), true, nil
		case err != nil:
			return nil, true, err
		case ok:
			return []byte(settingsYes), true, nil
		}
		return []byte(settingsNo), true, nil
	}
	if sum, is := strings.CutPrefix(req, ctlRunsOn); is && can && settingsSumRe.MatchString(sum) {
		return yes(sn.RunsOn(sum))
	}
	if list, is := strings.CutPrefix(req, ctlPaths); is && can {
		link, second, err := parsePaths(list)
		if err != nil {
			return nil, true, err
		}
		return yes(sn.PathsMayChange(link, second))
	}
	sum, is := strings.CutPrefix(req, ctlSettings)
	if !is || !can || !settingsSumRe.MatchString(sum) {
		return nil, false, nil
	}
	done, err := sn.ApplySettings(sum)
	if err != nil {
		return nil, true, err
	}
	if done {
		return []byte(settingsNone), true, nil
	}
	return []byte(settingsAsked), true, nil
}

// AskSettings tells the node whose control socket is at path (served by user uid) that the standby holds the configuration whose settings have the sum. done says
// that the node runs on them already; not done and no error, that it hands the role over to take them. A refusal is a *SyncRefused with the reason.
func AskSettings(ctx context.Context, path string, uid int, sum string) (done bool, err error) {
	if !settingsSumRe.MatchString(sum) {
		return false, errors.New("ha: that is not the sum of settings")
	}
	b, err := LocalCall(ctx, path, uid, []byte(ctlSettings+sum), 15*time.Second)
	if err != nil {
		return false, err
	}
	switch string(b) {
	case settingsNone:
		return true, nil
	case settingsAsked:
		return false, nil
	}
	return false, errors.New("ha: the HA service gave an answer that is not one")
}

// AskRunsOn asks the node whose control socket is at path (served by user uid) whether it runs on the settings with the sum.
func AskRunsOn(ctx context.Context, path string, uid int, sum string) (bool, error) {
	if !settingsSumRe.MatchString(sum) {
		return false, errors.New("ha: that is not the sum of settings")
	}
	return askYes(ctx, path, uid, ctlRunsOn+sum)
}

// AskPaths asks the node whose control socket is at path (served by user uid) whether the addresses of its heartbeat paths may become these (Node.PathsMayChange).
func AskPaths(ctx context.Context, path string, uid int, link, second RuntimePath) (bool, error) {
	return askYes(ctx, path, uid, ctlPaths+strings.Join([]string{link.Local.String(), link.Peer.String(), second.Local.String(), second.Peer.String()}, " "))
}

// parsePaths reads the four addresses of ctlPaths.
func parsePaths(s string) (link, second RuntimePath, err error) {
	f := strings.Split(s, " ")
	if len(f) != 4 {
		return link, second, errors.New("ha: the paths are four addresses")
	}
	for i, to := range []*netip.Addr{&link.Local, &link.Peer, &second.Local, &second.Peer} {
		if *to, err = netip.ParseAddr(f[i]); err != nil {
			return link, second, errors.New("ha: the paths are four addresses")
		}
	}
	return link, second, nil
}

// askYes makes a request that is answered with yes or no.
func askYes(ctx context.Context, path string, uid int, req string) (bool, error) {
	b, err := LocalCall(ctx, path, uid, []byte(req), 5*time.Second)
	if err != nil {
		return false, err
	}
	switch string(b) {
	case settingsYes:
		return true, nil
	case settingsNo:
		return false, nil
	case settingsWaits:
		return false, ErrStarting
	}
	return false, errors.New("ha: the HA service gave an answer that is not one")
}
