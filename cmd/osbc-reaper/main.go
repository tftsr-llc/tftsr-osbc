// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-reaper releases the media relay's sessions that no dialog of the signalling service holds any more (what a restart of the signalling
// service leaves: the call's BYE finds no dialog and the relay is never told). It runs as a user of its own, every minute (osbc-reaper.timer), and does
// nothing without a fresh listing of the dialogs.
//
// A session without a dialog may also be a call that was in progress when the signalling service restarted, and its audio still runs: so only a session
// that has had no signalling and no media for -idle (an hour) is released, and when 90% of the relay's ports are bound, one that has been quiet for
// -idle-critical (five minutes): a refusal of a new call, an emergency call too, is worse than the loss of a call nobody is speaking on.
//
// It is also the one that looks where the media of each call comes from (relay.WatchMedia), after the release and whatever became of that, and publishes what it
// saw for the status and the alarms.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, func(addr string) relay.Relay { return &relay.Client{Addr: addr, TCP: true} }, time.Now, os.Geteuid()))
}

// CriticalPercent is the share of the relay's ports from which the short idle time applies.
const CriticalPercent = 90

func run(args []string, stdout, stderr io.Writer, newRelay func(addr string) relay.Relay, now func() time.Time, euid int) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	flags := flag.NewFlagSet("osbc-reaper", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dialogs := flags.String("dialogs", sigstatus.DialogsFile, "the listing of the dialogs the helper publishes")
	status := flags.String("status", sigstatus.DefaultFile, "the published status (for the use of the relay's ports)")
	conf := flags.String("relay-conf", "/etc/rtpengine/rtpengine.conf", "the relay's configuration: its TCP control port (listen-tcp-ng) is the one asked")
	idle := flags.Duration("idle", time.Hour, "release a session without a dialog that has had no signalling and no media for this long")
	idleCritical := flags.Duration("idle-critical", 5*time.Minute, "the same, when 90% of the relay's ports are bound")
	mediaDir := flags.String("media-dir", filepath.Dir(sigstatus.MediaFile), "where the watch over the sources of media keeps its state and publishes its report; empty for no watch")
	max := flags.Int("max", 500, "release at most this many sessions in one run")
	haStatus := flags.String("ha-status", "/run/osbc-ha/status.json", "what the HA service published, on a node of a pair (no file: the node is in none)")
	haUser := flags.String("ha-user", "osbc-ha", "the user of the HA service, whose file -ha-status must be")
	held := flags.String("held-out", relay.HeldFile, "where the sessions that no run releases are listed, for a person (media sessions)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	if *idle < 5*time.Minute || *idleCritical < 5*time.Minute || *idleCritical > *idle || *max < 1 || *max > 10000 {
		out(stderr, "osbc-reaper: -idle is at least 5 minutes, -idle-critical at least 5 minutes (longer than the age of the listing of dialogs) and not more than -idle, -max 1 to 10000")
		return 2
	}
	if euid == 0 {
		out(stderr, "osbc-reaper: does not run as root: the unit runs it as a user of its own")
		return 1
	}
	t := now()
	// whether there is a relay on this host, and how full its ports are, is what the helper published a moment ago
	st, err := sigstatus.Read(*status, t)
	if err != nil {
		out(stderr, "osbc-reaper: no current status, so no session is released:", err)
		return 1
	}
	if !st.Relay.Present {
		out(stdout, "osbc-reaper: no media relay on this host")
		return 0
	}
	if !st.Relay.Active { // media.relay.down alarms; a reaper that fails every minute only adds noise
		out(stdout, "osbc-reaper: the media relay is not running")
		return 0
	}
	addr, err := relay.ListenTCPNG(*conf)
	if err != nil {
		out(stderr, "osbc-reaper:", err)
		return 1
	}
	if err := (&relay.Client{Addr: addr}).Check(); err != nil {
		out(stderr, "osbc-reaper:", err)
		return 1
	}
	rl := newRelay(addr)
	if c, ok := rl.(io.Closer); ok { // the real client keeps one connection to the relay for the run
		defer func() { _ = c.Close() }()
	}
	if *mediaDir != "" {
		defer func() {
			if err := watchMedia(*mediaDir, rl, now, stderr); err != nil {
				out(stderr, "osbc-reaper: the sources of media were not looked at:", err)
			}
		}()
	}
	d, err := sigstatus.ReadDialogs(*dialogs, t)
	if err != nil {
		out(stderr, "osbc-reaper: no fresh listing of the dialogs, so no session is released:", err)
		return 1
	}
	wait := *idle
	if st.Ports != nil && st.Ports.Percent >= CriticalPercent {
		wait = *idleCritical
	}
	known := make(map[string]bool, len(d.CallIDs))
	for _, id := range d.CallIDs {
		known[id] = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	since, why := dialogsSince(st, *haStatus, *haUser, t)
	if why != nil {
		out(stderr, "osbc-reaper: it is not known which calls the signalling service would hold, so no session is released:", why)
	}
	res, err := relay.Reap(ctx, relay.Options{
		Since:      since,
		Relay:      rl,
		Dialogs:    func(context.Context) (map[string]bool, error) { return known, nil },
		Now:        now,
		Idle:       wait,
		MaxDeletes: *max,
	})
	if err != nil {
		out(stderr, "osbc-reaper:", err)
		return 1
	}
	if res.Foreign > 0 {
		_ = os.Remove(*held) // a standby releases nothing: what was listed while the node was active must not be offered
		out(stdout, fmt.Sprintf("osbc-reaper: %d sessions, %d of them held for the other node of the pair: none is released here", res.Listed, res.Foreign))
		return 0
	}
	if err := relay.PublishHeld(*held, relay.HeldList{Time: t, NotJudged: res.Skipped, Sessions: res.Held}); err != nil {
		out(stderr, "osbc-reaper: the list of the sessions that stay was not published:", err)
	}
	out(stdout, fmt.Sprintf("osbc-reaper: %d sessions, %d without a dialog, %d still active, released %d (%d deferred, %d failed, %d not asked, %d of emergency calls kept), idle %s",
		res.Listed, res.Orphans, res.Active, res.Deleted, res.Deferred, res.Failed, res.Skipped, res.Protected, wait))
	if res.FirstSkip != "" {
		out(stderr, "osbc-reaper: a session was not judged:", res.FirstSkip)
	}
	if res.Stuck > 0 {
		out(stderr, fmt.Sprintf("osbc-reaper: %d sessions that were released are still in the media relay, with their ports", res.Stuck))
		return sigstatus.ReaperStuck
	}
	if res.Failed > 0 {
		return 1
	}
	if res.Kept > 0 {
		out(stderr, fmt.Sprintf("osbc-reaper: %d sessions without a dialog are quiet and stay: the signalling service or the node's role is younger than they are, so their calls may be up", res.Kept))
		return sigstatus.ReaperKept
	}
	return 0
}

// mediaBudget is the time of the watch: 6000 calls take the relay about 3 s. With the 45 s of the release it stays within the unit's TimeoutStartSec.
const mediaBudget = 10 * time.Second

// watchMedia looks where the media comes from, with the state of the last run, and publishes the report.
func watchMedia(dir string, rl relay.Relay, now func() time.Time, stderr io.Writer) error {
	asker, ok := rl.(relay.MediaAsker)
	if !ok {
		return nil
	}
	if _, err := os.Stat(dir); err != nil {
		return err
	}
	file := filepath.Join(dir, "state.json")
	var prev relay.MediaState
	if b, err := os.ReadFile(file); err == nil { //nolint:gosec // its own file, in its own directory
		if json.Unmarshal(b, &prev) != nil { // damaged: as if there had been no run
			prev = relay.MediaState{}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), mediaBudget)
	defer cancel()
	st, err := relay.WatchMedia(ctx, asker, prev, now, nil)
	if err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.WriteFile(file+".new", b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(file+".new", file); err != nil {
		return err
	}
	if st.Incomplete {
		_, _ = fmt.Fprintf(stderr, "osbc-reaper: not every call was judged for the sources of its media: the time ran out, or more than %d calls were in doubt (emergency calls come first)\n", relay.MediaDoubts)
	}
	return sigstatus.PublishMedia(filepath.Join(dir, filepath.Base(sigstatus.MediaFile)), sigstatus.MediaInfo{Version: 1, Time: st.Time, Incomplete: st.Incomplete, Unexpected: st.Unexpected.Report(), Changed: st.Changed.Of(false).Report(), ChangedEmergency: st.Changed.Of(true).Report()})
}

// dialogsSince is since when the signalling service here would hold the dialog of every call that is up (relay.Options.Since): since it was started, and on a node
// of a pair not before the node became the active one, because a call that was taken over was set up on the other node and may have missed this one.
func dialogsSince(st sigstatus.Status, haStatus, haUser string, now time.Time) (time.Time, error) {
	if st.KamailioSince.IsZero() {
		return time.Time{}, errors.New("when the signalling service was started is not known")
	}
	if _, err := os.Lstat(haStatus); errors.Is(err, fs.ErrNotExist) {
		return st.KamailioSince, nil
	}
	u, err := user.Lookup(haUser)
	if err != nil {
		return time.Time{}, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return time.Time{}, err
	}
	node, _, err := ha.ReadNode(haStatus, now, uid)
	switch {
	case err != nil:
		return time.Time{}, err
	case node.Role != "active" || node.Pair == nil || node.Pair.LastChange == nil:
		return time.Time{}, errors.New("since when this node of a pair is the active one is not known")
	case node.Pair.LastChange.Time.After(st.KamailioSince):
		return node.Pair.LastChange.Time, nil
	}
	return st.KamailioSince, nil
}
