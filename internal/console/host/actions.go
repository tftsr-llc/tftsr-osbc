// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/shutdown"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgradeweb"
)

// The kinds of work of which only one runs at a time.
const (
	lockChange = "change" // whatever changes the SBC
	lockNet    = "net"    // a network tool
	lockTap    = "capture"
	lockMaint  = "maintenance"
)

var actions map[string]action

func init() {
	actions = map[string]action{
		"setup": {do: setup, lock: lockChange},

		"show status":    {do: showStatus},
		"show alarms":    {do: showAlarms},
		"show services":  {do: showServices},
		"show logs":      {do: showLogs},
		"show version":   {do: tool("osbc-api", "version")},
		"show links":     {do: tool("ip", "-brief", "link", "show")},
		"show addresses": {do: tool("ip", "-brief", "address", "show")},
		"show routes":    {do: showRoutes},
		"show ports":     {do: tool("ss", "--no-header", "--numeric", "--listening", "--tcp", "--udp", "--processes")},
		"show firewall":  {do: tool("nft", "list", "table", "inet", "osbc")},
		"show disk":      {do: tool("df", "--human-readable", "--local", "--exclude-type=tmpfs", "--exclude-type=devtmpfs", "--output=target,size,used,avail,pcent")},
		"show media":     {do: showMedia},
		"show notices":   {do: showNotices},

		"service restart": {do: serviceRestart, lock: lockChange, first: true, during: true},

		"maintenance status":  {do: maintenanceStatus},
		"maintenance quiesce": {do: quiesce, lock: lockMaint},
		"maintenance resume":  {do: tool("osbc-maint", "resume"), first: true},

		"media sessions": {do: tool("osbc-maint", "sessions")},
		"media release":  {do: mediaRelease, lock: lockMaint, during: true, apart: true},

		"upgrade status":        {do: upgradeStatus},
		"upgrade verify usb":    {do: upgradeUSB("verify"), lock: lockChange, apart: true},
		"upgrade apply usb":     {do: upgradeUSB("apply"), lock: lockChange, upgrades: true},
		"upgrade verify upload": {do: upgradeUpload("verify"), lock: lockChange, apart: true},
		"upgrade apply upload":  {do: upgradeUpload("apply"), lock: lockChange, upgrades: true},
		"upgrade recover":       {do: long("osbc-upgrade", "recover"), lock: lockChange, apart: true, first: true},

		"license show":          {do: tool("osbc-license", "show")},
		"license host-id":       {do: tool("osbc-license", "host-id")},
		"license install paste": {do: licensePaste, lock: lockChange},
		"license install usb":   {do: licenseUSB, lock: lockChange},

		"ha status":            {do: haStatus},
		"ha switchover":        {do: haSwitchover, lock: lockChange, first: true, during: true},
		"ha switchover anyway": {do: haSwitchoverAnyway, lock: lockChange, first: true, during: true},
		"ha takeover":          {do: haTakeover, lock: lockChange, first: true, during: true},
		"ha key create":        {do: haKey("create"), lock: lockChange},
		"ha key show":          {do: haKey("show"), takes: true},
		"ha key enter":         {do: haKey("enter"), lock: lockChange},
		"ha leave":             {do: haLeave, lock: lockChange},
		"ha join":              {do: haJoin, lock: lockChange, first: true},

		"certificate show":          {do: certShow},
		"certificate check":         {do: certCheck},
		"certificate request":       {do: certRequest, lock: lockChange},
		"certificate self-signed":   {do: certSelfSigned, lock: lockChange},
		"certificate install paste": {do: certPaste, lock: lockChange},
		"certificate install usb":   {do: certUSB, lock: lockChange},

		"user list":  {do: userList, lock: lockChange, apart: true},
		"user reset": {do: userReset, lock: lockChange, apart: true},

		"config versions":      {do: configRead("versions")},
		"config export screen": {do: configRead("export"), plain: true},
		"config export usb":    {do: configExportUSB, lock: lockChange, apart: true},
		"config import paste":  {do: configImportPaste, lock: lockChange, repairs: true},
		"config import usb":    {do: configImportUSB, lock: lockChange, repairs: true},
		"config confirm":       {do: configConfirm, lock: lockChange, first: true, during: true},
		"config rollback":      {do: configRollback, lock: lockChange, first: true, repairs: true},

		"backup create":  {do: backupCreate, lock: lockChange, apart: true},
		"backup restore": {do: backupRestore, lock: lockChange},

		"network revert":      {do: networkRevert, lock: lockChange, first: true, during: true},
		"network set-address": {do: setAddress, lock: lockChange, first: true, repairs: true},
		"network web-address": {do: webAddress, lock: lockChange, first: true, repairs: true},
		"network web-allow":   {do: webAllow, lock: lockChange, first: true, repairs: true},

		"net ping":            {do: netTool("ping"), lock: lockNet},
		"net trace-route":     {do: netTool("trace-route"), lock: lockNet},
		"net lookup":          {do: netTool("lookup"), lock: lockNet},
		"net port-check":      {do: netTool("port-check"), lock: lockNet},
		"net sip-check host":  {do: netTool("sip-check"), lock: lockNet},
		"net sip-check trunk": {do: sipCheckTrunk, lock: lockNet},
		"net scan":            {do: netTool("scan"), lock: lockNet},
		"net capture":         {do: capture, lock: lockTap, takes: true},
		"net capture-list":    {do: captureList},
		"net capture-export":  {do: captureExport, lock: lockChange, apart: true},
		"net capture-delete":  {do: captureDelete, takes: true},

		"time show": {do: timeShow},
		"time sync": {do: tool("chronyc", "makestep"), lock: lockChange, first: true, during: true},
		"time set":  {do: timeSet, lock: lockChange, first: true, during: true},

		"logdisk list":       {do: logdiskList},
		"logdisk use":        {do: logdiskUse, lock: lockChange},
		"logdisk key show":   {do: logdiskKeyShow, takes: true},
		"logdisk key delete": {do: logdiskKeyDelete, lock: lockChange},

		"audit verify":        {do: auditRead("verify")},
		"audit segments":      {do: auditRead("segments")},
		"audit anchor":        {do: auditRead("head")},
		"audit forward-again": {do: auditForwardAgain, lock: lockChange},
		"audit prune":         {do: auditPrune, lock: lockChange},

		"audit collector set": {do: collectorSet, lock: lockChange},
		"audit collector off": {do: collectorOff, lock: lockChange},

		"logship show":        {do: logshipShow},
		"logship install usb": {do: logshipInstall, lock: lockChange},
		"logship off":         {do: logshipOff, lock: lockChange},

		"support contents": {do: tool("osbc-support", "list")},
		"support make":     {do: supportMake, takes: true},
		"support status":   {do: tool("osbc-support", "status")},
		"support export":   {do: supportExport, lock: lockChange, apart: true},
		"support delete":   {do: supportDelete, takes: true},

		"console password":      {do: consolePassword, lock: lockChange, apart: true},
		"console keyboard list": {do: keyboardList},
		"console keyboard set":  {do: keyboardSet, lock: lockChange},
		"console key list":      {do: consoleKeyList},
		"console key add":       {do: consoleKeyAdd, lock: lockChange, apart: true},
		"console key remove":    {do: consoleKeyRemove, lock: lockChange, during: true},

		"restart":  {do: shutdownHost("reboot"), first: true},
		"poweroff": {do: shutdownHost("poweroff"), first: true},
		// taking calls again: never held up
		"restart cancel":  {do: tool("osbc-maint", "shutdown-cancel"), first: true, during: true},
		"poweroff cancel": {do: tool("osbc-maint", "shutdown-cancel"), first: true, during: true},
	}
}

// shutdownHost restarts or powers off the SBC: the calls are waited for first (internal/shutdown), in front of the person and with everything still running. The
// forced form (anyway) says not to wait, to this command and to a wait that runs already.
func shutdownHost(how string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		// While systemd stops the system it refuses another shutdown, and the one under way waits for the calls itself (osbc-quiesce.service).
		goingDown := func() bool {
			s, _ := j.output(ctx, "systemctl", "is-system-running") // it fails for every answer but "running"
			if strings.TrimSpace(s) != "stopping" {
				return false
			}
			j.say("the system is going down already: nothing more is asked of it (restart anyway or poweroff anyway ends its wait for the calls)")
			return true
		}
		if j.args["anyway"] != "" {
			if err := j.run(ctx, "osbc-maint", "shutdown-force"); err != nil {
				j.say("the wait is not switched off: %v", err) // the person said to go on: the shutdown is asked for all the same
			}
		} else {
			if goingDown() {
				return nil
			}
			start := j.Now()
			err := j.Run(ctx, Proc{Prog: "osbc-maint", Args: []string{"shutdown-wait"}, Out: j.out, Actor: j.who.plain, Limit: shutdown.MaxWait + 10*time.Minute})
			if r, ok := shutdown.ResultSince(j.Root, start); ok { // for the record of this command
				j.found("outcome", string(r.Outcome))
				j.found("calls_left", strconv.Itoa(r.Calls))
			}
			if err != nil {
				return fmt.Errorf("nothing was restarted or powered off (restart anyway and poweroff anyway do not wait): %w", err)
			}
			if shutdown.ForcedLately(j.Root, j.Now()) {
				j.say("another command ended the wait: what it asked for is done, restart or poweroff")
				return nil
			}
		}
		if goingDown() {
			return nil
		}
		if err := j.run(ctx, "systemctl", "--no-block", how); err != nil {
			if aerr := j.run(ctx, "osbc-maint", "shutdown-abort"); aerr != nil {
				j.say("new calls may still be refused (maintenance resume takes them again): %v", aerr)
			}
			return err
		}
		return nil
	}
}

// tool is a command that is one program with fixed arguments.
func tool(prog string, args ...string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error { return j.run(ctx, prog, args...) }
}

const longRun = 26 * time.Hour

func long(prog string, args ...string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		return j.Run(ctx, Proc{Prog: prog, Args: args, Out: j.out, Actor: j.who.plain, Limit: longRun})
	}
}

// ---- show ----------------------------------------------------------------------------------------

type unitState struct{ active, sub, enabled string }

func (e *Env) units(ctx context.Context) (map[string]unitState, error) {
	args := []string{"show", "--property=Id,ActiveState,SubState,UnitFileState"}
	for _, s := range console.Services {
		args = append(args, s.Unit)
	}
	out, err := e.output(ctx, "systemctl", args...)
	if err != nil {
		return nil, err
	}
	m := map[string]unitState{}
	for _, block := range strings.Split(out, "\n\n") {
		var id string
		var u unitState
		for _, l := range strings.Split(block, "\n") {
			k, v, _ := strings.Cut(l, "=")
			switch k {
			case "Id":
				id = v
			case "ActiveState":
				u.active = v
			case "SubState":
				u.sub = v
			case "UnitFileState":
				u.enabled = v
			}
		}
		m[id] = u
	}
	return m, nil
}

func showServices(ctx context.Context, j *job) error {
	m, err := j.units(ctx)
	if err != nil {
		return err
	}
	for _, s := range console.Services {
		u := m[s.Unit]
		state := u.active
		if state == "" {
			state = "unknown"
		}
		if state == "inactive" && u.enabled != "enabled" {
			state = "off"
		}
		j.say("%-16s %-12s %s", s.Name, state, s.What)
	}
	return nil
}

func showStatus(ctx context.Context, j *job) error {
	if j.exists(TestMarker) {
		j.say("*** TEST SYSTEM: it has a root login. It must never carry real calls. ***")
	}
	if j.exists(bootOpen) {
		j.say("BOOT MENU     it is not the one of the SBC and can be edited: whoever sits at the machine can become root. Install the SBC again from the ISO")
	}
	for _, t := range spool.ReadTrouble(j.path(spool.TroubleFile)) {
		j.say("NOT CHECKED   the system is closed, but not all of it could be checked. It is checked again at each start, and at each upgrade: %s", console.CleanLine(t, 500))
	}
	if j.exists(untilRestart) {
		j.say("RESTART       the system was closed by an upgrade: what was started before, a shell too, goes on with its old rights until the SBC is restarted")
	}
	for _, k := range j.keyList().Keys {
		if k.User != "" {
			j.say("SSH KEY       one key is with osbcadmin and with the user %s: it opens as osbcadmin, with every right. See console key list", k.User)
		}
	}
	if l := spool.ReadTrouble(j.path(spool.StuckFile)); len(l) != 0 {
		j.say("NOT TAKEN BACK  %s", console.CleanLine(strings.Join(l, " "), 500))
	}
	if w, there, err := j.journal(); there && err == nil && w.Made != 0 && !w.Undo {
		j.say("CHANGE WAITS  a change waits for config confirm from a new login until %s, and is taken back without it", w.Deadline.UTC().Format("15:04 UTC"))
	} else if there && !j.exists(spool.StuckFile) {
		j.say("CHANGE        an earlier change has not come to its end: the console takes it back within some minutes")
	}
	if out, err := j.output(ctx, "osbc-api", "version"); err == nil {
		first, _, _ := strings.Cut(out, "\n")
		j.say("Release       %s", first)
	}
	if h, err := os.Hostname(); err == nil {
		j.say("Host name     %s", h)
	}
	j.say("Time          %s", j.Now().UTC().Format("2006-01-02 15:04:05 UTC"))
	_ = haStatus(ctx, j)
	_ = maintenanceStatus(ctx, j)
	if st, err := sigstatus.Read(j.path(sigstatus.DefaultFile), j.Now()); err == nil {
		j.say("Signalling    %s", st.Kamailio.State)
		if st.Relay.Present {
			j.say("Media         %s", st.Relay.State)
		}
		if st.Dialogs != nil {
			j.say("Calls         %d", st.Dialogs.Count)
		}
		if st.Ports != nil {
			j.say("Media ports   %d%% in use", st.Ports.Percent)
		}
	} else {
		j.say("Signalling    not known: the last state is old or missing")
	}
	m, err := j.units(ctx)
	if err != nil {
		return err
	}
	bad := 0
	for _, s := range console.Services {
		if m[s.Unit].active == "failed" {
			bad++
			j.say("FAILED        %s (%s): see show logs %s", s.Name, s.What, s.Name)
		}
	}
	if bad == 0 {
		j.say("Services      none has failed")
	}
	return nil
}

func showLogs(ctx context.Context, j *job) error {
	s, ok := console.ServiceByName(j.args["service"])
	if !ok {
		return errors.New("there is no such service")
	}
	lines := j.args["lines"]
	if lines == "" {
		lines = "100"
		if j.args["since"] != "" {
			lines = "5000"
		}
	}
	args := []string{"--no-pager", "--quiet", "--output=short-iso", "--utc", "--unit=" + s.Unit, "--lines=" + lines}
	for _, w := range []string{"since", "until"} {
		if v := j.args[w]; v != "" {
			t, err := console.Moment(v, j.Now())
			if err != nil {
				return err
			}
			args = append(args, "--"+w+"=@"+strconv.FormatInt(t.Unix(), 10))
		}
	}
	limit := 5 * time.Minute
	if j.args["follow"] != "" {
		if j.args["until"] != "" {
			return errors.New("until and follow do not go together")
		}
		args = append(args, "--follow")
		limit = 12 * time.Hour
	}
	return j.Run(ctx, Proc{Prog: "journalctl", Args: args, Out: j.out, Limit: limit})
}

func showRoutes(ctx context.Context, j *job) error {
	return errors.Join(j.run(ctx, "ip", "-4", "route", "show", "table", "all", "type", "unicast"), j.run(ctx, "ip", "-6", "route", "show", "table", "all", "type", "unicast"))
}

const noticesDir = "/usr/share/licenses"

func showNotices(_ context.Context, j *job) error {
	of, file := j.args["of"], j.args["file"]
	root, err := os.OpenRoot(j.path(noticesDir))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	list := func(name string) error {
		d, err := root.Open(name)
		if err != nil {
			return errors.New("there is nothing of this name: show notices lists them")
		}
		defer func() { _ = d.Close() }()
		names, err := d.Readdirnames(-1)
		if err != nil {
			return err
		}
		slices.Sort(names)
		for _, n := range names {
			j.say("  %s", n)
		}
		return nil
	}
	switch {
	case of == "" && file != "":
		return errors.New("file needs of: show notices of NAME file FILE")
	case of == "":
		j.say("The software of this SBC is open source: OSBC (AGPL-3.0-only), Kamailio and RTPengine (GPL), and the packages of the base system, each under its own license.")
		j.say("Its source is offered at the address that show version names; NOTICE and THIRD_PARTY_LICENSES.md have the details:")
		j.say("  show notices of osbc file THIRD_PARTY_LICENSES.md")
		j.say("\nThe packages with their license texts (show notices of NAME):")
		return list(".")
	case file == "":
		return list(of)
	}
	f, err := root.Open(filepath.Join(of, file))
	if err != nil {
		return errors.New("there is no file of this name: show notices of NAME lists them")
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, 1<<20)
	n, err := f.Read(b)
	if err != nil {
		return err
	}
	_, err = j.out.Write(b[:n])
	return err
}

// ---- services, maintenance, pair -----------------------------------------------------------------

func serviceRestart(ctx context.Context, j *job) error {
	s, ok := console.ServiceByName(j.args["service"])
	if !ok || !s.Restart {
		return errors.New("this service is not restarted by hand")
	}
	since := j.Now()
	args := []string{"restart", s.Unit}
	if s.Unit == relayUnit { // the calls are nothing without their audio: the signalling service ends them, once the relay is back
		args = []string{"start", bothUnit}
	}
	if err := j.Run(ctx, Proc{Prog: "systemctl", Args: args, Out: j.out, Limit: restartLimit}); err != nil {
		return fmt.Errorf("the service did not start: see show logs %s", s.Name)
	}
	// systemd is content with a unit that it leaves out because its condition is not met, and with a service that ends right after its start
	j.pause(ctx, restartWait)
	if s.Unit == relayUnit {
		sip, _ := console.ServiceByName("signalling")
		if err := errors.Join(j.runs(ctx, s, startWait), j.runs(ctx, sip, startWait)); err != nil {
			return err
		}
	} else if err := j.runs(ctx, s, 0); err != nil {
		return err
	}
	if s.Unit == relayUnit || s.Unit == sipUnit { // started on the installed files: what an earlier change left on other ones is over, for both or for this one
		if err := keepcalls.Restarted(j.path("/"), s.Unit == relayUnit); err != nil {
			j.say("%v", err)
		}
		if r := keepcalls.ReadReportIn(j.Root, since); r != nil {
			for _, l := range r.Lines() {
				j.say("%s", l)
			}
		}
	}
	return nil
}

const (
	relayUnit = "rtpengine.service"
	// bothUnit restarts the media relay and the signalling service, in their order (docs/KEEP-CALLS.md). It does not wait for the starts.
	bothUnit = "osbc-relay-restart.service"
	// restartLimit is longer than the longest stop of a service: the management service ends a commit first (TimeoutStopSec of its unit).
	restartLimit = 36 * time.Minute
	// startWait is how many seconds the two have for their starts, one behind the other.
	startWait = 60
)

// runs says whether a service runs that was restarted. One that still starts is asked again, each second, so many times.
func (j *job) runs(ctx context.Context, s console.Service, again int) error {
	out, err := j.output(ctx, "systemctl", "show", "--property=ActiveState,ConditionResult", s.Unit)
	u := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		u[k] = v
	}
	switch state := u["ActiveState"]; {
	case err != nil || state == "":
		return errors.New("the service was restarted, but whether it runs is not known: see show services")
	case state == "active" || state == "reloading":
		j.say("%s is restarted", s.Name)
		return nil
	case again > 0 && ctx.Err() == nil && (state == "activating" || state == "deactivating"):
		j.pause(ctx, time.Second)
		return j.runs(ctx, s, again-1)
	case u["ConditionResult"] == "no":
		return fmt.Errorf("%s is not in use on this SBC: it is not set up, and was not started", s.Name)
	}
	return fmt.Errorf("the service did not start: see show logs %s", s.Name)
}

// restartWait is the time in which a service that cannot run has ended again.
const restartWait = 3 * time.Second

func maintenanceStatus(_ context.Context, j *job) error {
	rec, err := maint.ReadRecord(j.path(filepath.Join(maint.DefaultStateDir, maint.RecordFile)))
	switch {
	case errors.Is(err, fs.ErrNotExist) || (err == nil && rec.Code == 0):
		j.say("Maintenance   the SBC takes calls")
	case err != nil:
		j.say("Maintenance   not known: %s", console.CleanLine(err.Error(), 200))
	default:
		j.say("Maintenance   QUIESCED since %s: new calls get the answer %d", rec.Since.UTC().Format("2006-01-02 15:04 UTC"), rec.Code)
	}
	return nil
}

func quiesce(ctx context.Context, j *job) error {
	code := j.args["answer"]
	if code == "" {
		code = "503"
	}
	if err := j.run(ctx, "osbc-maint", "quiesce", "-code", code); err != nil {
		return err
	}
	j.say("New calls are refused. The calls that are up go on: show status counts them. Take calls again with maintenance resume.")
	return nil
}

var lastPacketRe = regexp.MustCompile(`last packet at the release: (never|[0-9TZ:-]{20})`)

// mediaRelease releases one session of the media relay with the phrase that a person typed; osbc-maint makes every check.
func mediaRelease(ctx context.Context, j *job) error {
	if j.secret != relay.ConfirmRelease && j.secret != relay.ConfirmReleaseEmergency {
		return errors.New("that is not the phrase: nothing was released")
	}
	j.found("confirmed", j.secret)
	said := capped{w: &bytes.Buffer{}, left: 64 << 10}
	err := j.Run(ctx, Proc{Prog: "osbc-maint", Args: []string{"release-session", "-call-id", j.args["call-id"], "-confirm", j.secret, "-seen", j.args["seen"]},
		Out: io.MultiWriter(j.out, &said), Actor: j.who.plain, Limit: time.Minute})
	// what the helper says the session's last packet was goes into the record
	if m := lastPacketRe.FindStringSubmatch(said.w.(*bytes.Buffer).String()); m != nil {
		j.found("last_packet_at_release", m[1])
	}
	return err
}

func (e *Env) haNode() (ha.NodeStatus, bool, error) {
	if !e.exists("/etc/osbc-ha-runtime/runtime.json") {
		return ha.NodeStatus{}, false, nil
	}
	uid, _, err := e.UID("osbc-ha")
	if err != nil {
		return ha.NodeStatus{}, true, err
	}
	st, _, err := ha.ReadNode(e.path("/run/osbc-ha/status.json"), e.Now(), uid)
	return st, true, err
}

const haLeft = spool.LeftPairFile

func haStatus(_ context.Context, j *job) error {
	st, pair, err := j.haNode()
	switch {
	case !pair:
		j.say("Pair          this SBC is a single node")
		return nil
	case j.exists(haLeft):
		j.say("Pair          this node LEFT the pair (ha leave): ha join brings it back")
		return nil
	case err != nil || st.Role == "":
		j.say("Pair          the role of this node is not known: see show logs ha")
		return nil //nolint:nilerr // that is the answer
	}
	j.say("Pair          this node is %s", st.Role)
	uid, _, err := j.UID("osbc-ha")
	if err != nil {
		return nil //nolint:nilerr // the role is what matters
	}
	if _, conds, err := ha.ReadNode(j.path("/run/osbc-ha/status.json"), j.Now(), uid); err == nil {
		for _, c := range conds {
			j.say("              %s: %s", c.ID, c.Detail)
		}
	}
	return nil
}

func haSwitchover(ctx context.Context, j *job) error { return askSwitchover(ctx, j) }

// haSwitchoverAnyway is haSwitchover with the phrase that the refusal named and a person typed. It is recorded as the API records it.
func haSwitchoverAnyway(ctx context.Context, j *job) error {
	if !ha.IsAudioPhrase(j.secret) {
		return errors.New("that is not the phrase that the refusal of ha switchover named: nothing was done")
	}
	j.found("confirmed", j.secret)
	return askSwitchover(ctx, j, j.secret)
}

func askSwitchover(ctx context.Context, j *job, phrase ...string) error {
	var said bytes.Buffer
	p := Proc{Prog: "helper", Args: append([]string{"as-api", "switchover"}, phrase...), Out: io.MultiWriter(j.out, &said), User: "osbc", Actor: j.who.plain, Limit: time.Minute}
	if err := j.Run(ctx, p); err != nil {
		if strings.Contains(said.String(), `confirm with "`) {
			j.say("To do that here: ha switchover anyway, and type the phrase when it asks.")
		}
		return err
	}
	j.say("The switchover is asked for: ha status shows the role in a few seconds.")
	return nil
}

// haTakeover is the place of the takeover by hand: osbc-ha takeover checks the sentence and asks the running service, which has the same refusals as for the web page.
func haTakeover(ctx context.Context, j *job) error {
	return j.Run(ctx, Proc{Prog: "osbc-ha", Args: []string{"takeover", "-confirm", j.secret}, Out: j.out, Actor: j.who.plain, Limit: 10 * time.Minute})
}

// haKey works on the key as the user of the HA service: the folder of the key is that user's, and root does not write into it.
func haKey(what string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		if err := j.Run(ctx, Proc{Prog: "helper", Args: []string{"as-ha", what}, Stdin: j.secret, Out: j.out, User: "osbc-ha", Limit: time.Minute}); err != nil {
			return err
		}
		if what != "show" {
			j.say("Restart the pair service when both nodes have the same key: service restart ha")
		}
		return nil
	}
}

func haLeave(ctx context.Context, j *job) error {
	if err := j.writeFile(haLeft, []byte("left with ha leave at "+j.Now().UTC().Format(time.RFC3339)+"\n"), 0o644, ""); err != nil {
		return err
	}
	// the unit does not start while the file is there, whatever a commit or a restart of the SBC asks for
	if err := j.Run(ctx, Proc{Prog: "systemctl", Args: []string{"stop", "osbc-ha.service"}, Out: j.out, Limit: 5 * time.Minute}); err != nil {
		return err
	}
	j.say("This node has left the pair and stays out of it. The pair stays in its configuration: ha join brings it back.")
	return nil
}

func haJoin(ctx context.Context, j *job) error {
	if err := os.Remove(j.path(haLeft)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !j.exists("/etc/osbc-ha-runtime/runtime.json") {
		return errors.New("the configuration of this SBC has no pair")
	}
	return j.run(ctx, "systemctl", "start", "osbc-ha.service")
}

// ---- upgrade -------------------------------------------------------------------------------------

const uploadSpool = "/var/spool/osbc-upgrade"

func upgradeStatus(ctx context.Context, j *job) error {
	if err := j.run(ctx, "osbc-api", "version"); err != nil {
		return err
	}
	st, err := (&upgradeweb.Stager{Dir: j.path(uploadSpool)}).Status()
	if err != nil || st.State == upgradeweb.StateNone {
		j.say("No upgrade was asked for in the web interface or with upload.")
	} else {
		j.say("Last request  %s: %s %s", st.Op, st.State, st.Detail)
		for _, l := range st.Output {
			j.say("  %s", l)
		}
	}
	if m, err := (&upgradeweb.Stager{Dir: j.path(uploadSpool)}).Medium(); err == nil {
		j.say("Uploaded      an image of %d MB, SHA-256 %s", m.Size>>20, m.SHA256)
	}
	// the lines name people, addresses and errors: they are for whoever may see the logs
	if logs, _ := console.Find([]string{"show", "logs"}); logs == nil || !logs.Allowed(j.who.role) {
		return nil
	}
	// the last run, whoever started it: only root's lines, since anybody can log under this name
	j.say("Last events of upgrades in the journal:")
	return j.run(ctx, "journalctl", "--no-pager", "--quiet", "--output=short-iso", "--utc", "--identifier=osbc-upgrade", "--identifier=osbc-upgrade-rescue", "--lines=20", "_UID=0")
}

// forcedUpgrade says whether a call is a forced upgrade: it needs the phrase of its risks (upgrade.ForcePhrase).
func forcedUpgrade(call console.Call) bool {
	return strings.HasPrefix(call.Command.Name, "upgrade apply ") && call.Args["anyway"] != ""
}

// accepted is the phrase that the person typed to force this upgrade, checked before the command ran; empty: not forced.
func (j *job) accepted() string {
	if j.args["anyway"] != "" {
		return upgrade.ForcePhrase
	}
	return ""
}

// sourceEnv tells a program where the login came from, for its record.
func (j *job) sourceEnv() []string { return []string{"OSBC_SOURCE=" + j.source} }

func upgradeArgs(op, dir, accepted string) []string {
	args := []string{op, "-iso", dir}
	if op == "apply" {
		args = append(args, "-drain-wait", "30m")
		if accepted != "" {
			args = append(args, "-force", "-accept", accepted)
		}
	}
	return args
}

func upgradeUSB(op string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		dev, err := j.findRelease(ctx)
		if err != nil {
			return err
		}
		return j.withMedium(ctx, dev, true, func(dir string) error {
			return j.Run(ctx, Proc{Prog: "osbc-upgrade", Args: upgradeArgs(op, dir, j.accepted()), Env: j.sourceEnv(), Out: j.out, Actor: j.who.plain, Limit: longRun})
		})
	}
}

func asAPIUpgrade(op, accepted string) []string {
	args := []string{"as-api", "upgrade-" + op}
	if accepted != "" {
		args = append(args, accepted)
	}
	return args
}

// upgradeUpload asks the helper of the web upgrade, the way the management service does and as its user, and shows what it says.
func upgradeUpload(op string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		var id strings.Builder
		if err := j.Run(ctx, Proc{Prog: "helper", Args: asAPIUpgrade(op, j.accepted()), Env: j.sourceEnv(), Actor: j.who.plain, Out: &id, User: "osbc", Limit: time.Minute}); err != nil {
			return errors.New(strings.TrimSpace(id.String()))
		}
		want := strings.TrimSpace(id.String())
		j.say("The request is made. upgrade status shows it too.")
		s := &upgradeweb.Stager{Dir: j.path(uploadSpool)}
		for end := j.Now().Add(longRun); j.Now().Before(end); {
			if st, err := s.Status(); err == nil && st.ID == want && st.State != upgradeweb.StateRunning {
				for _, l := range st.Output {
					j.say("  %s", l)
				}
				if st.State == upgradeweb.StateFailed {
					return errors.New(st.Detail)
				}
				j.say("%s", st.Detail)
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		return errors.New("there is no answer")
	}
}

// ---- license, time, disk, audit ------------------------------------------------------------------

const licenseFile = "/etc/osbc-license/license.lic"

func (j *job) installLicense(ctx context.Context, b []byte) error {
	if err := j.takeLicense(ctx, b); err != nil {
		return err
	}
	j.say("The license is in place. It counts at once for new calls, and for the configuration at the next commit.")
	return nil
}

func (j *job) takeLicense(ctx context.Context, b []byte) error {
	// the file is checked by the program that uses it, before it takes the place of the one that is there
	const try = "/etc/osbc-license/.new.lic"
	if err := j.writeFile(try, b, 0o644, ""); err != nil {
		return err
	}
	defer func() { _ = os.Remove(j.path(try)) }()
	if err := j.run(ctx, "osbc-license", "show", "-file", j.path(try)); err != nil {
		return errors.New("this license was refused: nothing was changed")
	}
	return j.writeFile(licenseFile, b, 0o644, "")
}

func licensePaste(ctx context.Context, j *job) error {
	return j.installLicense(ctx, []byte(strings.TrimSpace(j.paste)+"\n"))
}

func licenseUSB(ctx context.Context, j *job) error {
	b, err := j.fromUSB(ctx, j.args["file"], 64<<10)
	if err != nil {
		return err
	}
	return j.installLicense(ctx, b)
}

func timeShow(ctx context.Context, j *job) error {
	j.say("The time of this SBC is %s", j.Now().UTC().Format("2006-01-02 15:04:05 UTC"))
	return errors.Join(j.run(ctx, "chronyc", "-n", "tracking"), j.run(ctx, "chronyc", "-n", "sources"))
}

func timeSet(ctx context.Context, j *job) error {
	t, err := console.Moment(j.args["time"], j.Now())
	if err != nil {
		return err
	}
	if err := j.SetClock(t); err != nil {
		return err
	}
	if err := j.run(ctx, "hwclock", "--systohc", "--utc"); err != nil {
		j.say("The clock of the machine could not be set: the time may be wrong after a restart.")
	}
	j.say("The time is %s. The time servers correct it as soon as they are reached.", t.Format("2006-01-02 15:04:05 UTC"))
	return nil
}

const sealKey = "/root/journal-verification-key"

func logdiskList(ctx context.Context, j *job) error {
	if err := j.run(ctx, "lsblk", "--nodeps", "--output", "NAME,SIZE,MODEL,SERIAL,TRAN"); err != nil {
		return err
	}
	b, err := j.readFile("/etc/fstab", 1<<20)
	if err != nil {
		return err
	}
	if strings.Contains(string(b), " /var/log/journal ") {
		j.say("The logs are on a disk of their own.")
	} else {
		j.say("The logs are on the disk of the system.")
	}
	return nil
}

func logdiskUse(ctx context.Context, j *job) error {
	return j.Run(ctx, Proc{Prog: "osbc-logdisk", Args: []string{"/dev/" + j.args["disk"]}, Out: j.out, Limit: time.Hour})
}

func logdiskKeyShow(_ context.Context, j *job) error {
	b, err := j.readFile(sealKey, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("the key is not on this SBC any more")
	}
	if err != nil {
		return err
	}
	j.say("%s", strings.TrimSpace(string(b)))
	j.say("Keep it away from this SBC, then delete it here: logdisk key delete")
	return nil
}

func logdiskKeyDelete(_ context.Context, j *job) error {
	if err := os.Remove(j.path(sealKey)); err != nil {
		return errors.New("the key is not on this SBC any more")
	}
	j.say("The key is deleted.")
	return nil
}

func auditRead(what string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		return j.asService(ctx, "", 10*time.Minute, "osbc-audit", what)
	}
}

func auditPrune(ctx context.Context, j *job) error {
	return j.withoutAPI(ctx, func() error {
		return j.asService(ctx, "", 10*time.Minute, "osbc-audit", "prune", "-keep", j.args["keep"], "-yes")
	})
}

// auditForwardAgain drops the position of the forwarder, with which it refuses a log that is not the one it knew.
func auditForwardAgain(ctx context.Context, j *job) error {
	const state = "/var/lib/osbc/forward.state"
	if !j.exists(state) {
		return errors.New("nothing was forwarded yet")
	}
	if err := j.withoutAPI(ctx, func() error { return os.Remove(j.path(state)) }); err != nil {
		return err
	}
	j.say("The audit log is sent again from its oldest record. The collector gets records twice: their numbers tell them apart.")
	return nil
}

// withoutAPI stops the management service, which owns the user store, the configuration and the audit log while it runs, and starts it again whatever happened.
func (j *job) withoutAPI(ctx context.Context, f func() error) (err error) {
	if err := j.Run(ctx, Proc{Prog: "systemctl", Args: []string{"stop", apiUnit}, Out: j.out, Limit: restartLimit}); err != nil {
		return errors.New("the web interface could not be stopped: nothing was changed")
	}
	defer func() {
		if !j.exists(apiConf) {
			return
		}
		if serr := j.Run(context.WithoutCancel(ctx), Proc{Prog: "systemctl", Args: []string{"start", apiUnit}, Out: j.out, Limit: 5 * time.Minute}); serr != nil {
			err = errors.Join(err, errors.New("the web interface did not start again: see show logs api"))
		}
	}()
	return f()
}

func userList(ctx context.Context, j *job) error {
	return j.withoutAPI(ctx, func() error { return j.asService(ctx, "", time.Minute, "osbc-api", "user", "list") })
}

func userReset(ctx context.Context, j *job) error {
	err := j.withoutAPI(ctx, func() error {
		return j.asService(ctx, j.secret+"\n", time.Minute, "osbc-api", "user", "reset", "-name", j.args["user"])
	})
	if err == nil {
		j.say("The new password works once: the user has to choose another one at the next login. Their SSH keys are removed.")
	}
	return err
}

// ---- osbcadmin -----------------------------------------------------------------------------------

func consolePassword(ctx context.Context, j *job) error {
	if strings.ContainsAny(j.secret, ":\n\r\x00") || len(j.secret) < 12 {
		return errors.New("the password needs at least 12 characters, and no ':'")
	}
	if err := j.Run(ctx, Proc{Prog: "chpasswd", Stdin: AdminUser + ":" + j.secret + "\n", Out: j.out, Limit: time.Minute}); err != nil {
		return err
	}
	j.say("The password of %s on the local console is changed. SSH takes keys only.", AdminUser)
	return nil
}
