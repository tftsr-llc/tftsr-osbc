// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// The limits of a capture.
const (
	MaxCaptureSeconds = 600
	MaxCaptureBytes   = 32 << 20
)

// Param is one argument. With Word it is optional and follows that word (or is only the word, when Kind is empty); without it, it is required and has its place.
type Param struct{ Name, Word, Kind string }

// Who may use a command: a permission of the web interface, or one of these for what the web interface does not have.
const (
	anyone       = auth.PermMaintenanceRead // every role has it
	adminOnly    = auth.PermFiles           // only an administrator has it
	operatorOnly = auth.PermTrace           // operators and administrators
)

// Asks is what the console asks for beside the line, never shown and never in the audit log.
type Asks string

// What a command can ask.
const (
	AskNothing     Asks = ""
	AskNewPassword Asks = "password"   // twice
	AskNewPhrase   Asks = "passphrase" // twice, of a backup
	AskPhrase      Asks = "phrase"     // once, of a backup
	AskKey         Asks = "key"        // the key of the pair
	AskTakeover    Asks = "takeover"   // the sentence that says the other node is off
	AskSwitchover  Asks = "switchover" // the phrase that the refusal of a switchover named
	AskRelease     Asks = "release"    // the phrase that says the audio of a session is cut
)

// Command is an entry of the table.
type Command struct {
	Name   string
	Params []Param
	Help   string
	Perm   auth.Permission
	// Warning is what the operator confirms before the command runs: with y, or with the word confirm at the end of the line.
	Warning string
	Asks    Asks
	// Paste says that the command takes a text: lines pasted at the prompt, or the standard input of ssh.
	Paste bool
	// WithLogin says that the command ends when the login ends or Ctrl-C is pressed; every other one goes on to its end.
	WithLogin bool
	// Local commands are the login program's own and never reach the helper.
	Local bool
	Check func(map[string]string) error
}

// Groups are the first words, in the order help shows them.
var Groups = []struct{ Name, What string }{
	{"show", "what the SBC is and does"}, {"service", "restart a service"}, {"maintenance", "refuse new calls, take calls again"}, {"media", "sessions of the media relay without a call"}, {"upgrade", "a new release"},
	{"license", "the license"}, {"ha", "the pair of nodes"}, {"certificate", "the certificate of the web interface"}, {"user", "the users of the web interface"},
	{"config", "the configuration of the SBC"}, {"backup", "an encrypted backup on a USB medium"}, {"network", "repair when the web interface cannot be reached"},
	{"net", "network tools"}, {"time", "the clock"}, {"logdisk", "a disk of its own for the logs"}, {"audit", "the audit log"}, {"logship", "the logs of the system to a collector (OpenTelemetry)"},
	{"support", "an encrypted bundle for the support"}, {"console", "the password, the SSH keys and the keyboard of osbcadmin"},
}

func p(name, kind string) Param { return Param{Name: name, Kind: kind} }
func o(word, kind string) Param { return Param{Name: word, Word: word, Kind: kind} }
func flag(word string) Param    { return Param{Name: word, Word: word} }
func ps(list ...Param) []Param  { return list }

// Table is every command there is.
var Table = []*Command{
	{Name: "help", Help: "the commands; help GROUP or help COMMAND shows more", Perm: anyone, Local: true},
	{Name: "exit", Help: "end the login", Perm: anyone, Local: true},
	{Name: "setup", Help: "set up an SBC that was started from the virtual machine image and has no configuration yet", Perm: adminOnly, Paste: true},

	{Name: "show alarms", Help: "the alarms that are active now", Perm: auth.PermStatusRead},
	{Name: "show status", Help: "the state of the SBC: release, role, services, calls, disk, clock", Perm: auth.PermStatusRead},
	{Name: "show services", Help: "every service and its state", Perm: auth.PermStatusRead},
	{Name: "show logs", Params: ps(p("service", "service"), o("lines", "lines"), o("since", "moment"), o("until", "moment"), flag("follow")), Help: "the log of a service; follow shows new lines until Ctrl-C", Perm: adminOnly, WithLogin: true},
	{Name: "show version", Help: "the release", Perm: anyone},
	{Name: "show links", Help: "the network links", Perm: auth.PermConfigRead},
	{Name: "show addresses", Help: "the addresses of the links", Perm: auth.PermConfigRead},
	{Name: "show routes", Help: "the routes", Perm: auth.PermConfigRead},
	{Name: "show ports", Help: "the ports the SBC listens on", Perm: auth.PermConfigRead},
	{Name: "show firewall", Help: "the firewall rules that are loaded", Perm: auth.PermConfigRead},
	{Name: "show disk", Help: "the room on the disks", Perm: auth.PermStatusRead},
	{Name: "show media", Help: "the USB media and discs the SBC sees", Perm: adminOnly},
	{Name: "show notices", Params: ps(o("of", "notice"), o("file", "notice")), Help: "the licenses and notices of the open source software in this product, and where its source is offered", Perm: anyone},

	{Name: "service restart", Params: ps(p("service", "restarts"), flag("anyway")), Help: "restart a service, and say whether it runs afterwards; anyway, with the phrase that a refusal named, restarts ha or media although calls lose their audio", Perm: adminOnly, Warning: "The service restarts now."},

	{Name: "maintenance status", Help: "whether the SBC takes calls", Perm: auth.PermMaintenanceRead},
	{Name: "maintenance quiesce", Params: ps(o("answer", "code")), Help: "refuse new calls and let the ones that are up go on (drain)", Perm: auth.PermMaintenance, Warning: "THIS SBC WILL REFUSE EVERY NEW CALL, 911 CALLS TOO, until maintenance resume."},
	{Name: "maintenance resume", Help: "take calls again", Perm: auth.PermMaintenance},

	{Name: "media sessions", Help: "the sessions of the media relay without a call that stay, with their age, last packet and ports", Perm: anyone},
	{Name: "media release", Params: ps(p("call-id", "session"), p("seen", "seen")), Help: "release one of them (media sessions lists them, with its SEEN mark), which cuts its audio if it is in use; a session of a call is ended with calls end instead", Perm: auth.PermMaintenance, Asks: AskRelease,
		Warning: "THE AUDIO OF THIS SESSION IS CUT if it is still in use. If media sessions says EMERGENCY, a 911 caller and the dispatcher may stop hearing each other. No EMERGENCY mark does not prove that the call is not a 911 call."},

	{Name: "upgrade status", Help: "the release that runs, and what the last upgrade did; an admin also sees the last journal lines of upgrades", Perm: auth.PermStatusRead},
	{Name: "upgrade verify usb", Help: "check the release on the USB medium or disc; changes nothing", Perm: auth.PermUpgrade},
	{Name: "upgrade verify upload", Help: "check the release that was uploaded in the web interface; changes nothing", Perm: auth.PermUpgrade},
	{Name: "upgrade apply usb", Params: ps(flag("anyway")), Help: "install the release from the USB medium or disc; anyway forces it: it goes on although it cannot be known whether the media relay carries audio, once you accept the risks with their phrase", Perm: auth.PermUpgrade, Warning: "The SBC is quiesced, waits up to 30 minutes for the calls to end, installs the release and restarts its services. New calls are refused meanwhile."},
	{Name: "upgrade apply upload", Params: ps(flag("anyway")), Help: "install the release that was uploaded in the web interface; anyway forces it: it goes on although it cannot be known whether the media relay carries audio, once you accept the risks with their phrase", Perm: auth.PermUpgrade, Warning: "The SBC is quiesced, waits up to 30 minutes for the calls to end, installs the release and restarts its services. New calls are refused meanwhile."},
	{Name: "upgrade recover", Params: ps(flag("anyway")), Help: "finish or take back an upgrade that was interrupted; anyway goes on, with the phrase that a refusal named, although calls lose their audio", Perm: auth.PermUpgrade, Warning: "The services of the SBC restart."},

	{Name: "license show", Help: "the license and what it allows", Perm: auth.PermStatusRead},
	{Name: "license host-id", Help: "the id a license is made for", Perm: auth.PermStatusRead},
	{Name: "license install paste", Help: "put a license in place: paste the text of the file", Perm: auth.PermLicenseManage, Paste: true},
	{Name: "license install usb", Params: ps(p("file", "file")), Help: "put a license in place from a USB medium", Perm: auth.PermLicenseManage},

	{Name: "ha status", Help: "the role of this node and what it knows of the other one", Perm: auth.PermStatusRead},
	{Name: "ha switchover", Help: "hand the active role to the other node", Perm: auth.PermMaintenance, Warning: "The active role goes to the other node, with the calls that are up."},
	{Name: "ha switchover anyway", Help: "hand the active role over although calls lose their audio: asks for the phrase that ha switchover named when it refused", Perm: auth.PermMaintenance, Asks: AskSwitchover, Warning: "The active role goes to the other node. CALLS WHOSE MEDIA THE OTHER NODE DOES NOT HAVE LOSE THEIR AUDIO."},
	{Name: "ha takeover", Help: "make this node active when the other one is dead and cannot be powered off by the SBC", Perm: auth.PermMaintenance, Asks: AskTakeover, Warning: "If the other node still runs, TWO ACTIVE NODES BREAK EVERY CALL. Go on only when it is powered off."},
	{Name: "ha key create", Help: "make a new key of the pair on this node", Perm: adminOnly, Warning: "The other node needs the same key: until it has it the nodes do not hear each other."},
	{Name: "ha key show", Help: "show the key of the pair once, to enter it on the other node", Perm: adminOnly, Warning: "The key is shown on this screen. Whoever has it can act as a node of the pair."},
	{Name: "ha key enter", Help: "enter the key that the other node shows", Perm: adminOnly, Asks: AskKey},
	{Name: "ha leave", Params: ps(flag("anyway")), Help: "stop the pair service of this node, so that it stays off; anyway goes on, with the phrase that a refusal named, although calls lose their audio", Perm: adminOnly, Warning: "This node leaves the pair and stays out of it, also after a restart, until ha join. IF IT IS THE ACTIVE NODE AND NO HEALTHY STANDBY TAKES THEM, THE CALLS THAT ARE UP END and new ones are not taken."},
	{Name: "ha join", Help: "start the pair service of this node again", Perm: adminOnly},

	{Name: "certificate show", Help: "the certificate of the web interface, as text to import in a browser or in osbc-cli", Perm: anyone},
	{Name: "certificate check", Help: "whether the certificate fits its key, its names and the date", Perm: auth.PermConfigRead},
	{Name: "certificate request", Params: ps(o("names", "names")), Help: "make a request for your certificate authority", Perm: auth.PermFiles},
	{Name: "certificate self-signed", Params: ps(o("names", "names")), Help: "make a certificate signed by itself and use it", Perm: auth.PermFiles, Warning: "The web interface restarts, and every browser has to accept the new certificate."},
	{Name: "certificate install paste", Help: "use a certificate: paste its text and the text of its issuers (its key stays the one of the request)", Perm: auth.PermFiles, Paste: true, Warning: "The web interface restarts."},
	{Name: "certificate install usb", Params: ps(p("certificate", "file"), o("key", "file")), Help: "use a certificate, and its key, from a USB medium", Perm: auth.PermFiles, Warning: "The web interface restarts."},

	{Name: "user list", Help: "the users of the web interface", Perm: auth.PermUsersManage, Warning: "The web interface is stopped for a few seconds."},
	{Name: "user reset", Params: ps(p("user", "user")), Help: "give a user a new password when nobody can log in to do it", Perm: auth.PermUsersManage, Asks: AskNewPassword, Warning: "The web interface is stopped for a few seconds, and the user is logged out."},

	{Name: "config versions", Help: "the configurations this SBC had", Perm: auth.PermConfigRead},
	{Name: "config export screen", Help: "show the configuration as a document (no secrets are in it); ssh osbcadmin@SBC config export screen > FILE saves it", Perm: auth.PermConfigRead},
	{Name: "config export usb", Help: "write the configuration to a USB medium", Perm: adminOnly},
	{Name: "config import paste", Params: ps(flag("host-settings"), flag("anyway")), Help: "put a configuration into force; host-settings takes the addresses of the document too; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut", Perm: auth.PermConfigCommit, Paste: true, Warning: "The configuration of the SBC is replaced now."},
	{Name: "config import usb", Params: ps(p("file", "file"), flag("host-settings"), flag("anyway")), Help: "put a configuration into force from a USB medium; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut", Perm: auth.PermConfigCommit, Warning: "The configuration of the SBC is replaced now."},
	{Name: "config rollback", Params: ps(p("version", "version"), flag("anyway")), Help: "go back to an earlier configuration, its network too; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut", Perm: auth.PermConfigCommit, Warning: "The configuration of the SBC is replaced now. If its network differs, this login may end."},
	{Name: "config confirm", Help: "keep a change of the network that was made over SSH: log in again after the change, and confirm it from the new login; without it the change is taken back after nine minutes", Perm: auth.PermConfigCommit},

	{Name: "backup create", Params: ps(flag("save")), Help: "write a backup to a USB medium: configuration, certificates, keys and passwords it uses, encrypted with a passphrase; save keeps it on the SBC for a day instead, to download it in the web interface (page Maintenance)", Perm: adminOnly, Asks: AskNewPhrase},
	{Name: "backup restore", Params: ps(p("file", "file"), flag("host-settings"), flag("other-node"), flag("anyway")), Help: "put a backup back on the machine it was made on, after it was installed again; host-settings takes the addresses of the backup too; other-node takes the backup of another machine, without its license and its password for the power-off of the peer; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut", Perm: adminOnly, Asks: AskPhrase, Warning: "The configuration, certificates and keys of this SBC are replaced by those of the backup, and its services restart."},

	{Name: "network revert", Params: ps(flag("anyway")), Help: "take back at once a change that waits for its confirmation, or that did not come to its end; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut", Perm: adminOnly, Warning: "The network goes back to what it was before the last change."},
	{Name: "network set-address", Params: ps(p("link", "link"), p("address", "prefix"), o("gateway", "address")), Help: "change the address of the management link", Perm: adminOnly, Warning: "The web interface and SSH move to the new address now, and an SSH login ends.", Check: func(a map[string]string) error { return checkGateway(a) }},
	{Name: "network web-address", Params: ps(p("address", "address"), o("port", "port")), Help: "the address (one of the management link) and the port the web interface listens on", Perm: adminOnly, Warning: "The web interface restarts on the new address."},
	{Name: "network web-allow", Params: ps(p("sources", "sources"), flag("without-me")), Help: "the networks that may open the web interface and SSH; without-me takes a list that leaves out the address you come from", Perm: adminOnly, Warning: "Everybody outside these networks is locked out, and the web interface restarts."},

	{Name: "net ping", Params: ps(p("host", "host"), o("count", "count"), o("link", "link")), Help: "send echo requests to a host", Perm: operatorOnly, WithLogin: true},
	{Name: "net trace-route", Params: ps(p("host", "host"), o("link", "link")), Help: "show the routers on the way to a host", Perm: operatorOnly, WithLogin: true},
	{Name: "net lookup", Params: ps(p("name", "host"), o("type", "record"), o("server", "address"), o("link", "link")), Help: "ask the name servers (DNS)", Perm: operatorOnly, WithLogin: true},
	{Name: "net port-check", Params: ps(p("host", "host"), p("port", "port"), flag("udp"), flag("tls"), flag("sip"), o("link", "link")), Help: "see whether a port of a host answers (TCP; udp, or tls with its certificate)", Perm: operatorOnly, WithLogin: true, Check: checkPortCheck},
	{Name: "net sip-check trunk", Params: ps(p("trunk", "trunk")), Help: "send one SIP OPTIONS to a trunk of the configuration", Perm: operatorOnly, WithLogin: true},
	{Name: "net sip-check host", Params: ps(p("host", "host"), o("port", "port"), o("transport", "transport"), o("link", "link")), Help: "send one SIP OPTIONS to a host (UDP unless told otherwise)", Perm: operatorOnly, WithLogin: true},
	{Name: "net scan", Params: ps(p("target", "target"), p("ports", "ports"), flag("udp"), o("link", "link")), Help: "see which ports of a host or a small network answer", Perm: adminOnly, WithLogin: true, Check: checkScan,
		Warning: "A scan can set off the security systems of the network it goes to. Scan only what you may scan."},
	{Name: "net capture", Params: ps(p("link", "link"), o("host", "address"), o("port", "port"), o("protocol", "protocol"), o("seconds", "seconds"), flag("save")), Help: "show the packets of a link: headers and SIP, never the audio or a key; save keeps a file for a day, to download it in the web interface (page Maintenance) or to copy it to USB", Perm: adminOnly, WithLogin: true},
	{Name: "net capture-list", Help: "the captures that were saved (each is deleted after 24 hours)", Perm: adminOnly},
	{Name: "net capture-export", Params: ps(p("file", "file")), Help: "copy a saved capture to a USB medium", Perm: adminOnly},
	{Name: "net capture-delete", Params: ps(p("file", "file")), Help: "delete a saved capture", Perm: adminOnly},

	{Name: "time show", Help: "the clock and its time servers (which are fixed by the license)", Perm: auth.PermStatusRead},
	{Name: "time sync", Help: "set the clock from the time servers at once", Perm: adminOnly, Warning: "The clock jumps."},
	{Name: "time set", Params: ps(p("time", "clock")), Help: "set the clock by hand (UTC), when no time server can be reached", Perm: adminOnly, Warning: "The clock jumps. A wrong clock breaks certificates, the license and the records of the calls."},

	{Name: "logdisk list", Help: "the disks, and which one holds the logs", Perm: adminOnly},
	{Name: "logdisk use", Params: ps(p("disk", "disk")), Help: "put the logs on a disk of their own", Perm: adminOnly, Warning: "EVERYTHING ON THE DISK IS ERASED."},
	{Name: "logdisk key show", Help: "show the key that proves that the journal was not changed, to keep it elsewhere", Perm: adminOnly, Warning: "The key is shown on this screen."},
	{Name: "logdisk key delete", Help: "delete that key from the SBC, once it is kept elsewhere", Perm: adminOnly, Warning: "The SBC does not show the key again."},

	{Name: "audit verify", Help: "check that the audit log was not changed", Perm: auth.PermAuditRead},
	{Name: "audit segments", Help: "the files of the audit log", Perm: auth.PermAuditRead},
	{Name: "audit anchor", Help: "the number and the mark of the newest record: kept elsewhere, they show later that the log was not put back", Perm: auth.PermAuditRead},
	{Name: "audit forward-again", Help: "send the audit log to its collector from the oldest record on, after the forwarding stopped because the log was put back or replaced", Perm: adminOnly, Warning: "Use audit verify first: the forwarding stops when somebody changed the log. The web interface is stopped for a few seconds."},
	{Name: "audit prune", Params: ps(p("keep", "segments")), Help: "delete the oldest files of the audit log and keep this many", Perm: adminOnly, Warning: "The oldest records are deleted for good, and the web interface is stopped for a few seconds."},

	{Name: "audit collector set", Params: ps(p("host", "host"), p("port", "port"), o("ca", "file"), o("certificate", "file"), o("key", "file")), Help: "send every audit record to a syslog collector over TLS; the files of its authority and of a client certificate come from a USB medium", Perm: adminOnly, Warning: "The web interface restarts.", Check: checkCollector},
	{Name: "audit collector off", Help: "stop sending the audit log to a collector", Perm: adminOnly, Warning: "The web interface restarts."},

	{Name: "logship show", Help: "where the logs are sent", Perm: adminOnly},
	{Name: "logship install usb", Help: "send the logs to a collector: takes logship.json and the files it names from a USB medium", Perm: adminOnly, Warning: "The logs can hold numbers and addresses of callers. Send them only to a collector of yours."},
	{Name: "logship off", Help: "stop sending the logs, and delete the settings and the secret of the collector", Perm: adminOnly, Warning: "The logs stay on this SBC only."},

	{Name: "support contents", Help: "what an encrypted support bundle holds, and what it never holds", Perm: auth.PermSupport},
	{Name: "support make", Params: ps(o("hours", "hours"), o("call-id", "call-id")), Help: "make an encrypted support bundle of this node, of the last 2 hours unless hours says otherwise; it holds telephone numbers and locations of callers, and only the support of the maker can open it; Ctrl-C ends the waiting, not the bundle", Perm: auth.PermSupport, WithLogin: true},
	{Name: "support status", Help: "the support bundle of this node and its SHA-256", Perm: auth.PermSupport},
	{Name: "support export", Help: "copy the finished bundle to a USB medium (or download it in the web interface, page Support bundle)", Perm: auth.PermSupport},
	{Name: "support delete", Help: "delete the bundle (it goes by itself after 24 hours)", Perm: auth.PermSupport},

	{Name: "console password", Help: "change the password of osbcadmin on the local console", Perm: adminOnly, Asks: AskNewPassword},
	{Name: "console keyboard list", Help: "the keyboard layouts there are, and the one in use", Perm: adminOnly},
	{Name: "console keyboard set", Params: ps(p("layout", "layout")), Help: "change the layout of the keyboard of this machine", Perm: adminOnly, Warning: "A password typed on this keyboard may come out differently from now on."},
	{Name: "console key list", Help: "the SSH keys of osbcadmin", Perm: adminOnly},
	{Name: "console key add", Help: "add an SSH key of osbcadmin: paste one public key", Perm: adminOnly, Paste: true, Warning: "Whoever has this key can log in as osbcadmin, an administrator. Compare the fingerprint above with the one of your key."},
	{Name: "console key remove", Params: ps(p("number", "index")), Help: "remove an SSH key of osbcadmin", Perm: adminOnly, Warning: "Whoever has only this key can no longer log in."},

	{Name: "restart", Params: ps(flag("anyway")), Help: "restart the SBC once its calls have ended or moved to its standby; anyway does not wait, with the phrase that a refusal named", Perm: adminOnly, Warning: "New calls go to the standby, or are refused (911 included) when there is none. Calls that are still up after the wait (15 minutes unless timers.shutdown_wait_seconds says otherwise) END. While it waits, restart cancel (from another login) stops it. anyway ENDS THEM AT ONCE."},
	{Name: "poweroff", Params: ps(flag("anyway")), Help: "power the SBC off once its calls have ended or moved to its standby; anyway does not wait, with the phrase that a refusal named", Perm: adminOnly, Warning: "New calls go to the standby, or are refused (911 included) when there is none. Calls that are still up after the wait (15 minutes unless timers.shutdown_wait_seconds says otherwise) END. While it waits, poweroff cancel (from another login) stops it. anyway ENDS THEM AT ONCE. Somebody has to power it on again."},
	{Name: "restart cancel", Help: "end a restart that waits for calls: nothing is restarted, and new calls are taken again", Perm: adminOnly},
	{Name: "poweroff cancel", Help: "end a poweroff that waits for calls: nothing is powered off, and new calls are taken again", Perm: adminOnly},
}

const maxNameWords = 3

var byName = func() map[string]*Command {
	m := map[string]*Command{}
	for _, c := range Table {
		m[c.Name] = c
	}
	return m
}()

func (c *Command) option(word string) *Param {
	for i := range c.Params {
		if c.Params[i].Word == word && word != "" {
			return &c.Params[i]
		}
	}
	return nil
}

// Usage is the line of the command with its arguments.
func (c *Command) Usage() string {
	var b strings.Builder
	b.WriteString(c.Name)
	for _, p := range c.Params {
		switch {
		case p.Word == "":
			b.WriteString(" " + strings.ToUpper(p.Name))
		case p.Kind == "":
			b.WriteString(" [" + p.Word + "]")
		default:
			b.WriteString(" [" + p.Word + " " + strings.ToUpper(p.Kind) + "]")
		}
	}
	return b.String()
}

// Allowed says whether a role may use the command.
func (c *Command) Allowed(r auth.Role) bool { return r.Has(c.Perm) }

// Complete gives what the last word of a line may become, for the Tab key.
func Complete(before string, role auth.Role) (start int, candidates []string) {
	start = strings.LastIndexByte(before, ' ') + 1
	done, part := strings.Fields(before[:start]), before[start:]
	seen := map[string]bool{}
	add := func(w string) {
		if strings.HasPrefix(w, part) && !seen[w] {
			seen[w] = true
			candidates = append(candidates, w)
		}
	}
	if len(done) > 0 && done[0] == "help" {
		done = done[1:]
	}
	for _, c := range Table {
		w := strings.Fields(c.Name)
		if len(w) > len(done) && strings.Join(w[:len(done)], " ") == strings.Join(done, " ") && c.Allowed(role) {
			add(w[len(done)])
		}
	}
	if c, rest := Find(done); c != nil && c.Allowed(role) {
		if len(rest) < len(c.Params) && c.Params[len(rest)].Word == "" {
			for _, v := range kinds[c.Params[len(rest)].Kind].list {
				add(v)
			}
			return start, candidates
		}
		if len(rest) > 0 {
			if p := c.option(rest[len(rest)-1]); p != nil && p.Kind != "" {
				for _, v := range kinds[p.Kind].list {
					add(v)
				}
				return start, candidates
			}
		}
		for _, p := range c.Params {
			if p.Word != "" {
				add(p.Word)
			}
		}
		if c.Warning != "" {
			add("confirm")
		}
	}
	return start, candidates
}
