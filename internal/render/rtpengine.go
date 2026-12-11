// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// RTPEngineConfPath is where the generated media relay configuration is installed.
const RTPEngineConfPath = "/etc/rtpengine/rtpengine.conf"

const (
	rtpengineInterfacePlaceholder = "interface = 127.0.0.1\n"
	rtpengineListenPlaceholder    = "listen-ng = 127.0.0.1:22222\n"
	rtpengineListenTCPPlaceholder = "listen-tcp-ng = 127.0.0.1:22222\n"
	rtpengineTimeoutPlaceholder   = "timeout = 3600\nsilent-timeout = 3600\n"
	// the longest wait the SBC itself allows before the ACK of an answered call, in seconds
	ackWaitSeconds = 160
	localRelayHost = "127.0.0.1"
)

// relayHost is the host of the ng socket.
func relayHost(c config.Config) string {
	rest, _ := strings.CutPrefix(c.RTPEngine.Socket, "udp:")
	host, _, _ := strings.Cut(rest, ":")
	return host
}

// LocalRelay reports whether the media relay is this host's own service (its ng socket is on the loopback: "localhost" or an address of
// 127.0.0.0/8): then the SBC writes the relay's configuration and restarts it. A relay somewhere else is configured where it runs, and
// nothing here touches it (a file of the relay's package stays as it is).
func LocalRelay(c config.Config) bool {
	h := relayHost(c)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.To4() != nil && ip.IsLoopback()
}

// rtpengineConf is the media relay's configuration: the packaged one with the media addresses of the configuration on its interface line
// and the port of the ng socket. The addresses are the ones the SBC checks every SDP against (config.RTPEngine.MediaAddresses), so the
// relay and the check cannot disagree. All addresses go on ONE line, separated by ";": the daemon keeps only the last of several
// "interface" lines. A test keeps rtpengineTemplate equal to the packaged file.
func rtpengineConf(c config.Config, sessionPassword string) string {
	port := c.RTPEngine.Socket[strings.LastIndex(c.RTPEngine.Socket, ":")+1:]
	host := relayHost(c)
	if strings.EqualFold(host, "localhost") {
		host = localRelayHost // the daemon is told an address
	}
	ifaces := c.RTPEngine.MediaAddresses
	if realms(c) { // several listen addresses and several media addresses: each media address is a realm of its own, with a name the script refers to
		ifaces = make([]string, len(c.RTPEngine.MediaAddresses))
		for i, a := range c.RTPEngine.MediaAddresses {
			ifaces[i] = realmName(i) + "/" + a
		}
	}
	s := strings.Replace(rtpengineTemplate, rtpengineInterfacePlaceholder, "interface = "+strings.Join(ifaces, ";")+"\n", 1)
	s = strings.Replace(s, rtpengineListenPlaceholder, "listen-ng = "+host+":"+port+"\n", 1)
	s = strings.Replace(s, rtpengineListenTCPPlaceholder, "listen-tcp-ng = "+host+":"+port+"\n", 1) // the same address on TCP (a separate port space)
	// The relay cannot take a timeout per call, so none of its idle timeouts is shorter than the longest call the SBC allows (and 5 minutes
	// more): a call that goes quiet, an emergency call above all, keeps its media session until it ends. They measure the time since the last
	// packet, though, and say nothing about how long a session lives: a session nothing released (a restart of the signalling service lost
	// its dialog) is held for a whole idle timeout after its last packet. So there is also a hard limit on the life of a session, counted
	// from its creation, that is above anything the SBC lets a call do (ringing, the wait for the ACK, the cap on the answered call, and the
	// 5 minutes). A relay on another host keeps the settings of its own package.
	secs := strconv.Itoa(c.Timers.MaxCall() + 300)
	final := strconv.Itoa(c.Timers.Ring() + ackWaitSeconds + c.Timers.MaxCall() + 300)
	s = strings.Replace(s, rtpengineTimeoutPlaceholder, "timeout = "+secs+"\nsilent-timeout = "+secs+"\nfinal-timeout = "+final+"\n", 1)
	s += captureRTCP(c)
	if c.HA != nil {
		s += rtpengineSessions(c.HA.Link.Peer, sessionPassword)
	}
	return s
}

// ValkeyPort is the port of the session database of a node (on the loopback and on its address on the HA link).
const ValkeyPort = 6379

// ValkeyDB is the database number of the relay's sessions.
const ValkeyDB = 1

// rtpengineSessions are the lines that make the sessions of the relay known to the other node of a pair (docs/HA-REPLICATION.md, "Media sessions"): the relay reads
// its own database, writes the peer's, and listens for what the peer writes to its own. It starts and relays whether or not a database answers; after a few errors
// it leaves the database alone for a minute rather than wait on it. The relay writes to the peer's database while it handles an offer or an answer, so the waits are
// short (a direct cable) and far under what Kamailio waits for the relay (1 s): a peer that is down must not fail a call.
func rtpengineSessions(peer, password string) string {
	return "\n# CONFIG-ENGINE: the sessions of a node of a pair are written to the other node's database and read from this node's own.\n" +
		"redis = " + password + "@127.0.0.1:" + strconv.Itoa(ValkeyPort) + "/" + strconv.Itoa(ValkeyDB) + "\n" +
		"redis-write = " + password + "@" + uriHost(peer) + ":" + strconv.Itoa(ValkeyPort) + "/" + strconv.Itoa(ValkeyDB) + "\n" +
		"subscribe-keyspace = " + strconv.Itoa(ValkeyDB) + "\n" +
		"no-redis-required = true\n" +
		"redis-allowed-errors = 3\n" +
		"redis-disable-time = 60\n" +
		"redis-cmd-timeout = 150\n" +
		"redis-connect-timeout = 150\n"
}

// ValkeyConfPath is where the generated configuration of the session database is installed.
const ValkeyConfPath = "/etc/valkey/valkey.conf"

// valkeyConf is the configuration of the session database of a node of a pair: it listens on the loopback and on this node's address on the HA link and on no other,
// keeps nothing on disk (a node that starts has no sessions of its own and learns them from the peer), tells of every change to a key (the other node's relay
// learns of a session, and of its end, from those) and holds a bounded amount.
func valkeyConf(local, password string) string {
	sum := sha256.Sum256([]byte(password))
	return "# generated by the SBC: change the configuration, not this file\n" +
		"bind 127.0.0.1 " + local + "\n" +
		"port " + strconv.Itoa(ValkeyPort) + "\n" +
		"protected-mode no\n" + // the addresses it listens on are the loopback and the HA link, and the firewall lets the peer only reach the latter
		"save \"\"\n" +
		"appendonly no\n" +
		"notify-keyspace-events KEA\n" +
		"maxmemory 256mb\n" +
		"maxmemory-policy noeviction\n" +
		// maxmemory covers the data only: a client that can connect must not be able to take the node's memory with buffers either
		"maxclients 64\n" +
		"client-query-buffer-limit 8mb\n" +
		"proto-max-bulk-len 8mb\n" +
		"client-output-buffer-limit normal 32mb 8mb 60\n" +
		"enable-protected-configs no\n" + // no CONFIG SET of the protected settings (dir, dbfilename, ...), no DEBUG, no MODULE LOAD, from anyone who can connect
		"enable-debug-command no\n" +
		"enable-module-command no\n" +
		// What anyone who can connect (a local process, the peer) may do: the commands the relay uses and nothing that reconfigures, empties or stops the
		// database (CONFIG SET bind would put it on every address; bind is not a protected setting, so the refusal of CONFIG is what stops it). It allows what is left
		// after the dangerous groups are taken away, and not a list of the relay's commands: DEL and SET on every key stay, which the trust of the link covers. Read in a live two-node run: sessions made on one node were loaded by the other.
		"user default on #" + hex.EncodeToString(sum[:]) + " ~* &* +@all -@admin -@dangerous -@scripting +info +role +ping +select +psubscribe +keys +scan\n"
}

// realms says whether the media addresses are realms with names: several media addresses of one family (which one a side gets is then a choice), on a relay of this host (a remote relay is configured where it runs,
// and its interfaces are not named by us). With one media address the relay needs no direction and the files are as they always were. The names depend on the media
// addresses only, so adding a listen address does not rewrite the relay's file (a change of that file restarts the relay, and cuts the audio of the calls).
func realms(c config.Config) bool {
	if !c.RTPEngine.Local() {
		return false
	}
	var v4, v6 int
	for _, a := range c.RTPEngine.MediaAddresses {
		if strings.Contains(a, ":") {
			v6++
		} else {
			v4++
		}
	}
	return v4 > 1 || v6 > 1 // one address of each family is chosen by the family of the side, and needs no names
}

// realmName is the name of the relay's interface for the i-th media address.
func realmName(i int) string { return "m" + strconv.Itoa(i) }

// realmOf is the name of the realm of a media address.
func realmOf(c config.Config, media string) string {
	for i, a := range c.Realms() {
		if a == config.CanonicalHost(media) {
			return realmName(i)
		}
	}
	return ""
}

// goodSessionPassword is a password as ha.SessionPassword gives it: 64 lower case hex characters, so that it can be written into a file of settings as it is.
func goodSessionPassword(p string) bool {
	if len(p) != 64 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if (p[i] < '0' || p[i] > '9') && (p[i] < 'a' || p[i] > 'f') {
			return false
		}
	}
	return true
}
