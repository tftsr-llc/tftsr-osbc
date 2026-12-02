// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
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
func rtpengineConf(c config.Config) string {
	port := c.RTPEngine.Socket[strings.LastIndex(c.RTPEngine.Socket, ":")+1:]
	host := relayHost(c)
	if strings.EqualFold(host, "localhost") {
		host = localRelayHost // the daemon is told an address
	}
	s := strings.Replace(rtpengineTemplate, rtpengineInterfacePlaceholder, "interface = "+strings.Join(c.RTPEngine.MediaAddresses, ";")+"\n", 1)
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
	return strings.Replace(s, rtpengineTimeoutPlaceholder, "timeout = "+secs+"\nsilent-timeout = "+secs+"\nfinal-timeout = "+final+"\n", 1)
}
