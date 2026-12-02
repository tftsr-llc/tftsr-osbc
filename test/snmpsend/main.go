// SPDX-License-Identifier: AGPL-3.0-only

// Command snmpsend sends one alarm notification (an SNMPv3 trap) as the SBC would, for the test that has net-snmp's snmptrapd read it. It is
// run in a container that shares the network of the receiver.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:162", "the receiver")
	user := flag.String("user", "", "the user")
	auth := flag.String("auth", "sha256", "the authentication protocol")
	authFile := flag.String("auth-file", "", "the authentication password file")
	privFile := flag.String("priv-file", "", "the privacy password file (none: authenticated only)")
	engine := flag.String("engine", "", "the engine ID in hexadecimal")
	state := flag.String("state", "/tmp/snmp-state.json", "the engine state file")
	inform := flag.Bool("inform", false, "send an INFORM and wait for the receiver to confirm it")
	kind := flag.String("kind", "raised", "the kind of the event: raised, cleared, acked, repeated or heartbeat")
	count := flag.Int("count", 1, "how many notifications to send, with one sender (it keeps what it learned of the receiver)")
	interval := flag.Duration("interval", 0, "the wait between them")
	detail := flag.String("detail", "", "the detail of the alarm")
	flag.Parse()
	id, err := hex.DecodeString(*engine)
	if err == nil && *inform && len(id) > 0 {
		err = errors.New("-engine is for traps")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmpsend:", err)
		os.Exit(2)
	}
	s, err := alarm.NewSNMP(alarm.SNMPConfig{Addr: *addr, User: *user, Auth: snmpv3.Auth(*auth), AuthPassFile: *authFile, Priv: *privFile != "", PrivPassFile: *privFile, EngineID: id, StateFile: *state, Name: "test", Inform: *inform}, "sbc1")
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmpsend:", err)
		os.Exit(1)
	}
	t := time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)
	for i := 0; i < *count; i++ {
		if i > 0 {
			time.Sleep(*interval)
		}
		d := *detail
		if *count > 1 {
			d = fmt.Sprintf("%s #%d", d, i+1)
		}
		ev := alarm.Event{Kind: *kind, Time: t, Alarm: alarm.Alarm{Seq: 7, ID: "license.grace", Severity: alarm.Critical, Title: "The license has expired", Detail: d, Raised: t}}
		if err := s.Send(context.Background(), ev); err != nil {
			fmt.Fprintln(os.Stderr, "snmpsend:", err)
			os.Exit(1)
		}
	}
}
