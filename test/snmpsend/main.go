// SPDX-License-Identifier: AGPL-3.0-only

// Command snmpsend sends one alarm notification (an SNMPv3 trap) as the SBC would, for the test that has net-snmp's snmptrapd read it. It is
// run in a container that shares the network of the receiver.
package main

import (
	"context"
	"encoding/hex"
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
	detail := flag.String("detail", "", "the detail of the alarm")
	flag.Parse()
	id, err := hex.DecodeString(*engine)
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmpsend:", err)
		os.Exit(2)
	}
	s, err := alarm.NewSNMP(alarm.SNMPConfig{Addr: *addr, User: *user, Auth: snmpv3.Auth(*auth), AuthPassFile: *authFile, Priv: *privFile != "", PrivPassFile: *privFile, EngineID: id, StateFile: *state, Name: "test"}, "sbc1")
	if err != nil {
		fmt.Fprintln(os.Stderr, "snmpsend:", err)
		os.Exit(1)
	}
	t := time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)
	ev := alarm.Event{Kind: "raised", Time: t, Alarm: alarm.Alarm{Seq: 7, ID: "license.grace", Severity: alarm.Critical, Title: "The license has expired", Detail: *detail, Raised: t}}
	if err := s.Send(context.Background(), ev); err != nil {
		fmt.Fprintln(os.Stderr, "snmpsend:", err)
		os.Exit(1)
	}
}
