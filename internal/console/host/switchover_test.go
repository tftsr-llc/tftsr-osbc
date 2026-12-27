// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

func TestASwitchoverThatCostsAudioTakesThePhraseInTheConsole(t *testing.T) {
	const phrase = "3 CALLS LOSE THEIR AUDIO"
	anyway := func(secret string) console.Request {
		return console.Request{Words: strings.Fields("ha switchover anyway"), Confirmed: true, Secret: secret, Source: "console tty1"}
	}

	m := newMachine(t)
	if out, code := m.ask(t, anyway(phrase)); code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	p := m.ran("helper")
	if len(p) != 1 || !slices.Equal(p[0].Args, []string{"as-api", "switchover", phrase}) || p[0].User != "osbc" {
		t.Fatalf("%+v", p)
	}
	if ev := m.events[len(m.events)-1]; ev.Action != "console.ha.switchover.anyway" || ev.Detail["confirmed"] != phrase { // the same word as in the record of the API
		t.Fatalf("%+v", ev)
	}

	// the 911 phrase, which a session of an emergency call without a call record asks for, is one too
	m = newMachine(t)
	if out, code := m.ask(t, anyway(relay.ConfirmReleaseEmergency)); code != exitOK || len(m.ran("helper")) != 1 {
		t.Fatalf("%d %s", code, out)
	}

	// anything else is not passed on, and not written into the audit log: it can be a password in the wrong place
	for _, bad := range []string{"yes", "hunter2", "3 calls lose their audio", phrase + " AND MORE", "-1 CALLS LOSE THEIR AUDIO"} {
		m = newMachine(t)
		out, code := m.ask(t, anyway(bad))
		if code != exitFailed || len(m.ran("helper")) != 0 {
			t.Fatalf("%q: %d %s", bad, code, out)
		}
		for _, ev := range m.events {
			for _, v := range ev.Detail {
				if strings.Contains(v, bad) && bad != "yes" {
					t.Fatalf("%q is in the record: %+v", bad, ev)
				}
			}
		}
	}

	// the refusal of the plain command says which command takes the phrase
	m = newMachine(t)
	run := m.Run
	m.Run = func(ctx context.Context, p Proc) error {
		if p.Prog != "helper" {
			return run(ctx, p)
		}
		_, _ = io.WriteString(p.Out, `the standby does not have the media of 3 calls that are up. To hand the role over all the same, confirm with "3 CALLS LOSE THEIR AUDIO"`+"\n")
		return errors.New("exit status 1")
	}
	out, code := m.ask(t, console.Request{Words: strings.Fields("ha switchover"), Confirmed: true, Source: "console tty1"})
	if code != exitFailed || !strings.Contains(out, "ha switchover anyway") {
		t.Fatalf("%d %s", code, out)
	}
}
