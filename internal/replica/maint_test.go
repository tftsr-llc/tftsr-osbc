// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

func TestAskMaintSendsAPlainCommandAndTakesDone(t *testing.T) {
	var sent []string
	call := func(_ context.Context, req []byte) ([]byte, error) {
		sent = append(sent, string(req))
		return []byte(`{"status":"done"}`), nil
	}
	if err := AskMaint(context.Background(), call, "quiesce", 486); err != nil {
		t.Fatal(err)
	}
	if err := AskMaint(context.Background(), call, "resume", 0); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || sent[0] != `{"action":"quiesce","code":486,"op":"maint"}` || sent[1] != `{"action":"resume","op":"maint"}` {
		t.Errorf("%q", sent)
	}
	if sent[0][0] == ha.SealedClass {
		t.Error("sealed")
	}
}

func TestAskMaintRefusesWhatIsNotACommandWithoutSendingIt(t *testing.T) {
	call := func(context.Context, []byte) ([]byte, error) { t.Error("sent"); return nil, nil }
	for name, c := range map[string]struct {
		a    string
		code int
	}{"force": {"force", 0}, "quiesce without a code": {"quiesce", 0}, "a code too big": {"quiesce", 1000}, "resume with a code": {"resume", 503}} {
		if err := AskMaint(context.Background(), call, c.a, c.code); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestAskMaintTellsThePeersRefusalApartFromNoAnswer(t *testing.T) {
	refuse := func(why string) func(context.Context, []byte) ([]byte, error) {
		return func(context.Context, []byte) ([]byte, error) { return nil, &ha.SyncRefused{Reason: why} }
	}
	err := AskMaint(context.Background(), refuse(PeerPrefix+"maint: the pair is not healthy (ha.peer.lost): the standby is not quiesced"), "quiesce", 503)
	var pr *PeerRefused
	if !errors.As(err, &pr) || !strings.Contains(pr.Reason, "not healthy") || strings.HasPrefix(pr.Reason, PeerPrefix) {
		t.Fatalf("%v", err)
	}
	err = AskMaint(context.Background(), refuse(UnreachablePrefix+"the peer did not answer"), "quiesce", 503)
	if !errors.Is(err, ErrPeerUnreachable) {
		t.Fatalf("%v", err)
	}
	// anything else (the HA service itself) is not the peer's word, and is not shown as if it were
	err = AskMaint(context.Background(), refuse("busy: x"), "resume", 0)
	if errors.As(err, &pr) || errors.Is(err, ErrPeerUnreachable) || err == nil {
		t.Fatalf("%v", err)
	}
	err = AskMaint(context.Background(), func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New("dial unix /run/x: no such file")
	}, "resume", 0)
	if err == nil || errors.Is(err, ErrPeerUnreachable) {
		t.Fatalf("%v", err)
	}
	if err := AskMaint(context.Background(), func(context.Context, []byte) ([]byte, error) { return []byte(`{"status":"what"}`), nil }, "resume", 0); err == nil {
		t.Error("an answer that is not done was taken")
	}
	// a reason from the peer is clipped and printable
	err = AskMaint(context.Background(), refuse(PeerPrefix+"maint: "+strings.Repeat("x\n", 400)), "resume", 0)
	if !errors.As(err, &pr) || len(pr.Reason) > 300 || strings.ContainsAny(pr.Reason, "\n\x00") {
		t.Errorf("%q", err)
	}
}

// A standby that did not answer in time may still carry the command out: that is "no answer", not a refusal.
func TestAnOutcomeThatIsNotKnownIsNoAnswerNotARefusal(t *testing.T) {
	call := func(context.Context, []byte) ([]byte, error) {
		return nil, &ha.SyncRefused{Reason: PeerPrefix + "the management service of the standby did not answer in time: the outcome is not known"}
	}
	if err := AskMaint(context.Background(), call, "quiesce", 503); !errors.Is(err, ErrPeerUnreachable) {
		t.Fatalf("%v", err)
	}
}
