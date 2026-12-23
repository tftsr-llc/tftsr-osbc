// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type authSrc struct {
	doc  string
	err  error
	done int
}

func withAuth(r *rig, a *authSrc) {
	r.s.Auth = func() ([]byte, func(), error) {
		if a.err != nil {
			return nil, nil, a.err
		}
		return []byte(a.doc), func() { a.done++ }, nil
	}
}

func TestTheUsersAreSentSealedAfterTheConfigurationAndOnlyWhenTheyChanged(t *testing.T) {
	r := newRig(t)
	a := &authSrc{doc: `{"rev":1}`}
	withAuth(r, a)
	r.step()
	if r.ops() != "offer,apply,auth" {
		t.Fatalf("%s", r.ops())
	}
	if len(r.sealed) != 1 || r.sealed[0] != 2 {
		t.Fatalf("the user data did not go in the sealed class (alone): %v", r.sealed)
	}
	if string(r.calls[2]["auth"]) != `{"rev":1}` || a.done != 1 {
		t.Fatalf("%s, told %d", r.calls[2]["auth"], a.done)
	}
	r.now = r.now.Add(5 * time.Second)
	r.step()
	if r.ops() != "offer,apply,auth" {
		t.Fatalf("an unchanged document was sent again: %s", r.ops())
	}
	a.doc = `{"rev":2}`
	r.now = r.now.Add(5 * time.Second)
	r.step()
	if r.ops() != "offer,apply,auth,auth" || a.done != 2 {
		t.Fatalf("a changed document was not sent: %s", r.ops())
	}
	r.now = r.now.Add(ReofferEvery + time.Second)
	r.step()
	if got := r.ops(); got != "offer,apply,auth,auth,offer,apply,auth" {
		t.Fatalf("not sent again after a while: %s", got)
	}
}

func TestNothingElseIsEverSealedByTheSender(t *testing.T) {
	r := newRig(t)
	withAuth(r, &authSrc{doc: `{}`})
	r.s.Alarms = nil
	r.step()
	for _, i := range r.sealed {
		if r.calls[i]["auth"] == nil {
			t.Fatalf("call %d was sealed and is not user data", i)
		}
	}
}

func TestTheUsersAreNotSentByANodeThatIsNotActive(t *testing.T) {
	r := newRig(t)
	withAuth(r, &authSrc{doc: `{}`})
	r.role = "standby"
	r.step()
	r.role, r.roleErr = "active", errors.New("stale")
	r.step()
	if len(r.calls) != 0 {
		t.Fatalf("%s", r.ops())
	}
}

func TestAFailedSendOfTheUsersIsTriedAgainLaterWithoutAnAlarmAndWithoutTheDocumentInTheLog(t *testing.T) {
	r := newRig(t)
	a := &authSrc{doc: `{"hash":"SECRETSECRET"}`}
	withAuth(r, a)
	var logged []string
	r.s.Logf = func(f string, args ...any) { logged = append(logged, f+" "+strings.Join(nil, "")) }
	r.answer = func(op string) ([]byte, error) {
		if op == "auth" {
			return nil, errors.New("ha: the peer refused: peer: auth: the document has no administrator")
		}
		return []byte(`{"status":"ok"}`), nil
	}
	r.step()
	if a.done != 0 {
		t.Fatal("told as sent")
	}
	if len(r.s.Conditions()) != 0 {
		t.Fatalf("an alarm for a failed send of users: %v", r.s.Conditions())
	}
	n := len(r.calls)
	r.now = r.now.Add(5 * time.Second)
	r.step()
	if len(r.calls) != n {
		t.Fatal("tried again at once")
	}
	r.now = r.now.Add(authRetry)
	r.answer = func(string) ([]byte, error) { return []byte(`{"status":"adopted"}`), nil }
	r.step()
	if a.done != 1 {
		t.Fatal("not sent after the wait")
	}
	for _, l := range logged {
		if strings.Contains(l, "SECRET") {
			t.Fatal("the document is in the log")
		}
	}
}

func TestAnExportThatFailsSendsNothing(t *testing.T) {
	r := newRig(t)
	withAuth(r, &authSrc{err: errors.New("more users than a pair replicates")})
	r.step()
	if r.ops() != "offer,apply" {
		t.Fatalf("%s", r.ops())
	}
}

func TestTheSSHKeysFollowTheUsersInAMessageOfTheirOwn(t *testing.T) {
	r := newRig(t)
	a := &authSrc{doc: `{"rev":1}`}
	withAuth(r, a)
	keys := `{"version":1,"rev":0,"keys":[]}`
	r.s.SSHKeys = func() ([]byte, error) { return []byte(keys), nil }
	r.step()
	if r.ops() != "offer,apply,auth,sshkeys" {
		t.Fatal(r.ops())
	}
	if len(r.sealed) != 2 || r.sealed[1] != 3 || string(r.calls[3]["ssh_keys"]) != keys {
		t.Fatalf("the keys did not go sealed: %v %s", r.sealed, r.calls[3]["ssh_keys"])
	}
	r.now = r.now.Add(5 * time.Second)
	r.step()
	if r.ops() != "offer,apply,auth,sshkeys" {
		t.Fatal("sent again without a change:", r.ops())
	}
	keys = `{"version":1,"rev":1,"keys":[]}`
	r.now = r.now.Add(5 * time.Second)
	r.step()
	if r.ops() != "offer,apply,auth,sshkeys,sshkeys" {
		t.Fatal(r.ops())
	}
}

func TestTheSSHKeysWaitForTheUsers(t *testing.T) {
	r := newRig(t)
	withAuth(r, &authSrc{err: errors.New("no")})
	r.s.SSHKeys = func() ([]byte, error) { return []byte(`{}`), nil }
	r.step()
	if strings.Contains(r.ops(), "sshkeys") {
		t.Fatal(r.ops())
	}
}
