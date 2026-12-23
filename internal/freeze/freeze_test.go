// SPDX-License-Identifier: AGPL-3.0-only

package freeze

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

type node struct {
	*Gate
	upgrading, paired bool
	now               time.Time
}

func newNode(own string, paired bool) *node {
	n := &node{paired: paired, now: time.Unix(1_800_000_000, 0)}
	n.Gate = New(own, func() bool { return n.upgrading }, func() time.Time { return n.now }, "")
	return n
}

func (n *node) want(t *testing.T, step string, frozen bool, reason string) {
	t.Helper()
	if st := n.State(n.paired); st.Frozen != frozen || st.Reason != reason {
		t.Errorf("%s: %+v", step, st)
	}
}

// The whole roll, as the active node of before and the one of after see it.
func TestAPairIsFrozenFromTheFirstUpgradeUntilBothRunTheSameRelease(t *testing.T) {
	first := newNode("1.2.0", true) // active at the start
	first.want(t, "the other node was not heard yet", false, "")
	first.Heard("1.2.0", false)
	first.want(t, "before", false, "")
	first.Heard("1.2.0", true)
	first.want(t, "the standby is being upgraded", true, PeerNode)
	first.Heard("1.3.0", true)
	first.want(t, "the standby runs the new release and is tested", true, PeerNode)
	first.Heard("1.3.0", false)
	first.want(t, "between the two", true, Releases)

	second := newNode("1.3.0", true) // takes the role
	second.Heard("1.2.0", false)
	second.want(t, "after the switchover", true, Releases)
	second.Heard("1.3.0", false)
	second.want(t, "both are upgraded", false, "")

	first.Heard("1.2.0", false)
	first.want(t, "the standby was rolled back", false, "")
}

func TestThisNodeIsFrozenWhileItIsUpgraded(t *testing.T) {
	n := newNode("1.2.0", false) // also a node with no pair
	n.upgrading = true
	n.want(t, "alone", true, ThisNode)
	n.upgrading = false
	n.want(t, "done", false, "")
}

func TestWhatIsNoReleaseFreezesNothing(t *testing.T) {
	for _, x := range [][2]string{{"dev", "1.2.0"}, {"", "1.2.0"}, {"1.2.0", ""}, {"1.2.0", "dev"}, {"1.2.0", "1.2"}, {"1.2.0", "<script>"}} {
		n := newNode(x[0], true)
		n.Heard(x[1], false)
		n.want(t, x[0]+" and "+x[1], false, "")
	}
	n := newNode("1.2.0", true)
	n.Heard("1.3.0", false)
	n.Heard("", false)
	n.want(t, "a release that was known stays known", true, Releases)
	n.Heard("dev", false)
	n.want(t, "the other node runs a development build now", false, "")
	n.Heard("1.3.0", false)
	n.paired = false
	n.want(t, "no pair any more", false, "")
	if n.State(n.paired).Peer != "" {
		t.Error("a node with no pair has no other release")
	}
}

func TestAnAdministratorLiftsTheFreezeForAWhile(t *testing.T) {
	n := newNode("1.2.0", true)
	n.Heard("1.3.0", false)
	n.LiftFor("alice")
	st := n.State(n.paired)
	if st.Frozen || st.Reason != Releases || st.LiftedBy != "alice" || st.LiftedUntil == nil || !st.LiftedUntil.Equal(n.now.Add(Lift)) {
		t.Errorf("%+v", st)
	}
	n.now = n.now.Add(Lift - time.Second)
	n.want(t, "still", false, Releases)
	n.now = n.now.Add(time.Second)
	n.want(t, "over", true, Releases)
}

func TestTheFileOfAnUpgrade(t *testing.T) {
	p := filepath.Join(t.TempDir(), "frozen")
	if FileThere(p) || FileThere(filepath.Join(p, "x")) {
		t.Error("it is not there")
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !FileThere(p) {
		t.Error("it is there")
	}
}

func TestWhatWasHeardOutlivesTheService(t *testing.T) {
	file := filepath.Join(t.TempDir(), "peer.json")
	start := func() *Gate {
		return New("1.2.0", func() bool { return false }, time.Now, file)
	}
	g := start()
	g.Heard("1.2.0", true)
	if st := start().State(true); !st.Frozen || st.Reason != PeerNode {
		t.Errorf("the other node was being upgraded: %+v", st)
	}
	g.Heard("1.3.0", false)
	g.LiftFor("alice")
	if st := start().State(true); !st.Frozen || st.Reason != Releases || st.Peer != "1.3.0" {
		t.Errorf("the other node ran another release, and a lifting does not outlive the service: %+v", st)
	}
	g.Heard("1.2.0", false)
	if st := start().State(true); st.Frozen {
		t.Errorf("both run the same: %+v", st)
	}
	g.Heard("1.3.0", true)
	g.State(false)
	if st := start().State(true); st.Frozen {
		t.Errorf("the pair was taken apart, and there is a new one: %+v", st)
	}
	for _, bad := range []string{"", "{", `{"release":"<b>","upgrading":false}`, `[]`} {
		if err := os.WriteFile(file, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if st := start().State(true); st.Frozen || st.Peer != "" {
			t.Errorf("%q: %+v", bad, st)
		}
	}
	New("1.2.0", func() bool { return false }, time.Now, filepath.Join(file, "none")).Heard("1.3.0", false) // no place to write: it goes on
}
