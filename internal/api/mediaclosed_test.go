// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
)

func TestACommitNeedsEveryTrunkToSayWhereItsAudioComesFrom(t *testing.T) {
	h, cs, _ := newConfigHarness(t)
	admin := h.login("alice")
	c := testCfg(5060)
	c.Trunks[0].MediaFromSIP = false
	if r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Config: c}); r.status != 200 {
		t.Fatalf("saving is not refused: %d %s", r.status, r.body)
	}
	r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	if r.status != 422 || r.errCode(t) != "media_not_stated" || !strings.Contains(string(r.body), `trunk carrier-a`) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if _, ok := cs.Running(); ok {
		t.Fatal("it was committed")
	}
	// the console and the replication commit through the store, which does not ask
	if _, err := cs.Commit("console", 1, 0); err != nil {
		t.Fatal(err)
	}
	h.putCandidate(admin, 1, 5061)
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	// nor does a rollback, to the version that never said it
	if r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 1}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

func TestTheAlarmsOfTheMediaFilterAreInTheCatalogue(t *testing.T) {
	for _, id := range mediaFilterIDs {
		if d, ok := alarm.Lookup(id); !ok || d.Severity != alarm.Major {
			t.Errorf("%s: %+v", id, d)
		}
	}
}

func TestTheAlarmsOfTheMediaFilter(t *testing.T) {
	at := tc0.Unix()
	for name, c := range map[string]struct {
		wanted bool
		st     mediafw.Status
		err    error
		want   []string
		say    string
	}{
		"nothing closed":       {false, mediafw.Status{}, errors.New("no file"), nil, ""},
		"as it should be":      {true, mediafw.Status{At: at, Dropped: mediaDropAlarm - 1}, nil, nil, ""},
		"many dropped":         {true, mediafw.Status{At: at, Dropped: mediaDropAlarm}, nil, []string{"media.dropped"}, "500"},
		"never ran":            {true, mediafw.Status{}, errors.New("no file"), []string{"media.filter"}, "does not report"},
		"stopped":              {true, mediafw.Status{At: at - 121}, nil, []string{"media.filter"}, "does not report"},
		"a name is unknown":    {true, mediafw.Status{At: at, Unresolved: []string{"m.example"}}, nil, []string{"media.filter"}, "m.example"},
		"the load was refused": {true, mediafw.Status{At: at, Failed: "nft: refused"}, nil, []string{"media.filter"}, "nft: refused"},
		"rules just loaded":    {true, mediafw.Status{At: at, NoFilterSince: at - 30}, nil, nil, ""},
		"rules do not filter":  {true, mediafw.Status{At: at, NoFilterSince: at - 61}, nil, []string{"media.filter"}, "not filter"},
	} {
		got := mediaFilterConditions(time.Unix(at, 0), c.wanted, c.st, c.err)
		var ids []string
		for _, g := range got {
			ids = append(ids, g.ID)
			if !strings.Contains(g.Detail, c.say) {
				t.Errorf("%s: %s", name, g.Detail)
			}
		}
		if !slices.Equal(ids, c.want) {
			t.Errorf("%s: %v, want %v", name, ids, c.want)
		}
	}
}

func TestACommitThatLetsAnyoneIntoTheMediaPortsIsRefused(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	c := testCfg(5060)
	c.Security.AllowedSources, c.Security.MediaFromSIP = []string{"0.0.0.0/0"}, true
	if r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Config: c}); r.status != 200 {
		t.Fatalf("saving is not refused: %d %s", r.status, r.body)
	}
	r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	if r.status != 422 || r.errCode(t) != "media_open_to_anyone" || !strings.Contains(string(r.body), "0.0.0.0/0") {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

// The web interface shows 300 characters of a refusal (errorText): what to set stands first, whatever follows is names, and "security" is said to be the callers
// that are no trunk.
func TestTheRefusalOfAnUnstatedAudioSourceFitsTheWebInterface(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	c := testCfg(5060)
	c.Trunks, c.Routes = nil, nil
	for i := range 40 {
		c.Trunks = append(c.Trunks, config.Trunk{Name: fmt.Sprintf("carrier-with-a-long-name-%07d", i), Host: fmt.Sprintf("203.0.113.%d", i+1), Port: 5060, Transport: "udp"})
	}
	c.Security.AllowedSources = []string{"192.0.2.0/24"}
	message := func(r resp) string {
		var body ErrorBody
		if err := json.Unmarshal(r.body, &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Error.Message) > 300 {
			t.Errorf("%d characters: %s", len(body.Error.Message), body.Error.Message)
		}
		return body.Error.Message
	}
	refusal := func(revision int) string {
		if r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: revision, Config: c}); r.status != 200 {
			t.Fatalf("saving is not refused: %d %s", r.status, r.body)
		}
		return message(h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: revision + 1}))
	}
	got := refusal(0)
	for _, want := range []string{"media_from_sip_addresses", "media_networks", "trunk carrier-with-a-long-name-0000000", "and 38 more"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
	c.Trunks = c.Trunks[:1]
	c.Trunks[0].MediaFromSIP = true
	if got := refusal(1); !strings.Contains(got, "the callers that are no trunk (under security)") {
		t.Errorf("%q", got)
	}
	// the other refusal of the media ports
	c.Security.AllowedSources, c.Security.MediaFromSIP = []string{"0.0.0.0/0"}, true
	c.Classification = []config.ClassificationRule{{Name: "everybody-rule-with-a-long-name", Action: config.ClassAllow, Sources: []string{"0.0.0.0/0"}}}
	if got := refusal(2); !strings.Contains(got, "security.media_networks") || !strings.Contains(got, "0.0.0.0/0") {
		t.Errorf("%q", got)
	}
}
