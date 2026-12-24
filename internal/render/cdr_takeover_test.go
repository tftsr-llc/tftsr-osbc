// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func cdrFiles(t *testing.T, c config.Config) Files { t.Helper(); return mustRender(t, c) }

func pairFiles(t *testing.T) Files {
	t.Helper()
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// What a call keeps for its record goes to the other node of a pair as one entry (one message, never half of it), when the call is sent and when it is answered.
func TestWhatACallKeepsForItsRecordIsCopiedToThePeer(t *testing.T) {
	pair, single := pairFiles(t), cdrFiles(t, base())
	if l := grepLine(pair["kamailio.cfg"], `"cdrl=>`); !strings.Contains(l, "dmqreplicate=1;") {
		t.Errorf("the table is not replicated: %s", l)
	}
	if l := grepLine(single["kamailio.cfg"], `"cdrl=>`); strings.Contains(l, "dmqreplicate") {
		t.Errorf("a single SBC replicates: %s", l)
	}
	if strings.Contains(single["kamailio.cfg"], "CDR_OFFER") {
		t.Error("a single SBC keeps something of a call that rings: there is no one to take it over")
	}
	if n := strings.Count(cdrRoute(t, pair, "CDR_ANSWER"), "$sht(cdrl=>"); n != 1 {
		t.Errorf("an answer writes %d entries, want one", n)
	}
	k := pair["kamailio.cfg"]
	if i := strings.Index(k, "route(CDR_OFFER);"); i < 0 || !regexp.MustCompile(`^route\(CDR_OFFER\);\s+route\(RELAY\);`).MatchString(k[i:]) {
		t.Error("the call is not offered right before it is sent")
	}
	// what tells the ways a call ends apart is of the node that ends it
	if l := grepLine(k, `"cdre=>`); l == "" || strings.Contains(l, "dmqreplicate") {
		t.Errorf("the mark of a refused answer: %q", l)
	}
}

// Nothing but an identifier is queued as one, and what is not queued is counted.
func TestAnEntryWithoutAnIdentifierIsNotQueued(t *testing.T) {
	put := cdrRoute(t, cdrFiles(t, base()), "CDR_PUT")
	check, lock := strings.Index(put, `!($var(cdr_id) =~ "^[0-9a-f]{24}$")`), strings.Index(put, "sht_lock(")
	if check < 0 || lock < check || !strings.Contains(put[:lock], `"cdr_unmade"`) {
		t.Errorf("the identifier is not checked first:\n%s", put)
	}
}

// Every way out of the queue that is not the CDR service is counted.
func TestARecordThatWaitedTooLongIsCounted(t *testing.T) {
	f := cdrFiles(t, base())
	for _, tbl := range cdr.QueueTables() {
		if !strings.Contains(eventBody(t, f, "event_route[htable:expired:"+tbl+"]"), `"cdr_expired"`) {
			t.Errorf("%s", tbl)
		}
	}
}

// Where a call may have gone after its INVITE was sent, the node that did not send it does not know, and must not say.
func TestADestinationThatMayHaveChangedIsNotSaid(t *testing.T) {
	o := cdrMoves(cdrOpts{Addresses: true, Overflow: true, List: true, Fork: true})
	for _, want := range []string{"$dlg_var(failover)", "$dlg_var(lovf)", "$dlg_var(rn1)", "$dlg_var(fkl)"} {
		if !strings.Contains(o, want) {
			t.Errorf("no %s", want)
		}
	}
	if cdrMoves(cdrOpts{}) != "" {
		t.Error("a configuration in which no call moves looks for one")
	}
}
