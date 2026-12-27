// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

const wireless = "97 AMR-WB/16000 octet-align=1|98 AMR-WB/16000|99 EVS/16000 br=5.9-24.4|101 telephone-event/8000 0-15"

func TestTheHelperGivesTheCodecsOfACall(t *testing.T) {
	// the key is the hash the script makes of the Call-ID, and the side
	table := map[string]string{"4a8a08f09d37b73795649038408b5f33|c": wireless, "4a8a08f09d37b73795649038408b5f33|t": "0 PCMU/8000"} // md5 of "c"
	path, asked := serve(t, func(m string, a ...any) ([]any, error) {
		if m != "htable.get" || len(a) != 2 || a[0] != "recc" {
			return nil, errors.New("not asked for")
		}
		v, ok := table[a[1].(string)]
		if !ok {
			return nil, errors.New("binrpc: refused: 500 Key name doesn't exist in htable.")
		}
		return []any{binrpc.Struct{{Name: "item", Value: binrpc.Struct{{Name: "name", Value: a[1]}, {Name: "value", Value: v}}}}}, nil
	})
	got, err := LookupClient{Path: path}.Codecs(context.Background(), "c")
	if err != nil || got != (CallCodecs{Caller: wireless, Callee: "0 PCMU/8000"}) || len(asked()) != 2 {
		t.Fatalf("%+v %v %v", got, err, asked())
	}
	if got, err = (LookupClient{Path: path}).Codecs(context.Background(), "another"); err != nil || got != (CallCodecs{}) {
		t.Fatalf("a call with none kept: %+v %v", got, err)
	}
	down, _ := serve(t, func(string, ...any) ([]any, error) { return nil, errors.New("no answer") })
	if _, err = (LookupClient{Path: down}).Codecs(context.Background(), "c"); err == nil {
		t.Fatal("a signalling service that does not answer is taken for a call with no codecs")
	}
}

func TestAListOfCodecsIsCheckedBeforeItIsUsed(t *testing.T) {
	if got := parseCodecs(wireless); len(got) != 4 || got[0] != (codecLine{"AMR-WB/16000", "97", "octet-align=1"}) || got[1].fmtp != "" || got[3].name != "telephone-event/8000" {
		t.Fatalf("%+v", got)
	}
	for _, bad := range []string{"", "x", "128 AMR/8000", "-1 AMR/8000", "096 AMR/8000", "96 AMR", "96 AMR/8000\r\nm=audio 1 RTP/AVP 0", "96 AMR/8000 a\r\nc=IN IP4 203.0.113.9", "96 AMR/8000|96 opus/48000/2",
		"96 AMR/8000 " + strings.Repeat("a", 201), strings.Repeat("0 PCMU/8000|", 60)} {
		if got := parseCodecs(bad); got != nil {
			t.Errorf("%q: %+v", bad, got)
		}
	}
}

// The packets of a side have the numbers the other side declared. The offer names the codec with every number it was declared with (the relay tells the name only),
// its parameters, and the digits.
func TestACallTakenOverIsOfferedWithTheNumbersOfItsCodecs(t *testing.T) {
	legs := func(caller, callee m, kept CallCodecs, kerr error) (string, error) {
		n := newNG(t, map[string]string{"query": queryOf(0, caller, callee), "unsubscribe": "d6:result2:oke",
			"create": benc(m{"result": "ok", "sdp": "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 0\r\na=rtcp:20001\r\n"})})
		s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true, Codecs: func(context.Context, string) (CallCodecs, error) { return kept, kerr }}
		sub, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"})
		return sub.SDP, err
	}
	amr, silent := sideOf("AMR-WB/16000"), sideOf("")
	got, err := legs(amr, silent, CallCodecs{Caller: "104 AMR-WB/16000|101 telephone-event/8000", Callee: wireless}, nil)
	const c = "\r\nc=IN IP4 192.0.2.1\r\n"
	want := "m=audio 20000 RTP/AVP 97 98 99 101" + c + "a=rtpmap:97 AMR-WB/16000\r\na=fmtp:97 octet-align=1\r\na=rtpmap:98 AMR-WB/16000\r\na=rtpmap:99 EVS/16000\r\na=fmtp:99 br=5.9-24.4\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=sendonly\r\na=rtcp:20001\r\n" +
		"m=audio 20000 RTP/AVP 104 101" + c + "a=rtpmap:104 AMR-WB/16000\r\na=rtpmap:101 telephone-event/8000\r\na=sendonly\r\na=rtcp:20001\r\n"
	if err != nil || !strings.HasSuffix(got, want) {
		t.Fatalf("%v\n%s\nwant\n%s", err, got, want)
	}
	// only one side's list is known: the other agreed to it
	if got, err = legs(amr, amr, CallCodecs{Caller: "104 AMR-WB/16000"}, nil); err != nil || strings.Count(got, "RTP/AVP 104\r\n") != 2 {
		t.Fatalf("%v\n%s", err, got)
	}
	// the codec seen comes first, wherever it stands in the list
	if got, err = legs(sideOf("EVS/16000"), silent, CallCodecs{Callee: wireless}, nil); err != nil || strings.Count(got, "RTP/AVP 99 97 98 101\r\n") != 2 {
		t.Fatalf("%v\n%s", err, got)
	}
	// the call was negotiated again since the relay saw that codec: what was declared last may come, and the codec seen if its number is fixed and free
	if got, err = legs(sideOf("PCMU/8000"), silent, CallCodecs{Caller: "8 PCMA/8000|13 CN/8000", Callee: "8 PCMA/8000|13 CN/8000"}, nil); err != nil || strings.Count(got, "RTP/AVP 8 13 0\r\n") != 2 {
		t.Fatalf("%v\n%s", err, got)
	}
	// a list with one entry that is not as the script writes it is no list
	if got, err = legs(sideOf("PCMU/8000"), silent, CallCodecs{Caller: "0 PCMU/8000|97 AMR/8000 a\r\nc=IN IP4 203.0.113.9", Callee: "0 PCMU/8000|98 AMR/8000"}, nil); err != nil ||
		strings.Contains(got, "203.0.113.9") || strings.Count(got, "RTP/AVP 0 98\r\n") != 2 {
		t.Fatalf("%v\n%s", err, got)
	}
	// no list: a fixed number is still a number, another codec is not recorded
	if got, err = legs(sideOf("PCMU/8000"), silent, CallCodecs{}, errors.New("the helper is away")); err != nil || strings.Count(got, "RTP/AVP 0\r\n") != 2 {
		t.Fatalf("%v\n%s", err, got)
	}
	for _, kept := range []CallCodecs{{}, {Caller: "101 telephone-event/8000", Callee: "13 CN/8000"}} {
		if _, err = legs(amr, amr, kept, nil); !errors.Is(err, ErrMedia) {
			t.Fatalf("%+v: %v", kept, err)
		}
	}
}
