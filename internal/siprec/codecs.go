// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"crypto/md5" //nolint:gosec // the script's key of a call, not a protection
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// CodecTable is the signalling service's table of the codecs each side of a call that is recorded declared: "<hash of the Call-ID>|c" for the caller and "|t" for
// the trunk's side, on a pair on both nodes. The media relay of a node that took a call over tells the name of the codec it sees and not its payload type.
const CodecTable = "recc"

// CallCodecs are the two lists of a call as the script writes them (recCodecs in the script): "<payload type> <name>/<clock>[/<channels>][ <parameters>]" with a "|"
// between. Empty: none is kept.
type CallCodecs struct {
	Caller string `json:"caller"`
	Callee string `json:"callee"`
}

// CodecsOf reads the lists of one call, and nothing else.
func CodecsOf(rpc binrpc.RPC, callID string) (CallCodecs, error) {
	if !callIDOK(callID) {
		return CallCodecs{}, errors.New("siprec: the Call-ID is empty, too long or has characters it cannot")
	}
	sum := md5.Sum([]byte(callID)) //nolint:gosec // as above
	get := func(side string) (string, error) {
		values, err := rpc("htable.get", CodecTable, hex.EncodeToString(sum[:])+"|"+side)
		if err != nil {
			if strings.Contains(err.Error(), "doesn't exist") || strings.Contains(err.Error(), "No such htable") {
				return "", nil
			}
			return "", errors.New("siprec: the codecs of the call were not read: " + clean(err.Error()))
		}
		for _, v := range values {
			s, _ := v.(binrpc.Struct)
			if val, ok := entryValue(s); ok {
				return val, nil
			}
			if val, ok := entryValue(s.Struct("item")); ok {
				return val, nil
			}
		}
		return "", nil
	}
	caller, err := get("c")
	if err != nil {
		return CallCodecs{}, err
	}
	callee, err := get("t")
	return CallCodecs{Caller: caller, Callee: callee}, err
}

// codecLine is a codec of an SDP: its payload type, its name as an rtpmap writes it, and its parameters.
type codecLine struct{ name, pt, fmtp string }

// maxCodecs is the most a list may hold (the script writes at most 600 bytes).
const maxCodecs = 640

var codecEntry = regexp.MustCompile(`^(0|[1-9][0-9]{0,2}) ([A-Za-z0-9._-]{1,32}/[0-9]{4,6}(?:/[1-8])?)(?: ([A-Za-z0-9 =;,./_:+-]{1,200}))?$`)

// parseCodecs reads a list. It came from the descriptions of two peers and goes into an SDP: one that is not exactly as the script writes it is not used at all.
func parseCodecs(list string) []codecLine {
	if list == "" || len(list) > maxCodecs {
		return nil
	}
	var out []codecLine
	for _, e := range strings.Split(list, "|") {
		f := codecEntry.FindStringSubmatch(e)
		if f == nil {
			return nil
		}
		if n, err := strconv.Atoi(f[1]); err != nil || n > 127 || slices.ContainsFunc(out, func(c codecLine) bool { return c.pt == f[1] }) {
			return nil
		}
		out = append(out, codecLine{name: f[2], pt: f[1], fmtp: f[3]})
	}
	return out
}

func sameCodec(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "/1"), strings.TrimSuffix(b, "/1"))
}

// fixedCodecs are the codecs whose payload type is fixed (RFC 3551): they are known also with no list.
var fixedCodecs = []codecLine{{"PCMU/8000", "0", ""}, {"GSM/8000", "3", ""}, {"G723/8000", "4", ""}, {"PCMA/8000", "8", ""}, {"G722/8000", "9", ""}, {"G728/8000", "15", ""}, {"G729/8000", "18", ""}}

// legCodec is what a leg of a recording carries.
type legCodec struct {
	name string // the codec seen on the call
	// audio is what the recording server must take one of: that codec, once for each payload type it was declared with (AMR in its two packings, for example): the
	// relay does not tell which one is used.
	audio []codecLine
	// others is everything else that was declared with it: the call may change to another codec without a word, and the telephone events come beside any.
	others []codecLine
}

// legOf finds what a side of a call may send, from the first list that has the codec seen, or by the fixed number of that codec. The relay tells the codec it saw
// most: after the call was negotiated again that is not the one of now, and may be in no list. Then the first list there is says what may come.
func legOf(name string, lists ...[]codecLine) (legCodec, bool) {
	is := func(c codecLine) bool { return sameCodec(c.name, name) }
	for _, l := range lists {
		if slices.ContainsFunc(l, is) {
			leg := legCodec{name: name}
			for _, c := range l {
				if is(c) {
					leg.audio = append(leg.audio, c)
				} else {
					leg.others = append(leg.others, c)
				}
			}
			return leg, true
		}
	}
	var fixed []codecLine
	if i := slices.IndexFunc(fixedCodecs, is); i >= 0 {
		fixed = fixedCodecs[i : i+1]
	}
	for _, l := range lists {
		leg := legCodec{name: name}
		for _, c := range l {
			if notAudio(c.name) {
				leg.others = append(leg.others, c)
			} else {
				leg.audio = append(leg.audio, c)
			}
		}
		if len(leg.audio) == 0 {
			continue
		}
		for _, f := range fixed {
			if !slices.ContainsFunc(l, func(c codecLine) bool { return c.pt == f.pt }) {
				leg.others = append(leg.others, f)
			}
		}
		return leg, true
	}
	return legCodec{name: name, audio: fixed}, len(fixed) > 0
}

// notAudio says whether a codec is one that comes beside the audio: digits and comfort noise.
func notAudio(codec string) bool {
	name, _, _ := strings.Cut(strings.ToLower(codec), "/")
	return name == "telephone-event" || name == "cn"
}

// Codecs asks for the codecs the signalling service kept for a call.
func (lc LookupClient) Codecs(ctx context.Context, callID string) (CallCodecs, error) {
	if !callIDOK(callID) {
		return CallCodecs{}, errors.New("siprec: the Call-ID is empty, too long or has characters it cannot")
	}
	a, err := lc.ask(ctx, lookupQuestion{CallID: callID, Codecs: true}, 64<<10)
	switch {
	case err != nil:
		return CallCodecs{}, err
	case a.Error != "":
		return CallCodecs{}, errors.New(a.Error)
	case a.Codecs == nil:
		return CallCodecs{}, errors.New("siprec: the lookup helper gave an empty answer")
	}
	return *a.Codecs, nil
}
