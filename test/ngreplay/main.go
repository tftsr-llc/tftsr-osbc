// SPDX-License-Identifier: AGPL-3.0-only

// Command ngreplay sends the commands of a file (one JSON object a line) to the media relay's TCP control port, in order, and prints one JSON line for each: the
// length of the SDP of the answer, its media lines, the length of the answer, or the relay's reason for refusing. It is the test tool of the limits on an SDP (docs/SDP-LIMITS.md): over TCP
// an answer that no datagram could hold can be measured too.
//
//	ngreplay [-sdp] 127.0.0.1:22222 FILE
//
// It ends with status 1 when the relay stops answering (a refusal is an answer).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

type line struct {
	N        int    `json:"n"`
	Bytes    int    `json:"bytes"`
	Answer   int    `json:"answer"` // the whole answer, as the relay sends it (bencode)
	Sections int    `json:"sections"`
	Err      string `json:"err,omitempty"`
	SDP      string `json:"sdp,omitempty"`
}

// bencoded is the length of a value in bencode.
func bencoded(v any) int {
	switch x := v.(type) {
	case string:
		return len(strconv.Itoa(len(x))) + 1 + len(x)
	case int64:
		return len(strconv.FormatInt(x, 10)) + 2
	case []any:
		n := 2
		for _, e := range x {
			n += bencoded(e)
		}
		return n
	case map[string]any:
		n := 2
		for k, e := range x {
			n += bencoded(k) + bencoded(e)
		}
		return n
	}
	return 0
}

// answerOf is what is printed of one answer.
func answerOf(n int, ans map[string]any, err error, keep bool) line {
	l := line{N: n}
	if err != nil {
		l.Err = err.Error()
		return l
	}
	sdp, _ := ans["sdp"].(string)
	l.Answer = bencoded(ans)
	l.Bytes, l.Sections = len(sdp), strings.Count("\n"+sdp, "\nm=")
	if keep {
		l.SDP = sdp
	}
	return l
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ngreplay:", err)
	os.Exit(1)
}

func main() {
	args, keep := os.Args[1:], false
	if len(args) > 0 && args[0] == "-sdp" {
		args, keep = args[1:], true
	}
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ngreplay [-sdp] ADDR FILE")
		os.Exit(2)
	}
	f, err := os.Open(args[1]) //nolint:gosec // the file the person who runs the tool names
	if err != nil {
		fail(err)
	}
	defer func() { _ = f.Close() }()
	c := &relay.Client{Addr: args[0], TCP: true, Timeout: 20 * time.Second}
	defer func() { _ = c.Close() }()
	in, out := bufio.NewScanner(f), json.NewEncoder(os.Stdout)
	in.Buffer(nil, 4<<20)
	for n := 0; in.Scan(); n++ {
		var cmd map[string]any
		if err := json.Unmarshal(in.Bytes(), &cmd); err != nil {
			fail(fmt.Errorf("line %d: %w", n, err))
		}
		ans, err := c.Do(context.Background(), cmd)
		if err := out.Encode(answerOf(n, ans, err, keep)); err != nil {
			fail(err)
		}
		if err != nil && !strings.Contains(err.Error(), "the relay refused the command") {
			fail(fmt.Errorf("line %d: %w", n, err))
		}
	}
	if err := in.Err(); err != nil {
		fail(err)
	}
}
