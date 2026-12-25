// SPDX-License-Identifier: AGPL-3.0-only

// Command mediaprobe is both ends of one call through the media relay: it offers and answers with the two descriptions of a file, sends the file's packets
// from each end to the port the relay gave it, and prints what arrived at the other end, the relay's own account of the call (query) and the answers' SDP.
// It runs next to the relay, on 127.0.0.1. It is the test tool of the relay built with transcoding (internal/render/relay_transcoder_integration_test.go).
//
//	mediaprobe 127.0.0.1:22222 FILE
//
// In "offer" and "answer", {A} and {B} are replaced with the port that end listens on.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

type call struct {
	ID      string   `json:"id"`
	Flags   []any    `json:"flags,omitempty"`
	Offer   string   `json:"offer"`
	Answer  string   `json:"answer"`
	Reoffer string   `json:"reoffer,omitempty"` // a new offer from A after the answer, with the same flags, not yet answered when the packets are sent
	Packets []packet `json:"packets,omitempty"`
}

type packet struct {
	From string `json:"from"` // "a" or "b"
	Hex  string `json:"hex"`
}

type result struct {
	OfferSDP  string         `json:"offerSDP"`  // what the relay sends on to B
	AnswerSDP string         `json:"answerSDP"` // what the relay sends back to A
	Got       []string       `json:"got"`       // for each packet, what the other end received, in hex; empty when nothing did
	Query     map[string]any `json:"query"`
}

// mediaPort is the port of the first media line.
func mediaPort(sdp string) (int, error) {
	_, rest, _ := strings.Cut(sdp, "\nm=")
	f := strings.Fields(rest)
	if len(f) < 2 {
		return 0, errors.New("no media line in " + strconv.Quote(sdp))
	}
	return strconv.Atoi(f[1])
}

func run(addr string, in call) (result, error) {
	var res result
	ends := map[string]*net.UDPConn{}
	for _, end := range []string{"a", "b"} {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return res, err
		}
		defer func() { _ = c.Close() }()
		ends[end] = c
	}
	ports := strings.NewReplacer("{A}", strconv.Itoa(ends["a"].LocalAddr().(*net.UDPAddr).Port), "{B}", strconv.Itoa(ends["b"].LocalAddr().(*net.UDPAddr).Port))

	c := &relay.Client{Addr: addr, TCP: true, Timeout: 20 * time.Second}
	defer func() { _ = c.Close() }()
	do := func(cmd map[string]any) (map[string]any, error) {
		cmd["call-id"] = in.ID
		return c.Do(context.Background(), cmd)
	}
	offer := map[string]any{"command": "offer", "from-tag": "a", "replace": []any{"origin"}, "sdp": ports.Replace(in.Offer)}
	if in.Flags != nil {
		offer["flags"] = in.Flags
	}
	ans, err := do(offer)
	if err != nil {
		return res, err
	}
	res.OfferSDP, _ = ans["sdp"].(string)
	ans, err = do(map[string]any{"command": "answer", "from-tag": "a", "to-tag": "b", "replace": []any{"origin"}, "sdp": ports.Replace(in.Answer)})
	if err != nil {
		return res, err
	}
	res.AnswerSDP, _ = ans["sdp"].(string)
	if in.Reoffer != "" {
		again := map[string]any{"command": "offer", "from-tag": "a", "to-tag": "b", "replace": []any{"origin"}, "sdp": ports.Replace(in.Reoffer)}
		if in.Flags != nil {
			again["flags"] = in.Flags
		}
		if _, err := do(again); err != nil {
			return res, err
		}
	}

	// each end sends to the port of the description it was given
	to := map[string]int{}
	for end, sdp := range map[string]string{"a": res.AnswerSDP, "b": res.OfferSDP} {
		if len(in.Packets) == 0 {
			break
		}
		if to[end], err = mediaPort(sdp); err != nil {
			return res, err
		}
	}
	buf := make([]byte, 4096)
	for _, p := range in.Packets {
		data, err := hex.DecodeString(p.Hex)
		if err != nil {
			return res, err
		}
		other := "b"
		if p.From == "b" {
			other = "a"
		}
		if _, err := ends[p.From].WriteToUDP(data, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: to[p.From]}); err != nil {
			return res, err
		}
		got := ""
		if err := ends[other].SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return res, err
		}
		if n, _, err := ends[other].ReadFromUDP(buf); err == nil {
			got = hex.EncodeToString(buf[:n])
		}
		res.Got = append(res.Got, got)
	}
	if res.Query, err = do(map[string]any{"command": "query"}); err != nil {
		return res, err
	}
	_, err = do(map[string]any{"command": "delete", "from-tag": "a"})
	return res, err
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: mediaprobe ADDR FILE")
		os.Exit(2)
	}
	var in call
	data, err := os.ReadFile(os.Args[2]) //nolint:gosec // the file the person who runs the tool names
	if err == nil {
		err = json.Unmarshal(data, &in)
	}
	var res result
	if err == nil {
		res, err = run(os.Args[1], in)
	}
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(res)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mediaprobe:", err)
		os.Exit(1)
	}
}
