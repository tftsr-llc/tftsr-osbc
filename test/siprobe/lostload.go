// SPDX-License-Identifier: AGPL-3.0-only

package main

// lost-load:RATE:SECONDS sends service URN calls at RATE a second for SECONDS seconds, each with a location of its own (so that the cache holds none of them)
// and counts what became of them: the trunk each reached, how long each took to reach it, and the finals the caller was given. The trunks refuse each call
// with 486 at once, so that no call is held (the load is the setup path: the lost workers, the sidecar, the LoST server's latency). A lab LoST server that
// answers after LOST_LATENCY_MS (the environment of the lost-server process) models the ECRF's latency.

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var loadID = regexp.MustCompile(`Call-ID: (ll[0-9]+)@probe`)

func (e *env) lostLoad(rate, seconds int) string {
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	var (
		mu     sync.Mutex
		sent   = map[string]time.Time{}
		viaN   = map[string]int{}
		delays []time.Duration
		finals = map[string]int{}
		seen   = map[string]bool{}
	)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, name := range []string{"carrier-a", "psap-b", "psap-r", "psap-c"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				m := t.peers[name].recvMatching(100*time.Millisecond, isRequest("INVITE"))
				if m == "" {
					continue
				}
				id := loadID.FindStringSubmatch(m)
				if id == nil {
					continue
				}
				now := time.Now()
				mu.Lock()
				if !seen[id[1]] {
					seen[id[1]] = true
					viaN[name]++
					if at, ok := sent[id[1]]; ok {
						delays = append(delays, now.Sub(at))
					}
				}
				mu.Unlock()
				t.peers[name].send(sbcPort, fixLength(reply(m, "486 Busy Here", "tt"+id[1], false)))
			}
		}(name)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			m := e.caller.recvMatching(100*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") })
			if m == "" || strings.HasPrefix(m, "SIP/2.0 1") {
				continue
			}
			id := loadID.FindStringSubmatch(m)
			if id == nil {
				continue
			}
			mu.Lock()
			if !seen["f"+id[1]] {
				seen["f"+id[1]] = true
				finals[status(m)]++
			}
			mu.Unlock()
		}
	}()
	total := rate * seconds
	begin := time.Now()
	for i := range total {
		if d := time.Until(begin.Add(time.Duration(i) * time.Second / time.Duration(rate))); d > 0 {
			time.Sleep(d)
		}
		id := "ll" + strconv.Itoa(i)
		c := &call{id: id, fromTag: "f" + id, ip: e.ip}
		inv := e.lostInvite(c, "urn", fmt.Sprintf("geo=10.%06d", i)) // the latitude's leading digits select psap-b at the lab server
		mu.Lock()
		sent[id] = time.Now()
		mu.Unlock()
		e.caller.send(sbcPort, inv)
	}
	sending := time.Since(begin)
	time.Sleep(4 * time.Second) // the last calls
	close(stop)
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	sort.Slice(delays, func(i, j int) bool { return delays[i] < delays[j] })
	pct := func(p float64) int64 {
		if len(delays) == 0 {
			return -1
		}
		return delays[min(len(delays)-1, int(p*float64(len(delays))))].Milliseconds()
	}
	reached := 0
	for _, n := range viaN {
		reached += n
	}
	var fs []string
	for k, v := range finals {
		fs = append(fs, k+":"+strconv.Itoa(v))
	}
	sort.Strings(fs)
	return fmt.Sprintf("sent=%d sending_ms=%d reached=%d psap-b=%d carrier-a=%d other=%d p50_ms=%d p95_ms=%d p99_ms=%d max_ms=%d finals=%s",
		total, sending.Milliseconds(), reached, viaN["psap-b"], viaN["carrier-a"], reached-viaN["psap-b"]-viaN["carrier-a"], pct(0.5), pct(0.95), pct(0.99), pct(1), strings.Join(fs, ","))
}
