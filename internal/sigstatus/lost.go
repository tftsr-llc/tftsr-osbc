// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LostInfo is what the status says of the LoST sidecar (docs/LOST.md): nil when the host has none (no configuration for it), so a host without LoST has no
// alarm and no metric about it. Nothing of a call is in it: no location, no URI, no service URN. Outcomes are counted by a closed list of names.
type LostInfo struct {
	Configured bool `json:"configured"`
	Up         bool `json:"up"` // /healthz answered 200 "ok" within the time allowed
	// MetricsOK says the counters below were read; when it is false they are not zero, they are unknown.
	MetricsOK   bool             `json:"metrics_ok"`
	Servers     int              `json:"servers"`     // the LoST servers configured
	Unavailable int              `json:"unavailable"` // the servers calls are passing by
	Outcomes    map[string]int64 `json:"outcomes,omitempty"`
	Latency     *LostLatency     `json:"latency,omitempty"`
}

// LostLatency is the histogram of the time the sidecar took to answer: the bounds in seconds with the cumulative counts (the bucket "+Inf" is Count).
type LostLatency struct {
	Buckets []LostBucket `json:"buckets"`
	Sum     float64      `json:"sum"`
	Count   int64        `json:"count"`
}

// LostBucket is one bound of the histogram and the number of requests that took no longer.
type LostBucket struct {
	Le    float64 `json:"le"`
	Count int64   `json:"count"`
}

// LostConfig is the configuration of the sidecar (its presence says LoST is configured), LostStatusURL its health and counters port, and LostTimeout the time
// for both requests together (variables so that the tests can point them elsewhere).
var (
	LostConfig    = "/etc/osbc-lost/osbc.json"
	LostStatusURL = "http://127.0.0.1:8096"
	LostTimeout   = 2 * time.Second
)

// LostOutcomes is the closed list of outcomes a metric may be labelled with: the reasons of internal/lost, the three of a request that was never routed, and
// "other" for whatever else a counter names.
var LostOutcomes = []string{"routed", "no-location", "bad-location", "by-reference", "routing-not-allowed", "bad-service", "timeout", "unreachable", "server-error",
	"redirect", "bad-response", "rejected", "unmapped-uri", "overload", "bad-request", "too-large", "internal", "other"}

const (
	maxLostBody    = 1 << 20
	maxLostLines   = 2000
	maxLostBuckets = 32
	maxLostCount   = 1 << 31 // a gauge of servers
)

var lostLabelRe = regexp.MustCompile(`^\{([a-z]+)="([^"\\\x00-\x1f]{0,128})"\}$`)

// LostOutcome is the outcome as a label may carry it: the name when it is in the closed list, "other" when it is not.
func LostOutcome(name string) string {
	for _, o := range LostOutcomes {
		if o == name {
			return name
		}
	}
	return "other"
}

// checkLostURL allows only http to a loopback IP address, with no user and no path: the helper asks nothing else.
func checkLostURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return errors.New("sigstatus: the sidecar's address is not a plain http address")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return errors.New("sigstatus: the sidecar's address is not a loopback address")
	}
	return nil
}

// collectLost asks the sidecar. It returns nil when there is no configuration for it.
func collectLost() *LostInfo {
	if fi, err := os.Lstat(LostConfig); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	l := &LostInfo{Configured: true}
	if checkLostURL(LostStatusURL) != nil {
		return l
	}
	ctx, cancel := context.WithTimeout(context.Background(), LostTimeout)
	defer cancel()
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	body, err := lostGet(ctx, client, LostStatusURL+"/healthz", 64)
	if err != nil || strings.TrimSpace(string(body)) != "ok" {
		return l
	}
	l.Up = true
	b, err := lostGet(ctx, client, LostStatusURL+"/metrics", maxLostBody)
	if err != nil {
		return l
	}
	m, err := ParseLostMetrics(b)
	if err != nil {
		return l
	}
	m.Configured, m.Up = true, true
	return &m
}

// lostGet reads at most limit bytes of a 200 answer; a longer one is an error.
func lostGet(ctx context.Context, c *http.Client, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sigstatus: the sidecar answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("sigstatus: the sidecar's answer is too long")
	}
	return b, nil
}

// ParseLostMetrics reads the Prometheus text the sidecar serves, strictly: the metrics of docs/LOST.md with the labels they have, integers where they are
// counts, and nothing beyond the bounds above. A name it does not know is skipped; a known one in a form it does not expect is an error (the whole text is then
// not used). An outcome that is not in the closed list is counted as "other".
func ParseLostMetrics(b []byte) (LostInfo, error) {
	m := LostInfo{MetricsOK: true}
	if bytes.IndexByte(b, 0) >= 0 {
		return LostInfo{}, errors.New("sigstatus: the sidecar's metrics hold a NUL")
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) > maxLostLines {
		return LostInfo{}, errors.New("sigstatus: the sidecar's metrics have too many lines")
	}
	var (
		buckets             []LostBucket
		inf, count          int64
		sum                 float64
		haveInf, haveCount  bool
		haveSum, haveBucket bool
	)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		name, label, value, err := splitSample(line)
		if err != nil {
			return LostInfo{}, err
		}
		switch name {
		case "osbc_lost_servers", "osbc_lost_servers_unavailable":
			n, err := lostInt(label, value, maxLostCount)
			if err != nil {
				return LostInfo{}, err
			}
			if name == "osbc_lost_servers" {
				m.Servers = int(n)
			} else {
				m.Unavailable = int(n)
			}
		case "osbc_lost_requests_total":
			if !strings.HasPrefix(label, "{outcome=") {
				return LostInfo{}, errors.New("sigstatus: a count of requests has no outcome")
			}
			mm := lostLabelRe.FindStringSubmatch(label)
			if mm == nil || mm[1] != "outcome" {
				return LostInfo{}, errors.New("sigstatus: a count of requests has a label that is not an outcome")
			}
			n, err := lostInt("", value, math.MaxInt64)
			if err != nil {
				return LostInfo{}, err
			}
			if m.Outcomes == nil {
				m.Outcomes = map[string]int64{}
			}
			o := LostOutcome(mm[2])
			if n > math.MaxInt64-m.Outcomes[o] {
				n = math.MaxInt64 - m.Outcomes[o]
			}
			m.Outcomes[o] += n
		case "osbc_lost_request_duration_seconds_bucket":
			mm := lostLabelRe.FindStringSubmatch(label)
			if mm == nil || mm[1] != "le" {
				return LostInfo{}, errors.New("sigstatus: a bucket has no bound")
			}
			n, err := lostInt("", value, math.MaxInt64)
			if err != nil {
				return LostInfo{}, err
			}
			haveBucket = true
			if mm[2] == "+Inf" {
				if haveInf {
					return LostInfo{}, errors.New("sigstatus: two infinite buckets")
				}
				inf, haveInf = n, true
				continue
			}
			le, err := strconv.ParseFloat(mm[2], 64)
			if err != nil || math.IsNaN(le) || math.IsInf(le, 0) || le <= 0 {
				return LostInfo{}, errors.New("sigstatus: a bucket has a bound that is not a number")
			}
			if len(buckets) >= maxLostBuckets {
				return LostInfo{}, errors.New("sigstatus: too many buckets")
			}
			buckets = append(buckets, LostBucket{Le: le, Count: n})
		case "osbc_lost_request_duration_seconds_sum":
			f, err := strconv.ParseFloat(value, 64)
			if label != "" || err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
				return LostInfo{}, errors.New("sigstatus: the sum of the times is not a number")
			}
			sum, haveSum = f, true
		case "osbc_lost_request_duration_seconds_count":
			n, err := lostInt(label, value, math.MaxInt64)
			if err != nil {
				return LostInfo{}, err
			}
			count, haveCount = n, true
		}
	}
	if haveBucket || haveSum || haveCount {
		if !haveInf || !haveSum || !haveCount || inf != count {
			return LostInfo{}, errors.New("sigstatus: the histogram of times is not whole")
		}
		sort.Slice(buckets, func(i, j int) bool { return buckets[i].Le < buckets[j].Le })
		var prev int64
		for i, bk := range buckets {
			if (i > 0 && bk.Le == buckets[i-1].Le) || bk.Count < prev || bk.Count > count {
				return LostInfo{}, errors.New("sigstatus: the buckets of times do not add up")
			}
			prev = bk.Count
		}
		m.Latency = &LostLatency{Buckets: buckets, Sum: sum, Count: count}
	}
	return m, nil
}

// splitSample splits "name{label} value" (the label part is "" when there is none). A timestamp, or anything else after the value, is an error.
func splitSample(line string) (name, label, value string, err error) {
	bad := errors.New("sigstatus: a line of the sidecar's metrics is not understood")
	i := strings.IndexAny(line, "{ ")
	if i <= 0 {
		return "", "", "", bad
	}
	name, rest := line[:i], line[i:]
	if rest[0] == '{' {
		j := strings.IndexByte(rest, '}')
		if j < 0 {
			return "", "", "", bad
		}
		label, rest = rest[:j+1], rest[j+1:]
	}
	if len(rest) < 2 || rest[0] != ' ' || strings.ContainsAny(rest[1:], " \t") {
		return "", "", "", bad
	}
	return name, label, rest[1:], nil
}

// lostInt reads a count: a plain integer of at most max.
func lostInt(label, value string, maxv int64) (int64, error) {
	if label != "" {
		return 0, errors.New("sigstatus: a metric has a label it does not take")
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 0 || n > maxv {
		return 0, errors.New("sigstatus: a count in the sidecar's metrics is not a count")
	}
	return n, nil
}
