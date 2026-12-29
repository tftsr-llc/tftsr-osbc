// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"crypto/md5" //nolint:gosec // the script files a call under the MD5 of its Call-ID
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// dialogEntry is where the dialog module files a call (core_hash of the Call-ID, 4096 entries).
func dialogEntry(s string) int {
	var h, v uint32
	i := 0
	for ; i+4 <= len(s); i += 4 {
		v = uint32(s[i])<<24 + uint32(s[i+1])<<16 + uint32(s[i+2])<<8 + uint32(s[i+3])
		h += v ^ (v >> 3)
	}
	v = 0
	for ; i < len(s); i++ {
		v = v<<8 + uint32(s[i])
	}
	h += v ^ (v >> 3)
	h = (h + (h >> 11)) + ((h >> 13) + (h >> 23))
	return int(h & 4095)
}

// savedCalls is what the dialog module writes for n answered calls (the names and sizes of the variables are those of real ones, with the lengths of names and SDP
// that carriers send). A heavy call has SRTP on one side, hidden topology with two proxies on its route, records, a rule that records it, i3 logging and a
// location. Every tenth is an emergency call.
func savedCalls(n int, heavy bool, ip string, age time.Duration) (dialogs, vars string) {
	esc := strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r", ":", "\\:").Replace
	var d, v strings.Builder
	d.WriteString("id(int,auto) hash_entry(int) hash_id(int) callid(string) from_uri(string) from_tag(string) to_uri(string) to_tag(string) caller_cseq(string) callee_cseq(string) caller_route_set(string,null) callee_route_set(string,null) caller_contact(string) callee_contact(string) caller_sock(string) callee_sock(string) state(int) start_time(int) timeout(int) sflags(int) iflags(int) toroute_name(string,null) req_uri(string) xdata(string,null)\n")
	v.WriteString("id(int,auto) hash_entry(int) hash_id(int) dialog_key(string) dialog_value(string,null)\n")
	now := time.Now().Unix()
	row := 0
	for i := range n {
		id := fmt.Sprintf("%08x-5f4dcc3b5aa765d61d8327deb882cf99@pbx.example.org", i*2654435761%(1<<32))
		e, h := dialogEntry(id), i+1
		sum := md5.Sum([]byte(id)) //nolint:gosec // see the import
		ckey := hex.EncodeToString(sum[:])
		start := now - int64(age.Seconds())
		fmt.Fprintf(&d, "%d:%d:%d:%s:%s:f%s:%s:t%s:1:0:::%s:%s:%s:%s:4:%d:%d:0:0::%s:\n", i+1, e, h, esc(id), esc("sip:+15551230000@pbx.example.org;user=phone"), ckey[:16], esc("sip:+15551234567@"+ip+";user=phone"), ckey[16:],
			esc("sip:+15551230000@"+ip+":5070"), esc("sip:+15551234567@"+ip+":5080;transport=udp"), esc("udp:"+ip+":5060"), esc("udp:"+ip+":5060"), start, now+43200, esc("sip:+15551234567@"+ip+":5080"))
		sdp := "v=0\r\no=- 3907265211 3907265212 IN IP4 " + ip + "\r\ns=-\r\nt=0 0\r\nm=audio 20220 RTP/AVP 0 8 101\r\nc=IN IP4 " + ip + "\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\na=sendrecv\r\na=rtcp:20221\r\n"
		kv := map[string]string{
			"ckey": ckey, "init_cseq": "1", "to_trunk": "sip:" + ip + ":5080;transport=udp", "to_caller": "sip:" + ip + ":5070", "caller_ip": ip, "trunk_id": "carrier-a", "trunk_dyn": "0",
			"msflags": "", "smode": "", "cflags": "", "codecs": "", "cplain": "0", "offered": "1", "media": "1", "msg_tt": "t" + ckey[16:], "a_sdp": sdp, "a_ct": "application/sdp", "a_tt": "t" + ckey[16:], "a_cseq": "1",
			"a_via": "||||", "answered": "1", "failover": "1", "progress": "1",
		}
		if heavy {
			kv["a_sdp"] = strings.ReplaceAll(sdp, "RTP/AVP", "RTP/SAVP") + "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIz\r\na=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIz\r\n"
			for k, x := range map[string]string{
				"msflags": "transport-protocol=RTP/SAVP DTLS=off SDES-only-AES_CM_128_HMAC_SHA1_80", "smode": "required", "codecs": "codec-strip-all codec-offer-PCMU codec-offer-PCMA codec-offer-telephone-event",
				"tsock": "udp:" + ip + ":5060", "tloc": ip, "tfam": "IP4", "cfam": "IP4", "csock": "udp:" + ip + ":5060", "cri": ip, "crealm": "access", "trealm": "core", "rec": "1",
				"cdr_x":  "inbound " + ip + " 5070 udp 7369703a3137322e31372e302e333a353037313b7472616e73706f72743d746c73 636172726965722d61 636172726965722d61 " + hex.EncodeToString([]byte(id)) + " 2b3135353531323330303030 - 2b3135353531323334353637 2b3135353531323334353637 - 0 73696e676c65",
				"cdr_p":  "deb27332ac5d1af4938db615|1798100447|-|1798100447",
				"cdr_h":  hex.EncodeToString([]byte(id)) + "|2b3135353531323330303030|-|2b3135353531323334353637|2b3135353531323334353637|-|inbound|" + ip + "|5070|udp|636172726965722d61",
				"cdr_t0": "1798100447", "cdr_id": "deb27332ac5d1af4938db615", "i3key": ckey, "i3ci": id, "i3c": "urn:emergency:uid:callid:" + ckey[:20] + ":sbc.example.org",
				"i3i": "urn:emergency:uid:incidentid:" + ckey[:20] + ":sbc.example.org", "i3from": "udp:" + ip + ":5070", "i3to": "udp:" + ip + ":5060", "i3tok": "1798100447.1234.567",
				"t_ct": "sip:" + ip + ":5060", "t_rrt": "<sip:proxy1.example.org;lr;did=712.ea92>,<sip:proxy2.example.org;lr;did=712.ea92>,", "t_rrc": "<sip:edge1.example.org;lr;did=712.ea92>,<sip:edge2.example.org;lr;did=712.ea92>,",
				"t_rr":  "<sip:" + ip + ":5061;transport=tls;r2=on;lr=on;did=712.ea92>,<sip:" + ip + ";r2=on;lr=on;did=712.ea92>,<sip:proxy1.example.org;lr;did=712.ea92>,",
				"t_via": "SIP/2.0/UDP " + ip + ":5070;branch=z9hG4bK" + ckey + ";received=" + ip + ";rport=5070,SIP/2.0/UDP edge1.example.org;branch=z9hG4bK" + ckey + ",", "t_cseq": "1",
				"lovf": "1", "oru": "sip:911@" + ip,
			} {
				kv[k] = x
			}
		}
		if i%10 == 0 {
			kv["emergency"], kv["urgent"] = "1", "1"
			if heavy {
				kv["lostc"] = "1" // routed by location: every such call is an emergency
			}
		}
		keys := make([]string, 0, len(kv))
		for k := range kv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			row++
			fmt.Fprintf(&v, "%d:%d:%d:%s:%s\n", row, e, h, k, esc(kv[k]))
		}
	}
	return d.String(), v.String()
}

var statistic = regexp.MustCompile(`shmem:(\w+) = (\d+)`)

func (s *sbc) sharedMemory() map[string]int {
	out := map[string]int{}
	for _, m := range statistic.FindAllStringSubmatch(s.kamcmd("stats.get_statistics", "shmem:"), -1) {
		out[m[1]], _ = strconv.Atoi(m[2])
	}
	return out
}

// Thousands of calls come back whole, or are left out and counted: never a call without what its requests need. KEEP_MANY (kind:number:megabytes, by comma) measures others.
func TestThousandsOfCallsComeBackWhole(t *testing.T) {
	runs := os.Getenv("KEEP_MANY")
	if runs == "" {
		runs = "plain:6000:256,heavy:6000:256"
	}
	for _, r := range strings.Split(runs, ",") {
		t.Run(r, func(t *testing.T) {
			f := strings.Split(r, ":")
			n, _ := strconv.Atoi(f[1])
			mb, _ := strconv.Atoi(f[2])
			heavy := f[0] == "heavy"
			s := newSBC(t)
			s.boot(func(c *config.Config) {
				c.Security.Limits.SharedMemoryMB = mb
				if heavy {
					topologyOn(c)
					c.CDR = &config.CDR{}
				}
			}, nil, nil)
			base := s.sharedMemory()
			if out := s.probe("end-kamailio:TERM"); strings.HasPrefix(out, "FAIL") {
				t.Fatal(out)
			}
			ctlPipes.Delete(s.name)
			d, v := savedCalls(n, heavy, s.ip, time.Hour)
			for name, b := range map[string]string{"dialog": d, "dialog_vars": v} {
				if err := os.WriteFile(filepath.Join(s.dir, "many"), []byte(b), 0o600); err != nil {
					t.Fatal(err)
				}
				if out, err := s.exec("cp", "/work/many", "/run/osbc-calls/"+name); err != nil {
					t.Fatal(out)
				}
			}
			begin := time.Now()
			s.launchKamailio()
			wait(t, 90*time.Second, "the service answers", func() bool {
				_, err := s.exec("kamcmd", "dlg.stats_active")
				return err == nil
			})
			took := time.Since(begin)
			after := s.sharedMemory()
			s.keepcalls("confirm")
			out, err := s.exec("sh", "-c", "kamcmd dlg.dump_file /tmp/l >/dev/null; wc -l </tmp/l; grep -c to_caller /tmp/l; grep -c '\"emergency\":\"1\"' /tmp/l; grep -c init_cseq /tmp/l")
			if err != nil {
				t.Fatal(out)
			}
			there := strings.Fields(out)
			var res keepcalls.Result
			js, _ := s.exec("cat", "/run/kamailio/osbc-calls.json")
			if err := json.Unmarshal([]byte(js), &res); err != nil {
				t.Fatal(err, js)
			}
			errs, _ := s.exec("sh", "-c", "grep -aE 'ERROR|CRITICAL' /work/kamailio.log | cut -c30-160 | sort | uniq -c | sort -rn | head -4")
			t.Logf("up after %v; %d + %d bytes saved; shared memory before %d MB, most %d MB, after %d MB; dialogs, whole, emergency: %v; %+v\n%s", took.Round(100*time.Millisecond), len(d), len(v), base["real_used_size"]>>20, after["max_used_size"]>>20, after["real_used_size"]>>20, there, res, errs)
			if got := fmt.Sprint(res.Calls); there[0] != got || there[1] != got || there[3] != got || res.Calls+res.LeftOut != n {
				t.Errorf("%s calls are up, %s of them whole; the result says %+v", there[0], there[1], res)
			}
			if (res.LeftOut > 0) != (res.Problem != "") {
				t.Errorf("calls were left out without a word: %+v", res)
			}
			if there[2] != fmt.Sprint((n+9)/10) {
				t.Errorf("%s emergency calls came back, want all %d", there[2], (n+9)/10)
			}
			if s.licensedCalls() != there[0] {
				t.Errorf("%s calls are counted", s.licensedCalls())
			}
		})
	}
}

// The relay was started again with thousands of calls up: every one comes back without its audio and none is ended, within the time the unit has for its start (systemd's 90 s).
func TestThousandsOfCallsWithoutAudioAreKept(t *testing.T) {
	const n = 6000
	s := newSBC(t)
	s.boot(nil, nil, nil)
	if out := s.probe("end-kamailio:TERM"); strings.HasPrefix(out, "FAIL") {
		t.Fatal(out)
	}
	ctlPipes.Delete(s.name)
	d, v := savedCalls(n, false, s.ip, time.Hour)
	for name, b := range map[string]string{"dialog": d, "dialog_vars": v} {
		if err := os.WriteFile(filepath.Join(s.dir, "many"), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := s.exec("cp", "/work/many", "/run/osbc-calls/"+name); err != nil {
			t.Fatal(out)
		}
	}
	s.keepcalls("ended")
	s.stopRTPEngine()
	s.startRTPEngine()
	begin := time.Now()
	s.launchKamailio()
	wait(t, 90*time.Second, "the service answers", func() bool {
		_, err := s.exec("kamcmd", "dlg.stats_active")
		return err == nil
	})
	s.keepcalls("confirm")
	took := time.Since(begin)
	r := s.restored()
	if r.Calls != n || r.LeftOut != 0 || r.Silent != n || r.Problem != "" || took > 60*time.Second {
		t.Errorf("%+v after %v", r, took)
	}
	time.Sleep(20 * time.Second)
	if got := s.licensedCalls(); got != strconv.Itoa(n) {
		t.Errorf("%s calls are up, want all %d: nothing ends them", got, n)
	}
	t.Logf("the start took %v", took.Round(100*time.Millisecond))
}
