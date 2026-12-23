// SPDX-License-Identifier: AGPL-3.0-only

package snmpagent

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

// Engine is what the agent says of itself.
type Engine struct {
	ID             []byte
	Boots, Time    uint32
	Up             time.Duration
	Name           string
	Contact        string
	Location       string
	Counters       snmpv3.AgentCounters
	MaxMessageSize int32
}

// view collects the instances. A mistake in a name or a type is one of the code, which the tests find; at run time the first is kept and nothing is published.
type view struct {
	binds []snmpv3.VarBind
	err   error
}

func (v *view) add(name, index string, val snmpv3.Value) {
	o, ok := lookup(name)
	if !ok || kind(snmpv3.Tag(val)) != o.kind {
		if v.err == nil {
			v.err = fmt.Errorf("snmp: %s is not an object of this type", name)
		}
		return
	}
	v.binds = append(v.binds, snmpv3.VarBind{OID: o.oid + "." + index, Value: val})
}

func (v *view) text(name, index, s string) { v.add(name, index, snmpv3.String(clip(s))) }

func (v *view) num(name, index string, n int64) {
	v.add(name, index, snmpv3.Integer(int32(max(min(n, math.MaxInt32), math.MinInt32)))) //nolint:gosec // bounded
}

func (v *view) gauge(name, index string, n uint64) {
	v.add(name, index, snmpv3.Unsigned(uint32(min(n, math.MaxUint32)))) //nolint:gosec // bounded: a gauge stays at its largest value
}

func (v *view) c32(name, index string, n uint64) {
	v.add(name, index, snmpv3.Counter32(uint32(n&math.MaxUint32))) //nolint:gosec // masked: a counter wraps
}

func (v *view) c64(name, index string, n uint64) { v.add(name, index, snmpv3.Counter64(n)) }

func (v *view) ticks(name, index string, d time.Duration) {
	v.add(name, index, snmpv3.TimeTicks(uint32(uint64(max(d, 0)/(10*time.Millisecond))&math.MaxUint32))) //nolint:gosec // masked: it wraps
}

func (v *view) truth(name, index string, b bool) {
	n := int64(2)
	if b {
		n = 1
	}
	v.num(name, index, n)
}

// known adds a gauge whose value is known.
func (v *view) known(name string, p *int) {
	if p != nil && *p >= 0 {
		v.gauge(name, "0", uint64(*p))
	}
}

// word is the number of a word in an enumeration that begins with "unknown": 1 for a word that is not in it.
func word(s string, words ...string) int64 { return int64(slices.Index(words, s) + 2) }

// date is a DateAndTime in UTC (SNMPv2-TC).
func (v *view) date(name, index string, t time.Time) {
	if t.IsZero() {
		return
	}
	t = t.UTC()
	y := min(max(t.Year(), 0), 65535)
	b := []byte{byte(y >> 8 & 0xff), byte(y & 0xff), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second()), 0, '+', 0, 0} //nolint:gosec // the parts of a date
	v.add(name, index, snmpv3.String(string(b)))
}

// clip gives what an SnmpAdminString holds: at most 255 octets of UTF-8, without control characters.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	for len(s) > 255 {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return s
}

// Build makes the tree from what is known at now. before is the reading of the processors before this one (nil when there is none), and s what the management
// service said last (nil when there is nothing).
func Build(e Engine, h Host, before *CPUTime, s *Snapshot, now time.Time) (*snmpv3.Tree, error) {
	v := &view{}
	v.engine(e, s)
	v.host(h, before)
	v.links(h)
	v.status(s, now)
	if v.err != nil {
		return nil, v.err
	}
	return snmpv3.NewTree(objectOIDs(), v.binds)
}

func (v *view) engine(e Engine, s *Snapshot) {
	descr := "OSBC session border controller"
	if s != nil && s.Product != "" {
		descr += " " + s.Product
	}
	v.text("sysDescr", "0", descr)
	v.add("sysObjectID", "0", snmpv3.OID(statusRoot))
	v.ticks("sysUpTime", "0", e.Up)
	v.text("sysContact", "0", e.Contact)
	v.text("sysName", "0", e.Name)
	v.text("sysLocation", "0", e.Location)
	v.num("sysServices", "0", 72) // a host with application services (RFC 3418)
	v.add("snmpEngineID", "0", snmpv3.String(string(e.ID)))
	v.num("snmpEngineBoots", "0", int64(e.Boots))
	v.num("snmpEngineTime", "0", int64(e.Time))
	v.num("snmpEngineMaxMessageSize", "0", int64(e.MaxMessageSize))
	c := e.Counters
	v.c32("usmStatsUnsupportedSecLevels", "0", c.UnsupportedSecLevels)
	v.c32("usmStatsNotInTimeWindows", "0", c.NotInTimeWindows)
	v.c32("usmStatsUnknownUserNames", "0", c.UnknownUserNames)
	v.c32("usmStatsUnknownEngineIDs", "0", c.UnknownEngineIDs)
	v.c32("usmStatsWrongDigests", "0", c.WrongDigests)
	v.c32("usmStatsDecryptionErrors", "0", c.Decryption)
}

func (v *view) host(h Host, before *CPUTime) {
	if h.Uptime > 0 {
		v.ticks("osbcHostUptime", "0", h.Uptime)
	}
	if h.Synced != nil {
		v.truth("osbcTimeSynchronized", "0", *h.Synced)
	}
	if c := h.CPU; c != nil && before != nil && c.Total > before.Total && c.Busy >= before.Busy {
		v.gauge("osbcCpuPercent", "0", min((c.Busy-before.Busy)*100/(c.Total-before.Total), 100))
	}
	if m := h.Memory; m != nil {
		v.gauge("osbcMemoryTotal", "0", m.Total)
		v.gauge("osbcMemoryUsed", "0", m.Used)
		v.gauge("osbcMemoryPercent", "0", m.Used*100/m.Total)
	}
	for _, d := range h.Disks {
		i := strconv.Itoa(d.Number)
		v.text("osbcDiskName", i, d.Name)
		v.gauge("osbcDiskSize", i, d.Size)
		v.gauge("osbcDiskUsed", i, d.Used)
		v.gauge("osbcDiskPercent", i, uint64(max(d.Percent, 0)))
	}
}

// ifType is the type of the IANAifType-MIB for that of Linux.
func ifType(l Link) int64 {
	switch l.Type {
	case 1:
		return 6 // ethernetCsmacd
	case 772:
		return 24 // softwareLoopback
	case 768, 769, 776, 778:
		return 131 // tunnel
	}
	return 1 // other
}

func (v *view) links(h Host) {
	if !h.LinksOK {
		return
	}
	v.num("ifNumber", "0", int64(len(h.Links)))
	for _, l := range h.Links {
		i := strconv.Itoa(l.Index)
		v.num("ifIndex", i, int64(l.Index))
		v.text("ifDescr", i, l.Name)
		v.text("ifName", i, l.Name)
		v.text("ifAlias", i, l.Alias)
		v.num("ifType", i, ifType(l))
		v.num("ifMtu", i, int64(l.MTU))
		speed := uint64(max(l.Speed, 0))
		v.gauge("ifSpeed", i, speed*1000000)
		v.gauge("ifHighSpeed", i, speed)
		v.add("ifPhysAddress", i, snmpv3.String(string(l.Address)))
		admin, oper := int64(2), int64(4)
		if l.Up {
			admin = 1
		}
		switch { // up(1), down(2), unknown(4), dormant(5), notPresent(6), lowerLayerDown(7)
		case l.Oper == "up" || l.Oper == "unknown" && l.Type == 772: // the loopback says it does not know
			oper = 1
		case l.Oper == "down" || !l.Up:
			oper = 2
		case l.Oper == "dormant":
			oper = 5
		case l.Oper == "notpresent":
			oper = 6
		case l.Oper == "lowerlayerdown":
			oper = 7
		}
		v.num("ifAdminStatus", i, admin)
		v.num("ifOperStatus", i, oper)
		v.ticks("ifLastChange", i, 0)               // before the agent started: the kernel does not say when
		v.ticks("ifCounterDiscontinuityTime", i, 0) // none since the agent started
		v.truth("ifPromiscuousMode", i, l.Promiscuous)
		v.truth("ifConnectorPresent", i, l.Physical)
		v.c32("ifInOctets", i, l.In)
		v.c64("ifHCInOctets", i, l.In)
		v.c32("ifOutOctets", i, l.Out)
		v.c64("ifHCOutOctets", i, l.Out)
		v.c32("ifInUcastPkts", i, l.InUcast)
		v.c64("ifHCInUcastPkts", i, l.InUcast)
		v.c32("ifInMulticastPkts", i, l.InMulticast)
		v.c64("ifHCInMulticastPkts", i, l.InMulticast)
		v.c32("ifOutUcastPkts", i, l.OutPkts)
		v.c64("ifHCOutUcastPkts", i, l.OutPkts)
		v.c32("ifInDiscards", i, l.InDrops)
		v.c32("ifOutDiscards", i, l.OutDrops)
		v.c32("ifInErrors", i, l.InErrors)
		v.c32("ifOutErrors", i, l.OutErrors)
		v.c32("ifInUnknownProtos", i, 0)
	}
}

// The words of the enumerations, in the order of their numbers from 2 on (1 is unknown).
var (
	roleWords    = []string{"active", "standby", "other"}
	peerWords    = []string{"online", "degraded", "offline"}
	takingWords  = []string{"yes", "no"}
	licenseWords = []string{"free", "active", "grace", "expired", "support_ended", "build_grace", "build_not_covered", "clock_locked"}
	trunkWords   = []string{"up", "partly", "down", "not_checked"}
	serviceWords = []string{"up", "down"}
	// these two have no unknown
	severityWords = []string{"critical", "major", "minor", "warning", "info"}
	useWords      = []string{"signalling", "authority", "management"}
)

func (v *view) status(s *Snapshot, now time.Time) {
	if s == nil {
		v.num("osbcHealth", "0", 1)
		return
	}
	age := now.Sub(s.Time)
	if age < -SnapshotMaxAge { // from the future: the clock was set back
		v.num("osbcHealth", "0", 1)
		return
	}
	v.gauge("osbcStatusAge", "0", uint64(max(age, 0)/time.Second)) //nolint:gosec // not negative
	if age > SnapshotMaxAge {
		v.num("osbcHealth", "0", 1)
		return
	}
	v.num("osbcHealth", "0", health(s))
	v.text("osbcVersion", "0", s.Product)
	v.truth("osbcPairConfigured", "0", s.Paired)
	if s.Paired {
		role := func(r string) int64 {
			if r != "" && r != "unknown" && !slices.Contains(roleWords, r) {
				r = "other"
			}
			return word(r, roleWords...)
		}
		v.num("osbcPairRole", "0", role(s.Role))
		v.num("osbcPeerRole", "0", role(s.PeerRole))
		v.num("osbcPeerState", "0", word(s.PeerState, peerWords...))
	}
	v.num("osbcTakingCalls", "0", word(s.TakingCalls, takingWords...))
	v.known("osbcCallsUp", s.Calls)
	v.known("osbcCallsSettingUp", s.CallsEarly)
	if s.Attempts != nil && *s.Attempts >= 0 {
		v.c64("osbcCallAttempts", "0", uint64(*s.Attempts))
		v.date("osbcCallAttemptsSince", "0", s.AttemptsSince)
	}
	v.known("osbcCallMemoryPercent", s.MemoryPercent)
	v.known("osbcMediaPortsPercent", s.PortsPercent)
	if l := s.License; l != nil {
		v.num("osbcLicenseState", "0", word(l.State, licenseWords...))
		v.gauge("osbcLicenseMaxCalls", "0", uint64(max(l.MaxCalls, 0)))
		v.date("osbcLicenseExpires", "0", l.Expires)
	}
	v.tables(s, now)
}

func (v *view) tables(s *Snapshot, now time.Time) {
	seen := map[string]bool{}
	for _, t := range s.Trunks {
		i := nameIndex(t.Name)
		if i == "" || seen[t.Name] || len(seen) == maxRows {
			continue
		}
		seen[t.Name] = true
		v.text("osbcTrunkName", i, t.Name)
		v.num("osbcTrunkState", i, word(t.State, trunkWords...))
		if t.Calls != nil && *t.Calls >= 0 {
			v.gauge("osbcTrunkCalls", i, uint64(*t.Calls))
		}
		v.date("osbcTrunkLastAnswer", i, t.LastAnswer)
	}
	if a := s.Alarms; a != nil {
		for name, n := range map[string]int{"osbcAlarmsCritical": a.Critical, "osbcAlarmsMajor": a.Major, "osbcAlarmsMinor": a.Minor, "osbcAlarmsWarning": a.Warning, "osbcAlarmsInfo": a.Info, "osbcAlarmsUnacknowledged": a.Unacknowledged} {
			v.gauge(name, "0", uint64(max(n, 0)))
		}
		rows := map[uint64]bool{}
		for _, x := range a.Active {
			sev := slices.Index(severityWords, x.Severity) + 1
			if x.Seq == 0 || x.Seq > math.MaxUint32 || sev == 0 || rows[x.Seq] || len(rows) == MaxAlarmRows {
				continue
			}
			rows[x.Seq] = true
			i := strconv.FormatUint(x.Seq, 10)
			v.text("osbcActiveAlarmId", i, x.ID)
			v.text("osbcActiveAlarmKey", i, x.Key)
			v.num("osbcActiveAlarmSeverity", i, int64(sev))
			v.text("osbcActiveAlarmTitle", i, x.Title)
			v.date("osbcActiveAlarmRaised", i, x.Raised)
			v.truth("osbcActiveAlarmAcknowledged", i, x.Acked)
		}
	}
	have := map[int]bool{}
	for _, x := range s.Services {
		name, ok := serviceNames[x.Number]
		if !ok || have[x.Number] {
			continue
		}
		have[x.Number] = true
		i := strconv.Itoa(x.Number)
		v.text("osbcServiceName", i, name)
		v.num("osbcServiceState", i, word(x.State, serviceWords...))
	}
	n := 0
	for _, c := range s.Certificates {
		use := slices.Index(useWords, c.Use) + 1
		if use == 0 || n == maxRows {
			continue
		}
		n++
		i := strconv.Itoa(n)
		v.text("osbcCertificateName", i, c.Name)
		v.num("osbcCertificateUse", i, int64(use))
		if !c.NotAfter.IsZero() {
			v.date("osbcCertificateNotAfter", i, c.NotAfter)
			v.num("osbcCertificateDaysLeft", i, int64(math.Floor(c.NotAfter.Sub(now).Hours()/24)))
		}
	}
}

// health is osbcHealth.
func health(s *Snapshot) int64 {
	switch a := s.Alarms; {
	case a == nil:
		return 1
	case a.Critical > 0:
		return 4
	case a.Major > 0 || a.Minor > 0:
		return 3
	}
	return 2
}

// nameIndex is a name as the index of a row: its characters as numbers (an IMPLIED string). "" for a name that cannot be one.
func nameIndex(s string) string {
	if s == "" || len(s) > 64 {
		return ""
	}
	parts := make([]string, len(s))
	for i := range len(s) {
		parts[i] = strconv.Itoa(int(s[i]))
	}
	return strings.Join(parts, ".")
}
