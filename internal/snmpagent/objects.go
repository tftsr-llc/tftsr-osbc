// SPDX-License-Identifier: AGPL-3.0-only

package snmpagent

import (
	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

// kind is the type of an object on the wire: the tag of its values.
type kind byte

const (
	integer kind = 0x02
	str     kind = 0x04
	objID   kind = 0x06
	count32 kind = 0x41
	gauge   kind = 0x42
	ticks   kind = 0x43
	count64 kind = 0x46
)

// object is a scalar or a column: where it is, and its type.
type object struct {
	oid  string
	kind kind
}

// statusRoot is where the OSBC-STATUS-MIB is.
const statusRoot = pen.OID + ".20"

// The standard objects an agent is expected to have: the system group (SNMPv2-MIB), its engine (SNMP-FRAMEWORK-MIB), what it refused (SNMP-USER-BASED-SM-MIB), and the
// interfaces (IF-MIB).
var standardObjects = map[string]object{
	"sysDescr":    {"1.3.6.1.2.1.1.1", str},
	"sysObjectID": {"1.3.6.1.2.1.1.2", objID},
	"sysUpTime":   {"1.3.6.1.2.1.1.3", ticks},
	"sysContact":  {"1.3.6.1.2.1.1.4", str},
	"sysName":     {"1.3.6.1.2.1.1.5", str},
	"sysLocation": {"1.3.6.1.2.1.1.6", str},
	"sysServices": {"1.3.6.1.2.1.1.7", integer},

	"snmpEngineID":             {"1.3.6.1.6.3.10.2.1.1", str},
	"snmpEngineBoots":          {"1.3.6.1.6.3.10.2.1.2", integer},
	"snmpEngineTime":           {"1.3.6.1.6.3.10.2.1.3", integer},
	"snmpEngineMaxMessageSize": {"1.3.6.1.6.3.10.2.1.4", integer},

	"usmStatsUnsupportedSecLevels": {"1.3.6.1.6.3.15.1.1.1", count32},
	"usmStatsNotInTimeWindows":     {"1.3.6.1.6.3.15.1.1.2", count32},
	"usmStatsUnknownUserNames":     {"1.3.6.1.6.3.15.1.1.3", count32},
	"usmStatsUnknownEngineIDs":     {"1.3.6.1.6.3.15.1.1.4", count32},
	"usmStatsWrongDigests":         {"1.3.6.1.6.3.15.1.1.5", count32},
	"usmStatsDecryptionErrors":     {"1.3.6.1.6.3.15.1.1.6", count32},

	"ifNumber":          {"1.3.6.1.2.1.2.1", integer},
	"ifIndex":           {"1.3.6.1.2.1.2.2.1.1", integer},
	"ifDescr":           {"1.3.6.1.2.1.2.2.1.2", str},
	"ifType":            {"1.3.6.1.2.1.2.2.1.3", integer},
	"ifMtu":             {"1.3.6.1.2.1.2.2.1.4", integer},
	"ifSpeed":           {"1.3.6.1.2.1.2.2.1.5", gauge},
	"ifPhysAddress":     {"1.3.6.1.2.1.2.2.1.6", str},
	"ifAdminStatus":     {"1.3.6.1.2.1.2.2.1.7", integer},
	"ifOperStatus":      {"1.3.6.1.2.1.2.2.1.8", integer},
	"ifLastChange":      {"1.3.6.1.2.1.2.2.1.9", ticks},
	"ifInOctets":        {"1.3.6.1.2.1.2.2.1.10", count32},
	"ifInUcastPkts":     {"1.3.6.1.2.1.2.2.1.11", count32},
	"ifInDiscards":      {"1.3.6.1.2.1.2.2.1.13", count32},
	"ifInErrors":        {"1.3.6.1.2.1.2.2.1.14", count32},
	"ifInUnknownProtos": {"1.3.6.1.2.1.2.2.1.15", count32},
	"ifOutOctets":       {"1.3.6.1.2.1.2.2.1.16", count32},
	"ifOutUcastPkts":    {"1.3.6.1.2.1.2.2.1.17", count32},
	"ifOutDiscards":     {"1.3.6.1.2.1.2.2.1.19", count32},
	"ifOutErrors":       {"1.3.6.1.2.1.2.2.1.20", count32},

	"ifName":                     {"1.3.6.1.2.1.31.1.1.1.1", str},
	"ifInMulticastPkts":          {"1.3.6.1.2.1.31.1.1.1.2", count32},
	"ifHCInOctets":               {"1.3.6.1.2.1.31.1.1.1.6", count64},
	"ifHCInUcastPkts":            {"1.3.6.1.2.1.31.1.1.1.7", count64},
	"ifHCInMulticastPkts":        {"1.3.6.1.2.1.31.1.1.1.8", count64},
	"ifHCOutOctets":              {"1.3.6.1.2.1.31.1.1.1.10", count64},
	"ifHCOutUcastPkts":           {"1.3.6.1.2.1.31.1.1.1.11", count64},
	"ifHighSpeed":                {"1.3.6.1.2.1.31.1.1.1.15", gauge},
	"ifPromiscuousMode":          {"1.3.6.1.2.1.31.1.1.1.16", integer},
	"ifConnectorPresent":         {"1.3.6.1.2.1.31.1.1.1.17", integer},
	"ifAlias":                    {"1.3.6.1.2.1.31.1.1.1.18", str},
	"ifCounterDiscontinuityTime": {"1.3.6.1.2.1.31.1.1.1.19", ticks},
}

// lookup finds an object by its name, with its whole OID.
func lookup(name string) (object, bool) {
	if o, ok := standardObjects[name]; ok {
		return o, true
	}
	o, ok := statusObjects[name]
	o.oid = statusRoot + "." + o.oid
	return o, ok
}

// objectOIDs are all of them: the view of every user.
func objectOIDs() []string {
	var out []string
	for _, m := range []map[string]object{standardObjects, statusObjects} {
		for name := range m {
			o, _ := lookup(name)
			out = append(out, o.oid)
		}
	}
	return out
}
