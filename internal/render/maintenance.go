// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"slices"
	"strconv"
)

// A quiesced SBC refuses new calls and OPTIONS while the calls that are up go on. The state is a table of Kamailio's text database
// beside the route table, read when the service starts, so a restart does not end a quiesce. A running service is told by setting or
// deleting the entry "code" (`kamcmd htable.sets maint code s:503`), so quiescing needs no restart (a restart loses the dialogs);
// htable.reload does not serve for this, it read the copy made at the start. The state is not part of the configuration: the installer creates the
// table when it is missing and never changes it afterwards.
const (
	// MaintenanceDBTable is the table, and so the file's name, in RoutesDBDir.
	MaintenanceDBTable = "osbc_maint"
	// MaintenanceTablePath is where it is installed.
	MaintenanceTablePath = RoutesDBDir + "/" + MaintenanceDBTable
	// DefaultDrainCode is the refusal of a quiesced SBC when the operator names none.
	DefaultDrainCode = 503
)

// DrainCodes are the refusals an operator may choose: ordinary final answers that need no header of their own, none of which tells
// the other side to try no other route (6xx) or to authenticate (401, 407). The script holds the same list (route[MAINT]).
var DrainCodes = []int{480, 486, 488, 500, 502, 503, 504}

// answer is a status line of the rendered script.
type answer struct {
	Code   int
	Reason string
}

func drainAnswers() []answer {
	out := make([]answer, 0, len(DrainCodes))
	for _, c := range DrainCodes {
		out = append(out, answer{c, drainReasons[c]})
	}
	return out
}

var drainReasons = map[int]string{
	480: "Temporarily Unavailable", 486: "Busy Here", 488: "Not Acceptable Here", 500: "Server Internal Error",
	502: "Bad Gateway", 503: "Service Unavailable", 504: "Server Time-out",
}

// ValidMaintenanceTable reports whether the content is exactly a file MaintenanceTable writes. Anything else may keep the signalling
// service from starting (a table it cannot read fails its start, and `kamailio -c` does not read tables).
func ValidMaintenanceTable(content string) bool {
	for _, code := range append([]int{0}, DrainCodes...) {
		if tbl, err := MaintenanceTable(code); err == nil && tbl == content {
			return true
		}
	}
	return false
}

// MaintenanceTable is the file of the table: code 0 is not quiesced.
func MaintenanceTable(code int) (string, error) {
	const header = "id(int,auto) key_name(string) key_type(int) value_type(int) key_value(string) expires(int)\n"
	if code == 0 {
		return header, nil
	}
	if !slices.Contains(DrainCodes, code) {
		return "", fmt.Errorf("render: %d is not a refusal of a quiesced SBC (one of %v)", code, DrainCodes)
	}
	return header + "1:code:0:0:" + strconv.Itoa(code) + ":0\n", nil
}
