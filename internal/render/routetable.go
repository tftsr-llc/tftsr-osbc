// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"sort"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The route table is read by Kamailio's htable module from a file in the format of its text database, so that the number of routes does
// not weigh on the script parser (it keeps every statement in private memory and ran out of it at about 1300).
const (
	// RoutesDBDir is the directory of the text database; it holds only the route table.
	RoutesDBDir = "/etc/kamailio/dbtext"
	// RoutesDBTable is the table, and so the file's name, in that directory.
	RoutesDBTable = "osbc_routes"
	// RoutesTablePath is where the generated table is installed.
	RoutesTablePath = RoutesDBDir + "/" + RoutesDBTable
)

// routesTable is the file: the header the htable module's table has, then a row for each route (the prefix, a plain key, and the
// name of its trunk, a string: the script names the trunk too, so the two files cannot disagree about a number). A prefix is digits only and a trunk name is lower case letters, digits, "-" and "_", so none
// of the format's special characters can occur in a row.
func routesTable(c config.Config) string {
	rs := append([]config.Route(nil), c.Routes...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Prefix < rs[j].Prefix })
	var b strings.Builder
	b.WriteString("id(int,auto) key_name(string) key_type(int) value_type(int) key_value(string) expires(int)\n")
	for i, r := range rs {
		fmt.Fprintf(&b, "%d:%s:0:0:%s:0\n", i+1, r.Prefix, r.Trunk)
	}
	return b.String()
}
