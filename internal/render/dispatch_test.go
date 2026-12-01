// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func manyRoutes(n int) config.Config {
	c := base()
	for i := 0; i < n; i++ {
		c.Routes = append(c.Routes, config.Route{Name: fmt.Sprintf("r%05d", i), Prefix: fmt.Sprintf("9%05d", i), Trunk: "carrier-a"})
	}
	return c
}

// The route for a number is found by looking its leading digits up in a table, not by testing every route in turn: the script does not grow
// with the number of routes (one table entry each), and a call costs at most one lookup for each distinct prefix length.
func TestRoutesAreLookedUpNotTestedOneByOne(t *testing.T) {
	r := mustRender(t, manyRoutes(3000))["routes.cfg"]
	if strings.Contains(r, `$rU =~`) {
		t.Error("the Request-URI must not be tested against each route's pattern")
	}
	d := r[strings.Index(r, "route[DISPATCH] {"):]
	d = d[:strings.Index(d, "\n}\n")]
	if len(d) > 6000 {
		t.Errorf("route[DISPATCH] is %d bytes for 3002 routes: it must not grow with the number of routes", len(d))
	}
}

// The longest prefix wins: the lookups go from the longest prefix length in use to the shortest, and a shorter one is made only while
// nothing has been found.
func TestTheLongestPrefixLengthIsLookedUpFirst(t *testing.T) {
	r := mustRender(t, base())["routes.cfg"]
	d := r[strings.Index(r, "route[DISPATCH] {"):]
	d = d[:strings.Index(d, "\n}\n")]
	re := regexp.MustCompile(`s\.substr,0,(\d+)\}`)
	var lens []string
	for _, m := range re.FindAllStringSubmatch(d, -1) {
		lens = append(lens, m[1])
	}
	if strings.Join(lens, ",") != "4,1" {
		t.Fatalf("the prefix lengths in use are 4 and 1, longest first; got %v\n%s", lens, d)
	}
	if !strings.Contains(d, "$var(found) == 0 &&") {
		t.Error("a shorter prefix must be looked up only while nothing was found")
	}
}

// The number must be all digits after one optional leading "+", as the pattern it replaces required; nothing else is looked up.
func TestOnlyDigitsAfterAnOptionalPlusAreLookedUp(t *testing.T) {
	r := mustRender(t, base())["routes.cfg"]
	for _, want := range []string{`$var(num) =~ "^[0-9]+$"`, `$var(num) =~ "^[+]."`} {
		if !strings.Contains(r, want) {
			t.Errorf("routes.cfg lacks %q", want)
		}
	}
}

func TestTheRouteTableIsLoadedFromAFileWhenKamailioStarts(t *testing.T) {
	f := mustRender(t, base())
	for _, want := range []string{`loadmodule "db_text.so"`, `"routes=>size=15;dbmode=0;dbtable=osbc_routes;"`, `modparam("htable", "db_url", "text:///etc/kamailio/dbtext")`} {
		if !strings.Contains(f["kamailio.cfg"], want) {
			t.Errorf("kamailio.cfg lacks %q", want)
		}
	}
	if strings.Contains(f["routes.cfg"], "$sht(routes=>1800) =") {
		t.Error("the route table must not be written as script statements")
	}
	want := "id(int,auto) key_name(string) key_type(int) value_type(int) key_value(string) expires(int)\n1:1:0:0:carrier-a:0\n2:1800:0:0:pbx:0\n"
	if f["routes.dbtext"] != want {
		t.Errorf("routes.dbtext = %q, want %q", f["routes.dbtext"], want)
	}
	if k := f["kamailio.cfg"]; !strings.Contains(k, `loadmodule "db_text.so"`) || strings.Index(k, `loadmodule "db_text.so"`) > strings.Index(k, `loadmodule "htable.so"`) {
		t.Error("db_text must be loaded before htable, which reads the table through it when it starts")
	}
	if RoutesTablePath != "/etc/kamailio/dbtext/osbc_routes" {
		t.Errorf("RoutesTablePath = %s", RoutesTablePath)
	}
}

func TestWithoutRoutesThereIsNoRouteTable(t *testing.T) {
	c := base()
	c.Routes = nil
	f := mustRender(t, c)
	if _, ok := f["routes.dbtext"]; ok || strings.Contains(f["kamailio.cfg"], "db_text") || strings.Contains(f["kamailio.cfg"], "routes=>") {
		t.Error("no routes, so no table and no database module")
	}
}

// The script has no entry for any route: its size is the same for 3 routes and for 3000.
func TestTheScriptDoesNotGrowWithTheRoutes(t *testing.T) {
	a, b := mustRender(t, base())["routes.cfg"], mustRender(t, manyRoutes(3000))["routes.cfg"]
	if d := len(b) - len(a); d > 300 {
		t.Errorf("routes.cfg grew by %d bytes for 3000 more routes", d)
	}
	if got := strings.Count(mustRender(t, manyRoutes(3000))["routes.dbtext"], "\n"); got != 3003 {
		t.Errorf("the table has %d lines, want a header and 3002 routes", got)
	}
}

// A trunk's name is matched whole: with trunks "a" and "a-b" an unanchored pattern for "a" would take the calls of "a-b".
func TestATrunkIsMatchedByItsWholeName(t *testing.T) {
	r := mustRender(t, base())["routes.cfg"]
	for _, want := range []string{`$var(rt) =~ "^carrier-a$"`, `$var(rt) =~ "^pbx$"`} {
		if !strings.Contains(r, want) {
			t.Errorf("routes.cfg lacks %q", want)
		}
	}
}

// Every trunk with a route gets its setup once, however many routes lead to it.
func TestATrunkIsSetUpOnceHoweverManyRoutesLeadToIt(t *testing.T) {
	r := mustRender(t, manyRoutes(500))["routes.cfg"]
	if got := strings.Count(r, `$var(trunkid) = "carrier-a";`); got != 1 {
		t.Errorf("carrier-a's setup is written %d times, want 1", got)
	}
}

func TestMoreRoutesThanBeforeAreAccepted(t *testing.T) {
	c := manyRoutes(config.MaxRoutes - 2)
	if err := c.Validate(); err != nil {
		t.Fatalf("%d routes: %v", len(c.Routes), err)
	}
	if config.MaxRoutes < 5000 {
		t.Errorf("MaxRoutes = %d", config.MaxRoutes)
	}
}
