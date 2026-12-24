// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// scriptRun follows the routing part of a rendered script for one call: the few statements and conditions that route[DISPATCH] (up to the trunks), the source
// routes and route[LOST_CLASS] are made of. Anything it does not know fails the test, so it cannot pass over a statement in silence.
type scriptRun struct {
	t      *testing.T
	script string
	src    string // $si
	local  string // $Ri
	uri    string // $ru
	flags  map[string]bool
	vars   map[string]string   // a variable that is not here is $null
	tables map[string]string   // "table=>key"
	reply  string              // the refusal that ended the call
	bodies map[string][]string // the statements of the routes seen; may be shared by the calls of one script
}

type runEnd int

const (
	runsOn runEnd = iota
	runReturn
	runExit
)

// remembered is a regular expression that keeps what each text gave: the calls of one script read the same lines again and again, and with the race
// detector the matching took nearly all of the time.
type remembered struct {
	re   *regexp.Regexp
	seen map[string][]string
}

func remember(re string) *remembered {
	return &remembered{re: regexp.MustCompile(re), seen: map[string][]string{}}
}

func (m *remembered) FindStringSubmatch(s string) []string {
	got, ok := m.seen[s]
	if !ok {
		if len(m.seen) >= 20000 { // the lines of old scripts
			clear(m.seen)
		}
		got = m.re.FindStringSubmatch(s)
		m.seen[s] = got
	}
	return got
}

var (
	routeCall = remember(`^route\(([A-Z0-9_]+)\);$`)
	setLine   = remember(`^\$var\(([a-z0-9_]+)\) = (.+);$`)
	replyCall = remember(`^sl_send_reply\("([0-9]+)", "[^"]*"\);$`)
	ifLine    = remember(`^if \((.*)\) \{$`)
	flagSet   = remember(`^setflag\(([0-9]+)\);$`)
	userLine  = remember(`^\$rU = (.+);$`)
)

func (r *scriptRun) route(name string) runEnd {
	lines, ok := r.bodies[name]
	if !ok {
		body := routeOf(r.script, name)
		if body == "" {
			r.t.Fatalf("no route[%s]", name)
		}
		body = body[strings.Index(body, "\n")+1:]
		body, _, _ = strings.Cut(body, "\t# trunk ")
		lines = strings.Split(body, "\n")
		r.bodies[name] = lines
	}
	end := r.run(lines)
	if end == runReturn {
		return runsOn
	}
	return end
}

func (r *scriptRun) run(lines []string) runEnd {
	for i := 0; i < len(lines); i++ {
		s := strings.TrimSpace(lines[i])
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if m := ifLine.FindStringSubmatch(s); m != nil {
			depth, end := 1, i
			for depth > 0 {
				end++
				l := strings.TrimSpace(lines[end])
				if strings.HasPrefix(l, "}") {
					depth--
				}
				if strings.HasSuffix(l, "{") {
					depth++
				}
			}
			if strings.TrimSpace(lines[end]) != "}" {
				r.t.Fatalf("a block that ends with %q", lines[end])
			}
			if (&condition{run: r, text: m[1]}).value() {
				if e := r.run(lines[i+1 : end]); e != runsOn {
					return e
				}
			}
			i = end
			continue
		}
		if m := routeCall.FindStringSubmatch(s); m != nil {
			if r.route(m[1]) == runExit {
				return runExit
			}
			continue
		}
		if m := setLine.FindStringSubmatch(s); m != nil {
			if v, ok := r.read(m[2]); ok {
				r.vars[m[1]] = v
			} else {
				delete(r.vars, m[1])
			}
			continue
		}
		if m := flagSet.FindStringSubmatch(s); m != nil {
			r.flags[m[1]] = true
			continue
		}
		if m := userLine.FindStringSubmatch(s); m != nil {
			v, _ := r.read(m[1])
			scheme, rest, _ := strings.Cut(r.uri, ":")
			_, host, _ := strings.Cut(rest, "@")
			r.uri = scheme + ":" + v + "@" + host
			continue
		}
		switch m := replyCall.FindStringSubmatch(s); {
		case m != nil:
			r.reply = m[1]
		case s == "return;":
			return runReturn
		case s == "exit;":
			return runExit
		default:
			r.t.Fatalf("unknown statement %q", s)
		}
	}
	return runsOn
}

var (
	plainVar  = remember(`^\$var\(([a-z0-9_]+)\)$`)
	substrVar = remember(`^\$\(var\(([a-z0-9_]+)\)\{s\.substr,([0-9]+),([0-9]+|\$var\([a-z0-9_]+\))\}\)$`)
	lenVar    = remember(`^\$\(var\(([a-z0-9_]+)\)\{s\.len\}\)$`)
	tableVar  = remember(`^\$sht\(([a-z]+)=>(.+)\)$`)
)

// read is the value of an expression, and false for $null.
func (r *scriptRun) read(e string) (string, bool) {
	number := func(s string) int { n, _ := strconv.Atoi(s); return n }
	switch {
	case e == "$null":
		return "", false
	case e == "$si":
		return r.src, true
	case e == "$Ri":
		return r.local, true
	case e == "$ru":
		return r.uri, true
	case e == "$(ru{s.tolower})":
		return strings.ToLower(r.uri), true
	case e == "$rU":
		// as Kamailio reads it: all before the "@" of a sip URI, its parameters too, and the number alone of a tel URI. A tel URI is read like a sip URI
		// whose host is then taken as the number, so the number is what follows an "@".
		scheme, rest, _ := strings.Cut(r.uri, ":")
		if strings.EqualFold(scheme, "tel") {
			if _, host, at := strings.Cut(rest, "@"); at {
				rest = host
			}
			user, _, _ := strings.Cut(rest, ";")
			return user, true
		}
		user, _, ok := strings.Cut(rest, "@")
		user, _, _ = strings.Cut(user, ":")
		return user, ok
	case e == `$si + "@" + $Ri`:
		return r.src + "@" + r.local, true
	case strings.Contains(e, " + "):
		var all string
		for _, p := range strings.Split(e, " + ") {
			v, _ := r.read(p)
			all += v
		}
		return all, true
	case strings.Contains(e, " - "):
		a, b, _ := strings.Cut(e, " - ")
		v, _ := r.read(a)
		return strconv.Itoa(number(v) - number(b)), true
	case strings.HasPrefix(e, `"`):
		return strings.Trim(e, `"`), true
	case strings.Trim(e, "0123456789") == "":
		return e, true
	}
	if m := plainVar.FindStringSubmatch(e); m != nil {
		v, ok := r.vars[m[1]]
		return v, ok
	}
	if m := substrVar.FindStringSubmatch(e); m != nil {
		length, _ := r.read(m[3])
		v, from, n := r.vars[m[1]], number(m[2]), number(length)
		if n == 0 {
			n = len(v) - from
		}
		return v[from : from+n], true
	}
	if m := lenVar.FindStringSubmatch(e); m != nil {
		return strconv.Itoa(len(r.vars[m[1]])), true
	}
	if m := tableVar.FindStringSubmatch(e); m != nil {
		k, _ := r.read(m[2])
		v, ok := r.tables[m[1]+"=>"+k]
		return v, ok
	}
	r.t.Fatalf("unknown expression %q", e)
	return "", false
}

// condition reads the condition of an if: || of && of tests, each perhaps negated, a call, a comparison or a bracket.
type condition struct {
	run  *scriptRun
	text string
}

func (c *condition) value() bool {
	v := c.or()
	if c.text != "" {
		c.run.t.Fatalf("the condition goes on with %q", c.text)
	}
	return v
}

func (c *condition) skip(p string) bool {
	c.text = strings.TrimLeft(c.text, " ")
	rest, ok := strings.CutPrefix(c.text, p)
	if ok {
		c.text = strings.TrimLeft(rest, " ")
	}
	return ok
}

func (c *condition) or() bool {
	v := c.and()
	for c.skip("||") {
		w := c.and()
		v = v || w
	}
	return v
}

func (c *condition) and() bool {
	v := c.test()
	for c.skip("&&") {
		w := c.test()
		v = v && w
	}
	return v
}

var (
	flagTest   = remember(`^isflagset\(([0-9]+)\)`)
	subnetTest = remember(`^is_in_subnet\(\$si, "([^"]+)"\)`)
	comparison = remember(`^(\$[A-Za-z]+(?:\([^()]*(?:\([^()]*\))?[^()]*\))?|\$\([^()]*(?:\([^()]*\))?[^()]*\)) (==|!=|=~|>=|<=) ("[^"]*"|[0-9]+|\$null)`)
)

var patterns = map[string]*regexp.Regexp{} // compiled once

func (c *condition) test() bool {
	if c.skip("!") {
		return !c.test()
	}
	if c.skip("uri == myself") {
		return strings.HasPrefix(strings.ToLower(c.run.uri), "sip:")
	}
	if c.skip("(") {
		v := c.or()
		if !c.skip(")") {
			c.run.t.Fatalf("a bracket is not closed before %q", c.text)
		}
		return v
	}
	if m := flagTest.FindStringSubmatch(c.text); m != nil {
		c.skip(m[0])
		return c.run.flags[m[1]]
	}
	if m := subnetTest.FindStringSubmatch(c.text); m != nil {
		c.skip(m[0])
		_, n, err := net.ParseCIDR(m[1])
		if err != nil {
			c.run.t.Fatal(err)
		}
		return n.Contains(net.ParseIP(c.run.src))
	}
	m := comparison.FindStringSubmatch(c.text)
	if m == nil {
		c.run.t.Fatalf("unknown condition %q", c.text)
	}
	c.skip(m[0])
	left, there := c.run.read(m[1])
	right, isValue := c.run.read(m[3])
	switch m[2] {
	case "==":
		return there == isValue && left == right
	case "!=":
		return there != isValue || left != right
	case "=~":
		if patterns[right] == nil {
			patterns[right] = regexp.MustCompile(right)
		}
		return patterns[right].MatchString(left)
	default:
		a, _ := strconv.Atoi(left)
		b, _ := strconv.Atoi(right)
		return (m[2] == ">=" && a >= b) || (m[2] == "<=" && a <= b)
	}
}

// destinations is where the script sends the call: the trunks in the order they are tried, or a word for a call that goes another way.
func (r *scriptRun) destinations() string {
	if r.vars["fork"] == "1" {
		return fmt.Sprint("all at once: ", r.list())
	}
	return fmt.Sprint(r.list())
}

func (r *scriptRun) list() []string {
	var out []string
	for _, v := range []string{"rt", "rn1", "rn2", "rn3", "rn4", "rn5", "rn6", "rn7"} {
		if n := r.vars[v]; n != "" {
			out = append(out, n)
		}
	}
	return out
}
