// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"unicode/utf8"
)

// The `api` command tree is generated from the OpenAPI document the server publishes (GET /v1/openapi.json, which needs no login): every
// operation becomes a command named after its operation id (`users.update` is `api users update`), so a route a newer server has is in the
// CLI without a new client. The tree only calls the API: the roles, the validation and the audit record are the server's.
//
// The document comes from a machine that may not be ours, so it is read strictly and nothing in it can change where a request goes or
// what it carries: a path must be /v1/ followed by plain steps (never a host, a query, a fragment or a dot step), the host is always the
// one the session was made for, the values typed for a path parameter are checked and escaped, and every text of the document is cleaned
// of control characters before it is shown. An operation whose body names a password, secret, token or key is withheld, because a command
// line is kept in the history and in process listings: the dedicated commands (`login`, `password`, `user create`, `user reset`) ask for a
// secret without echo.

const (
	maxAPIOps       = 500
	maxAPIID        = 64
	maxAPIQuery     = 512
	maxSchemaDepth  = 8
	maxSummaryRunes = 200
)

var (
	apiIDRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)*$`)
	apiPathRe     = regexp.MustCompile(`^/v1(/([A-Za-z0-9._-]+|\{[a-z_]+\}))+$`)
	apiPlaceRe    = regexp.MustCompile(`\{([a-z_]+)\}`)
	apiPermRe     = regexp.MustCompile(`^[a-z.]{1,40}$`)
	apiValueRe    = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,128}$`)
	apiQueryKeyRe = regexp.MustCompile(`^[a-z_]{1,32}$`)
	apiSecretRe   = regexp.MustCompile(`(?i)pass|pwd|secret|token|key|credential|private|bearer|cookie|session|auth|otp|jwt|psk|hmac|mfa|pw|(^|[^a-z])pin($|[^a-z])`)
)

// apiAlwaysWithheld are the operations of a session, which have commands of their own, and those that give a file.
var apiAlwaysWithheld = map[string]string{
	"login":                  "a password: use `login`",
	"logout":                 "the session: use `logout`",
	"password.change":        "a password: use `password`",
	"console.files.download": "a file: use the web interface",
	"support.download":       "a file: use `support download`",
}

var apiMethods = map[string]string{"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE"}

// apiOp is one operation of the document that the tree offers.
type apiOp struct {
	ID         string
	Method     string
	Path       string
	Summary    string
	Permission string
	PathParams []string // in the order of the path
	Body       bool
}

type rawOp struct {
	OperationID string `json:"operationId"`
	Summary     string `json:"summary"`
	Permission  string `json:"x-permission"`
	Parameters  []struct {
		Name string `json:"name"`
		In   string `json:"in"`
	} `json:"parameters"`
	RequestBody *struct {
		Content map[string]struct {
			Schema any `json:"schema"`
		} `json:"content"`
	} `json:"requestBody"`
}

// parseOpenAPI reads the document strictly. It returns the operations that can be offered and, for the others, why they are withheld; a
// document that is not what this client expects is an error and gives no operations at all.
func parseOpenAPI(raw []byte) ([]apiOp, map[string]string, error) {
	var d struct {
		OpenAPI string                           `json:"openapi"`
		Paths   map[string]map[string]rawOp      `json:"paths"`
		Comps   struct{ Schemas map[string]any } `json:"components"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, nil, fmt.Errorf("the document is not valid: %w", err)
	}
	if !strings.HasPrefix(d.OpenAPI, "3.") || len(d.Paths) == 0 {
		return nil, nil, errors.New("the document is not an OpenAPI 3 document with paths")
	}
	paths := make([]string, 0, len(d.Paths))
	n := 0
	for p, methods := range d.Paths {
		paths = append(paths, p)
		n += len(methods)
	}
	if n > maxAPIOps {
		return nil, nil, fmt.Errorf("the document has more than %d operations", maxAPIOps)
	}
	sort.Strings(paths)
	var ops []apiOp
	check := newSchemaCheck(d.Comps.Schemas)
	withheld := map[string]string{}
	seen := map[string]bool{}
	for _, p := range paths {
		if !apiPathRe.MatchString(p) {
			return nil, nil, fmt.Errorf("the path %q is not a path of this API", safe(p))
		}
		for _, step := range strings.Split(p, "/") {
			if step == "." || step == ".." {
				return nil, nil, fmt.Errorf("the path %q has a dot step", safe(p))
			}
		}
		var places []string
		for _, m := range apiPlaceRe.FindAllStringSubmatch(p, -1) {
			places = append(places, m[1])
		}
		methods := make([]string, 0, len(d.Paths[p]))
		for m := range d.Paths[p] {
			methods = append(methods, m)
		}
		sort.Strings(methods)
		for _, m := range methods {
			method, ok := apiMethods[m]
			if !ok {
				return nil, nil, fmt.Errorf("%s: the method %q is not one this client sends", safe(p), safe(m))
			}
			ro := d.Paths[p][m]
			id := ro.OperationID
			if len(id) > maxAPIID || !apiIDRe.MatchString(id) {
				return nil, nil, fmt.Errorf("%s %s: the operation id %q is not valid", method, safe(p), safe(id))
			}
			if strings.HasPrefix(id, "list") && !strings.Contains(id, ".") {
				return nil, nil, fmt.Errorf("the operation id %q collides with `api list`", id)
			}
			if seen[id] {
				return nil, nil, fmt.Errorf("the operation id %q is used twice", id)
			}
			seen[id] = true
			var declared []string
			for _, pr := range ro.Parameters {
				if pr.In != "path" {
					return nil, nil, fmt.Errorf("%s: a parameter in %q is not one this client sends", id, safe(pr.In))
				}
				declared = append(declared, pr.Name)
			}
			sort.Strings(declared)
			sortedPlaces := append([]string(nil), places...)
			sort.Strings(sortedPlaces)
			if strings.Join(declared, ",") != strings.Join(sortedPlaces, ",") {
				return nil, nil, fmt.Errorf("%s: the parameters do not match the path", id)
			}
			op := apiOp{ID: id, Method: method, Path: p, Summary: clip(safe(ro.Summary), maxSummaryRunes), PathParams: places}
			if apiPermRe.MatchString(ro.Permission) {
				op.Permission = ro.Permission
			}
			if ro.RequestBody != nil {
				op.Body = true
			}
			if why, ok := apiAlwaysWithheld[id]; ok {
				withheld[id] = why
				continue
			}
			if ro.RequestBody != nil && check.bodyHasSecret(ro.RequestBody.Content) {
				withheld[id] = "its body holds a password, secret, token or key, or cannot be fully checked: use the dedicated command"
				continue
			}
			ops = append(ops, op)
		}
	}
	// a value typed for a path parameter is a word on the line: it must not be able to name another operation
	for _, a := range ops {
		if len(a.PathParams) == 0 {
			continue
		}
		for _, b := range ops {
			if a.ID != b.ID && apiWordPrefix(a.ID, b.ID) {
				return nil, nil, fmt.Errorf("the operations %s and %s cannot be told apart when a value follows the first", a.ID, b.ID)
			}
		}
	}
	return ops, withheld, nil
}

// apiWordPrefix says whether a line that names a, with a value after it, can also name b: b has more words than a, and for each word of a
// some typed word could be taken for both (a word may be shortened, so the same first letter is enough: the rule is stricter than the
// matching, never looser).
func apiWordPrefix(a, b string) bool {
	aw, bw := strings.Split(a, "."), strings.Split(b, ".")
	if len(aw) >= len(bw) {
		return false
	}
	for i := range aw {
		if aw[i][0] != bw[i][0] {
			return false
		}
	}
	return true
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "..."
}

// schemaCheck decides whether a request body might carry a secret. It fails closed: a schema it cannot follow completely (a keyword it does
// not know, a reference it cannot resolve, a free-form object, a missing application/json entry, too many nodes) counts as one, because what
// cannot be checked is not sent. A component is judged once (a hostile document can fan out references to make a naive walk run for hours).
type schemaCheck struct {
	comps  map[string]any
	memo   map[string]bool
	stack  map[string]int // components being judged, and their place in the stack
	low    int            // the lowest stack place a cycle led back to while judging
	nodes  int            // of the operation being judged
	total  int            // of the whole document
	budget int
	limit  bool // a verdict was reached because a limit was hit, not because of what the schema holds
}

// knownKeys are the schema keywords whose meaning the check knows; any other keyword makes a schema unsafe.
var knownKeys = map[string]bool{"type": true, "format": true, "properties": true, "required": true, "items": true, "additionalProperties": true,
	"$ref": true, "x-go-type": true, "description": true, "title": true, "enum": true, "nullable": true}

const (
	maxSchemaNodes      = 20000  // for one operation
	maxSchemaTotalNodes = 400000 // for the whole document
)

func newSchemaCheck(comps map[string]any) *schemaCheck {
	return &schemaCheck{comps: comps, memo: map[string]bool{}, stack: map[string]int{}, low: int(^uint(0) >> 1), budget: maxSchemaNodes}
}

// bodyHasSecret says whether the request body of an operation may carry a secret.
func (c *schemaCheck) bodyHasSecret(content map[string]struct {
	Schema any `json:"schema"`
}) bool {
	entry, ok := content["application/json"]
	if !ok || len(content) != 1 {
		return true
	}
	c.nodes = 0
	return c.unsafe(entry.Schema, 0)
}

func (c *schemaCheck) unsafe(schema any, depth int) bool {
	m, ok := schema.(map[string]any)
	// every key counts, so a schema padded with keys costs what it holds
	c.nodes += 1 + len(m)
	c.total += 1 + len(m)
	if depth > maxSchemaDepth || c.nodes > c.budget || c.total > maxSchemaTotalNodes {
		c.limit = true
		return true
	}
	if !ok {
		return true
	}
	for k := range m {
		if !knownKeys[k] && !strings.HasPrefix(k, "x-") {
			return true
		}
	}
	if ref, has := m["$ref"]; has {
		s, isStr := ref.(string)
		if !isStr || len(m) != 1 {
			return true
		}
		name, found := strings.CutPrefix(s, "#/components/schemas/")
		if !found {
			return true
		}
		return c.component(name, depth)
	}
	switch m["type"] {
	case "string", "integer", "number", "boolean":
		return m["format"] == "password" || m["format"] == "binary"
	case "array":
		return c.unsafe(m["items"], depth+1)
	case "object":
		props, hasProps := m["properties"].(map[string]any)
		ap := m["additionalProperties"]
		if hasProps && len(props) > 0 {
			for name, sub := range props {
				if apiSecretRe.MatchString(name) || c.unsafe(sub, depth+1) {
					return true
				}
			}
			return ap != nil && ap != false
		}
		if sub, ok := ap.(map[string]any); ok && !hasProps {
			return c.unsafe(sub, depth+1) // a map from names to a value
		}
	}
	return true // no type, a free-form object, or a type that is not known
}

func (c *schemaCheck) component(name string, depth int) bool {
	if v, ok := c.memo[name]; ok {
		return v
	}
	if at, open := c.stack[name]; open {
		if at < c.low {
			c.low = at
		}
		return false // a cycle adds nothing the walk has not already seen
	}
	target, ok := c.comps[name]
	if !ok {
		return true
	}
	at := len(c.stack)
	c.stack[name] = at
	saved, savedLimit := c.low, c.limit
	c.low, c.limit = int(^uint(0)>>1), false
	res := c.unsafe(target, depth+1)
	delete(c.stack, name)
	// a verdict that rests on a component still being judged, or on a limit that was hit on the way, is not kept: only a complete one is
	if c.low >= at && !c.limit {
		c.memo[name] = res
	}
	if saved < c.low {
		c.low = saved
	}
	c.limit = c.limit || savedLimit
	return res
}

// ---- the shell's part ------------------------------------------------------------------------------

// wantsAPI says whether a line names the `api` tree (also as `help api`), which is loaded before the line is matched.
func wantsAPI(words []string) bool {
	if len(words) > 1 && strings.HasPrefix("help", strings.ToLower(words[0])) {
		words = words[1:]
	}
	if len(words) == 0 || len(words[0]) < 2 {
		return false
	}
	return strings.HasPrefix("api", strings.ToLower(words[0]))
}

// loadAPI fetches the document and replaces the tree. A document that is refused leaves no tree: nothing is offered from what was not read.
func (s *Shell) loadAPI(ctx context.Context) error {
	raw, err := s.get(ctx, "/v1/openapi.json", nil)
	s.apiOps, s.apiWithheld = nil, nil
	if err != nil {
		return fmt.Errorf("cannot load the operations of the server: %w", err)
	}
	ops, withheld, err := parseOpenAPI(raw)
	if err == nil && len(ops) == 0 {
		err = errors.New("the document offers no operations")
	}
	if err != nil {
		return fmt.Errorf("cannot load the operations of the server: %w", err)
	}
	s.apiOps, s.apiWithheld = ops, withheld
	return nil
}

// apiCommands are the commands of the loaded tree, and `api list`.
func (s *Shell) apiCommands() []command {
	cmds := []command{{[]string{"api", "list"}, "", "the operations the server offers as `api` commands (reads the server's OpenAPI document again)", (*Shell).apiList, false}}
	for _, op := range s.apiOps {
		usage := strings.TrimSpace(strings.Join(upperAll(op.PathParams), " ") + " [?QUERY]")
		if op.Body {
			usage += " JSON"
		}
		help := op.Summary
		if op.Method != "GET" {
			help = "[" + op.Method + "] " + help
		}
		cmds = append(cmds, command{append([]string{"api"}, strings.Split(op.ID, ".")...), usage, help,
			func(s *Shell, ctx context.Context, _ []string, rest string) error { return s.apiCall(ctx, op, rest) }, op.Method != "GET"})
	}
	return cmds
}

func upperAll(in []string) []string {
	out := make([]string, len(in))
	for i, w := range in {
		out[i] = strings.ToUpper(w)
	}
	return out
}

func (s *Shell) apiList(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "api list"); err != nil {
		return err
	}
	if err := s.loadAPI(ctx); err != nil {
		return err
	}
	w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "  COMMAND\tCALLS\tNEEDS\tWHAT")
	for _, op := range s.apiOps {
		perm := op.Permission
		if perm == "" {
			perm = "-"
		}
		_, _ = fmt.Fprintf(w, "  api %s %s\t%s %s\t%s\t%s\n", strings.ReplaceAll(op.ID, ".", " "), strings.Join(upperAll(op.PathParams), " "), op.Method, op.Path, perm, op.Summary)
	}
	_ = w.Flush()
	if len(s.apiWithheld) > 0 {
		ids := make([]string, 0, len(s.apiWithheld))
		for id := range s.apiWithheld {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		s.outf("withheld (they carry a secret, which a command line must not, or a file, and have commands of their own): %s\n", strings.Join(ids, ", "))
	}
	s.outln("Reads may be shortened (api us li); a command that writes must be typed in full and asks at a terminal. A query is typed as ?name=value&name=value, a body as JSON.")
	return nil
}

// apiCall checks what was typed, then sends the one request the operation describes.
func (s *Shell) apiCall(ctx context.Context, op apiOp, rest string) error {
	use := "api " + strings.ReplaceAll(op.ID, ".", " ")
	if len(op.PathParams) > 0 {
		use += " " + strings.Join(upperAll(op.PathParams), " ")
	}
	use += " [?QUERY]"
	if op.Body {
		use += " JSON"
	}
	fail := fmt.Errorf("usage: %s", use)
	rest = strings.TrimSpace(rest)
	next := func() string {
		tok, tail, _ := strings.Cut(rest, " ")
		rest = strings.TrimSpace(tail)
		return tok
	}
	path := op.Path
	for _, name := range op.PathParams {
		v := next()
		if v == "" {
			return fail
		}
		if v == "." || v == ".." || !apiValueRe.MatchString(v) {
			return fmt.Errorf("%q is not a valid %s", safe(clip(v, 40)), strings.ToUpper(name))
		}
		path = strings.Replace(path, "{"+name+"}", url.PathEscape(v), 1)
	}
	if strings.HasPrefix(rest, "?") {
		q, err := apiQuery(next())
		if err != nil {
			return fail
		}
		path += "?" + q
	}
	var body json.RawMessage
	switch {
	case op.Body && rest == "", !op.Body && rest != "":
		return fail
	case op.Body:
		if err := apiBody(rest); err != nil {
			return err
		}
		body = json.RawMessage(rest)
	}
	if op.Method != "GET" {
		sent := fmt.Sprintf("This sends %s %s", op.Method, path)
		if body != nil {
			shown := []rune(string(body))
			if len(shown) > 2000 {
				sent += fmt.Sprintf(" with the body %s ... (%d more characters not shown)", escapeControls(string(shown[:2000])), len(shown)-2000)
			} else {
				sent += " with the body " + escapeControls(string(shown))
			}
		}
		if err := s.confirm(sent + "."); err != nil {
			return err
		}
	}
	var in any
	if body != nil {
		in = body
	}
	var raw []byte
	if err := s.Client.Do(ctx, op.Method, path, in, nil, &raw); err != nil {
		return err
	}
	if len(raw) == 0 {
		s.outln("done")
		return nil
	}
	s.printRaw(raw)
	return nil
}

// apiQuery checks a ?name=value&name=value token and returns it encoded.
func apiQuery(tok string) (string, error) {
	tok = strings.TrimPrefix(tok, "?")
	if tok == "" || len(tok) > maxAPIQuery {
		return "", errors.New("query")
	}
	v := url.Values{}
	for _, pair := range strings.Split(tok, "&") {
		k, val, ok := strings.Cut(pair, "=")
		if !ok || !apiQueryKeyRe.MatchString(k) || apiSecretRe.MatchString(k) {
			return "", errors.New("query")
		}
		dec, err := url.QueryUnescape(val)
		if err != nil {
			return "", errors.New("query")
		}
		v.Add(k, dec)
	}
	return v.Encode(), nil
}

// apiBody checks that the text is one JSON object or array and nothing more.
func apiBody(text string) error {
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		return errors.New("the body is not valid JSON (an object or a list)")
	}
	dec := json.NewDecoder(strings.NewReader(text))
	var v any
	if err := dec.Decode(&v); err != nil {
		return errors.New("the body is not valid JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("the body is not valid JSON: there is text after it")
	}
	if jsonHasSecretKey(v, 0) {
		return errors.New("the body has a name like a password, secret, token or key: a command line is kept in the history, so use the dedicated command")
	}
	return nil
}

// jsonHasSecretKey says whether any name at any depth of the typed body looks like a secret (too deep counts as one).
func jsonHasSecretKey(v any, depth int) bool {
	if depth > 64 {
		return true
	}
	switch x := v.(type) {
	case map[string]any:
		for k, sub := range x {
			if apiSecretRe.MatchString(k) || jsonHasSecretKey(sub, depth+1) {
				return true
			}
		}
	case []any:
		for _, sub := range x {
			if jsonHasSecretKey(sub, depth+1) {
				return true
			}
		}
	}
	return false
}
