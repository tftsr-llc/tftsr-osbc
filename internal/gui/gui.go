// SPDX-License-Identifier: AGPL-3.0-only

// Package gui is the web interface of the SBC: a few static files (no build step, no framework, nothing fetched from anywhere else) that are built into
// osbc-api and talk to its REST API with a bearer token. The files are served by the same listener and behind the same access list as the API.
package gui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed assets
var assets embed.FS

// files are the paths that are served, and their content types. Nothing else is: not a folder, not a file that is added to the folder later by accident.
var types = map[string]string{
	".html": "text/html; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".svg":  "image/svg+xml",
}

const pagePolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; " +
	"frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'"

// an image that is opened as a page is a sandboxed one, with no script of its own
const imagePolicy = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; sandbox"

// Handler serves the shell at "/" and the files at "/ui/<name>".
func Handler() http.Handler { return http.HandlerFunc(serve) }

func setHeaders(h http.Header, policy string) {
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", policy)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=()")
}

func notFound(w http.ResponseWriter) {
	setHeaders(w.Header(), pagePolicy)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("not found\n"))
}

func serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		setHeaders(w.Header(), pagePolicy)
		w.Header().Set("Allow", "GET, HEAD")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var name string
	switch p := r.URL.Path; {
	case p == "/":
		name = "assets/index.html"
	case strings.HasPrefix(p, "/ui/"):
		rest := strings.TrimPrefix(p, "/ui/")
		// one file name: no folder, no climbing, no empty part, no hidden file, no escape that was left in the path
		if rest == "" || rest != path.Base(rest) || strings.HasPrefix(rest, ".") || strings.ContainsAny(rest, `\%`+"\x00") || path.Clean(rest) != rest {
			notFound(w)
			return
		}
		name = "assets/ui/" + rest
	default:
		notFound(w)
		return
	}
	typ, ok := types[path.Ext(name)]
	if !ok {
		notFound(w)
		return
	}
	b, err := fs.ReadFile(assets, name)
	if err != nil {
		notFound(w)
		return
	}
	policy := pagePolicy
	if typ == "image/svg+xml" {
		policy = imagePolicy
	}
	setHeaders(w.Header(), policy)
	w.Header().Set("Content-Type", typ)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(b) //nolint:gosec // G705: a file built into the program, served with its fixed type and a policy that lets no script of its own run
	}
}
