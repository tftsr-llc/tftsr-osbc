// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-support-open opens an encrypted support bundle (docs/SUPPORT-BUNDLE.md). It is for the support of the maker and is not part of the product.
//
//	osbc-support-open -info FILE                                    the clear header: which key, which release, when (nothing is checked)
//	osbc-support-open -vault-key MOUNT/KEY -out DIR FILE            VAULT_ADDR and VAULT_TOKEN from the environment
//	osbc-support-open -test-key KEYFILE -out DIR FILE               a bundle of a development build
//
// It reads the whole bundle once and writes nothing unless everything in it is right. What it writes is then the content of a stranger's file: whoever has the public
// key, which is in every SBC, can seal anything. Look at it as text; do not run it, and do not open it with a program that runs what a file says.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `usage: osbc-support-open -info FILE
       osbc-support-open (-vault-key MOUNT/KEY | -test-key KEYFILE) -out DIR FILE
`

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("osbc-support-open", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	info := fs.Bool("info", false, "")
	vaultKey, testKey, out := fs.String("vault-key", "", ""), fs.String("test-key", "", ""), fs.String("out", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *info != (*out == "") || !*info && (*vaultKey == "") == (*testKey == "") {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	var err error
	if *info {
		err = showHeader(stdout, fs.Arg(0))
	} else {
		unwrap := vaultUnwrap(*vaultKey)
		if *testKey != "" {
			unwrap, err = keyFile(*testKey)
		}
		if err == nil {
			err = open(stdout, fs.Arg(0), *out, unwrap)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-support-open:", clean(err.Error()))
		return 1
	}
	return 0
}

func keyFile(name string) (support.Unwrap, error) {
	b, err := os.ReadFile(name) //nolint:gosec // support names the file
	if err != nil {
		return nil, err
	}
	return support.PrivateKey(b)
}

func showHeader(w io.Writer, name string) error {
	f, err := os.Open(name) //nolint:gosec // support names the file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h, _, err := support.ReadHeader(f)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "sealed for the key %s\nrelease %s\nmade %s\n(anybody can have written this: it is checked when the bundle is opened)\n", clean(h.KeyID), clean(h.Version), clean(h.Created))
	return err
}

func open(stdout io.Writer, name, dir string, unwrap support.Unwrap) error {
	f, err := os.Open(name) //nolint:gosec // support names the file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("%s is there already: name a folder that is not", dir)
	}
	var key []byte
	once := func(h support.Header) ([]byte, error) { // Vault is asked once: each question is in its log
		if key == nil {
			var err error
			if key, err = unwrap(h); err != nil {
				return nil, err
			}
		}
		return bytes.Clone(key), nil // the reader wipes what it gets
	}
	read := func(create func(string) (io.WriteCloser, error)) ([]support.FileInfo, error) {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		r, err := support.Open(f, once)
		if err != nil {
			return nil, err
		}
		return support.ReadArchive(r, support.DefaultReadLimits(), create)
	}
	first, err := read(func(string) (io.WriteCloser, error) { return nothing{}, nil })
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if _, err = read(func(n string) (io.WriteCloser, error) {
		if d := path.Dir(n); d != "." {
			if err := root.MkdirAll(d, 0o700); err != nil {
				return nil, err
			}
		}
		return root.OpenFile(n, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}); err != nil {
		_ = os.RemoveAll(dir) // it is ours: it was not there
		return err
	}
	return report(stdout, root, dir, first)
}

type nothing struct{}

func (nothing) Write(p []byte) (int, error) { return len(p), nil }
func (nothing) Close() error                { return nil }

// report says what the bundle holds, from its own list of contents.
func report(w io.Writer, root *os.Root, dir string, files []support.FileInfo) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(w, f+"\n", a...) }
	say("%s: %d files", dir, len(files))
	for _, f := range files {
		say("  %12d  %s", f.Bytes, f.Name)
	}
	var c struct {
		Product string               `json:"product"`
		Host    string               `json:"host"`
		Request support.Request      `json:"request"`
		Parts   []support.PartReport `json:"parts"`
	}
	b, err := support.ReadFile(root, "contents.json", 16<<20)
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		return errors.New("the files are written, but the bundle has no list of contents: it is not one that an SBC made")
	}
	say("%s, release %s, %s to %s, made by %s", clean(c.Host), clean(c.Product), c.Request.From.Format(time.RFC3339), c.Request.To.Format(time.RFC3339), clean(c.Request.By))
	for _, l := range [][2]string{{"what happened", c.Request.What}, {"when", c.Request.When}, {"what was expected", c.Request.Expected}, {"Call-ID", c.Request.CallID}} {
		if l[1] != "" {
			say("%s: %s", l[0], clean(l[1]))
		}
	}
	for _, p := range c.Parts {
		if p.Removed > 0 {
			say("%s: %d places were cut on the SBC, because they held a secret or looked like one", clean(p.ID), p.Removed)
		}
		for _, n := range p.Notes {
			say("%s: %s", clean(p.ID), clean(n))
		}
	}
	say("It holds telephone numbers and locations of callers: delete it when the case is closed.")
	say("Everything in it is text of somebody else: look at it as text, and run nothing of it.")
	return nil
}

// clean takes out what a terminal would act on.
func clean(s string) string {
	return strings.Map(func(c rune) rune {
		if c == '\n' || c == '\t' {
			return ' '
		}
		if !unicode.IsPrint(c) {
			return '?'
		}
		return c
	}, strings.ToValidUTF8(s, "?"))
}
