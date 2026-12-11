// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-ocitool makes and fetches the images that hold the build inputs kept in the owner's Harbor (docs/BUILD-INPUTS.md).
//
//	osbc-ocitool build -root DIR -out LAYOUT [-tag TAG] [-arch amd64]   prints the manifest digest; pushes nothing
//	osbc-ocitool fetch -registry HOST -repo PROJECT/NAME -digest sha256:... -dest DIR
//
// fetch reads the credentials of a read-only robot from HARBOR_PULL_USER and HARBOR_PULL_PASSWORD (never from arguments).
// It uses only the standard library, so a build runner can run it before any Go module is available.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/tftsr-llc/tftsr-osbc/internal/ocitool"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		say(stderr, "usage: osbc-ocitool build|fetch ...")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "build":
		root := fs.String("root", "", "directory that becomes the root of the image")
		out := fs.String("out", "", "OCI layout directory to create")
		tag := fs.String("tag", "", "ref name recorded in index.json")
		arch := fs.String("arch", "amd64", "image architecture")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		if *root == "" || *out == "" {
			say(stderr, "build needs -root and -out")
			return 2
		}
		d, err := ocitool.Build(ocitool.BuildOptions{Root: *root, Out: *out, Tag: *tag, Arch: *arch})
		if err != nil {
			say(stderr, "osbc-ocitool:", err)
			return 1
		}
		say(stdout, d)
	case "fetch":
		host := fs.String("registry", "", "registry host, e.g. harbor.tftsr.com")
		repo := fs.String("repo", "", "repository, e.g. osbc-build/osbc-gomod")
		digest := fs.String("digest", "", "sha256:... of the image (a tag is refused)")
		dest := fs.String("dest", "", "directory to unpack into")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		if *host == "" || *repo == "" || *dest == "" {
			say(stderr, "fetch needs -registry, -repo, -digest and -dest")
			return 2
		}
		user, pass := os.Getenv("HARBOR_PULL_USER"), os.Getenv("HARBOR_PULL_PASSWORD")
		if user == "" || pass == "" {
			say(stderr, "osbc-ocitool: HARBOR_PULL_USER and HARBOR_PULL_PASSWORD are not set (the repository secrets of the read-only Harbor robot)")
			return 1
		}
		if err := (ocitool.Registry{Host: *host, User: user, Pass: pass}).Fetch(context.Background(), *repo, *digest, *dest); err != nil {
			say(stderr, "osbc-ocitool:", err)
			return 1
		}
	default:
		say(stderr, "usage: osbc-ocitool build|fetch ...")
		return 2
	}
	return 0
}

func say(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
