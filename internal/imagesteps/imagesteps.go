// SPDX-License-Identifier: AGPL-3.0-only

// Package imagesteps reads how the image of the SBC is made, for the tests that say what must be in it. The image installs the package osbc (packaging/osbc), whose files
// are a table and whose units are a list; Text gives both as the build steps they amount to, after the text of the Containerfile and of the package itself.
package imagesteps

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// File is one file of the package osbc.
type File struct{ Mode, Source, Target string }

// Files reads the table of the package. root is the repository.
func Files(root string) ([]File, error) {
	ls, err := lines(filepath.Join(root, "packaging/osbc/files.list"))
	if err != nil {
		return nil, err
	}
	var out []File
	for _, l := range ls {
		f := strings.Fields(l)
		if len(f) != 3 {
			return nil, fmt.Errorf("files.list: not \"mode source target\": %q", l)
		}
		out = append(out, File{f[0], f[1], f[2]})
	}
	return out, nil
}

// Enabled reads the units that start at boot on every SBC.
func Enabled(root string) ([]string, error) {
	return lines(filepath.Join(root, "packaging/osbc/units-enabled"))
}

// Text is the image as build steps.
func Text(root string) (string, error) {
	var b strings.Builder
	for _, f := range []string{"packaging/sbc/Containerfile", "packaging/osbc/osbc.spec", "packaging/osbc/osbc-settle"} {
		c, err := os.ReadFile(filepath.Join(root, f)) //nolint:gosec // fixed paths of the repository
		if err != nil {
			return "", err
		}
		b.Write(c)
		b.WriteByte('\n')
	}
	files, err := Files(root)
	if err != nil {
		return "", err
	}
	for _, f := range files {
		src := f.Source
		if bin, ok := strings.CutPrefix(src, "bin/"); ok {
			src = "--from=tools /out/" + bin
		}
		fmt.Fprintf(&b, "COPY %s %s\nRUN chmod %s %s\n", src, f.Target, f.Mode, f.Target)
	}
	units, err := Enabled(root)
	if err != nil {
		return "", err
	}
	if len(files) == 0 || len(units) == 0 {
		return "", errors.New("the package has no files or no units")
	}
	fmt.Fprintf(&b, "RUN systemctl enable %s\n", strings.Join(units, " "))
	return b.String(), nil
}

// lines are the lines of a file that are not empty and not comments.
func lines(path string) ([]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // fixed paths of the repository
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, nil
}
