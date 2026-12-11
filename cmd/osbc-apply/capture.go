// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// captureKeys reads the password files the capture feeds name (auth_key_file, a .secret file in /etc/osbc-capture): root is the directory the paths are under.
// A file that cannot be read is left out, with the reason on the log and never its content: the feed is then rendered switched off (nothing is copied to it, it
// counts as down) rather than sent without the password the receiver asks for, and the rest of the configuration is installed.
func captureKeys(root string, c config.Config, log io.Writer) map[string]string {
	if c.Capture == nil {
		return nil
	}
	keys := map[string]string{}
	for _, f := range c.Capture.Feeds {
		if f.AuthKeyFile == "" {
			continue
		}
		b, err := readPasswordFile(filepath.Join(root, f.AuthKeyFile))
		if err != nil {
			_, _ = fmt.Fprintf(log, "osbc-apply: the password of the capture feed %s cannot be read: %v\n", f.Name, err)
			continue
		}
		keys[f.AuthKeyFile] = strings.TrimSuffix(string(b), "\n")
	}
	return keys
}
