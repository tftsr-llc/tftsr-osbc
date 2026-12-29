// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"os"
	"path"
	"strings"
	"testing"
)

// The root helper is kept off the whole file system: its unit gives it the folder of the note, readable by the management service, and keeps it between its runs.
func TestTheUnitOfTheHelperHasTheFolderOfTheNote(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/osbc-apply.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RuntimeDirectory=" + path.Base(path.Dir(StaleFile)), "RuntimeDirectoryMode=0755", "RuntimeDirectoryPreserve=yes"} {
		if !strings.Contains(string(b), "\n"+want+"\n") {
			t.Errorf("osbc-apply.service lacks %s", want)
		}
	}
}
