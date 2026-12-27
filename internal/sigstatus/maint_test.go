// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// What `kamcmd htable.dump maint` of Kamailio 6.1.5 prints (captured from the running service).
func dumped(value string) string {
	return "{\n\tentry: 0\n\tsize: 1\n\tslot: {\n\t\t{\n\t\t\tname: code\n\t\t\tvalue: " + value + "\n\t\t\ttype: str\n\t\t}\n\t}\n}\n"
}

func TestTheRunningMaintenanceCodeIsReadFromTheTable(t *testing.T) {
	read := func(out string, err error) (int, error) {
		return RunningMaintenance(func(name string, args ...string) ([]byte, error) {
			if name != "kamcmd" || strings.Join(args[len(args)-2:], " ") != "htable.dump maint" {
				t.Fatalf("%s %v", name, args)
			}
			return []byte(out), err
		})
	}
	if code, err := read("", nil); err != nil || code != 0 {
		t.Errorf("an empty table takes calls: %d %v", code, err)
	}
	if code, err := read(dumped("486"), nil); err != nil || code != 486 {
		t.Errorf("%d %v", code, err)
	}
	for name, out := range map[string]string{
		"no such table":  "error: 500 - No such htable\n",
		"another code":   dumped("200"),
		"not a number":   dumped("x"),
		"something else": "{\n\tentry: 0\n}\n",
	} {
		if code, err := read(out, nil); err == nil {
			t.Errorf("%s: read as %d", name, code)
		}
	}
	if _, err := read("", errors.New("no socket")); err == nil {
		t.Error("a command that failed is not a reading")
	}
}

func TestTheStatusCarriesTheRunningMaintenanceCode(t *testing.T) {
	run := func(name string, args ...string) ([]byte, error) {
		if name == "systemctl" {
			return []byte("LoadState=loaded\nActiveState=active\nNRestarts=0\n"), nil
		}
		if strings.HasSuffix(strings.Join(args, " "), "htable.dump maint") {
			return []byte(dumped("503")), nil
		}
		return nil, errors.New("not asked here")
	}
	st := Collect(run, time.Now())
	if st.Maintenance == nil || *st.Maintenance != 503 {
		t.Errorf("%v", st.Maintenance)
	}
}

func TestTheStatusSaysWhenTheReaperFoundThatSessionsDoNotGo(t *testing.T) {
	for out, want := range map[string]bool{"ExecMainStatus=3\n": true, "ExecMainStatus=0\n": false, "ExecMainStatus=1\n": false, "": false} {
		st := Collect(func(name string, args ...string) ([]byte, error) {
			if name != "systemctl" {
				return nil, errors.New("not asked here")
			}
			if strings.Join(args, " ") == "show osbc-reaper -p ExecMainStatus" {
				return []byte(out), nil
			}
			return []byte("LoadState=loaded\nActiveState=active\nNRestarts=0\n"), nil
		}, time.Now())
		if st.ReaperStuck != want {
			t.Errorf("%q: %v", out, st.ReaperStuck)
		}
	}
}
