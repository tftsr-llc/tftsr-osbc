// SPDX-License-Identifier: AGPL-3.0-only

// Package mib holds the SNMP MIB modules of the product: what the notifications of the alarms and the objects the SNMP agent answers with mean. A monitoring system
// loads them. The modules are kept with a mark in the place of the enterprise number, so that the text handed out always has the number the SBC uses.
package mib

import (
	"embed"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

//go:embed *.mib
var files embed.FS

// The modules, by the name each has in its text.
const (
	Alarm  = "OSBC-ALARM-MIB"
	Status = "OSBC-STATUS-MIB"
)

// mark is where a module has the enterprise number.
const mark = "@ENTERPRISE@"

// Module is one MIB module.
type Module struct {
	Name  string
	Title string
}

// File is the name the module is saved under: what the monitoring systems look for.
func (m Module) File() string { return m.Name + ".txt" }

var modules = []Module{
	{Name: Alarm, Title: "The notifications (traps and informs) the SBC sends for its alarms"},
	{Name: Status, Title: "The state of the SBC, which the SNMP service answers with"},
}

// Modules lists the modules.
func Modules() []Module { return slices.Clone(modules) }

// ErrUnknown says that there is no module of the name.
var ErrUnknown = errors.New("mib: there is no such module")

// Text is the module with the given enterprise root in it: an OID below 1.3.6.1.4.1, or "" for the product's own.
func Text(name, enterprise string) (string, error) {
	if !slices.ContainsFunc(modules, func(m Module) bool { return m.Name == name }) {
		return "", ErrUnknown
	}
	if enterprise == "" {
		enterprise = pen.OID
	}
	arcs, err := below(enterprise)
	if err != nil {
		return "", err
	}
	b, err := files.ReadFile(name + ".mib")
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(string(b), mark, arcs), nil
}

// below gives the arcs under the enterprises node as a module writes them ("32473", or "9999 5" for a root further down).
func below(oid string) (string, error) {
	rest, ok := strings.CutPrefix(oid, pen.Arc+".")
	if !ok {
		return "", fmt.Errorf("mib: the enterprise OID is one below %s", pen.Arc)
	}
	parts := strings.Split(rest, ".")
	for _, p := range parts {
		if n, err := strconv.ParseUint(p, 10, 32); err != nil || strconv.FormatUint(n, 10) != p {
			return "", errors.New("mib: the enterprise OID has a part that is not a number")
		}
	}
	return strings.Join(parts, " "), nil
}
