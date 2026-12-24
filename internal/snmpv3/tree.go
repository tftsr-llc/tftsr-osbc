// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Tree is what an agent answers with at one moment: the instances in the order of their names. It is not changed once it is made.
type Tree struct {
	names   []Name
	binds   [][]byte // each as a whole variable binding, encoded
	objects map[string]bool
	longest int
}

// ParseName reads the dotted form of an OID.
func ParseName(s string) (Name, error) {
	if _, err := encodeOID(s); err != nil {
		return nil, err
	}
	var out Name
	for _, p := range strings.Split(s, ".") {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, err
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

func (n Name) String() string {
	var b strings.Builder
	for i, x := range n {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(x), 10))
	}
	return b.String()
}

// NewTree makes a tree of the objects (the scalars and columns that are known, whether or not there is an instance now) and the instances.
func NewTree(objects []string, binds []VarBind) (*Tree, error) {
	t := &Tree{objects: map[string]bool{}}
	for _, o := range objects {
		t.objects[o] = true
		t.longest = max(t.longest, strings.Count(o, ".")+1)
	}
	type inst struct {
		n Name
		b []byte
	}
	all := make([]inst, 0, len(binds))
	for _, b := range binds {
		n, err := ParseName(b.OID)
		if err != nil {
			return nil, err
		}
		if !t.known(n) {
			return nil, fmt.Errorf("snmpv3: %s is an instance of no object", b.OID)
		}
		enc, err := encodeBinds([]VarBind{b})
		if err != nil {
			return nil, err
		}
		all = append(all, inst{n, enc})
	}
	slices.SortFunc(all, func(a, b inst) int { return slices.Compare(a.n, b.n) })
	for i, x := range all {
		if i > 0 && slices.Equal(all[i-1].n, x.n) {
			return nil, fmt.Errorf("snmpv3: %s is there twice", x.n)
		}
		t.names, t.binds = append(t.names, x.n), append(t.binds, x.b)
	}
	return t, nil
}

// known says whether the name is one of an object, or of an instance of one.
func (t *Tree) known(n Name) bool {
	for i := min(len(n), t.longest); i > 0; i-- {
		if t.objects[n[:i].String()] {
			return true
		}
	}
	return false
}

// The exceptions of RFC 3416 in the place of a value.
const (
	noSuchObject   = 0x80
	noSuchInstance = 0x81
	endOfMibView   = 0x82
)

func exception(n Name, tag byte) []byte {
	o, err := encodeOID(n.String())
	if err != nil { // a name read from a message always has a form that can be written
		o = []byte{0}
	}
	return tlv(0x30, append(tlv(0x06, o), tag, 0))
}

func (t *Tree) get(n Name) []byte {
	if i, ok := slices.BinarySearchFunc(t.names, n, func(a, b Name) int { return slices.Compare(a, b) }); ok {
		return t.binds[i]
	}
	if t.known(n) {
		return exception(n, noSuchInstance)
	}
	return exception(n, noSuchObject)
}

// after gives the first instance after the name; false at the end.
func (t *Tree) after(n Name) (Name, []byte, bool) {
	i, ok := slices.BinarySearchFunc(t.names, n, func(a, b Name) int { return slices.Compare(a, b) })
	if ok {
		i++
	}
	if i == len(t.names) {
		return n, exception(n, endOfMibView), false
	}
	return t.names[i], t.binds[i], true
}
