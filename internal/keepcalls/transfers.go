// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"errors"
	"fmt"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// KeepTransfers writes the table of the transfers that are expected as the service holds it now, for a start after a kill (at a stop the service writes it itself).
// The service is asked for the entries and not to write its text tables: db_text.dump writes all of them, and with them the tables of the calls, which are empty
// while the service runs. A start would take those for a clean end without calls and would not look at the copy.
func (s *Store) KeepTransfers(rpc binrpc.RPC) error {
	values, err := rpc("htable.dump", ExpectTable)
	if err != nil {
		return fmt.Errorf("the expected transfers were not listed: %w", err)
	}
	w := newTable(htableHeader)
	var walk func(v any, depth int) error
	walk = func(v any, depth int) error {
		if depth > 8 {
			return errors.New("the list of the expected transfers cannot be read")
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				if err := walk(e, depth+1); err != nil {
					return err
				}
			}
		case binrpc.Struct:
			var name string
			var value any
			for _, m := range x {
				switch m.Name {
				case "name":
					name, _ = m.Value.(string)
				case "value":
					value = m.Value
				}
			}
			switch val := value.(type) {
			case string:
				if name != "" && len(name)+len(val) < maxField {
					w.row(name, 0, 0, val, 0)
					return nil
				}
			case int64:
				if name != "" {
					w.row(name, 0, 1, val, 0)
					return nil
				}
			}
			for _, m := range x {
				if err := walk(m.Value, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, v := range values {
		if err := walk(v, 0); err != nil {
			return err
		}
	}
	defer s.lock()()
	return s.put(ExpectTable, w.b.Bytes())
}
