// SPDX-License-Identifier: AGPL-3.0-only

package ocsp

import (
	"encoding/asn1"
	"errors"
	"math/big"
)

// parseRequestSerial reads the serial a request asks about.
func parseRequestSerial(b []byte) (*big.Int, error) {
	var r ocspRequest
	if rest, err := asn1.Unmarshal(b, &r); err != nil || len(rest) != 0 || len(r.TBS.RequestList) != 1 {
		return nil, errors.New("not a request")
	}
	return r.TBS.RequestList[0].Cert.Serial, nil
}
