// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"testing"
)

// Files cross only where they are asked for: both the types and the size are said, and a type whose inner parts nothing looks at is not taken.
func TestMSRPFiles(t *testing.T) {
	c := msrpConfig()
	c.MSRP.Files = &MSRPFiles{ContentTypes: []string{"image/jpeg", "video/mp4"}, MaxBytes: 10 << 20, BytesPerSecond: 1 << 20, TotalBytesPerSecond: 8 << 20}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]*MSRPFiles{
		"no types":               {MaxBytes: 1000},
		"no size":                {ContentTypes: []string{"image/jpeg"}},
		"a rate too low":         {ContentTypes: []string{"image/jpeg"}, MaxBytes: 1000, BytesPerSecond: 1000},
		"a negative total rate":  {ContentTypes: []string{"image/jpeg"}, MaxBytes: 1000, TotalBytesPerSecond: -1},
		"a total under a leg's":  {ContentTypes: []string{"image/jpeg"}, MaxBytes: 1000, BytesPerSecond: 1 << 21, TotalBytesPerSecond: 1 << 20},
		"a leg's over the total": {ContentTypes: []string{"image/jpeg"}, MaxBytes: 1000, BytesPerSecond: 1 << 24},
		"a negative size":        {ContentTypes: []string{"image/jpeg"}, MaxBytes: -1},
		"too large":              {ContentTypes: []string{"image/jpeg"}, MaxBytes: MaxMSRPMessageBytes + 1},
		"a wildcard":             {ContentTypes: []string{"image/*"}, MaxBytes: 1000},
		"upper case":             {ContentTypes: []string{"Image/JPEG"}, MaxBytes: 1000},
		"a parameter":            {ContentTypes: []string{"image/jpeg;q=1"}, MaxBytes: 1000},
		"twice":                  {ContentTypes: []string{"image/jpeg", "image/jpeg"}, MaxBytes: 1000},
		"a wrapped message":      {ContentTypes: []string{"message/cpim"}, MaxBytes: 1000},
		"many parts":             {ContentTypes: []string{"multipart/mixed"}, MaxBytes: 1000},
		"a description":          {ContentTypes: []string{"application/sdp"}, MaxBytes: 1000},
		"a type of the texts":    {ContentTypes: []string{"text/plain"}, MaxBytes: 1000},
		"more than fit an offer": {ContentTypes: manyTypes(14), MaxBytes: 1000},
	} {
		c := msrpConfig()
		c.MSRP.Files = f
		if err := c.Validate(); err == nil {
			t.Error(name)
		}
	}
}

func manyTypes(n int) (out []string) {
	for i := range n {
		out = append(out, fmt.Sprintf("application/x-%d", i))
	}
	return out
}
