package internal

import (
	"encoding/binary"
	"testing"
)

func acpiTable(sig string, length int) []byte {
	t := make([]byte, length)
	copy(t, sig)
	binary.LittleEndian.PutUint32(t[4:], uint32(length))
	return t
}

func TestFindAcpiTableMalformed(t *testing.T) {
	cases := map[string][]byte{
		"empty":            nil,
		"short header":     []byte("DSDT"),
		"length too small": acpiTable("DSDT", 8),
		"length past end":  acpiTable("DSDT", 36)[:36:36],
	}
	// Make "length past end" claim more than it has.
	binary.LittleEndian.PutUint32(cases["length past end"][4:], 1000)
	for name, blob := range cases {
		if _, _, _, err := findAcpiTable(blob, "WAET"); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
