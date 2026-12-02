package internal

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func acpiTable(sig string, length int) []byte {
	t := make([]byte, length)
	copy(t, sig)
	binary.LittleEndian.PutUint32(t[4:], uint32(length))
	return t
}

func TestGenerateTablesQemuSynthetic(t *testing.T) {
	var blob []byte
	blob = append(blob, acpiTable("FACS", 64)...)
	for _, s := range []struct {
		sig string
		len int
	}{{"DSDT", 100}, {"FACP", 244}, {"APIC", 120}, {"MCFG", 60}, {"WAET", 40}, {"RSDT", 52}} {
		blob = append(blob, acpiTable(s.sig, s.len)...)
	}
	blob = append(blob, make([]byte, 1024)...) // padding

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "template_qemu_cpu1.hex"), []byte(hex.EncodeToString(blob)), 0o644); err != nil {
		t.Fatal(err)
	}
	tables, rsdp, loader, err := GenerateTablesQemu(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) != len(blob) || len(rsdp) != 20 || len(loader) != 4096 {
		t.Fatalf("unexpected sizes: tables %d rsdp %d loader %d", len(tables), len(rsdp), len(loader))
	}
	if _, _, _, err := GenerateTablesQemu(dir, 2); err == nil {
		t.Fatal("expected error for missing template")
	}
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
