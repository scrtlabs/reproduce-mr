package internal

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// legacyTdHob is the TD HOB layout reproduce-mr used before it was derived from the TDVF
// metadata: fixed ranges taken from one OVMF build. Kept here to prove the derivation matches.
func legacyTdHob(memorySize uint64, tdHobBaseAddr uint64) []byte {
	var tdHob []byte
	tdHob = append(tdHob,
		0x01, 0x00, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
	)
	remainingMemory := memorySize * 1024 * 1024
	add := func(resourceType uint8, start, length uint64) {
		tdHob = append(tdHob, 0x03, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00)
		tdHob = append(tdHob, make([]byte, 16)...)
		tdHob = append(tdHob, resourceType, 0, 0, 0, 0x07, 0, 0, 0)
		tdHob = binary.LittleEndian.AppendUint64(tdHob, start)
		tdHob = binary.LittleEndian.AppendUint64(tdHob, length)
		remainingMemory -= length
	}
	add(0x07, 0x0000000000000000, 0x0000000000800000)
	add(0x00, 0x0000000000800000, 0x0000000000006000)
	add(0x07, 0x0000000000806000, 0x0000000000003000)
	add(0x00, 0x0000000000809000, 0x0000000000002000)
	add(0x00, 0x000000000080B000, 0x0000000000002000)
	add(0x07, 0x000000000080D000, 0x0000000000004000)
	add(0x00, 0x0000000000811000, 0x000000000000f000)
	if memorySize >= 2816 {
		add(0x07, 0x0000000000820000, 0x000000007F7E0000)
		add(0x07, 0x0000000100000000, remainingMemory)
	} else {
		add(0x07, 0x0000000000820000, remainingMemory)
	}
	binary.LittleEndian.PutUint64(tdHob[48:56], tdHobBaseAddr+uint64(len(tdHob))+8)
	return tdHob
}

// secretVMTdvfSections are the TD HOB and TempMem sections behind the legacy layout.
func secretVMTdvfSections() *tdvfMetadata {
	return &tdvfMetadata{sections: []*tdvfSection{
		{memoryAddress: 0x800000, memoryDataSize: 0x6000, secType: tdvfSectionTempMem},
		{memoryAddress: 0x809000, memoryDataSize: 0x2000, secType: tdvfSectionTdHob},
		{memoryAddress: 0x80B000, memoryDataSize: 0x2000, secType: tdvfSectionTempMem},
		{memoryAddress: 0x811000, memoryDataSize: 0xF000, secType: tdvfSectionTempMem},
	}}
}

func TestTdHobMatchesLegacyLayout(t *testing.T) {
	meta := secretVMTdvfSections()
	for _, mb := range []uint64{512, 1024, 2048, 2815, 2816, 4096, 8192, 65536} {
		got, err := buildTdHob(mb, meta)
		if err != nil {
			t.Fatalf("%d MiB: %v", mb, err)
		}
		if want := legacyTdHob(mb, 0x809000); !bytes.Equal(got, want) {
			t.Errorf("%d MiB: derived TD HOB differs from legacy layout\n got %x\nwant %x", mb, got, want)
		}
	}
}

func TestTdHobRejectsSectionOutsideRam(t *testing.T) {
	meta := &tdvfMetadata{sections: []*tdvfSection{
		{memoryAddress: 0x800000, memoryDataSize: 0x6000, secType: tdvfSectionTempMem},
		{memoryAddress: 0x802000, memoryDataSize: 0x2000, secType: tdvfSectionTdHob}, // overlaps
	}}
	if _, err := buildTdHob(2048, meta); err == nil {
		t.Fatal("expected error for overlapping sections")
	}
}

// fakeFirmware builds a minimal image with an OVMF GUIDed table, a TDVF metadata descriptor
// and the given sections.
func fakeFirmware(t *testing.T, size int, sections []tdvfSection, entryLen uint16) []byte {
	t.Helper()
	fw := make([]byte, size)

	// Metadata descriptor at offset 0x1000.
	const descOffset = 0x1000
	copy(fw[descOffset:], "TDVF")
	binary.LittleEndian.PutUint32(fw[descOffset+4:], uint32(16+32*len(sections)))
	binary.LittleEndian.PutUint32(fw[descOffset+8:], 1)
	binary.LittleEndian.PutUint32(fw[descOffset+12:], uint32(len(sections)))
	for i, s := range sections {
		o := descOffset + 16 + 32*i
		binary.LittleEndian.PutUint32(fw[o:], s.dataOffset)
		binary.LittleEndian.PutUint32(fw[o+4:], s.rawDataSize)
		binary.LittleEndian.PutUint64(fw[o+8:], s.memoryAddress)
		binary.LittleEndian.PutUint64(fw[o+16:], s.memoryDataSize)
		binary.LittleEndian.PutUint32(fw[o+24:], s.secType)
		binary.LittleEndian.PutUint32(fw[o+28:], s.attributes)
	}

	// GUIDed table: [offset entry][footer entry][32 bytes].
	end := size - 32
	footer := end - 18
	copy(fw[footer+2:], encodeGUID("96b582de-1fb2-45f7-baea-a366c55a082d"))
	binary.LittleEndian.PutUint16(fw[footer:], 22+18)
	entry := footer - 22
	binary.LittleEndian.PutUint32(fw[entry:], uint32(size-descOffset))
	binary.LittleEndian.PutUint16(fw[entry+4:], entryLen)
	copy(fw[entry+6:], encodeGUID("e47a6535-984a-4798-865e-4685a7bf8ec2"))
	return fw
}

func TestParseTdvfMetadataAndCfv(t *testing.T) {
	fw := fakeFirmware(t, 0x10000, []tdvfSection{
		{dataOffset: 0x2000, rawDataSize: 0x1000, memoryAddress: 0xffc00000, memoryDataSize: 0x1000, secType: tdvfSectionCfv},
		{memoryAddress: 0x809000, memoryDataSize: 0x2000, secType: tdvfSectionTdHob},
	}, 22)
	for i := 0x2000; i < 0x3000; i++ {
		fw[i] = byte(i)
	}
	meta, err := parseTdvfMetadata(fw)
	if err != nil {
		t.Fatal(err)
	}
	if len(meta.sections) != 2 {
		t.Fatalf("got %d sections", len(meta.sections))
	}
	got, err := meta.cfvHash(fw)
	if err != nil {
		t.Fatal(err)
	}
	if want := measureSha384(fw[0x2000:0x3000]); !bytes.Equal(got, want) {
		t.Errorf("CFV hash mismatch")
	}
}

func TestParseTdvfMetadataMalformed(t *testing.T) {
	good := []tdvfSection{{dataOffset: 0x2000, rawDataSize: 0x1000, memoryAddress: 0xffc00000, memoryDataSize: 0x1000, secType: tdvfSectionCfv}}
	cases := map[string][]byte{
		"empty":             nil,
		"too small":         make([]byte, 40),
		"no footer":         make([]byte, 0x10000),
		"zero entry length": fakeFirmware(t, 0x10000, good, 0),
		"huge entry length": fakeFirmware(t, 0x10000, good, 0xffff),
		"section outside image": fakeFirmware(t, 0x10000, []tdvfSection{
			{dataOffset: 0xff00, rawDataSize: 0x1000, memoryAddress: 0xffc00000, memoryDataSize: 0x1000, secType: tdvfSectionCfv},
		}, 22),
		"truncated": fakeFirmware(t, 0x10000, good, 22)[0x1008:],
	}
	for name, fw := range cases {
		t.Run(name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() { _, err := parseTdvfMetadata(fw); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected an error")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("parser did not terminate")
			}
		})
	}
}
