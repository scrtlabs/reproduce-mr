package internal

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
)

// fakeKernel builds a minimal PE32+ image with a Linux boot protocol 2.15 setup header, enough
// for the kernel patching and Authenticode hashing code paths.
func fakeKernel() []byte {
	k := make([]byte, 0x1000)
	copy(k, "MZ")
	binary.LittleEndian.PutUint32(k[0x3c:], 0x400)
	binary.LittleEndian.PutUint16(k[0x206:], 0x020f) // boot protocol
	k[0x211] = 0x01                                  // LOADED_HIGH
	binary.LittleEndian.PutUint16(k[0x236:], 0x0040) // XLF_CAN_BE_LOADED_ABOVE_4G

	pe := k[0x400:]
	copy(pe, "PE\x00\x00")
	coff := pe[4:]
	binary.LittleEndian.PutUint16(coff[0:], 0x8664) // machine
	binary.LittleEndian.PutUint16(coff[2:], 1)      // sections
	binary.LittleEndian.PutUint16(coff[16:], 0xf0)  // optional header size
	binary.LittleEndian.PutUint16(coff[18:], 0x22)  // characteristics
	opt := coff[20:]
	binary.LittleEndian.PutUint16(opt[0:], 0x20b)   // PE32+
	binary.LittleEndian.PutUint32(opt[32:], 0x1000) // section alignment
	binary.LittleEndian.PutUint32(opt[36:], 0x200)  // file alignment
	binary.LittleEndian.PutUint32(opt[56:], 0x2000) // size of image
	binary.LittleEndian.PutUint32(opt[60:], 0x600)  // size of headers
	binary.LittleEndian.PutUint16(opt[68:], 10)     // subsystem: EFI application
	binary.LittleEndian.PutUint32(opt[108:], 16)    // number of data directories
	sec := opt[0xf0:]
	copy(sec, ".text")
	binary.LittleEndian.PutUint32(sec[8:], 0xa00)   // virtual size
	binary.LittleEndian.PutUint32(sec[12:], 0x1000) // virtual address
	binary.LittleEndian.PutUint32(sec[16:], 0xa00)  // raw size
	binary.LittleEndian.PutUint32(sec[20:], 0x600)  // raw pointer
	for i := 0x600; i < 0x1000; i++ {
		k[i] = byte(i)
	}
	return k
}

// testFirmware has the SecretVM TDVF layout: CFV, TD HOB and TempMem sections.
func testFirmware(t *testing.T) []byte {
	fw := fakeFirmware(t, 0x10000, []tdvfSection{
		{dataOffset: 0x2000, rawDataSize: 0x1000, memoryAddress: 0xffc00000, memoryDataSize: 0x1000, secType: tdvfSectionCfv},
		{dataOffset: 0x3000, rawDataSize: 0x1000, memoryAddress: 0xffc01000, memoryDataSize: 0x1000, secType: tdvfSectionBfv, attributes: attributeMrExtend},
		{memoryAddress: 0x800000, memoryDataSize: 0x6000, secType: tdvfSectionTempMem},
		{memoryAddress: 0x809000, memoryDataSize: 0x2000, secType: tdvfSectionTdHob},
		{memoryAddress: 0x80B000, memoryDataSize: 0x2000, secType: tdvfSectionTempMem},
		{memoryAddress: 0x811000, memoryDataSize: 0xF000, secType: tdvfSectionTempMem},
	}, 22)
	for i := 0x2000; i < 0x4000; i++ {
		fw[i] = byte(i * 7)
	}
	return fw
}

func testAcpiBlobs(seed byte) *AcpiBlobs {
	tables := make([]byte, 4096)
	off := 0
	for _, s := range []struct {
		sig string
		n   int
	}{{"FACS", 64}, {"DSDT", 300}, {"FACP", 244}, {"APIC", 120}, {"MCFG", 60}, {"WAET", 40}, {"RSDT", 52}} {
		copy(tables[off:], s.sig)
		binary.LittleEndian.PutUint32(tables[off+4:], uint32(s.n))
		tables[off+10] = seed
		off += s.n
	}
	return &AcpiBlobs{Tables: tables, Rsdp: append([]byte("RSD PTR "), seed), Loader: bytes.Repeat([]byte{seed}, 4096)}
}

// testProfiles publishes one profile with a 2-CPU variant.
func testProfiles(t *testing.T, blobs *AcpiBlobs) []*AcpiProfile {
	m := AcpiManifest{Profile: "test", Description: "unit test host", Source: "fw_cfg-dump",
		Variants: []AcpiVariant{{CPUs: 2, Dir: "cpu2", SHA384: blobs.Digests()}}}
	raw, _ := json.Marshal(m)
	fsys := fstest.MapFS{
		"acpi/test/manifest.json":         {Data: raw},
		"acpi/test/cpu2/tables.bin":       {Data: blobs.Tables},
		"acpi/test/cpu2/rsdp.bin":         {Data: blobs.Rsdp},
		"acpi/test/cpu2/table-loader.bin": {Data: blobs.Loader},
	}
	p, err := LoadAcpiProfiles(fsys, "acpi")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// encodeCCEL writes events in the TCG2 crypto-agile format, with SHA-384 digests only.
func encodeCCEL(events []LogEvent) []byte {
	var b []byte
	u32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	spec := append([]byte("Spec ID Event03\x00"), 0, 0, 0, 0, 0, 2, 0, 2)
	spec = binary.LittleEndian.AppendUint32(spec, 1)
	spec = binary.LittleEndian.AppendUint16(spec, algSHA384)
	spec = binary.LittleEndian.AppendUint16(spec, 48)
	spec = append(spec, 0)
	u32(1)
	u32(EvNoAction)
	b = append(b, make([]byte, 20)...)
	u32(uint32(len(spec)))
	b = append(b, spec...)
	for _, e := range events {
		u32(uint32(e.Register + 1))
		u32(e.Type)
		u32(1)
		b = binary.LittleEndian.AppendUint16(b, algSHA384)
		b = append(b, e.Digest...)
		u32(uint32(len(e.Data)))
		b = append(b, e.Data...)
	}
	return append(b, bytes.Repeat([]byte{0xff}, 64)...)
}

// nodeLog turns expected events into the log a node would produce.
func nodeLog(m *TdxMeasurements) []LogEvent {
	var out []LogEvent
	for reg := 0; reg <= 1; reg++ {
		for _, e := range m.Events[reg] {
			typ := uint32(EvEfiAction)
			var data []byte
			switch {
			case e.Name == "TD HOB":
				typ, data = EvEfiHandoffTables2, []byte("\x09TdxTable")
			case strings.HasPrefix(e.Name, "ACPI"):
				typ, data = EvPlatformConfigFlags, []byte("ACPI DATA")
			case e.Name == "Separator":
				typ, data = EvSeparator, []byte{0, 0, 0, 0}
			}
			out = append(out, LogEvent{Register: reg, Type: typ, Digest: e.Digest, Data: data})
		}
	}
	return out
}

func quoteFor(m *TdxMeasurements) *QuoteRegisters {
	return &QuoteRegisters{MRTD: m.MRTD, RTMR: [4][]byte{m.RTMR0, m.RTMR1, m.RTMR2, m.RTMR3}}
}

func TestVerifyEndToEnd(t *testing.T) {
	blobs := testAcpiBlobs(1)
	profiles := testProfiles(t, blobs)
	build := TdxQemuConfig{
		Firmware: testFirmware(t), Kernel: fakeKernel(), Initrd: []byte("initrd"),
		KernelCmdline: "console=ttyS0", TCBVersion: 7,
		RootfsSHA256: measureSha256([]byte("rootfs")), DockerComposeSHA256: measureSha256([]byte("compose")),
	}

	// What the node actually booted: 2 CPUs, 4 GiB, published ACPI tables.
	node := build
	node.CPUCount, node.MemorySizeMB, node.Acpi = 2, 4096, blobs
	nodeM, err := MeasureTdxQemu(&node)
	if err != nil {
		t.Fatal(err)
	}
	events, err := ParseCCEL(encodeCCEL(nodeLog(nodeM)))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("match", func(t *testing.T) {
		rep, err := Verify(&VerifyInput{Events: events, Quote: quoteFor(nodeM), Profiles: profiles, ServedAcpi: blobs, Build: build})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.OK() {
			t.Fatalf("expected OK, problems: %v", rep.Problems)
		}
		if rep.MemoryMB != 4096 || !rep.MemoryDerived || rep.CPUs != 2 {
			t.Errorf("VM shape: %d MiB (derived %v), %d CPUs", rep.MemoryMB, rep.MemoryDerived, rep.CPUs)
		}
		if len(rep.AcpiMatches) != 1 || rep.AcpiMatches[0].Profile.Manifest.Profile != "test" {
			t.Errorf("ACPI profile not identified")
		}
	})

	t.Run("unpublished ACPI tables", func(t *testing.T) {
		other := build
		other.CPUCount, other.MemorySizeMB, other.Acpi = 2, 4096, testAcpiBlobs(2)
		m, _ := MeasureTdxQemu(&other)
		ev, _ := ParseCCEL(encodeCCEL(nodeLog(m)))
		rep, err := Verify(&VerifyInput{Events: ev, Quote: quoteFor(m), Profiles: profiles, Build: build})
		if err != nil {
			t.Fatal(err)
		}
		if rep.OK() || !containsProblem(rep, "not in any published profile") {
			t.Fatalf("expected unpublished ACPI problem, got %v", rep.Problems)
		}
		// Every other RTMR0 event still matches, so the report pinpoints ACPI.
		for _, row := range rep.Registers[0].Rows {
			if !row.Matches() {
				t.Errorf("row %q should match", row.Name)
			}
		}
	})

	t.Run("served blobs differ from log", func(t *testing.T) {
		rep, err := Verify(&VerifyInput{Events: events, Quote: quoteFor(nodeM), Profiles: profiles, ServedAcpi: testAcpiBlobs(3), Build: build})
		if err != nil {
			t.Fatal(err)
		}
		if !containsProblem(rep, "served by the node do not match") {
			t.Fatalf("expected served-blob problem, got %v", rep.Problems)
		}
	})

	t.Run("different kernel", func(t *testing.T) {
		b := build
		b.Kernel = append([]byte(nil), build.Kernel...)
		b.Kernel[0x700] ^= 0xff
		rep, err := Verify(&VerifyInput{Events: events, Quote: quoteFor(nodeM), Profiles: profiles, Build: b})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Registers[1].Rows[0].Matches() || !containsProblem(rep, "RTMR1") {
			t.Fatalf("expected kernel mismatch, got %v", rep.Problems)
		}
	})

	t.Run("log does not reproduce quote", func(t *testing.T) {
		q := quoteFor(nodeM)
		q.RTMR[0] = make([]byte, 48)
		rep, err := Verify(&VerifyInput{Events: events, Quote: q, Profiles: profiles, Build: build})
		if err != nil {
			t.Fatal(err)
		}
		if !containsProblem(rep, "does not reproduce the quote's RTMR0") {
			t.Fatalf("expected log/quote problem, got %v", rep.Problems)
		}
	})
}

func containsProblem(rep *VerifyReport, s string) bool {
	for _, p := range rep.Problems {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

func TestParseTdxQuote(t *testing.T) {
	q := make([]byte, 48+584+100)
	binary.LittleEndian.PutUint16(q[0:], 4)
	binary.LittleEndian.PutUint32(q[4:], 0x81)
	q[48+136] = 0xaa // MRTD
	q[48+328] = 0xbb // RTMR0
	q[48+472] = 0xcc // RTMR3
	for _, input := range [][]byte{q, []byte(" " + strings.ToUpper(string(hexOf(q))) + "\n")} {
		r, err := ParseTdxQuote(input)
		if err != nil {
			t.Fatal(err)
		}
		if r.MRTD[0] != 0xaa || r.RTMR[0][0] != 0xbb || r.RTMR[3][0] != 0xcc {
			t.Fatal("wrong register offsets")
		}
	}
	if _, err := ParseTdxQuote(q[:100]); err == nil {
		t.Fatal("expected error for short quote")
	}
}

func hexOf(b []byte) []byte {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return out
}

func TestSplitAcpiTables(t *testing.T) {
	tables, err := SplitAcpiTables(testAcpiBlobs(1).Tables)
	if err != nil {
		t.Fatal(err)
	}
	var sigs []string
	for _, tb := range tables {
		sigs = append(sigs, tb.Signature)
	}
	if got := strings.Join(sigs, ","); got != "FACS,DSDT,FACP,APIC,MCFG,WAET,RSDT" {
		t.Fatalf("got %s", got)
	}
}
