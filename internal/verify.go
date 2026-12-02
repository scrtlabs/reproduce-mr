package internal

import (
	"bytes"
	"fmt"
)

// VerifyInput is what a verifier has about one node: its event log and quote as served by the
// node, the published ACPI profiles, and the published build artifacts.
type VerifyInput struct {
	// Events is the node's parsed CCEL event log.
	Events []LogEvent
	// Quote holds the registers from the node's TDX quote (optional, but without it the log
	// itself is not anchored to hardware).
	Quote *QuoteRegisters
	// Profiles are the published ACPI profiles.
	Profiles []*AcpiProfile
	// ServedAcpi are the ACPI blobs the node served (optional).
	ServedAcpi *AcpiBlobs
	// Build holds the build artifacts and launch parameters. Acpi and CPUCount are filled in
	// from the matched ACPI profile. MemorySizeMB = 0 means: derive it from the TD HOB event.
	Build TdxQemuConfig
}

// EventRow compares one expected event with the event at the same position in the log.
type EventRow struct {
	Name     string
	Expected []byte // nil if the log has more events than expected
	Actual   []byte // nil if the log has fewer events than expected
	Label    string // description of the log event
}

// Matches reports whether the row's digests are equal.
func (r EventRow) Matches() bool { return r.Expected != nil && bytes.Equal(r.Expected, r.Actual) }

// RegisterReport is the result for one RTMR.
type RegisterReport struct {
	Expected []byte
	Replayed []byte // from the event log; nil when the log has no events for this register
	Quote    []byte
	Rows     []EventRow
}

// VerifyReport is the full result of Verify.
type VerifyReport struct {
	// ACPI.
	LogAcpi         AcpiDigests
	AcpiMatches     []AcpiMatch
	ServedAcpiMatch *bool // nil if the node did not serve its ACPI blobs
	// Launch parameters used for the expected values.
	CPUs          uint8
	MemoryMB      uint64
	MemoryDerived bool

	ExpectedMRTD []byte
	QuoteMRTD    []byte
	Registers    [4]RegisterReport

	// Problems lists every check that failed. Empty means the node matches.
	Problems []string
}

// OK reports whether every check passed.
func (r *VerifyReport) OK() bool { return len(r.Problems) == 0 }

func (r *VerifyReport) problem(format string, args ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
}

// maxDerivedMemoryMB bounds the memory search when deriving the size from the TD HOB.
const maxDerivedMemoryMB = 2 * 1024 * 1024 // 2 TiB

// Verify checks a node's event log and quote against the expected measurements.
//
// It does not verify the quote's signature: do that first (Intel DCAP, e.g. secretvm-verify).
func Verify(in *VerifyInput) (*VerifyReport, error) {
	rep := &VerifyReport{}
	rtmr0Log := EventsForRegister(in.Events, 0)

	// 1. The event log must reproduce the quote's registers.
	replayed := ReplayLog(in.Events)
	for i := range 4 {
		if len(EventsForRegister(in.Events, i)) > 0 {
			rep.Registers[i].Replayed = replayed[i]
		}
		if in.Quote != nil {
			rep.Registers[i].Quote = in.Quote.RTMR[i]
			// RTMR0 and RTMR1 are only extended by the firmware, so the log must reproduce
			// them exactly. RTMR2/RTMR3 also receive runtime extensions that the CCEL does
			// not record.
			if i <= 1 && !bytes.Equal(replayed[i], in.Quote.RTMR[i]) {
				rep.problem("event log does not reproduce the quote's RTMR%d; the log is not the one this node booted with", i)
			}
		}
	}
	if in.Quote != nil {
		rep.QuoteMRTD = in.Quote.MRTD
	}

	// 2. ACPI: the three "ACPI DATA" events are, in order, etc/table-loader, etc/acpi/rsdp
	// and etc/acpi/tables.
	var acpiEvents []LogEvent
	for _, e := range rtmr0Log {
		if e.Type == EvPlatformConfigFlags && printable(e.Data) == "ACPI DATA" {
			acpiEvents = append(acpiEvents, e)
		}
	}
	if len(acpiEvents) != 3 {
		return nil, fmt.Errorf("expected 3 ACPI events in RTMR0, found %d", len(acpiEvents))
	}
	rep.LogAcpi = AcpiDigests{
		Loader: fmt.Sprintf("%x", acpiEvents[0].Digest),
		Rsdp:   fmt.Sprintf("%x", acpiEvents[1].Digest),
		Tables: fmt.Sprintf("%x", acpiEvents[2].Digest),
	}
	if in.ServedAcpi != nil {
		ok := in.ServedAcpi.Digests() == rep.LogAcpi
		rep.ServedAcpiMatch = &ok
		if !ok {
			rep.problem("ACPI blobs served by the node do not match the ACPI events in its event log")
		}
	}

	cfg := in.Build
	rep.AcpiMatches = MatchAcpiDigests(in.Profiles, rep.LogAcpi)
	switch {
	case len(rep.AcpiMatches) > 0:
		m := rep.AcpiMatches[0]
		blobs, err := m.Profile.Blobs(m.Variant)
		if err != nil {
			return nil, err
		}
		cfg.Acpi = blobs
		cfg.CPUCount = m.Variant.CPUs
		if m.Variant.MemoryMB != 0 && cfg.MemorySizeMB == 0 {
			cfg.MemorySizeMB = m.Variant.MemoryMB
		}
	default:
		rep.problem("ACPI tables are not in any published profile")
		// Keep going with the logged digests, so the rest of the report still shows which other
		// inputs match. The CPU count only affects ACPI, so any valid value works here.
		cfg.acpiDigests = &[3][]byte{acpiEvents[0].Digest, acpiEvents[1].Digest, acpiEvents[2].Digest}
		if cfg.CPUCount == 0 {
			cfg.CPUCount = 1
		}
		if in.ServedAcpi != nil && *rep.ServedAcpiMatch {
			cfg.acpiDigests = nil
			cfg.Acpi = in.ServedAcpi
		}
	}
	rep.CPUs = cfg.CPUCount

	// 3. Memory size: derive it from the TD HOB event if not given.
	if cfg.MemorySizeMB == 0 {
		if len(rtmr0Log) == 0 || rtmr0Log[0].Type != EvEfiHandoffTables2 {
			return nil, fmt.Errorf("memory size not given and the event log has no TD HOB event")
		}
		mb, err := deriveMemorySize(cfg.Firmware, rtmr0Log[0].Digest)
		if err != nil {
			return nil, err
		}
		cfg.MemorySizeMB = mb
		rep.MemoryDerived = true
	}
	rep.MemoryMB = cfg.MemorySizeMB

	// 4. Expected values, compared event by event.
	exp, err := MeasureTdxQemu(&cfg)
	if err != nil {
		return nil, err
	}
	rep.ExpectedMRTD = exp.MRTD
	if in.Quote != nil && !bytes.Equal(exp.MRTD, in.Quote.MRTD) {
		rep.problem("MRTD differs from the quote (firmware or TCB version)")
	}
	expected := [4][]byte{exp.RTMR0, exp.RTMR1, exp.RTMR2, exp.RTMR3}
	for i := range 4 {
		r := &rep.Registers[i]
		r.Expected = expected[i]
		logged := EventsForRegister(in.Events, i)
		if len(logged) > 0 {
			r.Rows = compareEvents(exp.Events[i], logged)
			for _, row := range r.Rows {
				if !row.Matches() {
					rep.problem("RTMR%d event %q differs", i, row.Name)
				}
			}
		}
		switch {
		case in.Quote != nil && !bytes.Equal(expected[i], in.Quote.RTMR[i]):
			rep.problem("RTMR%d differs from the quote", i)
		case in.Quote == nil && r.Replayed != nil && i <= 1 && !bytes.Equal(expected[i], r.Replayed):
			rep.problem("RTMR%d differs from the event log", i)
		}
	}
	return rep, nil
}

func compareEvents(expected []Event, logged []LogEvent) []EventRow {
	var rows []EventRow
	for i := range max(len(expected), len(logged)) {
		var row EventRow
		if i < len(expected) {
			row.Name, row.Expected = expected[i].Name, expected[i].Digest
		}
		if i < len(logged) {
			row.Actual, row.Label = logged[i].Digest, DescribeEvent(logged[i])
			if row.Name == "" {
				row.Name = "(unexpected) " + row.Label
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// deriveMemorySize finds the memory size (a multiple of 256 MiB, up to 2 TiB) whose TD HOB has
// the given digest. The HOB depends only on the memory size and the firmware's TDVF sections.
func deriveMemorySize(fw []byte, tdHobDigest []byte) (uint64, error) {
	meta, err := parseTdvfMetadata(fw)
	if err != nil {
		return 0, err
	}
	for mb := uint64(256); mb <= maxDerivedMemoryMB; mb += 256 {
		d, err := measureTdxQemuTdHob(mb, meta)
		if err != nil {
			continue
		}
		if bytes.Equal(d, tdHobDigest) {
			return mb, nil
		}
	}
	return 0, fmt.Errorf("no memory size up to 2 TiB (in 256 MiB steps) produces the logged TD HOB; pass -memory")
}
