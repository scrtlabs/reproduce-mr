package internal

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// TCG event types used in TDX event logs.
const (
	EvNoAction             = 0x00000003
	EvSeparator            = 0x00000004
	EvPlatformConfigFlags  = 0x0000000a
	EvEfiVariableDriverCfg = 0x80000001
	EvEfiVariableBoot      = 0x80000002
	EvEfiBootServicesApp   = 0x80000003
	EvEfiAction            = 0x80000007
	EvEfiPlatformFwBlob2   = 0x8000000a
	EvEfiHandoffTables2    = 0x8000000b

	algSHA384 = 0x000c
)

// LogEvent is one entry of a CC event log (CCEL).
type LogEvent struct {
	// Register is the TDX measurement register: 0 = RTMR0 ... 3 = RTMR3. (The CCEL "MR index"
	// counts MRTD as 0, so it is one higher.)
	Register int
	Type     uint32
	Digest   []byte // SHA-384
	Data     []byte
}

// ParseCCEL parses a TCG2 crypto-agile event log as found in the CCEL ACPI table's log area
// (/sys/firmware/acpi/tables/data/CCEL). Trailing padding (0xff or zero) is ignored.
func ParseCCEL(b []byte) ([]LogEvent, error) {
	r := &reader{b: b}

	// First event: legacy TCG_PCR_EVENT carrying the TCG_EfiSpecIDEvent.
	r.u32() // MR index
	if t := r.u32(); t != EvNoAction {
		return nil, fmt.Errorf("event log does not start with a Spec ID event")
	}
	r.bytes(20)
	spec := r.bytes(int(r.u32()))
	if r.err != nil {
		return nil, fmt.Errorf("truncated Spec ID event")
	}
	digestSizes, err := parseSpecIDEvent(spec)
	if err != nil {
		return nil, err
	}

	var events []LogEvent
	for r.remaining() >= 8 {
		mr := r.u32()
		typ := r.u32()
		if mr == 0xffffffff || (mr == 0 && typ == 0) {
			break // end of log
		}
		count := int(r.u32())
		if r.err != nil || count > 8 {
			return nil, fmt.Errorf("malformed event %d", len(events))
		}
		var digest []byte
		for range count {
			alg := r.u16()
			size, ok := digestSizes[alg]
			if !ok {
				return nil, fmt.Errorf("event %d uses unknown digest algorithm 0x%x", len(events), alg)
			}
			d := r.bytes(int(size))
			if alg == algSHA384 {
				digest = d
			}
		}
		data := r.bytes(int(r.u32()))
		if r.err != nil {
			return nil, fmt.Errorf("event %d is truncated", len(events))
		}
		if typ == EvNoAction {
			continue // not extended into any register
		}
		if mr < 1 || mr > 4 {
			return nil, fmt.Errorf("event %d has unexpected MR index %d", len(events), mr)
		}
		if digest == nil {
			return nil, fmt.Errorf("event %d has no SHA-384 digest", len(events))
		}
		events = append(events, LogEvent{Register: int(mr) - 1, Type: typ, Digest: digest, Data: data})
	}
	return events, nil
}

func parseSpecIDEvent(spec []byte) (map[uint16]uint16, error) {
	r := &reader{b: spec}
	sig := r.bytes(16)
	if r.err != nil || !bytes.HasPrefix(sig, []byte("Spec ID Event03")) {
		return nil, fmt.Errorf("unsupported event log format (no Spec ID Event03)")
	}
	r.bytes(8) // platformClass, version, errata, uintnSize
	n := int(r.u32())
	sizes := map[uint16]uint16{}
	for range n {
		alg, size := r.u16(), r.u16()
		sizes[alg] = size
	}
	if r.err != nil {
		return nil, fmt.Errorf("malformed Spec ID event")
	}
	if _, ok := sizes[algSHA384]; !ok {
		return nil, fmt.Errorf("event log has no SHA-384 digests")
	}
	return sizes, nil
}

// EventsForRegister returns the events extended into the given RTMR, in order.
func EventsForRegister(events []LogEvent, rtmr int) []LogEvent {
	var out []LogEvent
	for _, e := range events {
		if e.Register == rtmr {
			out = append(out, e)
		}
	}
	return out
}

// ReplayLog computes RTMR0-3 from an event log.
func ReplayLog(events []LogEvent) [4][]byte {
	var regs [4][]byte
	for i := range regs {
		regs[i] = make([]byte, 48)
	}
	for _, e := range events {
		regs[e.Register] = extend(regs[e.Register], e.Digest)
	}
	return regs
}

// DescribeEvent returns a short human-readable label for a log event.
func DescribeEvent(e LogEvent) string {
	switch e.Type {
	case EvSeparator:
		return "Separator"
	case EvPlatformConfigFlags:
		return "Platform config: " + printable(e.Data)
	case EvEfiAction:
		return printable(e.Data)
	case EvEfiHandoffTables2:
		return "Handoff table: " + pascalString(e.Data)
	case EvEfiPlatformFwBlob2:
		return "Firmware blob: " + pascalString(e.Data)
	case EvEfiBootServicesApp:
		return "EFI boot services application"
	case EvEfiVariableDriverCfg, EvEfiVariableBoot:
		name, data, ok := DecodeUefiVariableData(e.Data)
		if !ok {
			return "EFI variable (malformed)"
		}
		if name == "Boot0000" || strings.HasPrefix(name, "Boot") && len(name) == 8 {
			if desc, ok := loadOptionDescription(data); ok {
				return fmt.Sprintf("EFI variable %s (%s)", name, desc)
			}
		}
		return "EFI variable " + name
	}
	return fmt.Sprintf("event type 0x%x", e.Type)
}

// DecodeUefiVariableData decodes a UEFI_VARIABLE_DATA structure.
func DecodeUefiVariableData(b []byte) (name string, data []byte, ok bool) {
	if len(b) < 32 {
		return "", nil, false
	}
	nameLen := binary.LittleEndian.Uint64(b[16:24])
	dataLen := binary.LittleEndian.Uint64(b[24:32])
	if nameLen > 1024 || 32+2*nameLen+dataLen > uint64(len(b)) {
		return "", nil, false
	}
	return utf16String(b[32 : 32+2*nameLen]), b[32+2*nameLen : 32+2*nameLen+dataLen], true
}

func loadOptionDescription(opt []byte) (string, bool) {
	if len(opt) < 6 {
		return "", false
	}
	rest := opt[6:]
	for i := 0; i+1 < len(rest); i += 2 {
		if rest[i] == 0 && rest[i+1] == 0 {
			return utf16String(rest[:i]), true
		}
	}
	return "", false
}

func utf16String(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func pascalString(b []byte) string {
	if len(b) == 0 || int(b[0]) >= len(b) {
		return printable(b)
	}
	return printable(b[1 : 1+int(b[0])])
}

func printable(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		if c >= 32 && c < 127 {
			s.WriteByte(c)
		}
	}
	return s.String()
}

// reader is a small bounds-checked little-endian reader; after the first out-of-range read
// err is set and all further reads return zero values.
type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) remaining() int { return len(r.b) - r.off }

func (r *reader) bytes(n int) []byte {
	if r.err != nil || n < 0 || r.off+n > len(r.b) {
		r.err = fmt.Errorf("out of range")
		return nil
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out
}

func (r *reader) u16() uint16 {
	if b := r.bytes(2); b != nil {
		return binary.LittleEndian.Uint16(b)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if b := r.bytes(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}
