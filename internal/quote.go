package internal

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// QuoteRegisters are the measurement registers from a TDX quote's TD report body.
//
// They are read without checking the quote's signature. Verify the quote itself (Intel DCAP,
// e.g. with secretvm-verify) before trusting them.
type QuoteRegisters struct {
	MRTD []byte
	RTMR [4][]byte
}

// ParseTdxQuote extracts MRTD and RTMR0-3 from a TDX quote (version 4 or 5), given as raw bytes
// or as hex text.
func ParseTdxQuote(raw []byte) (*QuoteRegisters, error) {
	if s := strings.TrimSpace(string(raw)); len(s) > 0 && isHex(s) {
		decoded, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil {
			return nil, fmt.Errorf("quote hex: %w", err)
		}
		raw = decoded
	}

	const (
		headerLen = 48
		teeTDX    = 0x81
		// Offsets inside the TD report body (TDX 1.0 layout, shared by TDX 1.5).
		offMRTD  = 136
		offRTMR0 = 328
		bodyLen  = 584
	)
	if len(raw) < headerLen {
		return nil, fmt.Errorf("quote too short (%d bytes)", len(raw))
	}
	version := binary.LittleEndian.Uint16(raw[0:2])
	if tee := binary.LittleEndian.Uint32(raw[4:8]); tee != teeTDX {
		return nil, fmt.Errorf("not a TDX quote (TEE type 0x%x)", tee)
	}
	var body int
	switch version {
	case 4:
		body = headerLen
	case 5:
		body = headerLen + 6 // body type (u16) + body size (u32)
	default:
		return nil, fmt.Errorf("unsupported quote version %d", version)
	}
	if len(raw) < body+bodyLen {
		return nil, fmt.Errorf("quote too short for TD report body")
	}
	td := raw[body : body+bodyLen]
	q := &QuoteRegisters{MRTD: td[offMRTD : offMRTD+48]}
	for i := range q.RTMR {
		q.RTMR[i] = td[offRTMR0+48*i : offRTMR0+48*(i+1)]
	}
	return q, nil
}

func isHex(s string) bool {
	s = strings.TrimPrefix(s, "0x")
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return len(s)%2 == 0
}
