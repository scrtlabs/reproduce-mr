package internal

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// Event is one expected extension of a measurement register: a human-readable name and the
// digest that is extended. Listing events (rather than only the final register value) lets a
// verifier compare the expected log entry by entry against a node's actual event log.
type Event struct {
	Name   string `json:"name"`
	Digest []byte `json:"digest"`
}

// measureSha384 computes a SHA384 of the given blob.
func measureSha384(data []byte) []byte {
	h := sha512.Sum384(data)
	return h[:]
}

// toUTF16LE converts a string to UTF-16LE (no BOM).
func toUTF16LE(s string) []byte {
	enc := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder()
	out, _ := io.ReadAll(transform.NewReader(strings.NewReader(s), enc))
	return out
}

// measureTdxKernelCmdline measures the kernel cmdline: UTF-16LE including a trailing NUL.
func measureTdxKernelCmdline(cmdline string) []byte {
	return measureSha384(toUTF16LE(cmdline + "\x00"))
}

// encodeGUID encodes a UEFI GUID string into its binary (mixed-endian) form.
func encodeGUID(guid string) []byte {
	var data []byte
	atoms := strings.Split(guid, "-")
	if len(atoms) != 5 {
		panic("bad GUID: " + guid)
	}
	for idx, atom := range atoms {
		raw, err := hex.DecodeString(atom)
		if err != nil {
			panic("bad GUID: " + guid)
		}
		if idx <= 2 {
			// Little-endian.
			for i := range raw {
				data = append(data, raw[len(raw)-1-i])
			}
		} else {
			// Big-endian.
			data = append(data, raw...)
		}
	}
	return data
}

// encodeUefiVariableData encodes a UEFI_VARIABLE_DATA structure as used in EFI variable events.
func encodeUefiVariableData(vendorGUID, varName string, varData []byte) []byte {
	var data []byte
	data = append(data, encodeGUID(vendorGUID)...)

	var u64 [8]byte
	binary.LittleEndian.PutUint64(u64[:], uint64(len(varName)))
	data = append(data, u64[:]...)
	binary.LittleEndian.PutUint64(u64[:], uint64(len(varData)))
	data = append(data, u64[:]...)

	data = append(data, toUTF16LE(varName)...)
	data = append(data, varData...)
	return data
}

// measureTdxEfiVariable measures an (empty) EV_EFI_VARIABLE_DRIVER_CONFIG event. For this event
// type EDK2 hashes the whole UEFI_VARIABLE_DATA structure.
func measureTdxEfiVariable(vendorGUID string, varName string) []byte {
	return measureSha384(encodeUefiVariableData(vendorGUID, varName, nil))
}

// extend computes SHA384(mr || digest), the TDX RTMR extend operation.
func extend(mr, digest []byte) []byte {
	h := sha512.New384()
	_, _ = h.Write(mr)
	_, _ = h.Write(digest)
	return h.Sum(nil)
}

// replayEvents computes the final register value of an RTMR by extending all event digests,
// starting from zero.
func replayEvents(events []Event) []byte {
	mr := make([]byte, sha512.Size384)
	for _, e := range events {
		mr = extend(mr, e.Digest)
	}
	return mr
}

// replayRTMR3 replays RTMR3 as extended by attest-tool inside the guest: each payload is a
// SHA256 digest, zero-padded to 48 bytes before extending.
func replayRTMR3(digests [][]byte) []byte {
	mr := make([]byte, sha512.Size384)
	for _, d := range digests {
		padded := make([]byte, sha512.Size384)
		copy(padded, d)
		mr = extend(mr, padded)
	}
	return mr
}

// FormatEvents renders an event list as text, one line per event.
func FormatEvents(register string, events []Event) string {
	var b bytes.Buffer
	for i, e := range events {
		fmt.Fprintf(&b, "%s [%2d] %x  %s\n", register, i+1, e.Digest, e.Name)
	}
	return b.String()
}
