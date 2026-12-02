package internal

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

// Digests from a real TDX event log (OVMF with QEMU direct boot), which reproduce-mr's
// previous version had hardcoded.
const (
	knownBoot0000Digest = "23ada07f5261f12f34a0bd8e46760962d6b4d576a416f1fea1c64bc656b1d28eacf7047ae6e967c58fd2a98bfa74c298"
	knownCfvDigest      = "344bc51c980ba621aaa00da3ed7436f7d6e549197dfe699515dfa2c6583d95e6412af21c097d473155875ffd561d6790"
)

func TestBoot0000MatchesKnownDigest(t *testing.T) {
	if got := hex.EncodeToString(measureBoot0000()); got != knownBoot0000Digest {
		t.Fatalf("Boot0000 digest\n got %s\nwant %s", got, knownBoot0000Digest)
	}
}

func TestEfiVariableEventsMatchEventLog(t *testing.T) {
	// Digests of empty EV_EFI_VARIABLE_DRIVER_CONFIG events, from a real CCEL.
	want := map[string]string{
		"SecureBoot": "9dc3a1f80bcec915391dcda5ffbb15e7419f77eab462bbf72b42166fb70d50325e37b36f93537a863769bcf9bedae6fb",
		"PK":         "6f2e3cbc14f9def86980f5f66fd85e99d63e69a73014ed8a5633ce56eca5b64b692108c56110e22acadcef58c3250f1b",
	}
	for name, w := range want {
		if got := hex.EncodeToString(measureTdxEfiVariable(efiGlobalVariableGUID, name)); got != w {
			t.Errorf("%s: got %s want %s", name, got, w)
		}
	}
	if got := hex.EncodeToString(measureSha384([]byte(separatorEventData))); got != "394341b7182cd227c5c6b07ef8000cdfd86136c4292b8e576573ad7ed9ae41019f5818b4b971c9effc60e1ad9f1289f0" {
		t.Errorf("separator: got %s", got)
	}
}

// legacyReplayRTMR is the previous hex-string based RTMR3 replay.
func legacyReplayRTMR(history []string) []byte {
	mr := make([]byte, 48)
	for _, content := range history {
		b, _ := hex.DecodeString(content)
		if len(b) < 48 {
			b = append(b, make([]byte, 48-len(b))...)
		}
		h := sha512.New384()
		h.Write(append(mr, b...))
		mr = h.Sum(nil)
	}
	return mr
}

func TestReplayRTMR3MatchesLegacy(t *testing.T) {
	a, b, c := measureSha256([]byte("compose")), measureSha256([]byte("rootfs")), measureSha256([]byte("files"))
	got := replayRTMR3([][]byte{a, b, c})
	want := legacyReplayRTMR([]string{hex.EncodeToString(a), hex.EncodeToString(b), hex.EncodeToString(c)})
	if !bytes.Equal(got, want) {
		t.Fatalf("RTMR3 replay differs from legacy")
	}
}

// measureSha256 returns a SHA256 of the given blob.
func measureSha256(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}
