package internal

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// goldenCase describes one end-to-end check against register values read from a real TDX quote.
// Paths are relative to the case file's directory. Hashes are hex.
type goldenCase struct {
	Firmware      string `json:"firmware"`
	Kernel        string `json:"kernel"`
	Initrd        string `json:"initrd"`
	Cmdline       string `json:"cmdline"`
	MemoryMB      uint64 `json:"memory_mb"`
	CPUs          uint8  `json:"cpus"`
	TCBVersion    uint8  `json:"tcb_version"`
	Templates     string `json:"templates,omitempty"` // legacy template directory
	AcpiDir       string `json:"acpi_dir,omitempty"`  // directory with the three fw_cfg blobs
	RootfsSHA256  string `json:"rootfs_sha256"`
	ComposeSHA256 string `json:"compose_sha256"`
	FilesSHA256   string `json:"docker_files_sha256,omitempty"`
	Expected      struct {
		MRTD  string `json:"mrtd"`
		RTMR0 string `json:"rtmr0"`
		RTMR1 string `json:"rtmr1"`
		RTMR2 string `json:"rtmr2"`
		RTMR3 string `json:"rtmr3"`
	} `json:"expected"`
}

// TestGolden runs every *.json case in $REPRODUCE_MR_GOLDEN. The artifacts are too large for
// the repository, so this test is skipped unless that directory is provided, e.g.:
//
//	REPRODUCE_MR_GOLDEN=~/golden go test ./internal -run TestGolden -v
func TestGolden(t *testing.T) {
	dir := os.Getenv("REPRODUCE_MR_GOLDEN")
	if dir == "" {
		t.Skip("REPRODUCE_MR_GOLDEN not set")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden cases in %s", dir)
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var c goldenCase
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			base := filepath.Dir(f)
			read := func(p string) []byte {
				if p == "" {
					return nil
				}
				b, err := os.ReadFile(filepath.Join(base, p))
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			unhex := func(s string) []byte {
				if s == "" {
					return nil
				}
				b, err := hex.DecodeString(s)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			cfg := &TdxQemuConfig{
				Firmware:            read(c.Firmware),
				Kernel:              read(c.Kernel),
				Initrd:              read(c.Initrd),
				KernelCmdline:       c.Cmdline,
				MemorySizeMB:        c.MemoryMB,
				CPUCount:            c.CPUs,
				TCBVersion:          c.TCBVersion,
				RootfsSHA256:        unhex(c.RootfsSHA256),
				DockerComposeSHA256: unhex(c.ComposeSHA256),
				DockerFilesSHA256:   unhex(c.FilesSHA256),
			}
			if c.AcpiDir != "" {
				cfg.Acpi, err = ReadAcpiBlobs(os.DirFS(base), c.AcpiDir)
			} else {
				cfg.Acpi, err = AcpiBlobsFromTemplate(filepath.Join(base, c.Templates), c.CPUs)
			}
			if err != nil {
				t.Fatal(err)
			}
			m, err := MeasureTdxQemu(cfg)
			if err != nil {
				t.Fatal(err)
			}
			check := func(name string, got []byte, want string) {
				if want != "" && hex.EncodeToString(got) != want {
					t.Errorf("%s\n got %x\nwant %s", name, got, want)
				}
			}
			check("MRTD", m.MRTD, c.Expected.MRTD)
			check("RTMR0", m.RTMR0, c.Expected.RTMR0)
			check("RTMR1", m.RTMR1, c.Expected.RTMR1)
			check("RTMR2", m.RTMR2, c.Expected.RTMR2)
			check("RTMR3", m.RTMR3, c.Expected.RTMR3)
			if t.Failed() {
				t.Log("\n" + FormatEvents("RTMR0", m.Events[0]) + FormatEvents("RTMR1", m.Events[1]) +
					FormatEvents("RTMR2", m.Events[2]) + FormatEvents("RTMR3", m.Events[3]))
			}

			// The CFV is now computed from the firmware; for SecretVM's OVMF builds it should
			// still be the value that used to be hardcoded.
			cfv, err := (func() ([]byte, error) {
				meta, err := parseTdvfMetadata(cfg.Firmware)
				if err != nil {
					return nil, err
				}
				return meta.cfvHash(cfg.Firmware)
			})()
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(cfv) != knownCfvDigest {
				t.Logf("note: CFV digest %x differs from the previously hardcoded value", cfv)
			}
		})
	}
}
