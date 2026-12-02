package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/scrtlabs/reproduce-mr/internal"
)

type eventOutput struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type measurementOutput struct {
	MRTD   string                   `json:"mrtd"`
	RTMR0  string                   `json:"rtmr0"`
	RTMR1  string                   `json:"rtmr1"`
	RTMR2  string                   `json:"rtmr2"`
	RTMR3  string                   `json:"rtmr3"`
	Events map[string][]eventOutput `json:"events,omitempty"`
}

// parseMemorySize parses a human readable memory size (e.g., "1G", "512M") into megabytes
func parseMemorySize(size string) (uint64, error) {
	size = strings.TrimSpace(strings.ToUpper(size))
	if len(size) == 0 {
		return 0, fmt.Errorf("empty memory size")
	}

	// Get the unit (last character)
	unit := size[len(size)-1:]
	// Get the number (everything except the last character)
	numStr := size[:len(size)-1]

	// Parse the number
	num, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid memory size number: %v", err)
	}

	// Convert to megabytes based on unit
	switch unit {
	case "G":
		return num * 1024, nil // Convert GB to MB
	case "M":
		return num, nil // Already in MB
	default:
		return 0, fmt.Errorf("invalid memory unit '%s', must be one of: G, M", unit)
	}
}

type memoryValue uint64

func (m *memoryValue) String() string {
	mb := uint64(*m)
	const (
		GB = 1024 // in MB
	)

	if mb >= GB && mb%GB == 0 {
		return fmt.Sprintf("%dG", mb/GB)
	}
	return fmt.Sprintf("%dM", mb)
}

func (m *memoryValue) Set(value string) error {
	mb, err := parseMemorySize(value)
	if err != nil {
		return err
	}
	*m = memoryValue(mb)
	return nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", args...)
	os.Exit(1)
}

// sha256File hashes a file without loading it into memory (rootfs images can be several GB).
func sha256File(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func main() {
	var (
		fwPath            string
		kernelPath        string
		initrdPath        string
		rootfsPath        string
		dockerComposePath string
		dockerFilesPath   string
		memorySize        memoryValue = 2048 // 2G default (in MB)
		cpuCountUint      uint
		tcbver            uint
		kernelCmdline     string
		jsonOutput        bool
		showEvents        bool
		verbose           bool
		templatesPath     string
	)

	flag.StringVar(&fwPath, "fw", "", "Path to firmware file (ovmf.fd)")
	flag.StringVar(&kernelPath, "kernel", "", "Path to kernel file (bzImage)")
	flag.StringVar(&initrdPath, "initrd", "", "Path to initrd file")
	flag.StringVar(&rootfsPath, "rootfs", "", "Path to rootfs image (ISO)")
	flag.StringVar(&dockerComposePath, "dockercompose", "", "Path to docker compose file")
	flag.StringVar(&dockerFilesPath, "dockerfiles", "", "Path to docker files archive (docker-files.tar)")
	flag.Var(&memorySize, "memory", "Memory size (e.g., 512M, 1G, 2G)")
	flag.UintVar(&tcbver, "tcbver", 0, "TCB version (currently only 6 and 7 are supported)")
	flag.UintVar(&cpuCountUint, "cpu", 1, "Number of CPUs (1-255)")
	flag.StringVar(&kernelCmdline, "cmdline", "", "Kernel command line")
	flag.BoolVar(&jsonOutput, "json", false, "Output in JSON format")
	flag.BoolVar(&showEvents, "events", false, "Include the expected event list of each RTMR in the output")
	flag.BoolVar(&verbose, "v", false, "Print the expected event lists to stderr")
	flag.StringVar(&templatesPath, "templates", "", "Path to ACPI templates directory")
	flag.Parse()

	if templatesPath == "" {
		flag.Usage()
		fatalf("templates path is required")
	}
	if fwPath == "" || kernelPath == "" {
		flag.Usage()
		fatalf("firmware and kernel paths are required")
	}
	if cpuCountUint < 1 || cpuCountUint > 255 {
		fatalf("CPU count must be between 1 and 255, got %d", cpuCountUint)
	}

	cfg := &internal.TdxQemuConfig{
		KernelCmdline: kernelCmdline,
		MemorySizeMB:  uint64(memorySize),
		CPUCount:      uint8(cpuCountUint),
		TCBVersion:    uint8(min(tcbver, 255)),
		TemplatesPath: templatesPath,
	}

	var err error
	if cfg.Firmware, err = os.ReadFile(fwPath); err != nil {
		fatalf("reading firmware file: %v", err)
	}
	if cfg.Kernel, err = os.ReadFile(kernelPath); err != nil {
		fatalf("reading kernel file: %v", err)
	}
	if initrdPath != "" {
		if cfg.Initrd, err = os.ReadFile(initrdPath); err != nil {
			fatalf("reading initrd file: %v", err)
		}
	}

	// RTMR3 inputs. init-tdx always extends the compose and rootfs hashes; for compatibility a
	// missing file is measured as empty input, with a warning.
	hashOrEmpty := func(path, what string) []byte {
		if path == "" {
			fmt.Fprintf(os.Stderr, "Warning: no %s given; RTMR3 uses the hash of empty input\n", what)
			h := sha256.Sum256(nil)
			return h[:]
		}
		d, err := sha256File(path)
		if err != nil {
			fatalf("reading %s: %v", what, err)
		}
		return d
	}
	cfg.DockerComposeSHA256 = hashOrEmpty(dockerComposePath, "docker compose file")
	cfg.RootfsSHA256 = hashOrEmpty(rootfsPath, "rootfs image")
	if dockerFilesPath != "" {
		if cfg.DockerFilesSHA256, err = sha256File(dockerFilesPath); err != nil {
			fatalf("reading docker files: %v", err)
		}
	}

	measurements, err := internal.MeasureTdxQemu(cfg)
	if err != nil {
		fatalf("calculating measurements: %v", err)
	}

	registers := []string{"RTMR0", "RTMR1", "RTMR2", "RTMR3"}
	if verbose {
		for i, r := range registers {
			fmt.Fprint(os.Stderr, internal.FormatEvents(r, measurements.Events[i]))
		}
	}

	if jsonOutput {
		output := measurementOutput{
			MRTD:  hex.EncodeToString(measurements.MRTD),
			RTMR0: hex.EncodeToString(measurements.RTMR0),
			RTMR1: hex.EncodeToString(measurements.RTMR1),
			RTMR2: hex.EncodeToString(measurements.RTMR2),
			RTMR3: hex.EncodeToString(measurements.RTMR3),
		}
		if showEvents {
			output.Events = map[string][]eventOutput{}
			for i, r := range registers {
				for _, e := range measurements.Events[i] {
					output.Events[strings.ToLower(r)] = append(output.Events[strings.ToLower(r)],
						eventOutput{Name: e.Name, Digest: hex.EncodeToString(e.Digest)})
				}
			}
		}
		jsonData, err := json.MarshalIndent(output, "", "  ")
		if err != nil {
			fatalf("encoding JSON: %v", err)
		}
		fmt.Println(string(jsonData))
		return
	}

	fmt.Printf("MRTD: %x\n", measurements.MRTD)
	fmt.Printf("RTMR0: %x\n", measurements.RTMR0)
	fmt.Printf("RTMR1: %x\n", measurements.RTMR1)
	fmt.Printf("RTMR2: %x\n", measurements.RTMR2)
	fmt.Printf("RTMR3: %x\n", measurements.RTMR3)
	if showEvents {
		fmt.Println()
		for i, r := range registers {
			fmt.Print(internal.FormatEvents(r, measurements.Events[i]))
		}
	}
}
