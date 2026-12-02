package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/scrtlabs/reproduce-mr/internal"
)

type eventOutput struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type measurementOutput struct {
	MRTD        string                   `json:"mrtd"`
	RTMR0       string                   `json:"rtmr0"`
	RTMR1       string                   `json:"rtmr1"`
	RTMR2       string                   `json:"rtmr2"`
	RTMR3       string                   `json:"rtmr3"`
	AcpiProfile string                   `json:"acpi_profile,omitempty"`
	Events      map[string][]eventOutput `json:"events,omitempty"`
}

func runMeasure(args []string) {
	var (
		b             buildFlags
		memorySize    memoryValue = 2048 // 2G default (in MB)
		cpuCountUint  uint
		jsonOutput    bool
		showEvents    bool
		verbose       bool
		acpiDir       string
		acpiProfile   string
		templatesPath string
	)
	fs := flag.NewFlagSet("measure", flag.ExitOnError)
	b.register(fs)
	fs.Var(&memorySize, "memory", "Memory size (e.g., 512M, 1G, 2G)")
	fs.UintVar(&cpuCountUint, "cpu", 1, "Number of CPUs (1-255)")
	fs.BoolVar(&jsonOutput, "json", false, "Output in JSON format")
	fs.BoolVar(&showEvents, "events", false, "Include the expected event list of each RTMR in the output")
	fs.BoolVar(&verbose, "v", false, "Print the expected event lists to stderr")
	fs.StringVar(&acpiProfile, "acpi-profile", "", "Published ACPI profile name (see: reproduce-mr acpi list)")
	fs.StringVar(&acpiDir, "acpi", "", "Directory with tables.bin, rsdp.bin and table-loader.bin")
	fs.StringVar(&templatesPath, "templates", "", "Deprecated: directory with legacy template_qemu_cpu<N>.hex ACPI templates")
	_ = fs.Parse(args)

	if cpuCountUint < 1 || cpuCountUint > 255 {
		fatalf("CPU count must be between 1 and 255, got %d", cpuCountUint)
	}

	cfg := b.load()
	cfg.CPUCount = uint8(cpuCountUint)
	cfg.MemorySizeMB = uint64(memorySize)

	var err error
	switch {
	case btoi(acpiDir != "")+btoi(acpiProfile != "")+btoi(templatesPath != "") != 1:
		fs.Usage()
		fatalf("give exactly one of -acpi-profile, -acpi or -templates")
	case acpiProfile != "":
		p, err := internal.FindAcpiProfile(b.profiles(), acpiProfile)
		if err != nil {
			fatalf("%v", err)
		}
		v, err := p.Variant(cfg.CPUCount, cfg.MemorySizeMB)
		if err != nil {
			fatalf("%v", err)
		}
		if cfg.Acpi, err = p.Blobs(v); err != nil {
			fatalf("%v", err)
		}
	case acpiDir != "":
		if cfg.Acpi, err = internal.ReadAcpiBlobs(os.DirFS(acpiDir), "."); err != nil {
			fatalf("reading ACPI blobs: %v", err)
		}
	default:
		fmt.Fprintln(os.Stderr, "Warning: -templates is deprecated; use -acpi-profile or -acpi")
		if cfg.Acpi, err = internal.AcpiBlobsFromTemplate(templatesPath, cfg.CPUCount); err != nil {
			fatalf("ACPI template: %v", err)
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
			MRTD:        hex.EncodeToString(measurements.MRTD),
			RTMR0:       hex.EncodeToString(measurements.RTMR0),
			RTMR1:       hex.EncodeToString(measurements.RTMR1),
			RTMR2:       hex.EncodeToString(measurements.RTMR2),
			RTMR3:       hex.EncodeToString(measurements.RTMR3),
			AcpiProfile: acpiProfile,
		}
		if showEvents {
			output.Events = map[string][]eventOutput{}
			for i, r := range registers {
				key := strings.ToLower(r)
				for _, e := range measurements.Events[i] {
					output.Events[key] = append(output.Events[key], eventOutput{Name: e.Name, Digest: hex.EncodeToString(e.Digest)})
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

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
