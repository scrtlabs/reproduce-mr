package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const usage = `reproduce-mr computes and checks TDX measurements of SecretVM guests.

Usage:
  reproduce-mr [measure] [flags]   compute MRTD and RTMR0-3 from build artifacts (default)
  reproduce-mr verify [flags]      check a node's event log and quote against them
  reproduce-mr acpi <command>      work with published ACPI profiles (list, hash, split, import-template)
  reproduce-mr registry [flags]    generate secretvm-verify registry rows for a release

Run "reproduce-mr <command> -h" for the flags of a command.
`

func main() {
	args := os.Args[1:]
	cmd := "measure"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "measure":
		runMeasure(args)
	case "verify":
		runVerify(args)
	case "acpi":
		runAcpi(args)
	case "registry":
		runRegistry(args)
	case "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		fatalf("unknown command %q", cmd)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", args...)
	os.Exit(1)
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
