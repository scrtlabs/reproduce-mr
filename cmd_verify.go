package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"github.com/scrtlabs/reproduce-mr/internal"
)

func runVerify(args []string) {
	var (
		b          buildFlags
		memorySize memoryValue
		quotePath  string
		eventLog   string
		acpiBlobs  string
	)
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: reproduce-mr verify -eventlog ccel.bin [-quote quote] [-acpi-blobs dir] <build flags>

Checks a node's CCEL event log (and quote) against the measurements expected from the
published build artifacts and ACPI profiles, event by event. The node's ACPI profile and CPU
count are identified from its ACPI events; the memory size is derived from its TD HOB event
unless -memory is given.

The quote's signature is NOT checked here: verify it with Intel DCAP (e.g. secretvm-verify)
first. Exit status is 0 only if every check passes.

`)
		fs.PrintDefaults()
	}
	b.register(fs)
	fs.StringVar(&eventLog, "eventlog", "", "Node's event log (/sys/firmware/acpi/tables/data/CCEL)")
	fs.StringVar(&quotePath, "quote", "", "Node's TDX quote (raw or hex)")
	fs.StringVar(&acpiBlobs, "acpi-blobs", "", "Directory with the ACPI blobs the node served (tables.bin, rsdp.bin, table-loader.bin)")
	fs.Var(&memorySize, "memory", "Memory size; derived from the event log if not given")
	_ = fs.Parse(args)

	if eventLog == "" {
		fs.Usage()
		fatalf("-eventlog is required")
	}
	raw, err := os.ReadFile(eventLog)
	if err != nil {
		fatalf("reading event log: %v", err)
	}
	events, err := internal.ParseCCEL(raw)
	if err != nil {
		fatalf("parsing event log: %v", err)
	}

	in := &internal.VerifyInput{Events: events, Profiles: b.profiles(), Build: *b.load()}
	in.Build.MemorySizeMB = uint64(memorySize)
	if quotePath != "" {
		raw, err := os.ReadFile(quotePath)
		if err != nil {
			fatalf("reading quote: %v", err)
		}
		if in.Quote, err = internal.ParseTdxQuote(raw); err != nil {
			fatalf("parsing quote: %v", err)
		}
	} else {
		fmt.Fprintln(os.Stderr, "Warning: no -quote given; checking the event log only, which is not anchored to hardware")
	}
	if acpiBlobs != "" {
		if in.ServedAcpi, err = internal.ReadAcpiBlobs(os.DirFS(acpiBlobs), "."); err != nil {
			fatalf("reading ACPI blobs: %v", err)
		}
	}

	rep, err := internal.Verify(in)
	if err != nil {
		fatalf("%v", err)
	}
	printReport(rep)
	if !rep.OK() {
		os.Exit(1)
	}
}

func short(b []byte) string {
	if b == nil {
		return "-"
	}
	return hex.EncodeToString(b)[:16]
}

func mark(ok bool) string {
	if ok {
		return "OK"
	}
	return "DIFF"
}

func printReport(rep *internal.VerifyReport) {
	fmt.Println("ACPI")
	fmt.Printf("  tables %s\n  rsdp   %s\n  loader %s\n", rep.LogAcpi.Tables[:16], rep.LogAcpi.Rsdp[:16], rep.LogAcpi.Loader[:16])
	if len(rep.AcpiMatches) == 0 {
		fmt.Println("  profile: none of the published profiles match")
	}
	for _, m := range rep.AcpiMatches {
		fmt.Printf("  profile: %s, %d CPUs (%s)\n", m.Profile.Manifest.Profile, m.Variant.CPUs, m.Profile.Manifest.Description)
	}
	if rep.ServedAcpiMatch != nil {
		fmt.Printf("  served blobs match event log: %s\n", mark(*rep.ServedAcpiMatch))
	}
	derived := ""
	if rep.MemoryDerived {
		derived = " (derived from TD HOB event)"
	}
	fmt.Printf("\nVM shape: %d CPUs, %d MiB%s\n", rep.CPUs, rep.MemoryMB, derived)

	fmt.Println()
	if rep.QuoteMRTD != nil {
		fmt.Printf("MRTD  expected %s  quote %s  %s\n", short(rep.ExpectedMRTD), short(rep.QuoteMRTD), mark(string(rep.ExpectedMRTD) == string(rep.QuoteMRTD)))
	} else {
		fmt.Printf("MRTD  expected %s\n", short(rep.ExpectedMRTD))
	}
	for i, r := range rep.Registers {
		fmt.Printf("\nRTMR%d expected %s  log %s  quote %s\n", i, short(r.Expected), short(r.Replayed), short(r.Quote))
		for j, row := range r.Rows {
			fmt.Printf("  %2d %-4s expected %s  log %s  %s\n", j+1, mark(row.Matches()), short(row.Expected), short(row.Actual), row.Name)
		}
	}

	fmt.Println()
	if rep.OK() {
		fmt.Println("RESULT: OK")
		return
	}
	fmt.Println("RESULT: FAILED")
	for _, p := range rep.Problems {
		fmt.Println("  - " + p)
	}
}
