package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/scrtlabs/reproduce-mr/internal"
)

const acpiUsage = `Usage: reproduce-mr acpi <command> [flags]

Commands:
  list [-acpi-root dir]                  list published profiles and their variants
  hash <dir>                             print the manifest variant entry for a blob directory
  split -o <outdir> <tables.bin>         write each ACPI table to <SIG>.dat (for iasl -d)
  import-template -templates <dir> -cpu N -o <outdir>
                                         deprecated: convert a legacy template_qemu_cpuN.hex to the
                                         three blobs; dump them from a guest instead
`

func runAcpi(args []string) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, acpiUsage)
		os.Exit(2)
	}
	switch args[0] {
	case "list":
		acpiList(args[1:])
	case "hash":
		acpiHash(args[1:])
	case "split":
		acpiSplit(args[1:])
	case "import-template":
		acpiImportTemplate(args[1:])
	default:
		fmt.Fprint(os.Stderr, acpiUsage)
		fatalf("unknown acpi command %q", args[0])
	}
}

func acpiList(args []string) {
	var b buildFlags
	fs := flag.NewFlagSet("acpi list", flag.ExitOnError)
	fs.StringVar(&b.acpiRoot, "acpi-root", "", "Directory of ACPI profiles (default: built-in)")
	_ = fs.Parse(args)
	profiles := b.profiles()
	if len(profiles) == 0 {
		fmt.Println("no ACPI profiles published")
		return
	}
	for _, p := range profiles {
		m := p.Manifest
		fmt.Printf("%s: %s\n  source %s, collected %s, QEMU %s\n", m.Profile, m.Description, m.Source, m.Collected, m.Qemu.Version)
		for _, v := range m.Variants {
			mem := "any memory"
			if v.MemoryMB != 0 {
				mem = fmt.Sprintf("%d MiB", v.MemoryMB)
			}
			fmt.Printf("  %-8s %3d CPUs, %-10s tables %s\n", v.Dir, v.CPUs, mem, v.SHA384.Tables[:16])
		}
	}
}

func acpiHash(args []string) {
	if len(args) != 1 {
		fatalf("usage: reproduce-mr acpi hash <dir>")
	}
	blobs, err := internal.ReadAcpiBlobs(os.DirFS(args[0]), ".")
	if err != nil {
		fatalf("%v", err)
	}
	out, _ := json.MarshalIndent(internal.AcpiVariant{Dir: filepath.Base(args[0]), SHA384: blobs.Digests()}, "", "  ")
	fmt.Println(string(out))
}

func acpiSplit(args []string) {
	fs := flag.NewFlagSet("acpi split", flag.ExitOnError)
	outDir := fs.String("o", "", "Output directory")
	_ = fs.Parse(args)
	if *outDir == "" || fs.NArg() != 1 {
		fatalf("usage: reproduce-mr acpi split -o <outdir> <tables.bin>")
	}
	blob, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fatalf("%v", err)
	}
	tables, err := internal.SplitAcpiTables(blob)
	if err != nil {
		fatalf("%v", err)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("%v", err)
	}
	seen := map[string]int{}
	for _, t := range tables {
		name := t.Signature
		if n := seen[name]; n > 0 {
			name = fmt.Sprintf("%s%d", name, n)
		}
		seen[t.Signature]++
		path := filepath.Join(*outDir, name+".dat")
		if err := os.WriteFile(path, t.Data, 0o644); err != nil {
			fatalf("%v", err)
		}
		fmt.Printf("%s  offset %6d  length %6d  -> %s\n", t.Signature, t.Offset, len(t.Data), path)
	}
}

func acpiImportTemplate(args []string) {
	fs := flag.NewFlagSet("acpi import-template", flag.ExitOnError)
	templates := fs.String("templates", "", "Directory with template_qemu_cpu<N>.hex")
	cpu := fs.Uint("cpu", 1, "CPU count of the template")
	outDir := fs.String("o", "", "Output directory")
	_ = fs.Parse(args)
	if *templates == "" || *outDir == "" || *cpu < 1 || *cpu > 255 {
		fatalf("usage: reproduce-mr acpi import-template -templates <dir> -cpu N -o <outdir>")
	}
	fmt.Fprintln(os.Stderr, "Warning: import-template is deprecated; dump the blobs from a guest with scripts/dump-acpi.sh")
	blobs, err := internal.AcpiBlobsFromTemplate(*templates, uint8(*cpu))
	if err != nil {
		fatalf("%v", err)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("%v", err)
	}
	for name, data := range map[string][]byte{
		internal.AcpiTablesFile: blobs.Tables,
		internal.AcpiRsdpFile:   blobs.Rsdp,
		internal.AcpiLoaderFile: blobs.Loader,
	} {
		if err := os.WriteFile(filepath.Join(*outDir, name), data, 0o644); err != nil {
			fatalf("%v", err)
		}
	}
	acpiHash([]string{*outDir})
}
