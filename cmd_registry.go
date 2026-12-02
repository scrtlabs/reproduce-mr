package main

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/scrtlabs/reproduce-mr/internal"
)

// registrySpec describes one release for which registry rows are generated.
type registrySpec struct {
	// ArtifactsVersion is the secret-vm-build release, e.g. "v0.0.37-beta.0".
	ArtifactsVersion string `json:"artifacts_ver"`
	// VMType is "prod" or "dev".
	VMType string `json:"vm_type"`
	// Sizes maps the registry's template_name (small, medium, ...) to a VM shape.
	Sizes []struct {
		Name   string `json:"name"`
		CPUs   uint8  `json:"cpus"`
		Memory string `json:"memory"`
	} `json:"sizes"`
	// Profiles lists the ACPI profiles to emit rows for (default: all published).
	Profiles []string `json:"profiles,omitempty"`
}

func runRegistry(args []string) {
	var (
		b        buildFlags
		specPath string
		header   bool
	)
	fs := flag.NewFlagSet("registry", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: reproduce-mr registry -spec release.json <build flags>

Prints secretvm-verify registry rows (artifacts_registry/tdx.csv) for one release: one row
per size and ACPI profile. The spec file names the release and the VM sizes, e.g.

  {"artifacts_ver": "v0.0.37-beta.0", "vm_type": "prod",
   "sizes": [{"name": "small", "cpus": 1, "memory": "2G"}]}

rootfs_data is the SHA256 of -rootfs; host_id comes from each profile's manifest.

`)
		fs.PrintDefaults()
	}
	b.register(fs)
	fs.StringVar(&specPath, "spec", "", "Release spec (JSON)")
	fs.BoolVar(&header, "header", false, "Print the CSV header row first")
	_ = fs.Parse(args)
	if specPath == "" {
		fs.Usage()
		fatalf("-spec is required")
	}
	if b.rootfs == "" {
		fatalf("-rootfs is required: rootfs_data is its SHA256")
	}

	raw, err := os.ReadFile(specPath)
	if err != nil {
		fatalf("%v", err)
	}
	var spec registrySpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		fatalf("parsing spec: %v", err)
	}

	base := b.load()
	profiles := b.profiles()
	if len(spec.Profiles) > 0 {
		var selected []*internal.AcpiProfile
		for _, name := range spec.Profiles {
			p, err := internal.FindAcpiProfile(profiles, name)
			if err != nil {
				fatalf("%v", err)
			}
			selected = append(selected, p)
		}
		profiles = selected
	}
	if len(profiles) == 0 {
		fatalf("no ACPI profiles to generate rows for")
	}

	w := csv.NewWriter(os.Stdout)
	if header {
		_ = w.Write([]string{"template_name", "vm_type", "artifacts_ver", "mrtd", "rtmr0", "rtmr1", "rtmr2", "rootfs_data", "host_id"})
	}
	for _, p := range profiles {
		for _, size := range spec.Sizes {
			mem, err := parseMemorySize(size.Memory)
			if err != nil {
				fatalf("size %s: %v", size.Name, err)
			}
			v, err := p.Variant(size.CPUs, mem)
			if err != nil {
				fatalf("%v", err)
			}
			cfg := *base
			cfg.CPUCount, cfg.MemorySizeMB = size.CPUs, mem
			if cfg.Acpi, err = p.Blobs(v); err != nil {
				fatalf("%v", err)
			}
			m, err := internal.MeasureTdxQemu(&cfg)
			if err != nil {
				fatalf("%s/%s: %v", p.Manifest.Profile, size.Name, err)
			}
			_ = w.Write([]string{
				size.Name, spec.VMType, spec.ArtifactsVersion,
				hex.EncodeToString(m.MRTD), hex.EncodeToString(m.RTMR0),
				hex.EncodeToString(m.RTMR1), hex.EncodeToString(m.RTMR2),
				hex.EncodeToString(base.RootfsSHA256), p.Manifest.HostID,
			})
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		fatalf("%v", err)
	}
}
