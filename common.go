package main

import (
	"crypto/sha256"
	"embed"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/scrtlabs/reproduce-mr/internal"
)

// publishedAcpi holds the published ACPI profiles (acpi/<profile>/...), compiled into the
// binary so that `go install` gives a working tool without extra files.
//
//go:embed all:acpi
var publishedAcpi embed.FS

// buildFlags are the build artifacts and launch parameters shared by measure, verify and
// registry.
type buildFlags struct {
	fw, kernel, initrd, cmdline       string
	rootfs, dockerCompose, dockerFile string
	tcbver                            uint
	acpiRoot                          string
}

func (b *buildFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&b.fw, "fw", "", "Path to firmware file (ovmf.fd)")
	fs.StringVar(&b.kernel, "kernel", "", "Path to kernel file (bzImage)")
	fs.StringVar(&b.initrd, "initrd", "", "Path to initrd file")
	fs.StringVar(&b.cmdline, "cmdline", "", "Kernel command line")
	fs.StringVar(&b.rootfs, "rootfs", "", "Path to rootfs image (ISO)")
	fs.StringVar(&b.dockerCompose, "dockercompose", "", "Path to docker compose file")
	fs.StringVar(&b.dockerFile, "dockerfiles", "", "Path to docker files archive (docker-files.tar)")
	fs.UintVar(&b.tcbver, "tcbver", 0, "TCB version (currently only 6 and 7 are supported)")
	fs.StringVar(&b.acpiRoot, "acpi-root", "", "Directory of ACPI profiles (default: the profiles built into this binary)")
}

// load reads the artifacts into a config. ACPI, CPU count and memory are set by the caller.
func (b *buildFlags) load() *internal.TdxQemuConfig {
	if b.fw == "" || b.kernel == "" {
		fatalf("firmware (-fw) and kernel (-kernel) paths are required")
	}
	cfg := &internal.TdxQemuConfig{KernelCmdline: b.cmdline, TCBVersion: uint8(min(b.tcbver, 255))}
	var err error
	if cfg.Firmware, err = os.ReadFile(b.fw); err != nil {
		fatalf("reading firmware file: %v", err)
	}
	if cfg.Kernel, err = os.ReadFile(b.kernel); err != nil {
		fatalf("reading kernel file: %v", err)
	}
	if b.initrd != "" {
		if cfg.Initrd, err = os.ReadFile(b.initrd); err != nil {
			fatalf("reading initrd file: %v", err)
		}
	}
	// init-tdx always extends the compose and rootfs hashes; for compatibility a missing file
	// is measured as empty input, with a warning.
	cfg.DockerComposeSHA256 = hashOrEmpty(b.dockerCompose, "docker compose file")
	cfg.RootfsSHA256 = hashOrEmpty(b.rootfs, "rootfs image")
	if b.dockerFile != "" {
		if cfg.DockerFilesSHA256, err = sha256File(b.dockerFile); err != nil {
			fatalf("reading docker files: %v", err)
		}
	}
	return cfg
}

// profiles loads the published ACPI profiles, from -acpi-root or the embedded copy.
func (b *buildFlags) profiles() []*internal.AcpiProfile {
	var fsys fs.FS = publishedAcpi
	root := "acpi"
	if b.acpiRoot != "" {
		fsys, root = os.DirFS(b.acpiRoot), "."
	}
	p, err := internal.LoadAcpiProfiles(fsys, root)
	if err != nil {
		fatalf("loading ACPI profiles: %v", err)
	}
	return p
}

func hashOrEmpty(path, what string) []byte {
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
