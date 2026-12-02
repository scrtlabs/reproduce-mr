package internal

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
)

// File names of the three fw_cfg blobs QEMU serves to the firmware. OVMF measures each of them
// into RTMR0 before patching them, so these raw bytes are exactly what is measured.
const (
	AcpiTablesFile = "tables.bin"       // fw_cfg etc/acpi/tables
	AcpiRsdpFile   = "rsdp.bin"         // fw_cfg etc/acpi/rsdp
	AcpiLoaderFile = "table-loader.bin" // fw_cfg etc/table-loader

	ManifestFile = "manifest.json"
)

// AcpiBlobs holds the raw fw_cfg ACPI blobs of one VM shape.
type AcpiBlobs struct {
	Tables []byte
	Rsdp   []byte
	Loader []byte
}

// AcpiDigests are the SHA-384 digests of the three blobs, as they appear in the event log.
type AcpiDigests struct {
	Tables string `json:"tables"`
	Rsdp   string `json:"rsdp"`
	Loader string `json:"table_loader"`
}

// Digests returns the SHA-384 digests of the blobs.
func (b *AcpiBlobs) Digests() AcpiDigests {
	return AcpiDigests{
		Tables: hex.EncodeToString(measureSha384(b.Tables)),
		Rsdp:   hex.EncodeToString(measureSha384(b.Rsdp)),
		Loader: hex.EncodeToString(measureSha384(b.Loader)),
	}
}

// ReadAcpiBlobs reads tables.bin, rsdp.bin and table-loader.bin from dir.
func ReadAcpiBlobs(fsys fs.FS, dir string) (*AcpiBlobs, error) {
	var b AcpiBlobs
	var err error
	if b.Tables, err = fs.ReadFile(fsys, path.Join(dir, AcpiTablesFile)); err != nil {
		return nil, err
	}
	if b.Rsdp, err = fs.ReadFile(fsys, path.Join(dir, AcpiRsdpFile)); err != nil {
		return nil, err
	}
	if b.Loader, err = fs.ReadFile(fsys, path.Join(dir, AcpiLoaderFile)); err != nil {
		return nil, err
	}
	return &b, nil
}

// AcpiManifest describes one published host profile: the host configuration that produced the
// ACPI tables, and one variant per VM shape (CPU count, optionally memory size).
type AcpiManifest struct {
	// Profile is the profile name; it must equal the directory name.
	Profile string `json:"profile"`
	// Description says which hosts use this profile.
	Description string `json:"description"`
	// HostID is the value of the host_id column in the secretvm-verify registry, if any.
	HostID string `json:"host_id,omitempty"`
	// Qemu records how the tables were produced, so anyone can regenerate them.
	Qemu struct {
		Version     string `json:"version"`
		CommandLine string `json:"command_line"`
	} `json:"qemu"`
	// Source is "fw_cfg-dump" for blobs read from a running guest, or "legacy-template" for
	// blobs converted from an old tables template (RSDP and loader reconstructed).
	Source string `json:"source"`
	// Collected is the date the blobs were collected (YYYY-MM-DD).
	Collected string `json:"collected"`
	// Variants lists the VM shapes.
	Variants []AcpiVariant `json:"variants"`
}

// AcpiVariant is one VM shape of a profile.
type AcpiVariant struct {
	CPUs uint8 `json:"cpus"`
	// MemoryMB is 0 when the tables do not depend on the memory size.
	MemoryMB uint64 `json:"memory_mb,omitempty"`
	// Dir is the variant's directory, relative to the profile directory.
	Dir    string      `json:"dir"`
	SHA384 AcpiDigests `json:"sha384"`
}

// AcpiProfile is a loaded manifest plus the file system it lives in.
type AcpiProfile struct {
	Manifest AcpiManifest
	fsys     fs.FS
	dir      string
}

// LoadAcpiProfiles loads every <root>/<profile>/manifest.json in fsys.
func LoadAcpiProfiles(fsys fs.FS, root string) ([]*AcpiProfile, error) {
	entries, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, err
	}
	var out []*AcpiProfile
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := path.Join(root, e.Name())
		raw, err := fs.ReadFile(fsys, path.Join(dir, ManifestFile))
		if err != nil {
			continue // not a profile directory
		}
		var m AcpiManifest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("%s: %w", path.Join(dir, ManifestFile), err)
		}
		if m.Profile != e.Name() {
			return nil, fmt.Errorf("%s: profile %q does not match directory name", dir, m.Profile)
		}
		out = append(out, &AcpiProfile{Manifest: m, fsys: fsys, dir: dir})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Manifest.Profile < out[j].Manifest.Profile })
	return out, nil
}

// FindAcpiProfile returns the profile with the given name.
func FindAcpiProfile(profiles []*AcpiProfile, name string) (*AcpiProfile, error) {
	for _, p := range profiles {
		if p.Manifest.Profile == name {
			return p, nil
		}
	}
	return nil, fmt.Errorf("ACPI profile %q not found", name)
}

// Variant returns the variant for the given CPU count and memory size. A variant with
// MemoryMB = 0 matches any memory size; an exact memory match wins.
func (p *AcpiProfile) Variant(cpus uint8, memoryMB uint64) (*AcpiVariant, error) {
	var anyMem *AcpiVariant
	for i := range p.Manifest.Variants {
		v := &p.Manifest.Variants[i]
		if v.CPUs != cpus {
			continue
		}
		if v.MemoryMB == memoryMB {
			return v, nil
		}
		if v.MemoryMB == 0 && anyMem == nil {
			anyMem = v
		}
	}
	if anyMem != nil {
		return anyMem, nil
	}
	return nil, fmt.Errorf("ACPI profile %q has no variant for %d CPUs and %d MiB", p.Manifest.Profile, cpus, memoryMB)
}

// Blobs loads a variant's blobs and checks them against the digests in the manifest.
func (p *AcpiProfile) Blobs(v *AcpiVariant) (*AcpiBlobs, error) {
	b, err := ReadAcpiBlobs(p.fsys, path.Join(p.dir, v.Dir))
	if err != nil {
		return nil, err
	}
	if got := b.Digests(); got != v.SHA384 {
		return nil, fmt.Errorf("ACPI profile %q variant %q: blob digests do not match manifest", p.Manifest.Profile, v.Dir)
	}
	return b, nil
}

// AcpiMatch is a published variant whose digests equal a set of measured digests.
type AcpiMatch struct {
	Profile *AcpiProfile
	Variant *AcpiVariant
}

// MatchAcpiDigests returns every published variant with exactly these digests.
func MatchAcpiDigests(profiles []*AcpiProfile, d AcpiDigests) []AcpiMatch {
	var out []AcpiMatch
	for _, p := range profiles {
		for i := range p.Manifest.Variants {
			if p.Manifest.Variants[i].SHA384 == d {
				out = append(out, AcpiMatch{Profile: p, Variant: &p.Manifest.Variants[i]})
			}
		}
	}
	return out
}

// AcpiTable is one table inside the etc/acpi/tables blob.
type AcpiTable struct {
	Signature string
	Offset    int
	Data      []byte
}

// SplitAcpiTables walks the tables blob and returns each table (for disassembly with iasl).
func SplitAcpiTables(blob []byte) ([]AcpiTable, error) {
	var out []AcpiTable
	for offset := 0; offset+8 <= len(blob); {
		length := int(binary.LittleEndian.Uint32(blob[offset+4 : offset+8]))
		if length == 0 {
			break // zero padding after the last table
		}
		if length < 36 && string(blob[offset:offset+4]) != "FACS" || length < 8 || offset+length > len(blob) {
			return nil, fmt.Errorf("malformed ACPI table at offset %d (length %d)", offset, length)
		}
		out = append(out, AcpiTable{Signature: string(blob[offset : offset+4]), Offset: offset, Data: blob[offset : offset+length]})
		offset += length
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ACPI tables found")
	}
	return out, nil
}
