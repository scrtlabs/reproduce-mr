package internal

import (
	"crypto/sha256"
	"fmt"
)

// TdxQemuConfig holds everything that determines the measurements of a SecretVM TDX guest
// launched by QEMU with direct kernel boot.
type TdxQemuConfig struct {
	// Firmware is the TDVF/OVMF image (ovmf.fd).
	Firmware []byte
	// Kernel is the bzImage.
	Kernel []byte
	// Initrd is the initramfs image (may be empty).
	Initrd []byte
	// KernelCmdline is the kernel command line passed with -append.
	KernelCmdline string

	// MemorySizeMB is the guest memory size in MiB (-m).
	MemorySizeMB uint64
	// CPUCount is the number of vCPUs (-smp).
	CPUCount uint8
	// TCBVersion selects the TDX module's MRTD algorithm: 6 or 7.
	TCBVersion uint8

	// Acpi holds the raw fw_cfg ACPI blobs of the host profile and VM shape (see
	// ReadAcpiBlobs, AcpiProfile.Blobs, or AcpiBlobsFromTemplate for legacy templates).
	Acpi *AcpiBlobs

	// acpiDigests, when set, replaces the digests of Acpi. Verify uses it to compute the rest
	// of RTMR0 when a node's ACPI tables are not in any published profile.
	acpiDigests *[3][]byte

	// RTMR3 inputs (SHA256 digests). RootfsSHA256 and DockerComposeSHA256 are always extended;
	// DockerFilesSHA256 only when non-nil.
	RootfsSHA256        []byte
	DockerComposeSHA256 []byte
	DockerFilesSHA256   []byte
}

// TdxMeasurements contains all the measurement values for TDX, plus the expected event lists
// that produce RTMR0-3.
type TdxMeasurements struct {
	MRTD  []byte
	RTMR0 []byte
	RTMR1 []byte
	RTMR2 []byte
	RTMR3 []byte

	Events [4][]Event
}

// EFI variable GUIDs.
const (
	efiGlobalVariableGUID  = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C"
	efiImageSecurityDbGUID = "D719B2CB-3D3A-4596-A3BC-DAD00E67656F"
	separatorEventData     = "\x00\x00\x00\x00"
)

// MeasureTdxQemu computes MRTD and RTMR0-3 for the given configuration.
func MeasureTdxQemu(cfg *TdxQemuConfig) (*TdxMeasurements, error) {
	if cfg.CPUCount == 0 {
		return nil, fmt.Errorf("CPU count must be at least 1")
	}
	if cfg.MemorySizeMB == 0 {
		return nil, fmt.Errorf("memory size must be set")
	}

	tdvfMeta, err := parseTdvfMetadata(cfg.Firmware)
	if err != nil {
		return nil, err
	}

	m := &TdxMeasurements{}

	// MRTD.
	switch cfg.TCBVersion {
	case 6:
		m.MRTD = tdvfMeta.computeMrtd(cfg.Firmware, mrtdVariantSinglePass)
	case 7:
		m.MRTD = tdvfMeta.computeMrtd(cfg.Firmware, mrtdVariantTwoPass)
	default:
		return nil, fmt.Errorf("unsupported TCB version %d (supported: 6, 7)", cfg.TCBVersion)
	}

	// RTMR0: firmware configuration.
	tdHobHash, err := measureTdxQemuTdHob(cfg.MemorySizeMB, tdvfMeta)
	if err != nil {
		return nil, fmt.Errorf("TD HOB: %w", err)
	}
	cfvHash, err := tdvfMeta.cfvHash(cfg.Firmware)
	if err != nil {
		return nil, err
	}
	var acpiLoader, acpiRsdp, acpiTables []byte
	switch {
	case cfg.acpiDigests != nil:
		acpiLoader, acpiRsdp, acpiTables = cfg.acpiDigests[0], cfg.acpiDigests[1], cfg.acpiDigests[2]
	case cfg.Acpi != nil:
		acpiLoader = measureSha384(cfg.Acpi.Loader)
		acpiRsdp = measureSha384(cfg.Acpi.Rsdp)
		acpiTables = measureSha384(cfg.Acpi.Tables)
	default:
		return nil, fmt.Errorf("ACPI tables are required")
	}
	m.Events[0] = []Event{
		{"TD HOB", tdHobHash},
		{"CFV (OVMF variable store)", cfvHash},
		{"EFI variable SecureBoot", measureTdxEfiVariable(efiGlobalVariableGUID, "SecureBoot")},
		{"EFI variable PK", measureTdxEfiVariable(efiGlobalVariableGUID, "PK")},
		{"EFI variable KEK", measureTdxEfiVariable(efiGlobalVariableGUID, "KEK")},
		{"EFI variable db", measureTdxEfiVariable(efiImageSecurityDbGUID, "db")},
		{"EFI variable dbx", measureTdxEfiVariable(efiImageSecurityDbGUID, "dbx")},
		{"Separator", measureSha384([]byte(separatorEventData))},
		{"ACPI etc/table-loader", acpiLoader},
		{"ACPI etc/acpi/rsdp", acpiRsdp},
		{"ACPI etc/acpi/tables", acpiTables},
		{"EFI variable BootOrder", measureBootOrder()},
		{"EFI variable Boot0000 (UiApp)", measureBoot0000()},
		// TODO: a second separator was noted as "only present in TCB_SVN 6", but it is not
		// added for any TCB version. Confirm against a TCB 6 machine's event log.
	}

	// RTMR1: kernel and boot services transitions.
	kernelHash, err := MeasureTdxQemuKernelImageData(cfg.Kernel, uint32(len(cfg.Initrd)), cfg.MemorySizeMB, QemuAcpiDataSize)
	if err != nil {
		return nil, err
	}
	m.Events[1] = []Event{
		{"Kernel (Authenticode, QEMU-patched header)", kernelHash},
		{"Calling EFI Application from Boot Option", measureSha384([]byte("Calling EFI Application from Boot Option"))},
		{"Separator", measureSha384([]byte(separatorEventData))},
		{"Exit Boot Services Invocation", measureSha384([]byte("Exit Boot Services Invocation"))},
		{"Exit Boot Services Returned with Success", measureSha384([]byte("Exit Boot Services Returned with Success"))},
	}

	// RTMR2: kernel command line and initrd.
	m.Events[2] = []Event{
		{"Kernel command line", measureTdxKernelCmdline(cfg.KernelCmdline)},
		{"Initrd", measureSha384(cfg.Initrd)},
	}

	// RTMR3: extended at runtime by init-tdx (attest-tool extendrt 3), in this order.
	if len(cfg.DockerComposeSHA256) != sha256.Size || len(cfg.RootfsSHA256) != sha256.Size {
		return nil, fmt.Errorf("docker compose and rootfs SHA256 digests are required for RTMR3")
	}
	rtmr3Payloads := [][]byte{cfg.DockerComposeSHA256, cfg.RootfsSHA256}
	m.Events[3] = []Event{
		{"docker-compose.yaml sha256", cfg.DockerComposeSHA256},
		{"rootfs sha256", cfg.RootfsSHA256},
	}
	if cfg.DockerFilesSHA256 != nil {
		rtmr3Payloads = append(rtmr3Payloads, cfg.DockerFilesSHA256)
		m.Events[3] = append(m.Events[3], Event{"docker-files.tar sha256", cfg.DockerFilesSHA256})
	}

	m.RTMR0 = replayEvents(m.Events[0])
	m.RTMR1 = replayEvents(m.Events[1])
	m.RTMR2 = replayEvents(m.Events[2])
	m.RTMR3 = replayRTMR3(rtmr3Payloads)
	return m, nil
}
