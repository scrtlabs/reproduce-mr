package internal

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"fmt"

	"github.com/foxboron/go-uefi/authenticode"
)

// QemuAcpiDataSize is the size QEMU reserves for ACPI data at the top of low memory
// (acpi_data_size in hw/i386/pc.c). QEMU uses it to cap initrd_max when patching the kernel
// header for direct boot, so it affects RTMR1. 0x28000 is the value for current QEMU q35
// machine types; older machine types used different values.
const QemuAcpiDataSize = 0x28000

// MeasureTdxQemuKernelImageData measures the kernel image the way OVMF sees it with QEMU direct
// boot: QEMU patches the bzImage setup header (loader type, heap, cmdline and initrd location)
// before handing it to the firmware, which then measures its Authenticode hash into RTMR1.
//
// memSizeMB is the guest memory size in MiB.
func MeasureTdxQemuKernelImageData(kernelData []byte, initRdSize uint32, memSizeMB uint64, acpiDataSize uint32) ([]byte, error) {
	memSizeBytes := memSizeMB * 1024 * 1024
	// Check if kernel data is long enough for all required fields
	const minKernelLength = 0x1000
	if len(kernelData) < minKernelLength {
		return nil, fmt.Errorf("kernel data too short: need at least %d bytes, got %d", minKernelLength, len(kernelData))
	}

	// Create a mutable copy of the kernel data
	kd := make([]byte, len(kernelData))
	copy(kd, kernelData)

	// Get protocol version from kernel header
	protocol := binary.LittleEndian.Uint16(kd[0x206:0x208])

	// Determine addresses based on protocol version
	var realAddr, cmdlineAddr uint32
	if protocol < 0x202 || (kd[0x211]&0x01) == 0 {
		// Low kernel, or high but ancient kernel.
		realAddr = 0x90000
		cmdlineAddr = 0x9a000
	} else {
		// High and recent kernel
		realAddr = 0x10000
		cmdlineAddr = 0x20000
	}

	if protocol >= 0x200 {
		kd[0x210] = 0xb0 // type_of_loader = Qemu v0
	}
	if protocol >= 0x201 {
		kd[0x211] |= 0x80 // loadflags |= CAN_USE_HEAP
		// heap_end_ptr
		binary.LittleEndian.PutUint32(kd[0x224:0x224+4], cmdlineAddr-realAddr-0x200)
	}

	if protocol >= 0x202 {
		// cmd_line_ptr
		binary.LittleEndian.PutUint32(kd[0x228:0x228+4], cmdlineAddr)
	} else {
		// For older protocols
		binary.LittleEndian.PutUint16(kd[0x20:0x20+2], 0xA33F)
		binary.LittleEndian.PutUint16(kd[0x22:0x22+2], uint16(cmdlineAddr-realAddr))
	}

	// Handle initrd if size is non-zero
	if initRdSize > 0 {
		// Check protocol version - must be >= 0x200 to support initrd
		if protocol < 0x200 {
			return nil, fmt.Errorf("linux kernel too old to load a ram disk (protocol version 0x%x)", protocol)
		}

		// Determine initrd_max based on protocol version
		var initrdMax uint32
		if protocol >= 0x20c {
			xlf := binary.LittleEndian.Uint16(kd[0x236 : 0x236+2])
			if (xlf & 0x40) != 0 {
				// XLF_CAN_BE_LOADED_ABOVE_4G (0x40) is set
				initrdMax = ^uint32(0) // UINT32_MAX
			} else {
				initrdMax = 0x37ffffff
			}
		} else if protocol >= 0x203 {
			initrdMax = binary.LittleEndian.Uint32(kd[0x22c : 0x22c+4])
			if initrdMax == 0 {
				initrdMax = 0x37ffffff
			}
		} else {
			initrdMax = 0x37ffffff
		}

		below4gMemSize := uint32(q35Below4G(memSizeBytes))
		if below4gMemSize <= acpiDataSize {
			return nil, fmt.Errorf("memory size %d MiB too small", memSizeMB)
		}

		// Adjust initrd_max based on memory size and ACPI data size
		if initrdMax >= below4gMemSize-acpiDataSize {
			initrdMax = below4gMemSize - acpiDataSize - 1
		}

		if initRdSize >= initrdMax {
			return nil, fmt.Errorf("initrd is too large (max: %d, need: %d)", initrdMax, initRdSize)
		}

		initrdAddr := (initrdMax - initRdSize) & ^uint32(4095)

		// Store initrd address and size in kernel header
		binary.LittleEndian.PutUint32(kd[0x218:0x218+4], initrdAddr)
		binary.LittleEndian.PutUint32(kd[0x21c:0x21c+4], initRdSize)
	}

	parsed, err := authenticode.Parse(bytes.NewReader(kd))
	if err != nil {
		return nil, fmt.Errorf("failed to parse PE file: %w", err)
	}
	return parsed.Hash(crypto.SHA384), nil
}
