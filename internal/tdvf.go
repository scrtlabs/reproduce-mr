package internal

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"sort"
)

const (
	attributeMrExtend   = 0b00000000_00000000_00000000_00000001
	attributePageAug    = 0b00000000_00000000_00000000_00000010
	pageSize            = 0x1000
	mrExtendGranularity = 0x100

	// TDVF metadata section types, see "Intel TDX Virtual Firmware Design Guide", section 11.
	tdvfSectionBfv     = 0x00
	tdvfSectionCfv     = 0x01
	tdvfSectionTdHob   = 0x02
	tdvfSectionTempMem = 0x03

	// Fallback TD HOB address if the firmware does not declare a TD HOB section.
	defaultTdHobBaseAddr = 0x809000
)

type tdvfSection struct {
	dataOffset     uint32
	rawDataSize    uint32
	memoryAddress  uint64
	memoryDataSize uint64
	secType        uint32
	attributes     uint32
}

type tdvfMetadata struct {
	sections []*tdvfSection
}

const (
	mrtdVariantTwoPass    = 0
	mrtdVariantSinglePass = 1
)

func (m *tdvfMetadata) computeMrtd(fw []byte, variant int) []byte {
	h := sha512.New384()

	memPageAdd := func(s *tdvfSection, page uint64) {
		if s.attributes&attributePageAug == 0 {
			// Use TDCALL [TDH.MEM.PAGE.ADD].
			//
			// Byte 0 through 11 contain the ASCII string 'MEM.PAGE.ADD'.
			// Byte 16 through 23 contain the GPA (in little-endian format).
			// All the other bytes contain 0.
			var buf [128]byte
			copy(buf[:12], []byte("MEM.PAGE.ADD"))
			binary.LittleEndian.PutUint64(buf[16:24], s.memoryAddress+page*pageSize)
			_, _ = h.Write(buf[:])
		}
	}

	mrExtend := func(s *tdvfSection, page uint64) {
		if s.attributes&attributeMrExtend != 0 {
			// Need TDCALL [TDH.MR.EXTEND].
			for i := range pageSize / mrExtendGranularity {
				// Byte 0 through 8 contain the ASCII string 'MR.EXTEND'.
				// Byte 16 through 23 contain the GPA (in little-endian format).
				// All the other bytes contain 0.
				var buf [128]byte
				copy(buf[:9], []byte("MR.EXTEND"))
				binary.LittleEndian.PutUint64(buf[16:24], s.memoryAddress+page*pageSize+uint64(i*mrExtendGranularity))
				_, _ = h.Write(buf[:])

				// The other two extension buffers contain the chunk’s content. Bounds are
				// guaranteed by parseTdvfMetadata (raw data covers memory data for MR.EXTEND).
				chunkOffset := int(s.dataOffset) + int(page*pageSize) + i*mrExtendGranularity
				_, _ = h.Write(fw[chunkOffset : chunkOffset+mrExtendGranularity])
			}
		}
	}

	for _, s := range m.sections {
		numPages := s.memoryDataSize / pageSize

		// There are two known implementations of how QEMU is performing TD initialization:
		//
		// - First add all pages using MEM.PAGE.ADD and then in a second pass perform MR.EXTEND for
		//   for each page (Variant 0).
		//
		// - For each page first add it using MEM.PAGE.ADD and then perform MR.EXTEND for that same
		//   page (Variant 1).
		//
		// Unfortunately, changing these orders changes the MRTD computation so we need both.
		switch variant {
		case mrtdVariantTwoPass:
			for page := range numPages {
				memPageAdd(s, page)
			}
			for page := range numPages {
				mrExtend(s, page)
			}
		case mrtdVariantSinglePass:
			for page := range numPages {
				memPageAdd(s, page)
				mrExtend(s, page)
			}
		default:
			panic("unknown MRTD variant")
		}
	}
	return h.Sum(nil)
}

// sectionsOfType returns all sections of the given type.
func (m *tdvfMetadata) sectionsOfType(secType uint32) []*tdvfSection {
	var out []*tdvfSection
	for _, s := range m.sections {
		if s.secType == secType {
			out = append(out, s)
		}
	}
	return out
}

// cfvHash computes the RTMR0 digest of the configuration firmware volume (the OVMF variable
// store). TDVF measures the CFV's raw data as it appears in the firmware image (see
// TdxHelperMeasureCfvImage in EDK2), which is exactly the CFV section of the TDVF metadata.
func (m *tdvfMetadata) cfvHash(fw []byte) ([]byte, error) {
	cfv := m.sectionsOfType(tdvfSectionCfv)
	if len(cfv) != 1 {
		return nil, fmt.Errorf("expected exactly one CFV section in TDVF metadata, found %d", len(cfv))
	}
	s := cfv[0]
	return measureSha384(fw[s.dataOffset : uint64(s.dataOffset)+uint64(s.rawDataSize)]), nil
}

// parseTdvfMetadata parses the TDVF metadata from the firmware blob.
//
// The OVMF GUIDed table and the TDVF metadata descriptor are located the same way QEMU does it
// (pc_system_parse_ovmf_flash / pc_system_ovmf_table_find / tdvf_get_metadata). Every offset
// read from the image is bounds-checked, so a truncated or wrong file yields an error, not a
// panic.
//
// See Section 11 of "Intel TDX Virtual Firmware Design Guide" for details.
func parseTdvfMetadata(fw []byte) (*tdvfMetadata, error) {
	const (
		tdxMetadataOffsetGUID = "e47a6535-984a-4798-865e-4685a7bf8ec2"
		tdxMetadataVersion    = 1
		tdvfSignature         = "TDVF"
		tableFooterGUID       = "96b582de-1fb2-45f7-baea-a366c55a082d"
		bytesAfterTableFooter = 32
		guidLen               = 16
		entryHeaderLen        = guidLen + 2 // GUID + 2-byte length
		descriptorLen         = 16
		sectionLen            = 32
	)

	if len(fw) < bytesAfterTableFooter+entryHeaderLen {
		return nil, fmt.Errorf("firmware image too small (%d bytes)", len(fw))
	}

	// The footer entry sits right before the last 32 bytes of the image. Its length field
	// covers the whole table, including the footer entry itself.
	end := len(fw) - bytesAfterTableFooter
	if !bytes.Equal(fw[end-guidLen:end], encodeGUID(tableFooterGUID)) {
		return nil, fmt.Errorf("malformed OVMF table footer: footer GUID not found")
	}
	totalLen := int(binary.LittleEndian.Uint16(fw[end-entryHeaderLen : end-guidLen]))
	end -= entryHeaderLen
	tablesLen := totalLen - entryHeaderLen
	if tablesLen <= 0 || tablesLen > end {
		return nil, fmt.Errorf("malformed OVMF table footer: bad table length %d", totalLen)
	}
	tables := fw[end-tablesLen : end]

	// Walk the GUIDed entries backwards. Each entry is:
	//
	//   data (len - 18 bytes) | 2 byte length of entire entry | 16 byte GUID
	//
	var data []byte
	metadataGUID := encodeGUID(tdxMetadataOffsetGUID)
	for ptr := len(tables); ptr >= entryHeaderLen; {
		entryLen := int(binary.LittleEndian.Uint16(tables[ptr-entryHeaderLen : ptr-guidLen]))
		if entryLen < entryHeaderLen || entryLen > ptr {
			return nil, fmt.Errorf("malformed OVMF table entry at offset %d (length %d)", ptr, entryLen)
		}
		if bytes.Equal(tables[ptr-guidLen:ptr], metadataGUID) {
			data = tables[ptr-entryLen : ptr-entryHeaderLen]
			break
		}
		ptr -= entryLen
	}
	if data == nil {
		return nil, fmt.Errorf("missing TDVF metadata in firmware")
	}
	if len(data) < 4 {
		return nil, fmt.Errorf("malformed TDVF metadata offset entry (%d bytes)", len(data))
	}

	// The entry holds the offset of the TDVF metadata descriptor, counted from the end of the image:
	//
	//   4 byte signature | 4 byte length | 4 byte version | 4 byte number of sections
	//   32 byte each section * number of sections
	//
	fromEnd := int(binary.LittleEndian.Uint32(data[:4]))
	if fromEnd <= 0 || fromEnd > len(fw) {
		return nil, fmt.Errorf("TDVF metadata offset %d outside firmware image", fromEnd)
	}
	descOffset := len(fw) - fromEnd
	if descOffset+descriptorLen > len(fw) {
		return nil, fmt.Errorf("TDVF metadata descriptor truncated")
	}
	desc := fw[descOffset : descOffset+descriptorLen]
	if string(desc[:4]) != tdvfSignature {
		return nil, fmt.Errorf("malformed TDVF metadata descriptor in firmware")
	}
	if version := binary.LittleEndian.Uint32(desc[8:12]); version != tdxMetadataVersion {
		return nil, fmt.Errorf("unsupported TDVF metadata descriptor version %d", version)
	}
	numSections := int(binary.LittleEndian.Uint32(desc[12:16]))
	if numSections <= 0 || descOffset+descriptorLen+numSections*sectionLen > len(fw) {
		return nil, fmt.Errorf("TDVF metadata section table (%d sections) outside firmware image", numSections)
	}

	// Parse section entries.
	var meta tdvfMetadata
	for section := range numSections {
		secOffset := descOffset + descriptorLen + sectionLen*section
		secData := fw[secOffset : secOffset+sectionLen]

		s := &tdvfSection{
			dataOffset:     binary.LittleEndian.Uint32(secData[:4]),
			rawDataSize:    binary.LittleEndian.Uint32(secData[4:8]),
			memoryAddress:  binary.LittleEndian.Uint64(secData[8:16]),
			memoryDataSize: binary.LittleEndian.Uint64(secData[16:24]),
			secType:        binary.LittleEndian.Uint32(secData[24:28]),
			attributes:     binary.LittleEndian.Uint32(secData[28:32]),
		}

		// Sanity check section.
		if s.memoryAddress%pageSize != 0 {
			return nil, fmt.Errorf("TDVF metadata section %d has non-aligned memory address", section)
		}
		if s.memoryDataSize < uint64(s.rawDataSize) {
			return nil, fmt.Errorf("TDVF metadata section %d memory data size is less than raw data size", section)
		}
		if s.memoryDataSize%pageSize != 0 {
			return nil, fmt.Errorf("TDVF metadata section %d has non-aligned memory data size", section)
		}
		if s.attributes&attributeMrExtend != 0 && uint64(s.rawDataSize) < s.memoryDataSize {
			return nil, fmt.Errorf("TDVF metadata section %d raw data size is less than memory data size", section)
		}
		if uint64(s.dataOffset)+uint64(s.rawDataSize) > uint64(len(fw)) {
			return nil, fmt.Errorf("TDVF metadata section %d data (offset %d, size %d) outside firmware image",
				section, s.dataOffset, s.rawDataSize)
		}

		meta.sections = append(meta.sections, s)
	}
	return &meta, nil
}

// ramEntry mirrors QEMU's TdxRamEntry: a guest RAM range and whether it is accepted.
type ramEntry struct {
	address  uint64
	length   uint64
	accepted bool
}

// q35Below4G returns how much RAM QEMU's q35 machine maps below 4 GiB for the given RAM size.
func q35Below4G(memBytes uint64) uint64 {
	lowmem := uint64(0xb0000000)
	if memBytes >= 0xb0000000 {
		lowmem = 0x80000000
	}
	return min(memBytes, lowmem)
}

// tdRamEntries reproduces QEMU's TDX RAM entry list (hw/i386/tdx.c): guest RAM from the e820
// map, with the TD HOB and TempMem sections of the TDVF metadata split out and marked as
// accepted. Everything else is unaccepted memory.
func tdRamEntries(memBytes uint64, meta *tdvfMetadata) ([]ramEntry, error) {
	below := q35Below4G(memBytes)
	entries := []ramEntry{{address: 0, length: below}}
	if above := memBytes - below; above > 0 {
		entries = append(entries, ramEntry{address: 1 << 32, length: above})
	}

	var accept []*tdvfSection
	accept = append(accept, meta.sectionsOfType(tdvfSectionTdHob)...)
	accept = append(accept, meta.sectionsOfType(tdvfSectionTempMem)...)

	for _, s := range accept {
		start, end := s.memoryAddress, s.memoryAddress+s.memoryDataSize
		idx := -1
		for i, e := range entries {
			if !e.accepted && start >= e.address && end <= e.address+e.length {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("TDVF section at 0x%x (size 0x%x) is not inside unaccepted guest RAM", start, s.memoryDataSize)
		}
		e := entries[idx]
		var split []ramEntry
		if start > e.address {
			split = append(split, ramEntry{address: e.address, length: start - e.address})
		}
		split = append(split, ramEntry{address: start, length: end - start, accepted: true})
		if eEnd := e.address + e.length; end < eEnd {
			split = append(split, ramEntry{address: end, length: eEnd - end})
		}
		entries = append(entries[:idx], append(split, entries[idx+1:]...)...)
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].address < entries[j].address })
	return entries, nil
}

// buildTdHob constructs the TD HOB the same way QEMU does (hw/i386/tdvf-hob.c). All fields are
// little-endian.
func buildTdHob(memorySizeMB uint64, meta *tdvfMetadata) ([]byte, error) {
	const (
		resourceSystemMemory     = 0x00 // EFI_RESOURCE_SYSTEM_MEMORY: accepted memory
		resourceMemoryUnaccepted = 0x07 // EFI_RESOURCE_MEMORY_UNACCEPTED
	)

	tdHobBaseAddr := uint64(defaultTdHobBaseAddr)
	if hobs := meta.sectionsOfType(tdvfSectionTdHob); len(hobs) > 0 {
		tdHobBaseAddr = hobs[0].memoryAddress
	}

	entries, err := tdRamEntries(memorySizeMB*1024*1024, meta)
	if err != nil {
		return nil, err
	}

	// Start with EFI_HOB_TYPE_HANDOFF.
	tdHob := []byte{
		0x01, 0x00, // Header.HobType (EFI_HOB_TYPE_HANDOFF)
		0x38, 0x00, // Header.HobLength (56 bytes)
		0x00, 0x00, 0x00, 0x00, // Header.Reserved
		0x09, 0x00, 0x00, 0x00, // Version (EFI_HOB_HANDOFF_TABLE_VERSION)
		0x00, 0x00, 0x00, 0x00, // BootMode
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // EfiMemoryTop
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // EfiMemoryBottom
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // EfiFreeMemoryTop
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // EfiFreeMemoryBottom
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // EfiEndOfHobList (filled later)
	}

	// One EFI_HOB_TYPE_RESOURCE_DESCRIPTOR per RAM entry.
	for _, e := range entries {
		resourceType := byte(resourceMemoryUnaccepted)
		if e.accepted {
			resourceType = resourceSystemMemory
		}
		tdHob = append(tdHob,
			0x03, 0x00, // Header.HobType (EFI_HOB_TYPE_RESOURCE_DESCRIPTOR)
			0x30, 0x00, // Header.HobLength (48 bytes)
			0x00, 0x00, 0x00, 0x00, // Header.Reserved
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Owner
			resourceType, 0x00, 0x00, 0x00, // ResourceType
			0x07, 0x00, 0x00, 0x00, // ResourceAttribute (PRESENT | INITIALIZED | TESTED)
		)
		tdHob = binary.LittleEndian.AppendUint64(tdHob, e.address) // PhysicalStart
		tdHob = binary.LittleEndian.AppendUint64(tdHob, e.length)  // Length
	}

	// EfiEndOfHobList points past the 8-byte end-of-list HOB.
	binary.LittleEndian.PutUint64(tdHob[48:56], tdHobBaseAddr+uint64(len(tdHob))+8)
	return tdHob, nil
}

// measureTdxQemuTdHob measures the TD HOB.
func measureTdxQemuTdHob(memorySizeMB uint64, meta *tdvfMetadata) ([]byte, error) {
	hob, err := buildTdHob(memorySizeMB, meta)
	if err != nil {
		return nil, err
	}
	return measureSha384(hob), nil
}
