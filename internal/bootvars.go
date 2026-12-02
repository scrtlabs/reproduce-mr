package internal

import "encoding/binary"

// OVMF boot variables measured into RTMR0 as EV_EFI_VARIABLE_BOOT events. For this event type
// EDK2 hashes only the variable's data, not the whole UEFI_VARIABLE_DATA structure.
//
// With QEMU direct kernel boot and no boot devices (-nodefaults), OVMF's platform boot manager
// registers a single boot option: the built-in "UiApp" (firmware setup) application, and sets
// BootOrder to point at it.
const (
	// Name GUID of OVMF's DXE firmware volume (DXEFV in OvmfPkg/IntelTdx/IntelTdxX64.fdf).
	ovmfDxeFvNameGUID = "7cb8bdc9-f8eb-4f34-aaea-3ee4af6516a1"
	// File GUID of UiApp (MdeModulePkg/Application/UiApp/UiApp.inf).
	uiAppFileGUID = "462caa21-7614-4503-836e-8ab6f4662331"

	loadOptionActive          = 0x00000001
	loadOptionHidden          = 0x00000008
	loadOptionCategoryApp     = 0x00000100
	ovmfUiAppLoadOptionAttrib = loadOptionActive | loadOptionHidden | loadOptionCategoryApp
)

// ovmfUiAppLoadOption returns the EFI_LOAD_OPTION OVMF stores in Boot0000:
//
//	Attributes (u32) | FilePathListLength (u16) | Description (UTF-16, NUL-terminated) |
//	FilePathList: MEDIA_PIWG_FW_VOL_DP(DXEFV) | MEDIA_PIWG_FW_FILE_DP(UiApp) | END_ENTIRE_DP
func ovmfUiAppLoadOption() []byte {
	var devicePath []byte
	// MEDIA_DEVICE_PATH (0x04) / MEDIA_PIWG_FW_VOL_DP (0x07), length 20.
	devicePath = append(devicePath, 0x04, 0x07, 0x14, 0x00)
	devicePath = append(devicePath, encodeGUID(ovmfDxeFvNameGUID)...)
	// MEDIA_DEVICE_PATH (0x04) / MEDIA_PIWG_FW_FILE_DP (0x06), length 20.
	devicePath = append(devicePath, 0x04, 0x06, 0x14, 0x00)
	devicePath = append(devicePath, encodeGUID(uiAppFileGUID)...)
	// END_DEVICE_PATH_TYPE (0x7f) / END_ENTIRE_DEVICE_PATH_SUBTYPE (0xff), length 4.
	devicePath = append(devicePath, 0x7f, 0xff, 0x04, 0x00)

	var opt []byte
	opt = binary.LittleEndian.AppendUint32(opt, ovmfUiAppLoadOptionAttrib)
	opt = binary.LittleEndian.AppendUint16(opt, uint16(len(devicePath)))
	opt = append(opt, toUTF16LE("UiApp\x00")...)
	opt = append(opt, devicePath...)
	return opt
}

// measureBootOrder measures BootOrder = [0x0000].
func measureBootOrder() []byte {
	return measureSha384([]byte{0x00, 0x00})
}

// measureBoot0000 measures Boot0000 = the UiApp load option.
func measureBoot0000() []byte {
	return measureSha384(ovmfUiAppLoadOption())
}
