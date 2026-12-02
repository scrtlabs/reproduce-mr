#!/bin/sh
# Dump the ACPI blobs and event log of the running guest, for publishing an ACPI profile or for
# a verifier to check a node. Run as root inside the guest.
#
# Requires a kernel with CONFIG_FW_CFG_SYSFS (module qemu_fw_cfg).
#
# Output directory (default ./acpi-dump):
#   tables.bin        fw_cfg etc/acpi/tables     (as measured into RTMR0)
#   rsdp.bin          fw_cfg etc/acpi/rsdp
#   table-loader.bin  fw_cfg etc/table-loader
#   ccel.bin          CC event log (RTMR0-1 events)
#   vm.txt            CPU count and memory, for the record
set -eu

out=${1:-acpi-dump}
fwcfg=/sys/firmware/qemu_fw_cfg/by_name

if [ ! -d "$fwcfg" ]; then
    modprobe qemu_fw_cfg 2>/dev/null || true
fi
if [ ! -d "$fwcfg" ]; then
    echo "error: $fwcfg not found; the kernel needs CONFIG_FW_CFG_SYSFS" >&2
    exit 1
fi

mkdir -p "$out"
cat "$fwcfg/etc/acpi/tables/raw" > "$out/tables.bin"
cat "$fwcfg/etc/acpi/rsdp/raw" > "$out/rsdp.bin"
cat "$fwcfg/etc/table-loader/raw" > "$out/table-loader.bin"
if [ -r /sys/firmware/acpi/tables/data/CCEL ]; then
    cat /sys/firmware/acpi/tables/data/CCEL > "$out/ccel.bin"
fi
{
    echo "cpus: $(nproc)"
    grep MemTotal /proc/meminfo
    uname -r
} > "$out/vm.txt"

sha384sum "$out"/*.bin 2>/dev/null || true
echo "written to $out"
