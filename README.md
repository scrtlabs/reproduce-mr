# reproduce-mr

A CLI tool for calculating TDX (Intel Trust Domain Extensions) measurements for SecretVM images.

This project is based on [oasis-cli](https://github.com/oasisprotocol/cli) and [dstack-mr](https://github.com/kvinwang/dstack-mr), modified for SecretVM-specific TDX measurement requirements.

## Installation

```bash
go install github.com/scrtlabs/reproduce-mr@latest
```

## Usage

```
reproduce-mr [measure] [flags]   compute MRTD and RTMR0-3 from build artifacts (default)
reproduce-mr verify [flags]      check a node's event log and quote against them
reproduce-mr acpi <command>      work with published ACPI profiles (list, hash, split; import-template is deprecated)
reproduce-mr registry [flags]    generate secretvm-verify registry rows for a release
```

### measure

```bash
reproduce-mr -tcbver 7 -cpu 1 -memory 2G \
  -fw ovmf.fd -kernel bzImage -initrd initramfs.cpio.gz \
  -rootfs rootfs-prod.iso -dockercompose docker-compose.yaml \
  -cmdline "console=ttyS0 loglevel=7 clearcpuid=mtrr,rtmr ro" \
  -acpi-profile <profile> [-dockerfiles docker-files.tar] [-json] [-events] [-v]
```

| Flag | Meaning |
| --- | --- |
| `-fw`, `-kernel`, `-initrd` | Firmware, kernel and initramfs as built by secret-vm-build |
| `-rootfs`, `-dockercompose`, `-dockerfiles` | RTMR3 inputs; hashed as files are streamed |
| `-cmdline` | Kernel command line passed to QEMU with `-append` |
| `-cpu`, `-memory` | vCPU count (1-255) and memory size of the VM |
| `-tcbver` | TDX module MRTD algorithm: `6` or `7` |
| `-acpi-profile` | Published ACPI profile of the host (see [acpi/README.md](acpi/README.md)); profiles are built into the binary, `-acpi-root` overrides |
| `-acpi` | Directory with raw ACPI blobs (`tables.bin`, `rsdp.bin`, `table-loader.bin`), e.g. dumped from a node |
| `-templates` | Deprecated: legacy `template_qemu_cpu<N>.hex` directory; the RSDP and loader script are reconstructed, not measured. Use `-acpi-profile` or `-acpi` |
| `-events` | Also print the expected event list of each RTMR |
| `-v` | Print the expected event lists to stderr |

Errors and diagnostics go to stderr, so stdout is always just the result.

### verify

```bash
# On the node (needs CONFIG_FW_CFG_SYSFS): ACPI blobs + event log
scripts/dump-acpi.sh /tmp/node
# On the verifier, with the node's quote and the published build artifacts
reproduce-mr verify -eventlog node/ccel.bin -quote quote.hex -acpi-blobs node \
  -tcbver 7 -fw ovmf.fd -kernel bzImage -initrd initramfs.cpio.gz \
  -rootfs rootfs-prod.iso -dockercompose docker-compose.yaml -cmdline "..."
```

`verify` replays the event log against the quote, identifies the node's ACPI profile and CPU
count from its ACPI events, derives the memory size from its TD HOB event, then compares every
expected event with the logged one and reports which input differs. It does not check the
quote's signature; verify the quote with Intel DCAP (e.g. secretvm-verify) first.

### registry

`reproduce-mr registry -spec release.json -header <build flags>` prints rows for
secretvm-verify's `artifacts_registry/tdx.csv`, one per VM size and published ACPI profile.

### Output Format
The tool outputs the following measurements:

```bash
# Text output (default)
MRTD: 1234567890abcdef...
RTMR0: abcdef1234567890...
RTMR1: 9876543210fedcba...
RTMR2: fedcba0987654321...
RTMR3: 0f1e2d3c4b5a6978...
```

### JSON output (with -json flag)
```json
{
  "mrtd": "1234567890abcdef...",
  "rtmr0": "abcdef1234567890...",
  "rtmr1": "9876543210fedcba...",
  "rtmr2": "fedcba0987654321...",
  "rtmr3": "0f1e2d3c4b5a6978..."
}
```

### Measurement Details
- `MRTD`: initial TD contents (the firmware image)
- `RTMR0`: firmware configuration: TD HOB (memory layout), OVMF variable store, Secure Boot variables, ACPI tables, boot variables
- `RTMR1`: kernel image
- `RTMR2`: kernel command line and initramfs
- `RTMR3`: docker-compose.yaml, rootfs image and docker-files.tar hashes, extended at boot by the guest

With `-events`, the output also lists every event extended into each RTMR, with its digest. Compare
these entry by entry with a node's event log to find which input differs.

### Tests

`go test ./...` runs unit tests. End-to-end checks against real quotes need the build artifacts,
so they run only when `REPRODUCE_MR_GOLDEN` points to a directory of cases (see
`internal/golden_test.go` for the format).

## License

https://github.com/scrtlabs/secret-vm-attest-rest-server/blob/master/LICENSE
