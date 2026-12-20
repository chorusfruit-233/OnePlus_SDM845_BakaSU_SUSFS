# Host BakaSU regressions

## Droidspaces systemd interfaces

```sh
bash tests/host/build-droidspaces-tests.sh kernel artifacts/droidspaces-tests
python3 tests/host/run-droidspaces-qemu.py \
  --kernel kernel/out-bpf-qemu/arch/arm64/boot/Image \
  --busybox anykernel3/tools/busybox \
  --test artifacts/droidspaces-tests/droidspaces-arm64.test \
  --compat-test artifacts/droidspaces-tests/droidspaces-arm32.test \
  --control artifacts/freezer-tests/freezer-backport.test \
  --log artifacts/droidspaces-tests/qemu.log
```

Runs fourteen syscall groups per ABI on the 4.9 guest, covering pidfd wait/poll/kill,
statx ABI and bind-mount metadata, utimensat, faccessat2 real/effective credentials,
close_range, socket options, namespace ioctls, PTY flags/error paths, serial ioctl
forwarding, nexthop enumeration and IPv4/IPv6 raw socket permissions in a
child user namespace on both the original and a private network. The test uses the kernel's statx/nsfs/tty
UAPI with each target libc. The serial case sends Qualcomm's TIOCPMGET (0x5441)
to the QEMU PL011: its normal ENOTTY fallback must not be replaced by the PTY
handler's EIO. It covers both ARM64 and AArch32; actual SDM845 clock votes and
Bluetooth initialization still need device verification.
It checks real errors and descriptor ownership, not version numbers. Existing
freezer tests separately verify real frozen=0/1 transitions.

Run these binaries only in the disposable QEMU guest. The PTY error-path case
temporarily renames its virtual /dev/ptmx; they are excluded from the phone AK3
artifact. This does not boot Android, Droidspaces or systemd.

## Prepared source revisions

```sh
python3 tests/host/test-source-revisions.py
python3 scripts/source_revisions.py kernel --check
```

The Git integration test checks deterministic commits in two independent nested
checkouts, retained upstream revisions/tags, required ignored firmware inputs,
exclusion of O= outputs, repeat invocation, and rejection of later source edits.
The image check additionally requires the prepared BakaSU revision in vmlinux
and clean driver/kernel version strings.

## Kernel-only installation

```sh
python3 tests/host/test-ak3-ramdisk.py --anykernel anykernel3
```

Requires `qemu-arm` from qemu-user (or set QEMU_ARM). Runs the fetched AK3
`split_boot` / `flash_boot` functions and its ARM magiskboot on temporary boot
v0/v2 images with gzip/lz4 ramdisks. It checks kernel/appended-DTB replacement,
header/cmdline retention and byte-identical ramdisk CPIO, including symlinks,
ownership, modes and hardlink records. Ramdisk extraction/rebuild is rejected;
no mkbootfs is provided, matching the new manager's installation path.

Partition discovery, blockdev and zero-fill are mocked. All reads/writes use
temporary regular files; no device is flashed. This does not prove device boot
or exercise the manager's slot selection, AVB signing or Magisk ramdisk handling.

## BakaSU ABI

```sh
python3 tests/host/test-bakasu-compat.py --source kernel
```

The ABI test compiles the actual upstream syscall-number generator against this
kernel's ARM64 `unistd32.h`, then exercises the actual BakaSU `arch.h` helpers
with mocked register/task services. It checks native and compat syscall numbers,
32-bit user-pointer truncation, writable native register slots, and preservation
of the native kernel C-call ABI. Both CONFIG_COMPAT=y and n are exercised.
This does not execute AArch32 programs or syscalls on a device.

## SELinux cleanup

```sh
python3 tests/host/test-selinux-cleanup.py
python3 tests/host/test-selinux-cleanup.py --source kernel
```

`--source` accepts `selinux_hide.c`, the kernel root, or the BakaSU checkout.
The default reads `kernel/KernelSU/kernel/feature/selinux_hide/selinux_hide.c` relative to
the builder repository. Set `CC` to select a host C compiler; the default is
`cc`. No kernel build is invoked.

The test extracts the actual cleanup, feature-state, and backup-release
functions, compiles their Linux 4.9 branches with mocked kernel services, and
injects failure at each callback restore. It checks that failed restores retain
the original callbacks and backup resources, report an incomplete state, and
allow a later cleanup retry before enabling again. It also checks successful
disable, the lifetime of a published backup, and startup-rollback recovery.

The installer mock can return EAGAIN, as happens after boot-completed has freed
the unused policy backup. The actual getter must retain the requested value for
ksud's `feature save`, and a simulated next boot must restore the running state.
Cancellation of that pending request and a fresh hard initialization failure
are covered separately.

This covers failure bookkeeping. ARM64 memory patching, concurrent callbacks,
device boot, SELinux decisions, and timing behavior still require device tests.

## Integrated components

```sh
python3 tests/host/test-susfs-priority.py --source kernel
python3 tests/host/run-hybridmount-tests.py --source kernel
bash tests/host/build-component-tests.sh kernel artifacts/component-tests
python3 tests/host/run-components-qemu.py \
  --kernel kernel/out-bpf-qemu/arch/arm64/boot/Image \
  --busybox anykernel3/tools/busybox \
  --test artifacts/component-tests/components-runtime.test \
  --control artifacts/freezer-tests/freezer-backport.test \
  --log artifacts/component-tests/qemu.log
```

The SUSFS test compiles the actual filter and BakaSU command dispatcher with
mocked credentials/VFS/RCU. It checks invalid input, allocation failures,
credential restoration, multi-user UID matching and stale refresh publication.
The RCU stub rejects NULL as 4.9 does, including the first configuration with no
previous bitmap; it must not silently model the newer NULL-safe helper.
The [vendored Hybrid Mount fixtures](hybridmount/README.md) exercise production
functions with controlled failure injection.

The QEMU test uses the built kernel and a temporary ext4 image made by
`e2fsprogs`. At UIDs 9999, 10000 and 110001 it checks ROM name display in
`fd`, `map_files`, `maps` and `smaps`, including short readlink buffers and
opening the original path and the descriptor link. It also invokes the real
hm1 keyring interface and checks redirects,
xattrs/stat/readdir, ext4 inotify fdinfo, UID-specific whiteouts, rule replacement,
parent conversion and retained open FDs. It also configures CAKE through the
modern netlink API, delivers UDP packets and reads packet/byte statistics, and
checks that memcg swap accounting is exposed without a boot override. The guest
has no host disk or network attached. Android SELinux and the phone still need
device validation.

This 4.9 ext4 uses the generic file-handle encoder. The custom export encoder
guard is checked separately by the production-function hook fixtures.

Security audit regressions (2026-11-05): `test-security-source.py --source kernel`
executes the prepared SO_PEERGROUPS, ReKernel, SUSFS, Hybrid Mount and BBR functions
with forced credential replacement, malformed messages, inode hash collisions,
shared-page mutation and failure cleanup. BBR allocation failure must use TCP's
complete Reno recovery/pacing path. See `docs/security-audit-20261105.md`.
`build-security-qemu.sh kernel out-bpf-qemu` temporarily links `security-kernel.c`
into the guest Image to test real HID/skbuff functions, restoring source files
on exit. Run after building the phone image. Component QEMU now requires these
kernel completion markers and also exercises real ReKernel controls/netns.
Droidspaces includes concurrent peer-credential replacement on both ABIs.
