# BKY-W09 KernelSU-compatible LKM (Route A, HBN-AL10 port)

Port of the HBN-AL10 KernelSU-style LKM to HUAWEI BKY-W09
(HarmonyOS 4.2.0.196(C10), Linux 5.10.43, Kirin T90A, 39-bit VA, 4 KiB pages).

## What this module does

- Registers `/dev/ksu_hbn` miscdevice and exposes official KernelSU Manager
  UAPI 6/7 (`anon_inode:[ksu_driver]`) via `sys_enter` tracepoint supercall
  interception and task_work.
- Does **not** patch `sys_call_table`, register kprobes/ftrace, or write/reload
  the SELinux policy database.
- Uses a module-owned 0x278-byte `struct selinux_policy` copy with fake
  `permissive_map` ebitmap nodes (minimal default domains:
  init/toolbox/zygote/system_server; all-ones fallback) and restores
  `selinux_state.avc` to native `selinux_avc`.
- Grants root through `prepare_creds()` / `commit_creds()` (HKIP-safe).
- Binds the first `com.matepad.root` UID seen from the native
  `libmatepadroot.so` cmdline (same one-time binding model as the KernelSU
  manager UID), allowing the MatePadRoot app's root bridge to apply KernelSU
  preferences (e.g. `soft_reboot`) after a successful exploit.
- Returns `-EOPNOTSUPP` for `KSU_IOCTL_SET_INIT_PGRP` without changing
  credentials: `ksud` then falls back to `setpgid(0, 0)`.  This is required
  for KernelSU "Soft restart": claiming success here leaves the soft-reboot
  daemon in the Manager root-shell process group, which gets killed after
  `stop` and before `post-fs-data`/`start`, leaving zygote stopped at the boot
  animation.
- Implements upstream `REPORT_EVENT` semantics for `EVENT_SERVICES`: the
  first report after each post-fs-data stage returns 1 (so `ksud services`
  executes module `service.sh` scripts), duplicate reports return 0, and
  `EVENT_POST_FS_DATA` resets the state for emulated soft reboot.
- Exposes `GET_MANAGER_APPID` at the official ioctl encoding
  `_IOC(_IOC_READ, 'K', 10, 0)` (`0x80004b0a`) so Zygisk Next and the Manager
  can query the bound manager UID.
- **sucompat path redirection:** standard `su` paths are redirected in the
  `sys_enter` hook.  The user path is read with `copy_from_user_nofault`, with a
  GUP fast-path fallback for present pages whose arm64 access flag was cleared
  by `fork()`.  If the path page is not present yet, a task_work callback faults
  it in (together with the destination stack slot), rewinds the syscall
  instruction, and lets the tracepoint replay the syscall.  This keeps `su`
  working from freshly forked shell children such as `adb shell "id; su"`.
- Implements the KernelSU `adb_root` feature (`KSU_FEATURE_ADB_ROOT = 3`,
  matching v3.3.2 `uapi/feature.h`). When enabled, the `sys_enter` hook detects
  init-domain `execve`/`execveat` of `/adbd`, injects
  `LD_PRELOAD=/data/adb/ksu/lib/libadbroot.so` and
  `LD_LIBRARY_PATH=/data/adb/ksu/lib`, and queues task_work that elevates the
  new adbd process to root in the permissive `system_server` domain before it
  enters user mode. Disabling the feature lets adbd return to the normal
  unprivileged `shell`/`adbd` state after restart.
- Resolves and binds the installed KernelSU Manager UID from
  `/data/user_de/0/me.weishu.kernelsu` during module init (with a
  `/data/user/0/...` fallback) so the manager is authorized on the very first
  Manager launch after module load. Also recognizes the Manager APK
  `libksud.so` launcher cmdline.
- Verified BKY ABI offsets: `task_struct.cred=0xa30`, `real_cred=0xa28`,
  `comm=0xa40`, `mm=0x798`, `files=0xa60`, `task_works=0xad0`,
  `alloc_lock=0xb08`, `sizeof(task_struct)=0x12c0`, `struct module=0x380`.

## Build

Prerequisites:
- BKY-W00 HarmonyOS 4.2.0 open-source kernel tree (`ORIG_KDIR`).
- Android NDK clang (default path in scripts; override `LLVM_BIN`).
- Host tools: Python 3, make, libssl (`libcrypto.so.3` on OpenSSL 4 hosts).

```sh
export ORIG_KDIR=/run/media/ayanami/MovingStorage/MatePad_research/bky_src_full/Code_Opensource/kernel
export KBUILD="$HOME/huawei-bky/bky_kbuild"
./build/prepare_kbuild.sh
./build/build_kmod.sh
```

`prepare_kbuild.sh` runs `olddefconfig`/`modules_prepare` and then restores the
device-config `autoconf.h` because the open-source Kconfig tree lacks some
Huawei scheduler options present in the shipped BKY-W09 kernel; this is required
to preserve the shipped `task_struct` ABI (verified by static_asserts and by
the shipped `__arm64_sys_getuid` disassembly).

Build outputs:
- `dist/kernelsu.ko` (stripped debug; final payload)
- `dist/kernelsu-unstripped.ko`
- `dist/su`, `dist/ksud_wrapper` (static AArch64 helpers)

`verify_ko.py` checks ELF/no-bitcode, exact vermagic, all `__versions` CRCs
against BKY exports, all undefined symbols exported, forbidden kprobe/syscall-table/
SELinux-policy imports absent, CFI/BTI symbols and landing pads, and
`struct module` size/offset layout.

## Loading

Route A uses the MatePadRoot DFRoot/init-hook + timer `sig_enforce` zero +
init-domain `finit_module` chain. `app/src/main/jni/exp.c` embeds
`dist/kernelsu.ko` as `ksu_bky.ko` and DirtyFrag-patches it into
`/system/etc/NOTICE.txt` (a large unused `system_file`); the timer is patched
into `/system/bin/ld.mc` and its profile into
`/system/etc/native_packages_z.xml`. The init hook one-shot marker is
`/dev/.mp_boot`; it writes `MPMODLOADED` to the trace marker after the module
loads. `build/verify_ko.py` must pass before embedding.

Clean-boot verification (boot `e8dee228-eefd-4c99-bb20-31723b645b9e`,
HarmonyOS 4.2.0.196(C10)): after installing the Route A APK and launching
`com.matepad.root/.MainActivity` on a fresh boot (no matepadroot module), the
init-domain child loaded `kernelsu` automatically:

- `/proc/modules`: `kernelsu 122880 0 - Live ... (OE)`; `/dev/ksu_hbn`
  `crw------- root root 10,45`.
- dmesg: `selinux convergence init (policy_modified=0, lbs_cred=0,
  verified=1, active_domain=u:r:system_server:s0, sid=1417)`, then
  `policy_store: Kernel managed copy ready (mode=minimal,
  types=[821,1407,1459,1399])`, `sys_enter tracepoint hook installed`, and
  `loaded ok (... uapi=6, prctl_hook=tracepoint, abi_verified=1,
  selinux_touched=0)`.
- `getenforce` stays `Enforcing`; `su -c id` gives `uid=0(root)` in
  `u:r:system_server:s0`; the official KernelSU v3.3.2 Manager shows `LKM`,
  `Работает [Jailbreak mode]`, version `32767-7`, and full navigation with no
  root-failure toast.

### Userspace deployment

KernelSU's official Manager is installed separately. On each successful
MatePadRoot run, the native exploit deploys the userspace layout automatically:
app-embedded `dist/su` and `dist/ksud_wrapper` go to `/data/adb/su` and
`/data/adb/ksu/bin/{su,ksud}`, and `libksud.so` is copied from the installed
Manager's `nativeLibraryDir` to `/data/adb/ksu/bin/ksud.real`. The exploit labels
`/data/adb` `u:object_r:system_file:s0` (0711) and `/data/adb/su`
`system_file` (0755). BKY-W09's `appdomain` policy allows search on
`system_file` but not `system_data_file`, so this label is required for the
Manager's `untrusted_app` fallback `su` to execute; HBN-AL10's
`system_data_file` label is not usable here. The Manager may overwrite
`/data/adb/ksud` with a real binary labelled `ksu_file` (unmapped in BKY
policy); MatePadRoot's next run restores the wrapper symlink.
`userspace/setup_bky_userspace.sh` can also deploy the same layout manually.

## Attribution

Based on HBN-AL10 KernelSU port by seele0019; see `NOTICE.md` and `LICENSE`.
