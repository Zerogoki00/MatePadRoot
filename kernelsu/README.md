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
- Verified BKY ABI offsets: `task_struct.cred=0xa30`, `real_cred=0xa28`,
  `comm=0xa40`, `mm=0x798`, `files=0xa60`, `task_works=0xad0`,
  `alloc_lock=0xb08`, `sizeof(task_struct)=0x12c0`, `struct module=0x380`.

## Build

Prerequisites:
- BKY-W00 HarmonyOS 4.2.0 open-source kernel tree (`ORIG_KDIR`).
- Android NDK clang (default path in scripts; override `LLVM_BIN`).
- Host tools: Python 3, make, libssl (`libcrypto.so.3` on OpenSSL 4 hosts).

```sh
export ORIG_KDIR=/tmp/bky_src_full/Code_Opensource/kernel
export KBUILD=$HOME/huawei-bky/bky_kbuild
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

The intended late-load path is the MatePadRoot DFRoot/init-hook + timer
`sig_enforce` zero + init-domain `finit_module` chain (payload container must be
a `vendor_file` at least as large as the stripped module). The loader integration
is being wired in `app/src/main/jni/` on the `route-a` branch.

## Attribution

Based on HBN-AL10 KernelSU port by seele0019; see `NOTICE.md` and `LICENSE`.
