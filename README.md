# MatePadRoot

MatePadRoot provides runtime root and a KernelSU-compatible kernel module for the
**HUAWEI MatePad 12 X (`BKY-W09`)** running **HarmonyOS 4.2.0.196** (Android 12,
Linux 5.10.43, Kirin T90A).

It works with the stock locked bootloader and does not flash a boot image or
modify the system partition. Root and the loaded module are runtime-only and are
lost after a full reboot. The app does deploy persistent KernelSU userspace files
under `/data/adb`.

> **Research use on your own device only.** Use this only on the exact supported
> model and software build.

## Using MatePadRoot

1. Install the official **KernelSU Manager v3.3.2** APK (package
   `me.weishu.kernelsu`).
2. Install **MatePadRoot** (package `com.matepad.root`). The debug APK is written
   to `app/build/outputs/apk/debug/MatePadRoot_1.0.apk` when built with:

   ```sh
   ./gradlew :app:assembleDebug
   ```

3. In **Developer Options**, set **Log buffer size** to anything other than
   **Off**. The app refuses to run when logging is disabled.
4. Open **MatePadRoot** and tap **Run MatePadRoot**. Opening the app alone does
   not start the exploit.
5. Wait for the on-screen log to finish with `MatePadRoot: SUCCESS`. The app
   loads the kernel module, deploys `su` and `ksud` under `/data/adb`, copies
   `libksud.so` from the installed KernelSU Manager, and applies the KernelSU
   preference selected in the app.

### Auto soft reboot

**Settings → Auto soft reboot in KernelSU** is enabled by default:

- **Enabled:** after a successful root, MatePadRoot sets KernelSU Manager's
  `soft_reboot` preference and triggers a KernelSU soft restart. This restarts
  Android userspace without rebooting the kernel or unloading the module.
  KernelSU Manager should reopen when userspace is ready.
- **Disabled:** MatePadRoot sets `soft_reboot=false`, skips the soft restart,
  and opens KernelSU Manager directly.

After a **full reboot**, open MatePadRoot and tap **Run MatePadRoot** again. The
files under `/data/adb` may still be present, but root and the module must be
set up again.

Tapping Run again during the same kernel boot is safe. A saved `boot_id` guard
skips the exploit and page-cache patching, refreshes the userspace deployment
and preference, and opens KernelSU Manager without another soft restart.

The UI is available in English, Russian, and Ukrainian; log output remains in
English.

## How the exploit chain works here

The chain uses runtime page-cache changes, not a modified boot image:

1. **Stage the payloads.** The native exploit uses DirtyFrag
   (CVE-2026-43284) from the app's `untrusted_app` context to patch readable
   `system_file` page-cache objects. It stages the KernelSU module in
   `/system/etc/NOTICE.txt`, the stale-timer exploit and its profile in
   `/system/bin/ld.mc` and `/system/etc/native_packages_z.xml`, and installs a
   hook in init's `libbase.so` logging path (with a `libc++` fallback).
2. **Enter init.** The app creates orphaned processes so init logs while reaping
   them on its main thread. The hook then runs with init's privileges. A
   one-shot `/dev/.mp_boot` marker prevents it from running twice in one boot.
3. **Load the module.** The hook enables the required kernel memory trace events
   and starts two children. A shell-domain child runs the stale-timer exploit to
   clear module signature enforcement (`sig_enforce`), while an init-domain
   child retries `finit_module()` on the staged KernelSU module.
4. **Finish and synchronize.** Once the module loads, the init child writes
   `MPMODLOADED` to the trace marker. The timer exploit sees this and parks. The
   module remains loaded until a full reboot, including across a KernelSU soft
   restart.
5. **Set up KernelSU userspace.** The app's native root bridge enters init's
   mount namespace, deploys the userspace files, and writes the selected
   KernelSU preference. If enabled, the app then requests the userspace-only
   soft restart described above.

## KernelSU port changes

`kernelsu/kmod/` is a BKY-W09 port of the HBN-AL10 KernelSU-compatible LKM. The
important BKY-specific changes are:

- **Shipped-kernel ABI and hardening:** the module is built and checked against
  the device's Linux 5.10.43 ABI, including vermagic, `MODVERSIONS` symbol CRCs,
  CFI/BTI requirements, and structure layouts. The build scripts preserve the
  device configuration and symbol versions needed to match the shipped kernel.
- **No syscall-table or kernel-text patching:** the module exposes
  `/dev/ksu_hbn` and the official KernelSU Manager UAPI. A `sys_enter`
  tracepoint probe recognizes KernelSU `prctl`/`reboot` supercalls and queues
  `task_work`, avoiding syscall-table writes, kprobes, and ftrace.
- **HKIP-compatible root escalation:** root credentials are installed with
  `prepare_creds()`/`commit_creds()`. The credential's SELinux context is switched
  to `system_server` before the UID change to satisfy Huawei's root checks; the
  module also grants the required capabilities and clears seccomp restrictions.
- **Module-owned SELinux state:** instead of rewriting HKIP-protected policy
  data or reloading the policy database, the module uses its own policy copy and
  a minimal permissive map for `init`, `toolbox`, `zygote`, and `system_server`.
  SELinux still reports `Enforcing`, and other domains—including
  `untrusted_app`—remain enforced.
- **MatePadRoot and Manager integration:** the module supports KernelSU Manager
  binding and reports late-load LKM mode. It also binds the MatePadRoot app UID
  once so the app's root bridge can deploy files and apply Manager preferences.
- **BKY userspace and SELinux labels:** the app embeds `su` and a `ksud` wrapper,
  while the real `ksud` comes from the Manager's `libksud.so`. `/data/adb` and
  `/data/adb/su` use the `system_file` label because BKY's app-domain policy does
  not allow the Manager's fallback `su` path to traverse the usual
  `system_data_file` label.
- **sucompat for freshly forked shells:** `su` is not physically present in
  `/system/bin` or `/product/bin`; the module redirects those standard exec and
  stat paths to `/data/adb/su`. The redirect uses a GUP fast-path read for
  pages that `fork()` marks old and a task_work replay when the path page is not
  present yet, so `adb shell "id; su"` no longer fails with
  `/product/bin/su: No such file or directory` from a forked shell child.
- **Soft-restart process handling:** `KSU_IOCTL_SET_INIT_PGRP` returns
  `-EOPNOTSUPP`, causing `ksud` to use `setpgid()` instead. This keeps the soft
  restart daemon in its own process group so it survives the userspace stop/start
  cycle.
- **Module event compatibility:** `KSU_IOCTL_REPORT_EVENT` follows upstream
  `EVENT_SERVICES` semantics (first report returns 1 and resets on
  `EVENT_POST_FS_DATA`), so `ksud services` executes module `service.sh` scripts
  after a soft restart. `KSU_IOCTL_GET_MANAGER_APPID` uses the official
  `_IOC(_IOC_READ, 'K', 10, 0)` encoding expected by Zygisk Next and the Manager.
- **ADB Root feature:** upstream feature IDs are matched (`adb_root=3`), and
  `KSU_IOCTL_GET_FEATURE`/`SET_FEATURE` support toggling ADB Root. The `sys_enter`
  hook recognizes init-domain `execve`/`execveat("/.../adbd")`, injects
  `LD_PRELOAD=/data/adb/ksu/lib/libadbroot.so` and
  `LD_LIBRARY_PATH=/data/adb/ksu/lib` into the user stack, then elevates adbd
  from task_work after the exec transition so KernelSU Manager can restart adbd
  as root.
- **Manager UID bootstrap:** at module load the kernel resolves the installed
  `me.weishu.kernelsu` UID from `/data/user_de/0/me.weishu.kernelsu` and binds it
  as the manager identity. This avoids the cold-start `grant_root_failed`
  warning that appeared because KernelSU Manager creates `KsuCli.SHELL` in
  `Application.onCreate` before its first JNI call binds the manager UID, while
  the `libksud.so` reboot install syscall is blocked by untrusted_app seccomp
  before the `sys_enter` tracepoint. Manager's `libksud.so` launcher cmdline is
  also recognized for binding.

See [`kernelsu/README.md`](kernelsu/README.md) for module build and verification
details, and [`kernelsu/NOTICE.md`](kernelsu/NOTICE.md) for port attribution.
