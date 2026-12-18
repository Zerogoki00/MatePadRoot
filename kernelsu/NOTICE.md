# NOTICE

The `kernelsu/` directory is a BKY-W09 port based on the public HBN-AL10
KernelSU-compatible LKM implementation:

- Project: https://github.com/seele0019/CVE-2026-43499-HBN-AL10-KernelSU
- Author: seele0019
- Commit: 7968334ffbf83ccfbeac0dbe97ec0b55b90cdae0 (2026-12-13)
- License: GPL-2.0 (kernel module source and UAPI headers; see SPDX headers and
  the repository `LICENSE` file).

Changes in this port:
- All Chinese comments and source strings translated to English.
- ABI offsets adjusted and statically verified for HUAWEI BKY-W09 (Linux
  5.10.43, HarmonyOS 4.2.0.196(C10)).
- Build scripts adapted to the BKY-W09 device config, BKY exported-symbol CRC
  table (`Module.symvers.bky`), and NDK clang toolchain.
- Module metadata renamed for the BKY-W09 port.
