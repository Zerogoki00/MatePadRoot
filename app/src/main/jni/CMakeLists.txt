cmake_minimum_required(VERSION 3.22)
project(matepadroot)
enable_language(ASM)

set(JNI_DIR ${CMAKE_CURRENT_SOURCE_DIR})

set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -I${JNI_DIR}")
set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS} ${C_FLAGS} -I${JNI_DIR} -Wall -Wextra -fno-stack-protector -fomit-frame-pointer")

# --- crash_dump64 splice helper (page-cache read/write bridge) ---
set(SPLICEHELPER "${JNI_DIR}/splicehelper")
add_custom_command(
    OUTPUT "${SPLICEHELPER}"
    COMMAND "${CMAKE_C_COMPILER}"
            --target=${CMAKE_C_COMPILER_TARGET}
            --sysroot=${CMAKE_SYSROOT}
            "${JNI_DIR}/splicehelper.c"
            -o "${SPLICEHELPER}"
            -nodefaultlibs -nostartfiles -ffreestanding -fno-builtin -static
    COMMAND "${CMAKE_STRIP}" "${SPLICEHELPER}"
    DEPENDS "${JNI_DIR}/splicehelper.c"
    COMMENT "Building splicehelper"
)
add_custom_target(splicehelper_bin DEPENDS "${SPLICEHELPER}")

# --- dumpstate-domain launcher (execs /system/bin/mini-keyctl without transition) ---
set(LAUNCHER "${JNI_DIR}/launcher")
add_custom_command(
    OUTPUT "${LAUNCHER}"
    COMMAND "${CMAKE_C_COMPILER}"
            --target=${CMAKE_C_COMPILER_TARGET}
            --sysroot=${CMAKE_SYSROOT}
            "${JNI_DIR}/launcher.c"
            -o "${LAUNCHER}"
            -nodefaultlibs -nostartfiles -ffreestanding -fno-builtin -static
    COMMAND "${CMAKE_STRIP}" "${LAUNCHER}"
    DEPENDS "${JNI_DIR}/launcher.c"
    COMMENT "Building MatePadRoot dumpstate launcher"
)
add_custom_target(launcher_bin DEPENDS "${LAUNCHER}")

# --- tiny freestanding root command server + TCP shells ---
set(TINY_RSHD "${JNI_DIR}/tiny_rshd")
add_custom_command(
    OUTPUT "${TINY_RSHD}"
    COMMAND "${CMAKE_C_COMPILER}"
            --target=${CMAKE_C_COMPILER_TARGET}
            --sysroot=${CMAKE_SYSROOT}
            "${JNI_DIR}/tiny_rshd.c"
            -o "${TINY_RSHD}"
            -O2 -s -ffreestanding -fno-builtin -fno-stack-protector
            -fno-asynchronous-unwind-tables -fno-unwind-tables
            -nostdlib -static -fno-pie -no-pie
            -Wl,-e,_start -Wl,--build-id=none -Wl,-z,noexecstack -Wl,--gc-sections
    COMMAND "${CMAKE_STRIP}" "${TINY_RSHD}"
    DEPENDS "${JNI_DIR}/tiny_rshd.c"
    COMMENT "Building MatePadRoot tiny root server"
)
add_custom_target(tiny_rshd_bin DEPENDS "${TINY_RSHD}")

# AGP only packages lib*.so, so the executable is named libmatepadroot.so and
# lands in the APK's native lib dir. The app execs it from nativeLibraryDir.
add_executable(matepadroot exp.c libcxx.S elf_parser.c)
add_dependencies(matepadroot splicehelper_bin launcher_bin tiny_rshd_bin)
set_target_properties(matepadroot PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")

set_source_files_properties(exp.c PROPERTIES
    OBJECT_DEPENDS "${SPLICEHELPER};${LAUNCHER};${TINY_RSHD};${JNI_DIR}/matepadroot.ko;${JNI_DIR}/timer_dyn;${JNI_DIR}/bky_profile.bin")

target_link_libraries(matepadroot log)
target_link_options(matepadroot PRIVATE -Wl,-z,max-page-size=16384)
