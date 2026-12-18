cmake_minimum_required(VERSION 3.22)
project(matepadroot)
enable_language(ASM)

set(JNI_DIR ${CMAKE_CURRENT_SOURCE_DIR})

set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -I${JNI_DIR}")
set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS} ${C_FLAGS} -I${JNI_DIR} -Wall -Wextra -fno-stack-protector -fomit-frame-pointer")

# AGP only packages lib*.so, so the executable is named libmatepadroot.so and
# lands in the APK's native lib dir. The app execs it from nativeLibraryDir.
add_executable(matepadroot exp.c libcxx.S elf_parser.c)
set_target_properties(matepadroot PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")

set_source_files_properties(exp.c PROPERTIES
    OBJECT_DEPENDS "${JNI_DIR}/ksu_bky.ko;${JNI_DIR}/timer_dyn;${JNI_DIR}/bky_profile.bin;${JNI_DIR}/ksu_su_bin;${JNI_DIR}/ksu_ksud_wrapper_bin")

target_link_libraries(matepadroot log)
target_link_options(matepadroot PRIVATE -Wl,-z,max-page-size=16384)
