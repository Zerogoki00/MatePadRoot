/* Tiny dumpstate-domain launcher: exec /system/bin/mini-keyctl (toolbox_exec)
 * without a domain transition, staying in dumpstate to run tiny_rshd. */
__attribute__((naked)) static long sc1(unsigned long a0, unsigned long nr) {
    asm volatile("mov x8, x1\nsvc 0\nret\n" ::: "x8");
}
__attribute__((naked)) static long sc3(unsigned long a0, unsigned long a1,
                                        unsigned long a2, unsigned long nr) {
    asm volatile("mov x8, x3\nsvc 0\nret\n" ::: "x8");
}

void start_c(void) {
    static const char path[] = "/system/bin/mini-keyctl";
    const char *argv[2] = { path, 0 };
    const char *envp[2] = { "PATH=/system/bin", 0 };
    sc3((unsigned long)path, (unsigned long)argv, (unsigned long)envp, 221);
    sc1(127, 93);
    for (;;) {}
}

__attribute__((naked)) void _start(void) {
    asm("mov x0, sp\nb start_c\n");
}
