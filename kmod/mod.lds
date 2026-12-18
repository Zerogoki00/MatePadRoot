SECTIONS {
    .plt 0 (NOLOAD) : { BYTE(0) }
    .init.plt 0 (NOLOAD) : { BYTE(0) }
    .text.ftrace_trampoline 0 (NOLOAD) : { BYTE(0) }
    /DISCARD/ : {
        *(.note.gnu.property)
        *(.comment)
        *(.note.GNU-stack)
        *(.ARM.attributes)
        *(.llvm_addrsig)
    }
}
