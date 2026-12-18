/*
 * MatePadRoot kernel module: make every SELinux type permissive without
 * touching the loaded policy, SID table, selinux_state layout or the SELinux
 * userspace ABI.
 *
 * Runtime kernel text is XOM/HKIP-protected (writes through the text-poke
 * fixmap are silently dropped), so this module does not patch code.  Instead
 * it installs a writable copy of the policy object whose permissive_map
 * ebitmap contains every type.  security_compute_av() then sets
 * AVD_FLAGS_PERMISSIVE on every decision, so avc_denied() returns allow while
 * selinux_initialized() stays true, getcon()/setcon()/binder secctx keep
 * working, and getenforce still reports Enforcing.
 *
 * No external symbols are imported: addresses are link-time symbols plus the
 * KASLR slide derived from init_module()'s return address in
 * do_boottime_initcall().
 */
#include <linux/module.h>
#include <linux/init.h>
#include <linux/cfi.h>
#include <linux/gfp.h>

#define MODNAME "matepadroot"

/* Static addresses in the BKY-W09 5.10.43 kernel image (_text @ 0xffffffc010000000) */
#define STATIC_LR                     0xffffffc0116ba088UL /* do_boottime_initcall+0x5c */
#define STATIC_PRINTK                 0xffffffc0102317c4UL
#define STATIC_KMALLOC                0xffffffc01026da8cUL
#define STATIC_SELINUX_STATE          0xffffffc013a48de8UL
#define STATIC_AVC_SS_RESET           0xffffffc010b18538UL
#define STATIC_SELNL_NOTIFY_POLICY    0xffffffc010b2c930UL
#define STATIC_STATUS_UPDATE_POLICY   0xffffffc010b2d45cUL
#define STATIC_AVC_NOAUDIT            0xffffffc01003df34UL

/* Layout recovered from the BKY-W09 vmlinux disassembly (randomized structs). */
#define SELINUX_STATE_AVC_OFF         0x60UL
#define SELINUX_STATE_POLICY_OFF      0x68UL
#define SELINUX_POLICY_SIZE           0x278UL
#define SELINUX_PERMISSIVE_OFF        0x238UL /* ebitmap in struct policydb */
#define SELINUX_LATEST_GRANT_OFF      0x270UL

#define FAKE_EBITMAP_NODES            64U
#define EBITMAP_UNITS                 6U    /* (64 - sizeof(ptr) - sizeof(u32))/8 */
#define EBITMAP_SIZE_FAKE             384UL

typedef int (*printk_fn)(const char *fmt, ...);
typedef void *(*kmalloc_fn)(unsigned long size, unsigned int flags);
typedef int (*avc_ss_reset_fn)(void *avc, unsigned int seqno);
typedef void (*selnl_notify_fn)(unsigned int seqno);
typedef void (*status_update_fn)(void *state, int seqno);
typedef int (*avc_noaudit_fn)(void *state, unsigned int ssid, unsigned int tsid,
                              unsigned short tclass, unsigned int requested,
                              unsigned int flags, void *avd);

struct fake_ebitmap_node {
    struct fake_ebitmap_node *next;
    unsigned long maps[EBITMAP_UNITS];
    unsigned int startbit;
    unsigned int pad;
};

struct my_avd {
    unsigned int allowed, auditallow, auditdeny, seqno, flags;
};

static struct fake_ebitmap_node fake_nodes[FAKE_EBITMAP_NODES]
    __attribute__((aligned(64)));

static const char mod_vermagic[] __used __section(".modinfo") =
    "vermagic=5.10.43 SMP preempt mod_unload modversions aarch64";
static const char mod_name[] __used __section(".modinfo") = "name=matepadroot";
static const char mod_license[] __used __section(".modinfo") = "license=GPL";
static const char mod_desc[] __used __section(".modinfo") =
    "description=MatePadRoot SELinux permissive-policy module";
static const char mod_intree[] __used __section(".modinfo") = "intree=Y";

__visible int module_main(unsigned long lr)
{
    unsigned long slide = lr - STATIC_LR;
    unsigned long actual = STATIC_LR + slide;
    unsigned char *state;
    unsigned long oldp, avc;
    unsigned char *newp;
    unsigned long i;
    unsigned int seq, newseq;
    printk_fn log;
    kmalloc_fn km;
    int rc = -12;
    int trc = -99;
    struct my_avd avd;

    if ((slide & 7UL) || ((actual >> 48) != 0xffffUL))
        return -22;

    log = (printk_fn)(STATIC_PRINTK + slide);
    km = (kmalloc_fn)(STATIC_KMALLOC + slide);
    state = (unsigned char *)(STATIC_SELINUX_STATE + slide);

    oldp = *(volatile unsigned long *)(state + SELINUX_STATE_POLICY_OFF);
    if (!oldp) {
        log("matepadroot: no active SELinux policy\n");
        return -2;
    }
    newp = (unsigned char *)km(SELINUX_POLICY_SIZE, GFP_KERNEL);
    if (!newp) {
        log("matepadroot: policy copy allocation failed\n");
        return -12;
    }
    for (i = 0; i < SELINUX_POLICY_SIZE; i++)
        newp[i] = ((volatile unsigned char *)oldp)[i];

    for (i = 0; i < FAKE_EBITMAP_NODES; i++) {
        unsigned long j;

        fake_nodes[i].next = (i + 1 < FAKE_EBITMAP_NODES)
            ? &fake_nodes[i + 1] : (struct fake_ebitmap_node *)0;
        for (j = 0; j < EBITMAP_UNITS; j++)
            fake_nodes[i].maps[j] = ~0UL;
        fake_nodes[i].startbit = (unsigned int)(i * EBITMAP_SIZE_FAKE);
        fake_nodes[i].pad = 0;
    }
    *(volatile unsigned long *)(newp + SELINUX_PERMISSIVE_OFF) =
        (unsigned long)&fake_nodes[0];
    *(volatile unsigned int *)(newp + SELINUX_PERMISSIVE_OFF + 8) =
        0xffffffffU;

    seq = *(volatile unsigned int *)(newp + SELINUX_LATEST_GRANT_OFF);
    newseq = seq + 1;
    *(volatile unsigned int *)(newp + SELINUX_LATEST_GRANT_OFF) = newseq;

    asm volatile("dmb ish" ::: "memory");
    *(volatile unsigned long *)(state + SELINUX_STATE_POLICY_OFF) =
        (unsigned long)newp;
    asm volatile("dmb ish" ::: "memory");

    avc = *(volatile unsigned long *)(state + SELINUX_STATE_AVC_OFF);
    if (avc)
        ((avc_ss_reset_fn)(STATIC_AVC_SS_RESET + slide))((void *)avc, newseq);
    ((selnl_notify_fn)(STATIC_SELNL_NOTIFY_POLICY + slide))(newseq);
    ((status_update_fn)(STATIC_STATUS_UPDATE_POLICY + slide))(state,
                                                              (int)newseq);

    avd.allowed = avd.auditallow = avd.auditdeny = avd.seqno = avd.flags = 0;
    trc = ((avc_noaudit_fn)(STATIC_AVC_NOAUDIT + slide))(
        state, 1, 1, 1, 1, 0, &avd);
    log("matepadroot: policy %lx -> %lx seq=%u test_rc=%d flags=%x\n",
        oldp, (unsigned long)newp, newseq, trc, avd.flags);
    if (trc != 0 || !(avd.flags & 1U)) {
        log("matepadroot: permissive policy verification failed\n");
        return -5;
    }
    rc = 0;
    return rc;
}

__visible void __cfi_check(u64 id, void *ptr, void *diag)
{
    (void)id;
    (void)ptr;
    (void)diag;
}

__attribute__((naked)) int init_module(void)
{
    __asm__ volatile(
        "bti c\n"
        "stp x29, x30, [sp, #-16]!\n"
        "mov x0, x30\n"
        "bl module_main\n"
        "ldp x29, x30, [sp], #16\n"
        "ret\n");
}

const void *__cfi_jt_init_module __visible = (void *)&init_module;

static const struct modversion_info ____versions[]
    __used __section("__versions") = {
        { 0x00a309ebb8UL, "module_layout" },
    };

__visible struct module __this_module
    __section(".gnu.linkonce.this_module") = {
        .name = MODNAME,
        .init = init_module,
        .arch = MODULE_ARCH_INIT,
    };
