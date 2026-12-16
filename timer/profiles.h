/*
 * Per-kernel profiles for CVE-2026-98260.
 *
 * 单个二进制通过运行时匹配 /proc/version 适配下列所有内核。link-time 地址均为
 * 未加 KASLR slide 的值，使用处再叠加运行时 slide。cred_compact 区分 6.1 的
 * 4 字节 usage cred 布局与 6.6/6.12 的 8 字节布局；need_sgid_euid_fix 标记
 * 6.1 需要额外一次 zero plant 修复被 rb_left 弄脏的 sgid/euid。
 *
 * 换内核时用设备的 boot.img/BTF/kallsyms 重新推导常量，新增一行 profile 即可。
 */
#ifndef TIMER_PROFILES_H
#define TIMER_PROFILES_H

#define FULLCAP 0x1ffffffffffULL
#define SELINUX_SID_KERNEL 1U

struct kprofile
{
    const char *name;              /* 设备/内核描述 */
    const char *match;             /* 匹配 /proc/version 的子串 */
    const char *kmi;               /* KernelSU late-load 的 KMI 字符串 */

    unsigned long long static_timer_site;    /* do_timer_create 的 kmem 分配 call site */
    unsigned long long timer_site_low21;
    unsigned long long timer_alloc;          /* sizeof(struct k_itimer) */

    unsigned long long cred_req;             /* sizeof(struct cred) */
    unsigned long long cred_alloc;           /* cred_jar object size */
    unsigned long long cred_uid_off;         /* offsetof(struct cred, uid) */

    unsigned long long off_task_cred;        /* offsetof(struct task_struct, cred) */
    unsigned long long copy_process_low21;   /* task_struct 分配 call site 低 21 位 */
    unsigned long long task_alloc_bytes;     /* task_struct cache object size */

    unsigned long long selinux_state_static;
    unsigned long long panic_on_warn_static;
    unsigned long long selinux_blob_off;     /* task_security_struct 中 sid 偏移 */

    unsigned long long root_user_static;
    unsigned long long init_user_ns_static;
    unsigned long long init_ucounts_static;
    unsigned long long init_groups_static;

    int cred_compact;            /* 1: 6.1 4字节 usage；0: 6.6/6.12 8字节 usage */
    int need_sgid_euid_fix;      /* 1: 6.1 需要额外 fake_sgid_euid plant */
};

static const struct kprofile kprofiles[] = {
    {
        .name = "OnePlus PLZ110 (6.12.69-android16)",
        .match = "g242e1a07f878",
        .kmi = "android16-6.12",
        .static_timer_site = 0xffffffc0803718f4ULL,
        .timer_site_low21 = 0x1718f4ULL,
        .timer_alloc = 0x100ULL,
        .cred_req = 0xb8ULL,
        .cred_alloc = 0xc0ULL,
        .cred_uid_off = 0x8ULL,
        .off_task_cred = 0x900ULL,
        .copy_process_low21 = 0xe94a4ULL,
        .task_alloc_bytes = 0x1440ULL,
        .selinux_state_static = 0xffffffc082888890ULL,
        .panic_on_warn_static = 0xffffffc0825dade0ULL,
        .selinux_blob_off = 0x8ULL,
        .root_user_static = 0xffffffc082602170ULL,
        .init_user_ns_static = 0xffffffc082601ef8ULL,
        .init_ucounts_static = 0xffffffc082603b08ULL,
        .init_groups_static = 0xffffffc082603638ULL,
        .cred_compact = 0,
        .need_sgid_euid_fix = 0,
    },
    {
        .name = "OnePlus Ace 6T (PLR110, 6.12.69-android16)",
        .match = "g5fd39602326e",
        .kmi = "android16-6.12",
        .static_timer_site = 0xffffffc08035783cULL,
        .timer_site_low21 = 0x15783cULL,
        .timer_alloc = 0x100ULL,
        .cred_req = 0xb8ULL,
        .cred_alloc = 0xc0ULL,
        .cred_uid_off = 0x8ULL,
        .off_task_cred = 0x900ULL,
        .copy_process_low21 = 0xf4320ULL,
        .task_alloc_bytes = 0x1640ULL,
        .selinux_state_static = 0xffffffc082888890ULL,
        .panic_on_warn_static = 0xffffffc0825dade0ULL,
        .selinux_blob_off = 0x8ULL,
        .root_user_static = 0xffffffc082602170ULL,
        .init_user_ns_static = 0xffffffc082601ef8ULL,
        .init_ucounts_static = 0xffffffc082603b08ULL,
        .init_groups_static = 0xffffffc082603638ULL,
        .cred_compact = 0,
        .need_sgid_euid_fix = 0,
    },
    {
        .name = "OnePlus PKX110 (6.6.118-android15)",
        .match = "g9bc34d5b0c79",
        .kmi = "android15-6.6",
        .static_timer_site = 0xffffffc0801a4dfcULL,
        .timer_site_low21 = 0x1a4dfcULL,
        .timer_alloc = 0x108ULL,
        .cred_req = 0xb8ULL,
        .cred_alloc = 0xc0ULL,
        .cred_uid_off = 0x8ULL,
        .off_task_cred = 0x820ULL,
        .copy_process_low21 = 0xab944ULL,
        .task_alloc_bytes = 0x12c0ULL,
        .selinux_state_static = 0xffffffc08239c620ULL,
        .panic_on_warn_static = 0xffffffc08214b2ccULL,
        .selinux_blob_off = 0x0ULL,
        .root_user_static = 0xffffffc08216f6e0ULL,
        .init_user_ns_static = 0xffffffc08216f450ULL,
        .init_ucounts_static = 0xffffffc0821711b0ULL,
        .init_groups_static = 0xffffffc082170c40ULL,
        .cred_compact = 0,
        .need_sgid_euid_fix = 0,
    },
    {
        .name = "OnePlus 13T (6.6.118-android15, gb1422e39c313)",
        .match = "gb1422e39c313",
        .kmi = "android15-6.6",
        .static_timer_site = 0xffffffc0801a652cULL,
        .timer_site_low21 = 0x1a652cULL,
        .timer_alloc = 0x108ULL,
        .cred_req = 0xb8ULL,
        .cred_alloc = 0xc0ULL,
        .cred_uid_off = 0x8ULL,
        .off_task_cred = 0x820ULL,
        .copy_process_low21 = 0xacdb0ULL,
        .task_alloc_bytes = 0x12c0ULL,
        .selinux_state_static = 0xffffffc08239c620ULL,
        .panic_on_warn_static = 0xffffffc08214b2ccULL,
        .selinux_blob_off = 0x0ULL,
        .root_user_static = 0xffffffc08216f830ULL,
        .init_user_ns_static = 0xffffffc08216f5a0ULL,
        .init_ucounts_static = 0xffffffc082171300ULL,
        .init_groups_static = 0xffffffc082170d90ULL,
        .cred_compact = 0,
        .need_sgid_euid_fix = 0,
    },
    {
        .name = "HONOR Magic V5 (6.6.118-android15, ga812a1946391)",
        .match = "ga812a1946391",
        .kmi = "android15-6.6",
        .static_timer_site = 0xffffffc0803b13d4ULL,
        .timer_site_low21 = 0x1b13d4ULL,
        .timer_alloc = 0x108ULL,
        .cred_req = 0xb8ULL,
        .cred_alloc = 0xc0ULL,
        .cred_uid_off = 0x8ULL,
        .off_task_cred = 0x820ULL,
        .copy_process_low21 = 0x1cac20ULL,
        .task_alloc_bytes = 0x12c0ULL,
        .selinux_state_static = 0xffffffc0823ca418ULL,
        .panic_on_warn_static = 0xffffffc08217ae0cULL,
        .selinux_blob_off = 0x0ULL,
        .root_user_static = 0xffffffc08219f228ULL,
        .init_user_ns_static = 0xffffffc08219ef98ULL,
        .init_ucounts_static = 0xffffffc0821a0cf8ULL,
        .init_groups_static = 0xffffffc0821a0788ULL,
        .cred_compact = 0,
        .need_sgid_euid_fix = 0,
    },
    {
        .name = "OPPO Find X7 (6.1.157-android14-11-o-ga8ed1c96e9fd)",
        .match = "ga8ed1c96e9fd",
        .kmi = "android14-6.1",
        .static_timer_site = 0xffffffc00859c1dcULL,
        .timer_site_low21 = 0x19c1dcULL,
        .timer_alloc = 0x108ULL,
        .cred_req = 0xb0ULL,
        .cred_alloc = 0xc0ULL,
        .cred_uid_off = 0x4ULL,
        .off_task_cred = 0x838ULL,
        .copy_process_low21 = 0x1ce0dcULL,
        .task_alloc_bytes = 0x12c0ULL,
        .selinux_state_static = 0xffffffc00a27d0a8ULL,
        .panic_on_warn_static = 0xffffffc00a02b2c8ULL,
        .selinux_blob_off = 0x0ULL,
        .root_user_static = 0xffffffc00a050d40ULL,
        .init_user_ns_static = 0xffffffc00a050ab0ULL,
        .init_ucounts_static = 0xffffffc00a0525c8ULL,
        .init_groups_static = 0xffffffc00a052060ULL,
        .cred_compact = 1,
        .need_sgid_euid_fix = 1,
    },
    {
        .name = "OPPO Find X7 (6.1.157-android14-11-o-g2d576b643492)",
        .match = "g2d576b643492",
        .kmi = "android14-6.1",
        .static_timer_site = 0xffffffc00859ab50ULL,
        .timer_site_low21 = 0x19ab50ULL,
        .timer_alloc = 0x108ULL,
        .cred_req = 0xb0ULL,
        .cred_alloc = 0xc0ULL,
        .cred_uid_off = 0x4ULL,
        .off_task_cred = 0x838ULL,
        .copy_process_low21 = 0x1cc10cULL,
        .task_alloc_bytes = 0x12c0ULL,
        .selinux_state_static = 0xffffffc00a27cf28ULL,
        .panic_on_warn_static = 0xffffffc00a02b2c8ULL,
        .selinux_blob_off = 0x0ULL,
        .root_user_static = 0xffffffc00a050d40ULL,
        .init_user_ns_static = 0xffffffc00a050ab0ULL,
        .init_ucounts_static = 0xffffffc00a0525c8ULL,
        .init_groups_static = 0xffffffc00a052060ULL,
        .cred_compact = 1,
        .need_sgid_euid_fix = 1,
    },
    {
        .name = "Xiaomi MIX Fold 4 (6.1.157-android14, goku)",
        .match = "g5655d633b31a",
        .kmi = "android14-6.1",
        .static_timer_site = 0xffffffc0081b16dcULL,
        .timer_site_low21 = 0x1b16dcULL,
        .timer_alloc = 0x108ULL,
        .cred_req = 0xb0ULL,
        .cred_alloc = 0xc0ULL,
        .cred_uid_off = 0x4ULL,
        .off_task_cred = 0x838ULL,
        .copy_process_low21 = 0x0b7f40ULL,
        .task_alloc_bytes = 0x12c0ULL,
        .selinux_state_static = 0xffffffc00a35b4f8ULL,
        .panic_on_warn_static = 0xffffffc00a10ae0cULL,
        .selinux_blob_off = 0x0ULL,
        .root_user_static = 0xffffffc00a131c20ULL,
        .init_user_ns_static = 0xffffffc00a131990ULL,
        .init_ucounts_static = 0xffffffc00a1334d8ULL,
        .init_groups_static = 0xffffffc00a132f40ULL,
        .cred_compact = 1,
        .need_sgid_euid_fix = 1,
    },
};

#endif /* TIMER_PROFILES_H */
