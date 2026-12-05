#!/usr/bin/env python3
# tp_direct_v18_softreboot.py
#
# 修复与优化:
# 1. [核心修复] 移除 OXF-V15 在 execve 中对所有 uid==0 进程无差别塞 [ksu_driver] fd 的逻辑，
#    根治软重启时 zygote64 被塞入 fd 3 (anon_inode:[ksu_driver]) -> forkSystemServer
#    FileDescriptorInfo::CreateFromFd Unsupported st_mode -> SIGABRT x4 -> BFM 硬复位。
# 2. [核心替代] 在 sys_enter tracepoint 中直接接管 __NR_reboot (KSU_INSTALL_MAGIC1/2)，
#    按官方协议通过 TWA_RESUME task_work 安装 fd 并写回 *arg4，替代本机不可用的 reboot kprobe。
# 3. [稳定性] supercall.c 中 reboot_kp 的 register/unregister_kprobe 加 #ifdef CONFIG_KPROBES 守卫，
#    消除加载报错 (-38) 和 rmmod 时的卸载隐患；copy_to_user 失败路径增加 fd >= 0 守卫。
# 4. [性能/日志] ksu_tp_handle_execve 中若 tp_safe_euid() == 0 提前跳过 escape；
#    高频 execve auto-root 日志改为 pr_info_ratelimited 防止刷爆 dmesg。

import os

ROOT = "/root/ksu330/kernel"


def read(rel):
    with open(os.path.join(ROOT, rel), "r", encoding="utf-8") as f:
        return f.read()


def write(rel, content):
    with open(os.path.join(ROOT, rel), "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


# 1) supercall/supercall.h: 声明 ksu_tp_handle_reboot
p = "supercall/supercall.h"
src = read(p)
if "ksu_tp_handle_reboot" not in src:
    anchor = "int ksu_install_fd(void);"
    assert anchor in src, f"anchor not found in {p}"
    rep = (
        "struct pt_regs;\n"
        "int ksu_install_fd(void);\n"
        "void ksu_tp_handle_reboot(struct pt_regs *regs);"
    )
    src = src.replace(anchor, rep, 1)
    write(p, src)
    print(f"  [ok] {p}: declared ksu_tp_handle_reboot")
else:
    print(f"  [skip] {p}: already patched")


# 2) supercall/supercall.c: 导出 ksu_tp_handle_reboot + CONFIG_KPROBES 守卫 + fd>=0 守卫
p = "supercall/supercall.c"
src = read(p)

old_tw = """    if (copy_to_user(tw->outp, &fd, sizeof(fd))) {
        pr_err("install ksu fd reply err\\n");
        ksu_close_fd(fd);
    }"""
new_tw = """    if (copy_to_user(tw->outp, &fd, sizeof(fd))) {
        pr_err("install ksu fd reply err\\n");
        if (fd >= 0)
            ksu_close_fd(fd);
    }"""
if old_tw in src:
    src = src.replace(old_tw, new_tw, 1)
    print(f"  [ok] {p}: guarded ksu_close_fd(fd >= 0)")

if "ksu_tp_handle_reboot" not in src:
    anchor = "static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)"
    assert anchor in src, f"anchor not found in {p}"
    tp_reboot_fn = """/* OXF-V18: tracepoint-direct reboot magic handler (replaces kprobe when
 * CONFIG_KPROBES is unavailable). Reads only syscall arg registers. */
void __nocfi ksu_tp_handle_reboot(struct pt_regs *regs)
{
    int magic1 = (int)PT_REGS_PARM1(regs);
    int magic2 = (int)PT_REGS_PARM2(regs);

    if (unlikely(magic1 == (int)KSU_INSTALL_MAGIC1 &&
                 magic2 == (int)KSU_INSTALL_MAGIC2)) {
        struct ksu_install_fd_tw *tw;
        unsigned long arg4 = (unsigned long)PT_REGS_SYSCALL_PARM4(regs);

        tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (!tw)
            return;

        tw->outp = (int __user *)arg4;
        tw->cb.func = ksu_install_fd_tw_func;

        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("tp: install fd add task_work failed\\n");
        }
    }
}

#ifdef CONFIG_KPROBES
"""
    src = src.replace(anchor, tp_reboot_fn + anchor, 1)

    old_init = """void __init ksu_supercalls_init(void)
{
    int rc;

    ksu_supercall_dump_commands();

    rc = register_kprobe(&reboot_kp);
    if (rc) {
        pr_err("reboot kprobe failed: %d\\n", rc);
    } else {
        pr_info("reboot kprobe registered successfully\\n");
    }
}

void __exit ksu_supercalls_exit(void)
{
    unregister_kprobe(&reboot_kp);
    ksu_supercall_cleanup_state();
}"""
    new_init = """#endif /* CONFIG_KPROBES */

void __init ksu_supercalls_init(void)
{
    ksu_supercall_dump_commands();

#ifdef CONFIG_KPROBES
    {
        int rc = register_kprobe(&reboot_kp);
        if (rc) {
            pr_err("reboot kprobe failed: %d\\n", rc);
        } else {
            pr_info("reboot kprobe registered successfully\\n");
        }
    }
#else
    pr_info("OXF-V18: reboot magic handled via sys_enter tracepoint\\n");
#endif
}

void __exit ksu_supercalls_exit(void)
{
#ifdef CONFIG_KPROBES
    unregister_kprobe(&reboot_kp);
#endif
    ksu_supercall_cleanup_state();
}"""
    assert old_init in src, f"init/exit block not found in {p}"
    src = src.replace(old_init, new_init, 1)
    write(p, src)
    print(f"  [ok] {p}: added ksu_tp_handle_reboot + CONFIG_KPROBES guards")
else:
    print(f"  [skip] {p}: already patched")


# 3) hook/syscall_hook_manager.c: switch(id) 增加 case __NR_reboot
p = "hook/syscall_hook_manager.c"
src = read(p)
if "ksu_tp_handle_reboot" not in src:
    inc_anchor = '#include "hook/syscall_event_bridge.h"'
    assert inc_anchor in src, f"include anchor not found in {p}"
    src = src.replace(
        inc_anchor,
        inc_anchor + '\n#include "supercall/supercall.h"',
        1,
    )

    sw_anchor = """    case __NR_setresuid:
        ksu_tp_handle_setresuid(regs);
        break;"""
    assert sw_anchor in src, f"switch anchor not found in {p}"
    sw_rep = sw_anchor + """
    case __NR_reboot:
        ksu_tp_handle_reboot(regs);
        break;"""
    src = src.replace(sw_anchor, sw_rep, 1)
    write(p, src)
    print(f"  [ok] {p}: wired __NR_reboot -> ksu_tp_handle_reboot")
else:
    print(f"  [skip] {p}: already patched")


# 4) hook/syscall_event_bridge.c: 去掉 OXF-V15 无差别 uid==0 塞 fd，优化 execve
p = "hook/syscall_event_bridge.c"
src = read(p)

start_mark = "static void ksu_tp_fd_taskwork(struct callback_head *cb);"
end_mark = "void __nocfi ksu_tp_handle_setresuid(struct pt_regs *regs)"
i1 = src.find(start_mark)
i2 = src.find(end_mark)
if i1 >= 0 and i2 > i1:
    new_exec = """/* OXF-V18: execve handler — pure uid-based auto-root without indiscriminate
 * uid==0 fd injection (which leaked anon_inode:[ksu_driver] into zygote64 on
 * soft reboot and triggered FileDescriptorInfo::CreateFromFd SIGABRT x4 -> BFM
 * hard reset). Supercall fd for root tools is now handed out on demand via
 * __NR_reboot magic in ksu_tp_handle_reboot(). */
void __nocfi ksu_tp_handle_execve(struct pt_regs *regs, bool execveat)
{
    uid_t uid = tp_safe_uid();

    if (unlikely(uid == 0xFFFFFFFFu || uid == 0))
        return;

    if (unlikely(is_uid_manager(uid) || ksu_is_allow_uid_for_current(uid) || uid == 2000)) {
        if (tp_safe_euid() != 0) {
            int ret = ksu_tp_escape_root_lean();
            pr_info_ratelimited("tp: execve auto-root uid=%u ret=%d pid=%d\\n",
                                uid, ret, current->pid);
        }
    }
}

"""
    src = src[:i1] + new_exec + src[i2:]
    write(p, src)
    print(f"  [ok] {p}: removed uid==0 fd leak, added euid==0 fastpath + ratelimited log")
else:
    print(f"  [skip] {p}: OXF-V15 block not found (already patched?)")

print("TP_DIRECT_V18_SOFTREBOOT APPLIED")
