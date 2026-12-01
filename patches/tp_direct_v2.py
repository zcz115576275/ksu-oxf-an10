#!/usr/bin/env python3
# tp_direct_v2.py — hd6-v2: 清除 trace handler 里全部内联 task_struct/cred 解引用
# 根因 (hd6 panic 实证): 华为闭源内核的 task_struct 布局 ≠ opensource 头文件
#   编译期 cred=+0x7b0 (NULL) vs 运行时验证 cred=+0x800 (route2 facts)
# 原则: 模块内只允许内核 API 调用 (内核用自己的布局编译, 天然安全);
#       必要的 uid 读取走 route2 运行时验证偏移 + NULL 守卫
import os

ROOT = "/root/ksu330/kernel"

def read(p):
    return open(os.path.join(ROOT, p), encoding="utf-8").read()

def write(p, s):
    open(os.path.join(ROOT, p), "w", encoding="utf-8", newline="\n").write(s)

def replace_once(src, old, new, tag):
    if old not in src:
        if new[:50] in src:
            print(f"  [{tag}] already applied")
            return src
        raise RuntimeError(f"anchor missing for {tag}: {old[:70]!r}")
    print(f"  [{tag}] patched")
    return src.replace(old, new, 1)

src = read("hook/syscall_event_bridge.c")

# ---------- 1) 安全 uid 读取器 (route2 运行时验证偏移 + NULL 守卫) ----------
anchor = "static const char tp_su_path[] = \"/system/bin/su\";"
helper = anchor + '''

/*
 * OXF-V2: safe current-uid reader.
 * The shipped kernel's task_struct layout differs from the opensource
 * headers (hd6 panic: compile-time cred offset 0x7b0 held NULL while the
 * runtime-verified cred lives at +0x800 — see route3_ksu/ROOT_CAUSE_HKIP.md
 * and minartex/facts.md). NEVER dereference task_struct/cred through
 * compile-time offsets here; use the runtime-verified offsets with NULL
 * guards, or prefer kernel APIs which carry their own layout.
 */
static uid_t tp_current_uid_safe(void)
{
    struct task_struct *t = current;
    struct cred *c;

    if (unlikely(!t))
        return 0xFFFFFFFFu;
    /* runtime-verified task->cred offset (route2 disasm on this device) */
    c = *(struct cred **)((char *)t + 0x800);
    if (unlikely(!c))
        return 0xFFFFFFFFu;
    /* standard cred prologue: usage(+0) atomic, uid(+4) */
    return *(uid_t *)((char *)c + 0x04);
}'''
src = replace_once(src, anchor, helper, "safe-uid-reader")

# ---------- 2) execve handler: 允许名单门改用安全 uid ----------
old_gate = '''    if (!execveat || ((int)PT_REGS_PARM1(regs) == AT_FDCWD && (int)PT_REGS_PARM5(regs) == 0)) {
        if (ksu_is_allow_uid_for_current(current_uid().val) &&
            memcmp(path, tp_su_path, sizeof(tp_su_path)) == 0) {
            pr_info("tp: su redirect for uid=%d pid=%d\\n", current_uid().val, current->pid);
            ksu_tp_redirect_su(regs, argv_user, execveat ? PT_REGS_SYSCALL_PARM4(regs) : PT_REGS_PARM3(regs));
        }
    }'''
new_gate = '''    if (!execveat || ((int)PT_REGS_PARM1(regs) == AT_FDCWD && (int)PT_REGS_PARM5(regs) == 0)) {
        uid_t cuid = tp_current_uid_safe();
        if (ksu_is_allow_uid_for_current(cuid) &&
            memcmp(path, tp_su_path, sizeof(tp_su_path)) == 0) {
            pr_info("tp: su redirect for uid=%d pid=%d\\n", cuid, current->pid);
            ksu_tp_redirect_su(regs, argv_user, execveat ? PT_REGS_SYSCALL_PARM4(regs) : PT_REGS_PARM3(regs));
        }
    }'''
src = replace_once(src, old_gate, new_gate, "execve-gate")

# ---------- 3) setresuid handler: 去 current_uid / seccomp.filter 解引用 / umount ----------
old_sr = '''void __nocfi ksu_tp_handle_setresuid(struct pt_regs *regs)
{
    uid_t old_uid = current_uid().val;
    uid_t ruid = (uid_t)PT_REGS_PARM1(regs);
    uid_t euid = (uid_t)PT_REGS_PARM2(regs);
    uid_t suid = (uid_t)PT_REGS_PARM3(regs);

    if (unlikely(is_uid_manager(euid) || is_uid_manager(ruid) || is_uid_manager(suid))) {
        spin_lock_irq(&current->sighand->siglock);
        ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
        ksu_set_task_tracepoint_flag(current);
        spin_unlock_irq(&current->sighand->siglock);
        pr_info("tp: install fd for manager: %d\\n", euid);
        ksu_install_fd();
        return;
    }

    if (ksu_is_allow_uid_for_current(euid)) {
        if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {
            spin_lock_irq(&current->sighand->siglock);
            ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
            spin_unlock_irq(&current->sighand->siglock);
        }
        ksu_set_task_tracepoint_flag(current);
    } else {
        ksu_clear_task_tracepoint_flag_if_needed(current);
    }

    ksu_handle_umount(old_uid, euid);
}'''
new_sr = '''void __nocfi ksu_tp_handle_setresuid(struct pt_regs *regs)
{
    /* OXF-V2: no current_cred()/seccomp.filter derefs (layout mismatch, hd6 panic).
     * Manager detection works purely from the syscall arguments; the reboot
     * seccomp-cache patch and kernel-umount are deferred (secondary features). */
    uid_t ruid = (uid_t)PT_REGS_PARM1(regs);
    uid_t euid = (uid_t)PT_REGS_PARM2(regs);
    uid_t suid = (uid_t)PT_REGS_PARM3(regs);

    if (unlikely(is_uid_manager(euid) || is_uid_manager(ruid) || is_uid_manager(suid))) {
        ksu_set_task_tracepoint_flag(current);
        pr_info("tp: install fd for manager: %d\\n", euid);
        ksu_install_fd();
        return;
    }

    if (ksu_is_allow_uid_for_current(euid))
        ksu_set_task_tracepoint_flag(current);
    else
        ksu_clear_task_tracepoint_flag_if_needed(current);
}'''
src = replace_once(src, old_sr, new_sr, "setresuid-v2")

write("hook/syscall_event_bridge.c", src)

# ---------- 4) 检查 ksu_install_fd 内部是否还有内联解引用 ----------
sc = read("supercall/supercall.c")
import re
danger = [m for m in re.finditer(r"current->(?!sighand)", sc)]
print(f"  [check] supercall.c 'current->' 直接解引用次数: {len(danger)} (须人工核对 task_work_add 等 API 用法)")
for m in danger[:8]:
    line_no = sc[:m.start()].count("\n") + 1
    line = sc.splitlines()[line_no-1].strip()
    print(f"    L{line_no}: {line[:90]}")

print("TP_DIRECT_V2 APPLIED")
