#!/usr/bin/env python3
# tp_direct_v5.py — su 重定向去 filp_open 化:
#   escape_with_root_profile (纯 API) + ksud_user_path (用户栈下方写路径串, copy_to_user)
#   + x0 改写 → 真实 execve 直接执行 /data/adb/ksud
#   无 filp_open / 无 fd / 无 execveat 切换 → tracepoint 上下文零内核对象触碰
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

# ---------- 1) sucompat: ksud_user_path 导出 ----------
src = read("feature/sucompat.c")
old = "static char __user *ksud_user_path(void)"
new = "char __user *ksud_user_path(void)"
src = replace_once(src, old, new, "ksud_user_path-export")
write("feature/sucompat.c", src)

src = read("feature/sucompat.h")
old = "char __user *empty_user_path(void);"
new = "char __user *empty_user_path(void);\nchar __user *ksud_user_path(void);"
src = replace_once(src, old, new, "sucompat.h-decl")
write("feature/sucompat.h", src)

# ---------- 2) bridge: 重写 redirect 为纯参数改写版 ----------
src = read("hook/syscall_event_bridge.c")

old_redirect = '''static void ksu_tp_redirect_su(struct pt_regs *regs, const char __user *const __user *argv_user,
                               unsigned long envp)
{
    int tmp_fd;
    struct file *ksud_file;
    const struct cred *old_cred;

    tmp_fd = get_unused_fd_flags(O_CLOEXEC);
    if (tmp_fd < 0) {
        pr_err("tp: alloc tmp fd err: %d\\n", tmp_fd);
        return;
    }

    old_cred = override_creds(ksu_cred);
    ksud_file = filp_open(KSUD_PATH, O_PATH, 0);
    revert_creds(old_cred);
    if (IS_ERR(ksud_file)) {
        pr_err("tp: open ksud err: %ld\\n", PTR_ERR(ksud_file));
        put_unused_fd(tmp_fd);
        return;
    }
    fd_install(tmp_fd, ksud_file);

    // execve(file, argv, environ) -> execveat(fd, "", argv, environ, AT_EMPTY_PATH)
    regs->__PT_PARM5_REG = AT_EMPTY_PATH;
    regs->__PT_SYSCALL_PARM4_REG = envp;
    regs->__PT_PARM3_REG = (unsigned long)argv_user;
    regs->__PT_PARM2_REG = (unsigned long)empty_user_path();
    regs->__PT_PARM1_REG = (unsigned long)tmp_fd;

    escape_with_root_profile();

    regs->syscallno = __NR_execveat;
    pr_info("tp: su redirect done pid=%d\\n", current->pid);
}'''

new_redirect = '''/* OXF-V5: the redirect is PURE argument rewriting.
 * filp_open (any path walk) from the tracepoint context BUGs on this
 * kernel (hd6v4 panic: generic_permission CFI/BUG trap) — so the ksud
 * fd dance is gone. Instead: upgrade the cred (kernel APIs only) and
 * rewrite x0 to a user-stack-resident copy of the ksud path. The REAL
 * execve then executes /data/adb/ksud through its ORIGINAL table entry
 * with the upgraded credentials. Zero kernel-object touching. */
static void ksu_tp_redirect_su(struct pt_regs *regs)
{
    char __user *ksud_p = ksud_user_path();
    if (unlikely(!ksud_p)) {
        pr_err("tp: ksud_user_path failed\\\\n");
        return;
    }

    escape_with_root_profile();

    // execve("/system/bin/su", argv, envp) -> execve("/data/adb/ksud", argv, envp)
    regs->__PT_PARM1_REG = (unsigned long)ksud_p;
    pr_info("tp: su redirect done pid=%d\\\\n", current->pid);
}'''

src = replace_once(src, old_redirect, new_redirect, "redirect-v5")

# ---------- 3) redirect 调用点: 去掉 argv/envp 参数 ----------
old_call = '''        if (memcmp(path, tp_su_path, sizeof(tp_su_path)) == 0) {
            pr_info("tp: su redirect pid=%d\\\\n", current->pid);
            ksu_tp_redirect_su(regs, argv_user, execveat ? PT_REGS_SYSCALL_PARM4(regs) : PT_REGS_PARM3(regs));
        }'''
new_call = '''        if (memcmp(path, tp_su_path, sizeof(tp_su_path)) == 0) {
            pr_info("tp: su redirect pid=%d\\\\n", current->pid);
            ksu_tp_redirect_su(regs);
        }'''
src = replace_once(src, old_call, new_call, "redirect-call")

write("hook/syscall_event_bridge.c", src)

# ---------- 4) 扫雷: handler 里残留的指针型解引用 ----------
import re
# 只扫活代码: ksu_tp_ 前缀的函数体
in_tp = False
danger = []
for ln, line in enumerate(src.splitlines(), 1):
    if "ksu_tp_handle" in line or "ksu_tp_redirect" in line:
        in_tp = True
    if in_tp and re.search(r"current_(uid|cred)\(\)|current->(cred|mm|files|seccomp|sighand)", line):
        danger.append((ln, line.strip()[:90]))
print("  [扫雷] tp handler 内残留指针解引用:")
if not danger:
    print("    (无)")
for ln, line in danger:
    print(f"    L{ln}: {line}")

print("TP_DIRECT_V5 APPLIED")
