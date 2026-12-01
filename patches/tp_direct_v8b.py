#!/usr/bin/env python3
# tp_direct_v8b.py — 修正版
import os, re

ROOT = "/root/ksu330/kernel"

def read(p):
    return open(os.path.join(ROOT, p), encoding="utf-8").read()

def write(p, s):
    open(os.path.join(ROOT, p), "w", encoding="utf-8", newline="\n").write(s)

src = read("hook/syscall_event_bridge.c")

# ---------- 1) execve handler 替换 ----------
start = "void __nocfi ksu_tp_handle_execve(struct pt_regs *regs, bool execveat)"
end = "void __nocfi ksu_tp_handle_setresuid(struct pt_regs *regs)"
new_exec = '''/* OXF-V8b: execve handler — PURE uid-based root application.
 * NO user-memory reads (strncpy_from_user EFAULTs on part of the address
 * space from the tracepoint context). Manager uid / allowlisted uid ->
 * lean escape (cred writes + commit_creds, runtime-verified offsets)
 * BEFORE the real execve -> the process runs as root.
 * This is the original KSU allowlist auto-root model. */
void __nocfi ksu_tp_handle_execve(struct pt_regs *regs, bool execveat)
{
    uid_t uid = tp_safe_uid();

    if (unlikely(uid == 0xFFFFFFFFu))
        return;

    if (unlikely(is_uid_manager(uid) || ksu_is_allow_uid_for_current(uid))) {
        int ret = ksu_tp_escape_root_lean();
        pr_info("tp: execve auto-root uid=%u ret=%d pid=%d\\n", uid, ret, current->pid);
    }
}

'''
i1 = src.find(start)
i2 = src.find(end)
if i1 < 0 or i2 < 0:
    raise RuntimeError("execve fn range not found")
src = src[:i1] + new_exec + src[i2:]
print("  [execve-v8b] replaced")

# ---------- 2) setresuid handler 替换 ----------
start2 = "void __nocfi ksu_tp_handle_setresuid(struct pt_regs *regs)"
old_sr_start = src.find(start2)
body_end = src.find("\n}\n", old_sr_start)
if old_sr_start < 0 or body_end < 0:
    raise RuntimeError("setresuid fn not found")
new_sr = '''void __nocfi ksu_tp_handle_setresuid(struct pt_regs *regs)
{
    /* OXF-V8b: manager fd install only. No cred derefs, no umount, no
     * seccomp cache — all layout-dependent, all deferred. */
    uid_t ruid = (uid_t)PT_REGS_PARM1(regs);
    uid_t euid = (uid_t)PT_REGS_PARM2(regs);
    uid_t suid = (uid_t)PT_REGS_PARM3(regs);

    if (unlikely(is_uid_manager(euid) || is_uid_manager(ruid) || is_uid_manager(suid))) {
        ksu_set_task_tracepoint_flag(current);
        pr_info("tp: install fd for manager: %d\\n", euid);
        ksu_install_fd();
        return;
    }
}
'''
src = src[:old_sr_start] + new_sr + src[body_end+3:]
print("  [setresuid-v8b] replaced")

# ---------- 3) 删 stat/faccessat case ----------
old_sw = """    case __NR_newfstatat:
    case __NR_faccessat:
        ksu_tp_sucompat_path_check(regs);
        break;
"""
if old_sw in src:
    src = src.replace(old_sw, "", 1)
    print("  [stat-case] dropped")
else:
    print("  [stat-case] not found (ok if already gone)")

write("hook/syscall_event_bridge.c", src)

# ---------- 4) 扫雷: tp 活路径 ----------
live_start = src.find("OXF-V8b: execve handler")
live = src[live_start:] if live_start >= 0 else src
danger = []
for m in re.finditer(r"strncpy_from_user|copy_from_user|current_cred\(\)|current_uid\(\)|current->cred|current->mm|ksu_handle_umount|ksu_seccomp", live):
    line_no = live[:m.start()].count("\n") + 1
    line = live.splitlines()[line_no-1].strip()[:80]
    danger.append(f"    +{line_no}: {line}")
print("  [扫雷] tp 活路径残留:")
if not danger:
    print("    (无 — 干净)")
for d in danger:
    print(d)

print("TP_DIRECT_V8B APPLIED")
