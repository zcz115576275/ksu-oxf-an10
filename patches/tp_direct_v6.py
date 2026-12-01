#!/usr/bin/env python3
# tp_direct_v6.py — supercall 路径全面布局安全化
# 1) include/tp_safe.h: 运行时验证偏移的安全 uid/euid 读取器
# 2) dispatch.c + perm.c + manager_identity.h: current_uid/current_euid → 安全读取器
# 3) do_set_init_pgrp 门禁 (group_leader 布局雷)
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

# ---------- 1) tp_safe.h ----------
tp_safe_h = '''#ifndef __KSU_H_TP_SAFE
#define __KSU_H_TP_SAFE

#include <linux/types.h>
#include <linux/sched.h>
#include <linux/cred.h>

/*
 * OXF route3: runtime-verified offsets for the SHIPPED kernel
 * (route2 disasm on OXF-AN10 5.10.43; minartex/facts.md):
 *   task->cred = +0x800  (compile-time headers say 0x7b0 — WRONG:
 *   Huawei's closed patches shift task_struct, so NEVER deref
 *   task fields through compile-time offsets in this module)
 *   cred->uid      = +0x04
 *   cred->euid     = +0x14
 *   (cred->cap_effective = +0x38 confirmed by the working exploit writes,
 *   which pins the cred internal layout to the standard non-debug form)
 *
 * Kernel APIs (prepare_creds/commit_creds/filp_open-safe parts) carry their
 * own layout — always prefer them over inline derefs.
 */
static inline uid_t tp_safe_uid(void)
{
    struct task_struct *t = current;
    struct cred *c;

    if (unlikely(!t))
        return 0xFFFFFFFFu;
    c = *(struct cred **)((char *)t + 0x800);
    if (unlikely(!c))
        return 0xFFFFFFFFu;
    return *(uid_t *)((char *)c + 0x04);
}

static inline uid_t tp_safe_euid(void)
{
    struct task_struct *t = current;
    struct cred *c;

    if (unlikely(!t))
        return 0xFFFFFFFFu;
    c = *(struct cred **)((char *)t + 0x800);
    if (unlikely(!c))
        return 0xFFFFFFFFu;
    return *(uid_t *)((char *)c + 0x14);
}

#endif /* __KSU_H_TP_SAFE */
'''
write("include/tp_safe.h", tp_safe_h)
print("  [tp_safe.h] written")

# ---------- 2) dispatch.c ----------
src = read("supercall/dispatch.c")
old_inc = '#include "supercall/supercall.h"'
if "tp_safe.h" not in src:
    src = replace_once(src, old_inc, old_inc + '\n#include "tp_safe.h"', "dispatch-inc")

src = replace_once(src, "    __u32 audit_uid = current_uid().val;\n    __u32 audit_euid = current_euid().val;",
                   "    __u32 audit_uid = tp_safe_uid();\n    __u32 audit_euid = tp_safe_euid();", "grant-root-audit")

src = replace_once(src, 'pr_info("ksu ioctl: cmd=0x%x from uid=%d\\n", cmd, current_uid().val);',
                        'pr_info("ksu ioctl: cmd=0x%x from uid=%d\\n", cmd, tp_safe_uid());', "ioctl-log")

src = replace_once(src, 'pr_warn("ksu ioctl: permission denied for cmd=0x%x uid=%d\\n", cmd, current_uid().val);',
                        'pr_warn("ksu ioctl: permission denied for cmd=0x%x uid=%d\\n", cmd, tp_safe_uid());', "ioctl-warn")

# do_set_init_pgrp 门禁
old_pgrp = '''static int do_set_init_pgrp(void __user *arg)
{
    int err;'''
new_pgrp = '''static int do_set_init_pgrp(void __user *arg)
{
    /* OXF-V6: gated — current->group_leader deref at compile-time offsets is
     * a landmine on the shipped kernel (task_struct layout mismatch). */
    return -EPERM;
    int err;'''
src = replace_once(src, old_pgrp, new_pgrp, "pgrp-gate")
write("supercall/dispatch.c", src)

# ---------- 3) perm.c ----------
src = read("supercall/perm.c")
old_inc = '#include "manager/manager_identity.h"'
if "tp_safe.h" not in src:
    src = replace_once(src, old_inc, old_inc + '\n#include "tp_safe.h"', "perm-inc")
src = replace_once(src, "    return current_uid().val == 0;", "    return tp_safe_uid() == 0;", "only_root")
src = replace_once(src, "    return current_uid().val == 0 || is_manager();",
                      "    return tp_safe_uid() == 0 || is_manager();", "manager_or_root")
src = replace_once(src, "    return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);",
                      "    return is_manager() || ksu_is_allow_uid_for_current(tp_safe_uid());", "allowed_for_su")
write("supercall/perm.c", src)

# ---------- 4) manager_identity.h: is_manager 用安全读取器 ----------
src = read("manager/manager_identity.h")
old_m = "    return unlikely(ksu_manager_appid == current_uid().val % KSU_PER_USER_RANGE);"
new_m = "    return unlikely(ksu_manager_appid == tp_safe_uid() % KSU_PER_USER_RANGE);"
src = replace_once(src, old_m, new_m, "is_manager")
if "tp_safe.h" not in src:
    src = src.replace("#include <linux/cred.h>", "#include <linux/cred.h>\n#include \"tp_safe.h\"", 1)
write("manager/manager_identity.h", src)

# ---------- 5) 全仓扫雷: 活路径残留 ----------
import re
print("  [扫雷] 剩余 current_uid/current_cred (活路径):")
for f in ["supercall/dispatch.c", "supercall/perm.c", "supercall/supercall.c",
          "manager/manager_identity.h", "hook/syscall_event_bridge.c", "hook/setuid_hook.c"]:
    try:
        s = read(f)
    except Exception:
        continue
    for m in re.finditer(r"current_uid\(\)|current_euid\(\)|current_cred\(\)", s):
        line_no = s[:m.start()].count("\n") + 1
        line = s.splitlines()[line_no-1].strip()[:80]
        print(f"    {f}:L{line_no}: {line}")

print("TP_DIRECT_V6 APPLIED")
