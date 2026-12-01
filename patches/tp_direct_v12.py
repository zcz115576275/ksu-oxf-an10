#!/usr/bin/env python3
# v12: flags = LKM | MANAGER(dynamic) | LATE_LOAD = 7 for manager calls
# Manager 需要 MANAGER bit 才显示工作中; LATE_LOAD 对齐官方 -5 变体
import os

p = "/root/ksu330/kernel/supercall/dispatch.c"
src = open(p, encoding="utf-8").read()
old = """    /* OXF-V11: match the official LKM variant exactly — flags=5 (LKM|LATE_LOAD).
     * The Manager renders the full UI (bottom nav) only when version+flags
     * match its own build (32680-5). We did run the late-load stages via ksud. */
    cmd.flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD;"""
new = """    /* OXF-V12: LKM|LATE_LOAD always; MANAGER bit when caller is manager.
     * Manager requires the MANAGER bit to show working state; LATE_LOAD
     * aligns the variant digit with the official 32680-5 build. */
    cmd.flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD;
    if (is_manager())
        cmd.flags |= KSU_GET_INFO_FLAG_MANAGER;"""
if old in src:
    src = src.replace(old, new, 1)
    open(p, "w", encoding="utf-8", newline="\n").write(src)
    print("  [v12] flags=5|MANAGER applied")
else:
    print("  [v12] anchor not found!")
