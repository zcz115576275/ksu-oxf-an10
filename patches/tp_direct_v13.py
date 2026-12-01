#!/usr/bin/env python3
# v13: UAPI_VERSION 2 -> 5 对齐 Manager v3.3.1 期望
# Manager 按 UAPI 版本决定是否渲染完整 UI (底部导航栏)
# 核心命令 ID 不变, 新增命令缺失时 Manager 优雅降级
import os

p = "/root/ksu330/uapi/supercall.h"
src = open(p, encoding="utf-8").read()
old = "static const __u32 KERNEL_SU_UAPI_VERSION = 2;"
new = """/* OXF-V13: report UAPI 5 to match Manager v3.3.1 (32680-5).
 * Command IDs for the core supercalls are unchanged since UAPI 2, so the
 * Manager's calls still land on our handlers; only its newest commands
 * would return -EINVAL and degrade gracefully. */
static const __u32 KERNEL_SU_UAPI_VERSION = 5;"""
if old in src:
    src = src.replace(old, new, 1)
    open(p, "w", encoding="utf-8", newline="\n").write(src)
    print("  [v13] UAPI_VERSION 2 -> 5")
else:
    print("  [v13] anchor not found!")
