#!/usr/bin/env python3
# tp_direct_v9.py — execve auto-root 加入 shell uid (2000)
# su 文件由 overlayfs 提供 (/system/bin/su = root shell 脚本)
# shell (uid 2000) exec su → tp handler → lean escape (root cred) → 脚本以 root 跑 → id = uid 0
import os, re

ROOT = "/root/ksu330/kernel"

def read(p):
    return open(os.path.join(ROOT, p), encoding="utf-8").read()

def write(p, s):
    open(os.path.join(ROOT, p), "w", encoding="utf-8", newline="\n").write(s)

src = read("hook/syscall_event_bridge.c")

old = "if (unlikely(is_uid_manager(uid) || ksu_is_allow_uid_for_current(uid))) {"
new = "if (unlikely(is_uid_manager(uid) || ksu_is_allow_uid_for_current(uid) || uid == 2000)) {"
if old in src:
    src = src.replace(old, new, 1)
    print("  [uid2000] shell auto-root added")
elif "uid == 2000" in src:
    print("  [uid2000] already present")
else:
    raise RuntimeError("auto-root condition not found")

write("hook/syscall_event_bridge.c", src)
print("TP_DIRECT_V9 APPLIED")
