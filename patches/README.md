# 补丁链说明

`patches/` 里的 Python 脚本是对 KernelSU 内核模块源码的**锚点式增量补丁**（每个脚本内含 old/new 对照，`python3 tp_direct_vN.py` 直接回放）。按下列顺序在干净的 KernelSU 源码树上执行。

> 这些脚本按时间顺序记录了真实开发迭代（每次一个根因），保留原始编号便于对照文档里的故事线。最终状态 = v18。

## 回放顺序与目的

| 顺序 | 脚本 | 目的 |
|---|---|---|
| 1 | `tp_direct_v2.py` | tracepoint execve/setresuid handler 落地；引入运行时验证偏移读取器；移除全部内联 cred 解引用（修 v1 panic）|
| 2 | `tp_direct_v5.py` | su 重定向去 filp_open 化：`userspace_stack_buffer` 写路径串 + x0 改写，tracepoint 上下文零路径行走（修 generic_permission BUG）|
| 3 | `tp_direct_v6.py` | 引入 `include/tp_safe.h`（task+0x800 → cred 安全读取器）；supercall 全路径（perm.c/dispatch.c/manager_identity.h）替换 `current_uid()`；门禁 `do_set_init_pgrp` |
| 4 | `tp_direct_v8b.py` | execve handler 改为**纯 uid 判定 + lean escape**（彻底放弃用户内存读取）；新增 `ksu_tp_escape_root_lean()`（纯 cred 写入 + commit_creds）；setresuid 收敛为仅 install_fd |
| 5 | `tp_direct_v9.py` | auto-root 条件加入 shell uid (2000)，配合 overlay su 文件实现 `su -c` 全流程 |
| 6 | `tp_direct_v12.py` | GET_INFO flags：`LKM\|LATE_LOAD` + 动态 `MANAGER` 位（缺失则 Manager 显示未安装）|
| 7 | `tp_direct_v13.py` | `KERNEL_SU_UAPI_VERSION` 2→5（Manager 完整 UI 的开关）|
| 8 | `tp_direct_v18_softreboot.py` | **软重启修复与优化**：`sys_enter` 接管 `__NR_reboot` magic 按需分发 supercall fd；移除无差别 `uid==0` fd 注入（避免污染新 `zygote64`）；`reboot_kp` 补 `CONFIG_KPROBES` 守卫；`execve` 增 `euid==0` 短路与限流日志 |

## 版本码修正（需手动）

`kernel/Kbuild` 中无 git 环境回退值：

```make
ccflags-y += -DKSU_VERSION=32680    # 原 16，Manager 构建号
```

## 补丁链覆盖的文件

```
kernel/hook/syscall_event_bridge.c    # tp handler 主体（execve/setresuid/lean escape）
kernel/hook/syscall_hook_manager.c    # tracepoint switch 分发
kernel/supercall/dispatch.c           # GET_INFO flags / grant_root lean / pgrp 门禁
kernel/supercall/perm.c               # 安全 uid 读取器替换
kernel/manager/manager_identity.h     # is_manager 安全 uid
kernel/policy/app_profile.c|.h        # ksu_tp_escape_root_lean
kernel/feature/sucompat.c|.h          # ksud_user_path 导出（栈下路径串机制）
kernel/include/tp_safe.h              # 新文件：运行时验证偏移 + NULL 守卫
uapi/supercall.h                      # UAPI_VERSION 2→5
```

## 设计要点（为什么这么改）

- **表零写入**：HKIP 会静默回滚 syscall 表 patch，逻辑全部进 tracepoint
- **零用户内存读取**：`strncpy_from_user` 在该上下文不可靠；su 流程改用 overlayfs 提供真实 su 文件
- **零内联解引用**：task_struct 布局漂移，一切 cred 访问走 `tp_safe.h` 或内核 API
- **lean escape**：跳过 for_each_thread/mount_ns/seccomp（布局依赖），只做已验证区域的 cred 写入

各步骤的详细原理见 [docs/DESIGN.md](../docs/DESIGN.md) 与 [docs/KERNEL_COMPAT.md](../docs/KERNEL_COMPAT.md)。
