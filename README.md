# KernelSU LKM for HONOR V30 Pro (OXF-AN10) — HKIP-safe tracepoint-direct build

[![Device](https://img.shields.io/badge/device-HONOR%20V30%20Pro%20(OXF--AN10)-blue)]()
[![Kernel](https://img.shields.io/badge/kernel-Linux%205.10.43%20(Huawei)-blue)]()
[![Base](https://img.shields.io/badge/base-KernelSU%20kernel%20module-green)](https://github.com/tiann/KernelSU)
[![License](https://img.shields.io/badge/license-GPL--3.0-orange)](LICENSE)

**English summary at the bottom.**

在麒麟 990 + HarmonyOS 4.2（Linux 5.10.43）设备上，通过 CVE-2026-43499 获取临时 root 后加载 **KernelSU 内核模块（LKM）**，实现：

- KernelSU Manager 完整识别（工作中 [越狱模式] LKM，底部导航栏全部可用）
- App 级 root 授权（allowlist auto-root，`su` / `id` 端到端 uid=0）
- `adb shell` 全命令自动 root
- 软重启（zygote 重启）稳定可用，支持 Zygisk Next + Vector / LSPosed 热态激活

```
adb shell "su -c id"
uid=0(root) gid=0(root) groups=... context=u:r:shell:s0
```

> ⚠️ **免责声明**：本项目仅供安全研究者在**自有设备**上学习使用。需要配合 CVE-2026-43499 提权框架（见致谢），root 为**临时性质**（重启失效）。不对任何设备损坏或数据丢失负责。

---

## 为什么官方 KernelSU 不能直接用：五个坑

在麒麟 990 鸿蒙内核上跑标准 KernelSU LKM 会踩五个深坑，本项目全部解决：

| # | 坑 | 现象 | 解法 |
|---|---|---|---|
| 1 | **HKIP 拦截 syscall 表写入** | 标准 KSU 的 `table[__NR_ni_syscall] = dispatcher` 补丁被华为内核完整性保护悄悄回滚，hook 落到未补丁的槽位 → 全局 ENOSYS（execve 集体死亡） | **tracepoint-direct**：syscall 表零写入，逻辑全部搬进 tracepoint handler |
| 2 | **task_struct 布局偏移** | 华为闭源补丁改变 `task_struct`：`cred` 指针实际在 `+0x800`（开源头文件说 `+0x7b0`）→ 模块内任何 `current->cred` 内联解引用读到 NULL → oops → 内核强制卸载模块 | `tp_safe.h`：运行时验证偏移 + NULL 守卫，模块内禁止一切 task/cred 内联解引用 |
| 3 | **tracepoint 上下文限制** | 在 syscall 入口 tracepoint 里调 `filp_open` 触发 `generic_permission` BUG panic；`strncpy_from_user` 间歇性 EFAULT（SW_TTBR0_PAN 敏感） | **纯参数改写**：目标路径串用 `userspace_stack_buffer` 写到用户栈指针下方，只改寄存器不碰内核对象 |
| 4 | **Manager UI 兼容** | Manager 按 `UAPI_VERSION`/版本码/GET_INFO flags 判定模块代际，不匹配就降级 UI（隐藏全部 tab、显示"需要更新内核"） | 版本码对齐 32680 + `UAPI_VERSION=5` + GET_INFO flags 对齐官方变体 |
| 5 | **软重启崩溃与无 kprobe 通道** | 出货内核未开 `CONFIG_KPROBES`，官方 `reboot` kprobe 失效；若退而在 `execve` 中对 `uid==0` 注入 `[ksu_driver]` fd，软重启时新 `zygote64` 会因多余 `anon_inode` fd 触发 `FileDescriptorInfo` 校验崩溃，连崩 4 次被 BFM 硬复位 | **tracepoint 接管 `__NR_reboot`**：在 `sys_enter` 按需响应 magic 分发 fd，移除无差别 fd 注入，并为 `reboot_kp` 补齐 `CONFIG_KPROBES` 守卫 |

详见 [docs/DESIGN.md](docs/DESIGN.md)、[docs/KERNEL_COMPAT.md](docs/KERNEL_COMPAT.md)、[docs/MANAGER_COMPAT.md](docs/MANAGER_COMPAT.md)。

## 工作流（每次开机）

```
1. CVE-2026-43499 提权（IonStack-HW）→ 取 KASLR slide
2. patch_ksu_ko.py 把 slide 重定位进模块的 SHN_ABS 符号
3. loadko 加载模块（经 Hagisk root 通道）
4. overlayfs 叠加 /system/bin 放置 su wrapper
5. Manager 自动识别（加冕 → setresuid → install_fd → GET_INFO）
   adb shell 自动 root（uid=2000 execve auto-root）
```

详细步骤见 [build/BUILD_GUIDE.md](build/BUILD_GUIDE.md) 与 [patches/](patches/README.md)。

## 仓库结构

```
├── prebuilt/ksu330-hd6v18.ko   # 预编译模块（未打 slide，OXF-AN10 5.10.43 专用，含软重启修复）
├── build/                      # 构建 + 符号重定位工具
│   ├── BUILD_GUIDE.md
│   ├── patch_ksu_ko.py         # SHN_ABS 符号 slide 重定位
│   ├── gen_ksu_syms.py         # kallsyms → 符号表头文件
│   └── empty_versions.py       # 清空 __versions 段（绕 MODVERSIONS CRC）
├── patches/                    # 对 KernelSU 源码的补丁链（按序回放）
├── tools/                      # 运行期工具（adb sync 客户端 / overlay / 诊断）
└── docs/                       # 设计文档 + 兼容性发现 + 致谢
```

## 致谢

站在巨人肩膀上，见 [docs/CREDITS.md](docs/CREDITS.md)。核心依赖：

- [IonStack-HW](https://github.com/qwe28256/IonStack-HW)（qwe28256）— CVE-2026-43499 提权框架，整个方案的根基
- [Hagisk](https://github.com/qwe28256/Hagisk)（qwe28256）— SU daemon / root 通道 / 模块加载器
- [KernelSU](https://github.com/tiann/KernelSU)（tiann）— 内核模块源码基底
- [oxf-an10-port](https://github.com/jacket98/oxf-an10-port)（jacket98）— 同设备 root 移植层（125 项偏移表 / hvc3 permissive）
- [LIO-AL00-Proot](https://github.com/djakh564/LIO-AL00-Proot)（djakh564）— Mate 30 Pro 同内核代兄弟机型工具链
- [CVE-2026-43499-Poc-Analysis](https://github.com/Linuxoid-cn/CVE-2026-43499-Poc-Analysis)（Linuxoid-cn）— 漏洞分析源头

## English summary

KernelSU LKM adapted for Kirin 990 + HarmonyOS 4.2 (Linux 5.10.43, HONOR V30 Pro / OXF-AN10). Huawei's HKIP silently blocks syscall-table patching, so the stock KernelSU LKM poisons execve globally; this build moves all hook logic into raw tracepoints (zero table writes), fixes the closed-source `task_struct` layout drift (cred pointer at +0x800, not 0x7b0) with runtime-verified offsets, handles `__NR_reboot` supercall magic directly in `sys_enter` (avoiding `anon_inode` fd leakage into `zygote64` on soft reboot when `CONFIG_KPROBES` is absent), and aligns version/UAPI/GET_INFO flags so KernelSU Manager renders its full UI. Temporary root via CVE-2026-43499 (IonStack-HW). Research use on your own device only.
