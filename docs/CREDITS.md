# 致谢 / Credits

本项目完全站在以下项目的肩膀上，没有它们就没有这份工作。按依赖深度排序。

## 核心依赖

### [IonStack-HW](https://github.com/qwe28256/IonStack-HW) — qwe28256 （Apache-2.0）

CVE-2026-43499（futex PI UAF）提权框架，针对华为/麒麟 Linux 5.10.43 内核。整个方案的地基——没有稳定可靠的 root 通道，后面的一切都无从谈起。其 KASLR slide 输出、`/dev/.hagisk_dev` 通道设计、多阶段稳定性保障（stability keeper）是本项目的直接前置依赖。

### [Hagisk](https://github.com/qwe28256/Hagisk) — qwe28256 （GPL-3.0）

衍生自 Magisk 的 SU daemon 项目。本方案使用的 root 通道（`/dev/.hagisk_dev` relay：`id`/`dmesg`/`loadko`/`sh` 等 verb）、内核模块加载器、以及 Manager 配套均来自该项目。

### [KernelSU](https://github.com/tiann/KernelSU) — tiann （GPL-3.0）

内核模块源码基底。本仓库的 `patch/` 目录中所有补丁都是在 KernelSU 内核模块源码上的增量修改；`userspace_stack_buffer`、`escape_with_root_profile`、allowlist/manager 基础设施均来自上游。

## 社区适配链

- **KernelSU Kirin 设备 LKM 适配源码树**（社区分享，"Custom KernelSU.ko for Honor 80 GT" 系列）——本项目使用的源码树（含 SELinux 注入式加载、sepolicy 适配、ksud 二进制、`empty_versions` 等构建工具）来自该社区适配链的分享。
- **ksud** 二进制随该适配链分发（KernelSU userspace 组件）。

## 社区验证与灵感

以下公开分享证明了 CVE-2026-43499 + KernelSU 路线在华为 HarmonyOS 4.2 设备上可行，是本项目直接的灵感与对照：

- **可乐ev** — 华为 Mate 30 HarmonyOS 4.2.0.136，CVE-2026-43499 提权至 ksu，超级用户与模块正常使用（小红书）
- **爱搞机的乐乐** — 华为 Mate 60 Pro HarmonyOS 4.2.0.215，43499 漏洞提权至 ROOT，KernelSU LKM（小红书）

## 工具链

- [Magisk](https://github.com/topjohnwu/Magisk) — Hagisk 的衍生原型，KSU 生态的诸多设计参照
- KernelSU 上游致谢清单中的 [genuine](https://github.com/brevent/genuine/)、[Diamorphine](https://github.com/m0nad/Diamorphine) 等项目

---

再次感谢上述所有作者与社区分享者。本仓库仅包含我们在其成果之上的增量工作（tracepoint-direct 适配、布局偏移修复、Manager 兼容性对齐），全部核心能力来自上面列出的项目。
