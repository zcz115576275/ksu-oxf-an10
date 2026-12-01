# 构建指南

目标设备：HONOR V30 Pro (OXF-AN10)，麒麟 990，HarmonyOS 4.2.0.121，内核 Linux 5.10.43。
同代麒麟 990 机型（Mate 30 5G / 荣耀 V30 系列等，内核同为 5.10.43 华为闭源树）理论上可复用，需自测。

## 前置条件

1. **WSL Ubuntu**（或任意 Linux x86_64 宿主）
2. **clang 12 工具链**（含 ld.lld / llvm-ar / llvm-nm / llvm-objcopy / llvm-strip）
3. **设备内核源码**：荣耀开源中心下载 OXF-AN10 对应版本（Linux 5.10.43）的内核源码包，并用设备的 `/proc/config.gz` 替换 `.config`
4. **KernelSU 源码树**（本项目 patches/ 回放的目标）+ 其 ksud 二进制
5. **CVE-2026-43499 提权环境**（IonStack-HW，见 CREDITS）——提供 hu root 通道与本流程全部内核写入能力
6. 手机已解锁（FBE 设备锁屏状态下 PM 解析层失效，Manager 无法拉起）

## 模块编译

```bash
export LD_LIBRARY_PATH=/root/clang12/lib64
cd /path/to/ksu-kernel-source     # 含本仓库 patches/ 回放后的源码

make -C /path/to/device-kernel O=/path/to/device-kernel-out M=$PWD \
  CC=/root/clang12/bin/clang-12 LD=/root/clang12/bin/ld.lld \
  AR=/root/clang12/bin/llvm-ar NM=/root/clang12/bin/llvm-nm \
  OBJCOPY=/root/clang12/bin/llvm-objcopy OBJDUMP=/root/clang12/bin/llvm-objdump \
  STRIP=/root/clang12/bin/llvm-strip HOSTCC=/usr/bin/cc HOSTCXX=/usr/bin/c++ \
  ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- LLVM=1 LLVM_IAS=1 \
  CONFIG_KSU=m KCFLAGS="-DKSU_HOOKS_DEFAULT=1 -I$PWD" modules
```

产物为 `kernelsu.lto.o` + `kernelsu.mod.o`，手动链接：

```bash
ld.lld -r --build-id=sha1 -T /path/to/device-kernel-out/scripts/module.lds \
  -o ksu330-final.ko kernelsu.lto.o kernelsu.mod.o
```

## 后处理（三步，顺序固定）

### 1. 清空 `__versions` 段（绕过 MODVERSIONS CRC 校验）

```bash
python3 empty_versions.py ksu330-final.ko ksu330-final.ko
```

不清则 `init_module` 返回 `ENOEXEC (Exec format error)`。

### 2. 生成符号表头文件

模块对内核符号的引用是 SHN_ABS + 0 占位（编译期无法解析华为内核符号）。

```bash
# 从设备取 kallsyms（需要 root，走 hu 通道或 su）
adb shell su -c 'cat /proc/kallsyms' > kallsyms.txt
# 生成头文件（模块编译前就要注入，见 BUILD 流程中 KCFLAGS 附加 include）
python3 gen_ksu_syms.py kallsyms.txt > ksu_syms.h
```

### 3. KASLR slide 重定位

模块里所有 SHN_ABS 符号的值 = **运行期地址 - slide**。每次开机 KASLR slide 都变：

```bash
# slide 从 exploit 输出提取
adb shell "grep -oE 'slide=[0-9a-f]{16}' /data/local/tmp/rN.out | tail -1"
# 重定位
python3 patch_ksu_ko.py ksu330-final.ko ksu330-final-s.ko 0x<slide>
```

**铁律：slide 每次开机必重取，绝不能复用上次开机的值**（错误的 slide = init 期跳进无效地址 = panic）。

## 加载

```bash
adb push ksu330-final-s.ko /data/local/tmp/ksu/
adb shell su -c "echo 'loadko /data/local/tmp/ksu/ksu330-final-s.ko 0x<slide>' >> /dev/.hagisk_dev/su.cmd"
sleep 10 && adb shell "cat /dev/.hagisk_dev/su.out"      # 期待 init_module=0 (Success)
adb shell "grep kernelsu /proc/modules"                  # 期待 Live
adb shell "echo alive"                                   # execve 存活确认
```

## su 命令支持（overlayfs）

/system 为只读，用 overlay 叠加一层提供真实存在的 `su`：

```bash
adb push tools/ovl_mount.sh /data/local/tmp/
adb shell su -c "sh /data/local/tmp/ovl_mount.sh"
# 之后 /system/bin/su 存在，任何 shell/app 执行它即得 root shell
```

## 验证清单

```bash
adb shell "grep kernelsu /proc/modules"     # Live
adb shell "echo alive"                      # execve 正常
adb shell "su -c id"                        # uid=0(root)
# Manager: 工作中 [越狱模式] 版本 32680-5 LKM，四个 tab 全部可点
```

## 常见问题

| 症状 | 原因 |
|---|---|
| init_module=8 (ENOEXEC) | 忘了跑 empty_versions.py |
| init_module=0 但功能全灭、模块过几分钟消失 | 编译期布局没对齐（config 不匹配），或使用了旧 slide |
| 加载瞬间 panic | slide 错误（KASLR 复用了旧值）|
| Manager 显示未安装 | Manager 未解锁状态下 spawn 失败，或 MANAGER flag 未置（见 MANAGER_COMPAT.md）|
| 模块自动消失 | handler 内 oops 被内核强制卸载，查 pstore panic trace |
