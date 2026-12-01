# Manager 兼容性：版本码 / UAPI / GET_INFO flags

KernelSU Manager (v3.3.1, build 32680-5) 对内核模块有多层"代际判定"，任一不匹配都会降级 UI 或直接显示未安装。三个都要对齐。

## 1. MANAGER 标志位 —— 没有它直接显示「未安装」

`GET_INFO` 返回的 `flags` 里，`KSU_GET_INFO_FLAG_MANAGER (1<<1)` 是内核对调用者说"我承认你是管理员"。**Manager 靠这个 bit 确认身份**：

```c
cmd.flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD;
if (is_manager())
    cmd.flags |= KSU_GET_INFO_FLAG_MANAGER;
```

去掉它（哪怕 version/其他都对）→ Manager 显示「未安装 点击安装」。

前提链：模块加载时加冕（throne tracker 扫描 Manager APK 拿到 uid）→ Manager spawn 时 `setresuid(manager_uid)` 触发 hook → `install_fd()` → Manager 持有 `anon_inode:[ksu_driver]` fd → ioctl(GET_INFO)。

## 2. 版本码 —— Kbuild 无 git 环境的回退值

`kernel/Kbuild`:

```make
$(eval KSU_VERSION=$(shell expr 30000 + $(KSU_GIT_VERSION)))
ccflags-y += -DKSU_VERSION=$(KSU_VERSION)
# 无 git 时回退:
ccflags-y += -DKSU_VERSION=16    # ← 灾难：Manager 显示 16-2 [自定义]
```

源码树不是 git checkout 时 `KSU_GIT_VERSION` 为空，回退值 16 生效。**把回退值改成 Manager 的构建号（32680）**，Manager 状态卡显示 `32680-2`。

## 3. UAPI 版本 —— 导航栏显示/隐藏的开关（最隐蔽）

`uapi/supercall.h`:

```c
static const __u32 KERNEL_SU_UAPI_VERSION = 2;   // 旧源码
```

Manager 首页版本串的后缀 `-N` 就是这个值：

- `-2`（旧源码）→ Manager 判定模块是旧代际 → **降级 UI：底部导航栏（主页/超级用户/模块/设置）不渲染、常驻「需要更新内核」红条**
- `-5` → 完整 UI，与官方 32680-5 构建一致

改成 5 的风险评估：核心 supercall 命令 ID 从 UAPI 2 起未变，Manager 的调用全部落在我们已实现的 handler 上；仅它新增的命令会 `-EINVAL`，Manager 优雅降级。实测 Manager 全部页面正常。

## 4. 后缀里的 LATE_LOAD 位

Manager 状态卡的 `32680-5` 与社区构建（如 Mate 30 上的 `32680-5`）一致需要 `KSU_GET_INFO_FLAG_LATE_LOAD (1<<2)` 置位——官方 LKM 流程跑过 `ksud late-load`。本模块直接在 `do_get_info` 里对齐：

```c
cmd.flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD;
if (is_manager())
    cmd.flags |= KSU_GET_INFO_FLAG_MANAGER;
```

## 5. flags 常量表

| bit | 常量 | 值 | 含义 |
|---|---|---|---|
| 0 | `KSU_GET_INFO_FLAG_LKM` | 1 | LKM 方式加载 |
| 1 | `KSU_GET_INFO_FLAG_MANAGER` | 2 | 调用者是已加冕 Manager（**缺它=未安装**）|
| 2 | `KSU_GET_INFO_FLAG_LATE_LOAD` | 4 | 跑过 late-load 阶段（对齐官方变体号）|
| 3 | `KSU_GET_INFO_FLAG_PR_BUILD` | 8 | PR 构建 |

## 排错速查

| 症状 | 原因 |
|---|---|
| 未安装（点击安装） | MANAGER bit 没置 / install_fd 没触发 / 加冕失败 |
| 工作中但版本 `16-2 [自定义]` | Kbuild 回退版本码没改 |
| 版本对但无底部导航栏 | `KERNEL_SU_UAPI_VERSION` 还是 2 |
| 常驻「需要更新内核」 | 同上（UAPI 代际判定）|
