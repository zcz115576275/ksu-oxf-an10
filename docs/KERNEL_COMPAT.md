# 内核兼容性：华为闭源内核的布局差异

## 核心发现：task_struct.cred 指针偏移错位

在 OXF-AN10（麒麟 990，Linux 5.10.43，HarmonyOS 4.2）上，用开源内核树头文件编译的模块中：

| 偏移 | 开源头文件 | 实际运行内核 | 来源 |
|---|---|---|---|
| `task_struct.cred` | `+0x7b0` | **`+0x800`** | route2 反汇编 + exploit 写入实证 |
| `cred.uid` | `+0x04` | `+0x04` ✓ | cred 内部布局未漂移 |
| `cred.euid` | `+0x14` | `+0x14` ✓ | 同上 |
| `cred.cap_effective` | `+0x38` | `+0x38` ✓ | exploit 成功写入证实 |
| `cred.security` | `+0x78` | `+0x78` ✓ | 同上 |

**结论**：华为的闭源补丁挪动了 `task_struct` 高位字段的排列，但 `struct cred` 内部保持标准非 `CONFIG_DEBUG_CREDENTIALS` 布局。

## 后果链（三次真实事故）

1. **v1 panic**：`current_uid()` 内联展开 = `*(task+0x7b0)` 读到 NULL → `NULL+4` 解引用 → panic
2. **v2/v3 模块消失**：改用手写偏移读取器后，在解锁后 App 孵化风暴中，某些任务持有**非 NULL 但无效**的 cred 指针（task 处于 fork 中间态）→ 解引用 fault → 内核**强制卸载肇事模块**（系统存活）
3. **supercall 路径连环崩**：Manager spawn 成功但 `do_get_info` 里 `current_uid()` 触发同样的 NULL+4 → panic

## 规约（本模块铁律）

1. **模块内禁止一切 `task_struct`/`cred` 内联解引用**（`current_uid()`、`current->cred`、`current->mm`、`current->files`、`current->seccomp`、`for_each_thread`、`current->group_leader` 全部算）
2. **只允许内核 API**（`prepare_creds`/`commit_creds`/`task_work_add` 等——API 内部用的是内核自己的正确布局）
3. **必须直读时用 `tp_safe.h`**：

```c
static inline uid_t tp_safe_uid(void)
{
    struct task_struct *t = current;
    struct cred *c;
    if (unlikely(!t)) return 0xFFFFFFFFu;
    c = *(struct cred **)((char *)t + 0x800);   /* 运行时验证偏移 */
    if (unlikely(!c)) return 0xFFFFFFFFu;
    return *(uid_t *)((char *)c + 0x04);        /* cred.uid */
}
```

所有 supercall 权限检查（`perm.c`、`dispatch.c`、`manager_identity.h`）已全部替换为该读取器。

## tracepoint（syscall 入口）上下文的额外限制

### filp_open / 任何路径行走 = 必崩

在 `syscall_trace_enter` 阶段调用 `filp_open`，路径授权走到 `generic_permission` 时触发 BUG（brk）→ panic。标准 KSU sucompat 的"打开 ksud 拿 fd 再 execveat 重定向"整条路在此上下文**不可用**。

### strncpy_from_user 间歇性 EFAULT

同一进程同一地址，有时成功有时 `-14`。与 SW_TTBR0_PAN 状态相关，无可靠规律。**结论：handler 里绝不读用户内存。**

### 可以做的：写用户栈下方

`userspace_stack_buffer()`（KernelSU 原生）把字符串写到用户 SP 下方再让真实 syscall 去读——`copy_to_user` 是独立路径，可靠。

## oops 的表现形式

华为内核对模块 oops 的处理是**强制卸载肇事模块**，系统继续运行。表现为"模块无声消失"（`/proc/modules` 里没了、Manager 变未安装、execve 恢复正常）。排错入口是 `/sys/fs/pstore/console-ramoops-0` 的 panic trace，不是模块日志。
