# 设计：为什么必须 tracepoint-direct

## 背景：标准 KernelSU LKM 的工作方式

标准 KernelSU LKM 在加载时把 syscall 表的 `__NR_ni_syscall` 槽位 patch 成自己的 dispatcher 地址。被 hook 的 syscall（execve/setresuid/faccessat 等）在进入时先改写 syscallno 跳到 dispatcher，dispatcher 统一处理后再回落原 syscall。

## 麒麟 990 的 HKIP：表写入被静默回滚

华为鸿蒙内核带内核完整性保护（HKIP，fixmap 只读映射 + 硬件级校验）。实测结论：

- 模块对 `sys_call_table[__NR_ni_syscall]` 的写入**不报错但被静默回滚**
- KSU 改写 `regs->syscallno = dispatcher_nr(42)` 后，调用落到**未补丁**的 ni_syscall 槽
- 结果：所有被 hook 的 syscall（成对：原号+重定向号）全部返回 `ENOSYS`
- **execve 全局 ENOSYS = 系统假死**（adbd、sh、一切用户态进程无法启动新程序）

这是标准 LKM 在该设备上的**结构性死路**：不管 patch 哪个槽位，HKIP 都会拦。

## 解法：tracepoint-direct

思路：**syscall 表零写入**，所有 KSU 逻辑搬进 tracepoint handler，利用 arm64 syscall 入口的两个特性：

1. `el0_svc_common` → `syscall_trace_enter`（tracepoint 在此触发）→ 返回 `regs->syscallno` → `invoke_syscall` 用**原始表项**执行
2. tracepoint 阶段可以**原地改写参数寄存器（x0-x5）甚至 syscallno**，参数改写后走原表项执行的就是改写后的调用

### execve handler（自动 root）

```c
void ksu_tp_handle_execve(struct pt_regs *regs, bool execveat)
{
    uid_t uid = tp_safe_uid();
    if (uid == 0xFFFFFFFFu) return;
    if (is_uid_manager(uid) || ksu_is_allow_uid_for_current(uid) || uid == 2000) {
        ksu_tp_escape_root_lean();   // 纯 cred 写入 + commit_creds
    }
}
```

- allowlist/manager uid 的进程 execve 时直接套 root cred，**无需 su 文件、无需路径读取**
- path 读取（strncpy_from_user）在该上下文不可靠（见 KERNEL_COMPAT.md），彻底放弃

### setresuid handler（Manager fd 安装）

Manager App 由 zygote fork 出来后 specialization 阶段调用 `setresuid(manager_uid,...)`，此时：

```c
if (is_uid_manager(euid) || ...) {
    ksu_set_task_tracepoint_flag(current);
    ksu_install_fd();   // task_work 延迟到返回用户态时装 anon_inode fd
}
```

Manager 拿到 supercall fd 后即可 ioctl(GET_INFO) 完成识别。

### su 重定向（早期版本，已验证可行）

如需传统 `su` 命令：不在 handler 里做任何文件操作，而是

1. `userspace_stack_buffer()`（KernelSU 原生机制）：把目标路径串写到**用户栈指针下方**（copy_to_user，安全）
2. 改写 `regs->x0` 指向新路径串
3. 真实 execve 直接执行新路径

配合 overlayfs 在 `/system/bin` 叠加真实存在的 `su` wrapper（见 tools/ovl_mount.sh），shell 的文件预检查也能通过。

## root cred 的授予方式：lean escape

`escape_with_root_profile()` 原版包含 `for_each_thread`、`setup_mount_ns`、`disable_seccomp` —— 全部依赖编译期 task_struct 布局（见 KERNEL_COMPAT.md），在闭源内核上全是雷。lean 版只做：

```c
prepare_creds();
/* uid/gid/capabilities/securebits 写入（cred 内部布局已运行时验证） */
setup_selinux(domain, cred);   /* cred->security @+0x78 已验证 */
commit_creds();
```

- cred **内部**布局与标准非 DEBUG_CREDENTIALS 布局一致（`cap_effective=+0x38` 被 exploit 实际写入成功所证实）
- 跳过 user/ucounts 计费刷新、线程组遍历、mount namespace、seccomp —— 功能略减，稳定性换之

## 事件账本：为什么 oops 会"模块消失"

华为内核对模块内 oops 的处理是**强制卸载肇事模块**（系统存活，execve 恢复，uptime 连续）。这意味着 handler 里任何一次内存错误都会表现为"模块无声消失"——排错时不要找"谁卸载了模块"，直接翻 pstore 的 panic trace。
