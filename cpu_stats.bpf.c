// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2024 西安邮电大学 */
/* cpu_stats.bpf.c — eBPF 内核态程序：CPU性能监控四指标采集
 *
 * 监控指标：
 *   1. 上下文切换次数   — tracepoint/sched/sched_switch
 *   2. 进程CPU占用时间   — kprobe/finish_task_switch
 *   3. 运行队列长度(唤醒) — tracepoint/sched/sched_wakeup
 *   4. 系统调用频率       — tracepoint/raw_syscalls/sys_enter
 *
 * 基于 libbpf-bootstrap 框架，使用 vmlinux.h + CO-RE 实现。
 * 内核版本要求：Linux 5.5+（BPF全局变量支持）
 *
 * 编译参考：clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -c cpu_stats.bpf.c -o cpu_stats.bpf.o
 */

/* ===========================================================================
 *  头文件包含
 *  vmlinux.h      : 由 bpftool 从内核BTF生成，包含所有内核类型定义
 *  bpf_helpers.h  : libbpf 提供，包含 SEC() 宏、bpf_printk() 等
 *  bpf_tracing.h  : libbpf 提供，包含 BPF_KPROBE 宏（用于kprobe参数提取）
 *  bpf_core_read.h: libbpf 提供，包含 BPF_CORE_READ() 宏（CO-RE字段读取）
 *  cpu_stats.h    : 自定义共享头文件，定义 Map key/value 结构体
 * =========================================================================== */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "cpu_stats.h"

/* GPL 许可证声明，内核强制要求 */
char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* ===========================================================================
 *  BPF Map 定义
 * =========================================================================== */

/* ---------------------------------------------------------------------------
 * Map 1: pid_stats  (BPF_MAP_TYPE_HASH)
 * 用途：按 PID 聚合 指标1(上下文切换)、指标2(CPU时间)、指标4(系统调用)
 * key   = PID (u32)
 * value = struct cpu_stat_val
 * ------------------------------------------------------------------------- */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct cpu_stat_val);
} pid_stats SEC(".maps");

/* ---------------------------------------------------------------------------
 * Map 2: runq_stats  (BPF_MAP_TYPE_PERCPU_ARRAY)
 * 用途：指标3 运行队列长度 — 每CPU独立计数 sched_wakeup 触发次数
 *       PERCPU_ARRAY 天然避免多CPU间的锁竞争，每个CPU读写自己的副本。
 * key   = 0 (固定数组索引)
 * value = struct runq_stat
 * ------------------------------------------------------------------------- */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct runq_stat);
} runq_stats SEC(".maps");

/* ---------------------------------------------------------------------------
 * Map 3: oncpu_ts  (BPF_MAP_TYPE_HASH)
 * 用途：指标2辅助 — 记录每个进程被调度上CPU的时间戳
 *       在 finish_task_switch kprobe 中使用：
 *       - 切出(prev)时，计算 delta = now - oncpu_ts[prev_pid]，累加到 CPU时间
 *       - 切入(next，即current)时，更新 oncpu_ts[current_pid] = now
 * key   = PID (u32)
 * value = u64 (纳秒级时间戳)
 * ------------------------------------------------------------------------- */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, __u64);
} oncpu_ts SEC(".maps");

/* ===========================================================================
 *  内部辅助函数
 * =========================================================================== */

/*
 * get_or_create_stat — 在 pid_stats Map 中查找或创建某 PID 的统计条目
 * @pid: 目标进程PID
 * 返回: 指向 cpu_stat_val 的指针，失败返回NULL
 *
 * 设计说明：
 *   采用 "lookup → not found → update(零值) → re-lookup" 两步模式，
 *   这是 eBPF 中操作 HASH Map 的标准范式。
 *   首次访问时用 BPF_ANY 标志插入一个全零值，然后重新查找获取指针。
 */
static __always_inline struct cpu_stat_val *get_or_create_stat(__u32 pid)
{
    struct cpu_stat_val *val;
    struct cpu_stat_val zero = {};

    /* 第一次查找 */
    val = bpf_map_lookup_elem(&pid_stats, &pid);
    if (val)
        return val;

    /* 不存在则插入零值 */
    zero.pid = pid;
    bpf_get_current_comm(&zero.comm, sizeof(zero.comm));
    bpf_map_update_elem(&pid_stats, &pid, &zero, BPF_ANY);

    /* 重新查找获取指针 */
    return bpf_map_lookup_elem(&pid_stats, &pid);
}

/* ===========================================================================
 *  指标1：上下文切换次数
 *  挂载点：tracepoint/sched/sched_switch
 *  原理：每次内核调度器执行上下文切换时触发，统计每个进程的切换次数
 *
 *  tracepoint 上下文结构 trace_event_raw_sched_switch 包含：
 *    - prev_comm[16]: 被切出进程名
 *    - prev_pid:      被切出进程PID
 *    - prev_prio:     被切出进程优先级
 *    - prev_state:    被切出进程状态
 *    - next_comm[16]: 被切入进程名
 *    - next_pid:      被切入进程PID
 *    - next_prio:     被切入进程优先级
 * =========================================================================== */
SEC("tp/sched/sched_switch")
int handle_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    __u32 prev_pid = ctx->prev_pid;  /* 被切出的进程PID */
    __u32 next_pid = ctx->next_pid;  /* 被切入的进程PID */
    struct cpu_stat_val *val;

    /* --- 统计被切出进程的上下文切换次数 --- */
    /* 跳过 idle 进程 (PID=0)，它不代表真实负载 */
    if (prev_pid != 0) {
        val = get_or_create_stat(prev_pid);
        if (val) {
            /* 原子递增上下文切换计数 */
            __sync_fetch_and_add(&val->ctx_switches, 1);
        }
    }

    /* --- 统计被切入进程的上下文切换次数 --- */
    if (next_pid != 0) {
        val = get_or_create_stat(next_pid);
        if (val) {
            __sync_fetch_and_add(&val->ctx_switches, 1);
        }
    }

    return 0;
}

/* ===========================================================================
 *  指标2：进程CPU占用时间
 *  挂载点：kprobe/finish_task_switch
 *  原理：
 *    finish_task_switch() 在内核完成上下文切换后被调用，
 *    其第一个参数 prev 是刚被切下的 task_struct 指针。
 *
 *    测量方法：
 *    (a) 当 prev 进程被切下时，计算 prev 在CPU上运行的时间段：
 *        delta = now - oncpu_ts[prev_pid]
 *        将 delta 累加到 prev 进程的 cpu_time_ns
 *    (b) 记录 current（即将运行的进程）的入CPU时间戳：
 *        oncpu_ts[current_pid] = now
 *
 *    使用 BPF_KPROBE 宏可以像声明函数参数一样直接获取内核函数参数，
 *    无需手动通过 PT_REGS_PARM1 等宏从 pt_regs 中提取。
 *
 *  finish_task_switch 内核函数签名：
 *    static struct rq *finish_task_switch(struct task_struct *prev)
 *    → BPF_KPROBE 的第二个参数对应 struct task_struct *prev
 * =========================================================================== */
SEC("kprobe/finish_task_switch")
int BPF_KPROBE(handle_finish_task_switch, struct task_struct *prev)
{
    __u64 now = bpf_ktime_get_ns();   /* 获取当前内核时间（纳秒） */
    __u32 prev_pid, curr_pid;
    __u64 *prev_ts;
    struct cpu_stat_val *val;

    /* --- 步骤1: 计算 prev 进程的 CPU 运行时间 --- */
    /* 通过 BPF_CORE_READ 安全读取 prev->pid（CO-RE会自动处理字段偏移） */
    prev_pid = BPF_CORE_READ(prev, pid);
    if (prev_pid != 0) {
        /* 查找 prev 进程上一次被调度上CPU的时间戳 */
        prev_ts = bpf_map_lookup_elem(&oncpu_ts, &prev_pid);
        if (prev_ts && *prev_ts > 0) {
            /* 计算本次在CPU上的运行时长 */
            __u64 delta = now - *prev_ts;

            /* 累加到 prev 进程的 CPU 时间统计 */
            val = get_or_create_stat(prev_pid);
            if (val) {
                __sync_fetch_and_add(&val->cpu_time_ns, delta);
            }

            /* 清除旧时间戳，防止重复计算 */
            bpf_map_delete_elem(&oncpu_ts, &prev_pid);
        }
    }

    /* --- 步骤2: 记录 current 进程的入CPU时间戳 --- */
    /* bpf_get_current_pid_tgid() 返回 (TGID << 32) | PID
     * 取高32位得到进程PID (TGID) */
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    curr_pid = (__u32)(pid_tgid >> 32);
    if (curr_pid != 0) {
        bpf_map_update_elem(&oncpu_ts, &curr_pid, &now, BPF_ANY);
    }

    return 0;
}

/* ===========================================================================
 *  指标3：运行队列长度（唤醒次数）
 *  挂载点：tracepoint/sched/sched_wakeup
 *  原理：
 *    sched_wakeup 在进程从睡眠状态被唤醒、变为可运行(runnable)时触发。
 *    每次唤醒意味着一个进程进入运行队列等待调度。
 *    统计每CPU的唤醒次数可以反映运行队列的压力情况。
 *
 *    用户态还可以通过读取 /proc/schedstat 获取更详细的运行队列信息：
 *    /proc/schedstat 中每行格式为：
 *      cpu<N> yld_count sched_count sched_goidle ttwu_count ttwu_local
 *            rq_cpu_time run_delay pcount
 *    其中 ttwu_count 就是 try_to_wake_up() 的调用次数。
 *
 *  tracepoint 上下文结构 trace_event_raw_sched_wakeup_template 包含：
 *    - comm[16]: 被唤醒进程名
 *    - pid:      被唤醒进程PID
 *    - prio:     被唤醒进程优先级
 *    - target_cpu: 目标CPU编号
 * =========================================================================== */
SEC("tp/sched/sched_wakeup")
int handle_sched_wakeup(struct trace_event_raw_sched_wakeup_template *ctx)
{
    __u32 key = RUNQ_MAP_KEY;   /* PERCPU_ARRAY 固定key=0 */
    struct runq_stat *rs;
    __u64 now = bpf_ktime_get_ns();

    /* 查找当前CPU的运行队列统计副本 */
    /* 注意：PERCPU_MAP 的 bpf_map_lookup_elem 自动返回当前CPU的副本 */
    rs = bpf_map_lookup_elem(&runq_stats, &key);
    if (!rs)
        return 0;

    /* 递增唤醒计数，更新时间戳 */
    __sync_fetch_and_add(&rs->wakeup_count, 1);
    rs->last_wakeup_ts = now;

    return 0;
}

/* ===========================================================================
 *  指标4：系统调用频率
 *  挂载点：tracepoint/raw_syscalls/sys_enter
 *  原理：
 *    raw_syscalls/sys_enter 在任何系统调用进入内核时触发，
 *    是最高效的全系统调用捕获方式（无需为每个syscall单独挂载）。
 *    ctx->id 即为系统调用号（如 read=0, write=1, openat=257 等）。
 *
 *  tracepoint 上下文结构 trace_event_raw_sys_enter 包含：
 *    - id:    系统调用号
 *    - args[6]: 系统调用参数（最多6个，类型为long）
 * =========================================================================== */
SEC("tp/raw_syscalls/sys_enter")
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);  /* 进程PID (TGID) */
    struct cpu_stat_val *val;

    /* 跳过 idle 进程 */
    if (pid == 0)
        return 0;

    /* 查找或创建统计条目，递增系统调用计数 */
    val = get_or_create_stat(pid);
    if (val) {
        __sync_fetch_and_add(&val->syscall_count, 1);
    }

    return 0;
}

/* ===========================================================================
 *  程序文件结构总结：
 *
 *  ┌─────────────────────────────────────────────────────────────────┐
 *  │                    cpu_stats.bpf.c 内核态                       │
 *  ├──────────────────┬──────────────────────┬───────────────────────┤
 *  │     挂载点        │      Map            │     采集指标          │
 *  ├──────────────────┼──────────────────────┼───────────────────────┤
 *  │ tp/sched/         │ pid_stats (HASH)     │ 1.上下文切换次数      │
 *  │   sched_switch    │                      │                       │
 *  ├──────────────────┼──────────────────────┼───────────────────────┤
 *  │ kprobe/           │ oncpu_ts (HASH) +    │ 2.进程CPU占用时间      │
 *  │ finish_task_switch│ pid_stats (HASH)     │                       │
 *  ├──────────────────┼──────────────────────┼───────────────────────┤
 *  │ tp/sched/         │ runq_stats           │ 3.运行队列长度(唤醒数) │
 *  │   sched_wakeup    │   (PERCPU_ARRAY)     │                       │
 *  ├──────────────────┼──────────────────────┼───────────────────────┤
 *  │ tp/raw_syscalls/  │ pid_stats (HASH)     │ 4.系统调用频率         │
 *  │   sys_enter       │                      │                       │
 *  └──────────────────┴──────────────────────┴───────────────────────┘
 * =========================================================================== */
