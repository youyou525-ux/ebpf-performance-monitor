/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Copyright (c) 2024 西安邮电大学 */
/* cpu_stats.h — 内核态与用户态共享的类型定义头文件 */

#ifndef __CPU_STATS_H
#define __CPU_STATS_H

/* 进程名最大长度，与内核 TASK_COMM_LEN 一致 */
#define TASK_COMM_LEN 16

/* 最大聚合条目数，用于 BPF_MAP_TYPE_HASH 的 max_entries */
#define MAX_ENTRIES 10240

/* ============================================================================
 *  共享数据结构定义
 *  内核态 .bpf.c 和用户态 .c 都包含此头文件，
 *  以确保双方对 Map 的 key/value 类型认知一致。
 * ============================================================================ */

/* ---------------------------------------------------------------------------
 * 指标1：上下文切换次数  (tracepoint/sched/sched_switch)
 * 指标2：进程CPU占用时间  (kprobe/finish_task_switch)
 * 指标4：系统调用频率      (tracepoint/raw_syscalls/sys_enter)
 *
 * 以上三个指标按 PID 聚合，共享同一个 value 结构体 cpu_stat_val。
 * ------------------------------------------------------------------------- */
struct cpu_stat_val {
    __u64 ctx_switches;   /* 指标1: 该进程被切出/切入的上下文切换次数       */
    __u64 cpu_time_ns;    /* 指标2: 该进程在CPU上运行的累计时间（纳秒）      */
    __u64 syscall_count;  /* 指标4: 该进程发起的系统调用总数                  */
    __u64 last_oncpu_ts;  /* 辅助字段: 该进程上次被调度上CPU的时间戳（纳秒） */
    __u32 pid;            /* 进程PID (TGID)                                  */
    char  comm[TASK_COMM_LEN]; /* 进程名（如 "bash", "nginx"）                */
};

/* ---------------------------------------------------------------------------
 * 指标3：运行队列长度  (tracepoint/sched/sched_wakeup)
 *
 * 使用 BPF_MAP_TYPE_PERCPU_ARRAY 存储，每个CPU一个独立副本。
 * key 固定为 0（数组索引），value 为 runq_stat。
 * ------------------------------------------------------------------------- */
struct runq_stat {
    __u64 wakeup_count;   /* 该CPU上 sched_wakeup 触发次数（进程被唤醒入队）  */
    __u64 last_wakeup_ts; /* 最近一次唤醒时间戳，用于用户态计算速率           */
};

/* ---------------------------------------------------------------------------
 * 用户态读取 PERCPU_ARRAY 时使用的辅助宏定义
 * ------------------------------------------------------------------------- */
#define RUNQ_MAP_KEY 0   /* PERCPU_ARRAY 的 key 固定为 0 */

#endif /* __CPU_STATS_H */
