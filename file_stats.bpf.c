// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2024 西安邮电大学 */
/*
 * 基于eBPF的文件系统性能监控工具 - 内核态程序
 *
 * 监控4个文件系统指标：
 *   1. 文件打开次数    - kprobe/do_sys_openat2
 *   2. 文件读取字节数   - kprobe/vfs_read + kretprobe/vfs_read（返回值）
 *   3. 文件写入字节数   - kprobe/vfs_write + kretprobe/vfs_write（返回值）
 *   4. 文件操作延迟     - kprobe/kretprobe配对计算vfs_read和vfs_write延迟
 *
 * 使用BPF_MAP_TYPE_HASH按PID聚合统计数据
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "file_stats.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* ============================================================
 * BPF Map 定义
 * ============================================================ */

/* 文件操作统计Map，按PID聚合 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);                 /* PID作为键 */
    __type(value, struct file_stat);    /* 统计数据作为值 */
} file_stats SEC(".maps");

/* 读操作起始时间戳Map（TID作为键，用于kprobe→kretprobe配对） */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);     /* TID（线程ID）作为键 */
    __type(value, __u64);   /* 进入函数时的时间戳（纳秒） */
} read_start SEC(".maps");

/* 写操作起始时间戳Map（TID作为键，用于kprobe→kretprobe配对） */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);     /* TID作为键 */
    __type(value, __u64);   /* 进入函数时的时间戳（纳秒） */
} write_start SEC(".maps");

/* ============================================================
 * 辅助函数
 * ============================================================ */

/*
 * get_or_create_stat - 获取或创建指定PID的统计记录
 * @pid: 进程ID
 *
 * 在file_stats Map中查找指定PID的记录，若不存在则创建新记录。
 * 新记录的min_ns初始化为最大值，确保首次更新能正确设置最小延迟。
 *
 * 返回值: 指向统计记录的指针，失败返回NULL
 */
static __always_inline struct file_stat *get_or_create_stat(__u32 pid)
{
    struct file_stat *stat;
    struct file_stat new_stat = {};

    /* 查找已有记录 */
    stat = bpf_map_lookup_elem(&file_stats, &pid);
    if (stat)
        return stat;

    /* 初始化新记录 */
    new_stat.open_count = 0;
    new_stat.read_bytes = 0;
    new_stat.write_bytes = 0;

    /* 读延迟统计初始化 */
    new_stat.read_lat.total_ns = 0;
    new_stat.read_lat.count = 0;
    new_stat.read_lat.max_ns = 0;
    new_stat.read_lat.min_ns = ~0ULL;  /* 设为最大值，确保首次更新能覆盖 */
    bpf_get_current_comm(&new_stat.read_lat.comm, sizeof(new_stat.read_lat.comm));

    /* 写延迟统计初始化 */
    new_stat.write_lat.total_ns = 0;
    new_stat.write_lat.count = 0;
    new_stat.write_lat.max_ns = 0;
    new_stat.write_lat.min_ns = ~0ULL;
    bpf_get_current_comm(&new_stat.write_lat.comm, sizeof(new_stat.write_lat.comm));

    /* 写入Map */
    bpf_map_update_elem(&file_stats, &pid, &new_stat, BPF_ANY);

    /* 再次查找获取指针 */
    return bpf_map_lookup_elem(&file_stats, &pid);
}

/*
 * update_latency - 更新延迟统计
 * @lat: 指向延迟统计结构体的指针
 * @delta_ns: 本次操作的延迟（纳秒）
 *
 * 使用原子操作递增总延迟和操作次数，
 * 非原子方式更新最大/最小延迟（监控场景可接受）。
 */
static __always_inline void update_latency(struct lat_val *lat, __u64 delta_ns)
{
    /* 原子递增总延迟 */
    __sync_fetch_and_add(&lat->total_ns, delta_ns);
    /* 原子递增操作次数 */
    __sync_fetch_and_add(&lat->count, 1);

    /* 更新最大延迟 */
    if (delta_ns > lat->max_ns)
        lat->max_ns = delta_ns;

    /* 更新最小延迟 */
    if (delta_ns < lat->min_ns)
        lat->min_ns = delta_ns;
}

/* ============================================================
 * BPF探针程序
 * ============================================================ */

/*
 * 指标1: 文件打开次数
 * 探针: kprobe/do_sys_openat2
 *
 * do_sys_openat2是openat2系统调用的内核实现函数，
 * 每次文件打开操作都会触发此探针。
 */
SEC("kprobe/do_sys_openat2")
int BPF_KPROBE(do_sys_openat2, int dfd, const char *filename, void *how)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct file_stat *stat;

    /* 获取或创建该PID的统计记录 */
    stat = get_or_create_stat(pid);
    if (!stat)
        return 0;

    /* 原子递增文件打开次数 */
    __sync_fetch_and_add(&stat->open_count, 1);

    return 0;
}

/*
 * 指标2&4: 文件读取字节数 + 读操作延迟（入口探针）
 * 探针: kprobe/vfs_read
 *
 * vfs_read函数签名: ssize_t vfs_read(struct file *file, char __user *buf,
 *                                     size_t count, loff_t *pos)
 * 在函数入口记录时间戳，用于后续kretprobe计算延迟。
 */
SEC("kprobe/vfs_read")
int BPF_KPROBE(vfs_read_entry, struct file *file, char *buf,
               unsigned long count, long long *pos)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid;     /* 使用TID作为键，支持多线程 */
    __u64 ts = bpf_ktime_get_ns();

    /* 记录进入vfs_read的时间戳 */
    bpf_map_update_elem(&read_start, &tid, &ts, BPF_ANY);

    return 0;
}

/*
 * 指标2&4: 文件读取字节数 + 读操作延迟（返回探针）
 * 探针: kretprobe/vfs_read
 *
 * 通过PT_REGS_RC(ctx)获取vfs_read的返回值，即实际读取的字节数。
 * 用kretprobe时间戳减去kprobe时间戳得到读操作延迟。
 */
SEC("kretprobe/vfs_read")
int BPF_KRETPROBE(vfs_read_exit, long ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;
    __u64 *start_ts;
    __u64 now, delta;
    struct file_stat *stat;

    /* 获取函数入口时记录的时间戳 */
    start_ts = bpf_map_lookup_elem(&read_start, &tid);
    if (!start_ts)
        return 0;

    /* 计算读操作延迟 */
    now = bpf_ktime_get_ns();
    delta = now - *start_ts;

    /* 清理临时时间戳记录 */
    bpf_map_delete_elem(&read_start, &tid);

    /* 获取或创建统计记录 */
    stat = get_or_create_stat(pid);
    if (!stat)
        return 0;

    /* 更新读取字节数（ret > 0表示成功读取的字节数） */
    if (ret > 0)
        __sync_fetch_and_add(&stat->read_bytes, ret);

    /* 更新读操作延迟统计 */
    update_latency(&stat->read_lat, delta);

    return 0;
}

/*
 * 指标3&4: 文件写入字节数 + 写操作延迟（入口探针）
 * 探针: kprobe/vfs_write
 *
 * vfs_write函数签名: ssize_t vfs_write(struct file *file,
 *                              const char __user *buf, size_t count,
 *                              loff_t *pos)
 * 在函数入口记录时间戳，用于后续kretprobe计算延迟。
 */
SEC("kprobe/vfs_write")
int BPF_KPROBE(vfs_write_entry, struct file *file, const char *buf,
               unsigned long count, long long *pos)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid;
    __u64 ts = bpf_ktime_get_ns();

    /* 记录进入vfs_write的时间戳 */
    bpf_map_update_elem(&write_start, &tid, &ts, BPF_ANY);

    return 0;
}

/*
 * 指标3&4: 文件写入字节数 + 写操作延迟（返回探针）
 * 探针: kretprobe/vfs_write
 *
 * 通过PT_REGS_RC(ctx)获取vfs_write的返回值，即实际写入的字节数。
 * 用kretprobe时间戳减去kprobe时间戳得到写操作延迟。
 */
SEC("kretprobe/vfs_write")
int BPF_KRETPROBE(vfs_write_exit, long ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;
    __u64 *start_ts;
    __u64 now, delta;
    struct file_stat *stat;

    /* 获取函数入口时记录的时间戳 */
    start_ts = bpf_map_lookup_elem(&write_start, &tid);
    if (!start_ts)
        return 0;

    /* 计算写操作延迟 */
    now = bpf_ktime_get_ns();
    delta = now - *start_ts;

    /* 清理临时时间戳记录 */
    bpf_map_delete_elem(&write_start, &tid);

    /* 获取或创建统计记录 */
    stat = get_or_create_stat(pid);
    if (!stat)
        return 0;

    /* 更新写入字节数（ret > 0表示成功写入的字节数） */
    if (ret > 0)
        __sync_fetch_and_add(&stat->write_bytes, ret);

    /* 更新写操作延迟统计 */
    update_latency(&stat->write_lat, delta);

    return 0;
}
