// SPDX-License-Identifier: GPL-2.0
//
// disk_monitor.bpf.c — 磁盘性能监控 eBPF 内核态程序
//
// 基于 libbpf-bootstrap 框架，使用 vmlinux.h + CO-RE
// 监控4个指标：
//   1. VFS写入延迟 (kprobe/vfs_write + kretprobe/ext4_file_write_iter)
//   2. Block I/O延迟 (kprobe/blk_mq_start_request + kprobe/blk_update_request)
//   3. I/O等待时间 (kprobe/blk_account_io_start + kprobe/blk_account_io_done)
//   4. IOPS每秒I/O次数 (kprobe/blk_account_io_done计数)
//

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "disk_monitor.h"

/* ===== BPF Map 定义 ===== */

/* --- 指标1: VFS写入延迟 --- */

/* VFS写入起始时间戳（key=PID, val=纳秒时间戳） */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, __u64);
} vfs_start SEC(".maps");

/* VFS写入延迟统计（key=PID, val=lat_val） */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct lat_val);
} vfs_lat SEC(".maps");

/* --- 指标2: Block I/O延迟 --- */

/* Block I/O起始时间戳（key=request指针, val=纳秒时间戳） */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, void *);
    __type(value, __u64);
} blk_start SEC(".maps");

/* Block I/O延迟统计（key=0聚合, val=lat_val） */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct lat_val);
} blk_lat SEC(".maps");

/* --- 指标3: I/O等待时间起始时间戳 --- */
/* key=request指针, val=纳秒时间戳 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, void *);
    __type(value, __u64);
} io_wait_start SEC(".maps");

/* --- 指标3+4: I/O等待时间 + IOPS（PERCPU_ARRAY） --- */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct io_stats);
} io_stats SEC(".maps");


/* ================================================================ *
 *  指标1: VFS写入延迟
 *  挂载点: kprobe/vfs_write + kretprobe/ext4_file_write_iter
 * ================================================================ */

/* kprobe/vfs_write — 记录VFS写入起始时间戳 */
SEC("kprobe/vfs_write")
int BPF_KPROBE(vfs_write_entry)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 ts = bpf_ktime_get_ns();

    bpf_map_update_elem(&vfs_start, &pid, &ts, BPF_ANY);
    return 0;
}

/* kretprobe/ext4_file_write_iter — 计算VFS写入延迟并更新统计 */
SEC("kretprobe/ext4_file_write_iter")
int BPF_KRETPROBE(ext4_file_write_iter_exit, int ret)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 *tsp;

    tsp = bpf_map_lookup_elem(&vfs_start, &pid);
    if (!tsp)
        return 0;

    __u64 delta = bpf_ktime_get_ns() - *tsp;
    bpf_map_delete_elem(&vfs_start, &pid);

    struct lat_val *val = bpf_map_lookup_elem(&vfs_lat, &pid);
    if (val) {
        val->total_ns += delta;
        val->count += 1;
        if (delta > val->max_ns)
            val->max_ns = delta;
        if (delta < val->min_ns)
            val->min_ns = delta;
    } else {
        struct lat_val new_val = {};
        new_val.total_ns = delta;
        new_val.count = 1;
        new_val.max_ns = delta;
        new_val.min_ns = delta;
        bpf_get_current_comm(&new_val.comm, sizeof(new_val.comm));
        bpf_map_update_elem(&vfs_lat, &pid, &new_val, BPF_ANY);
    }

    return 0;
}


/* ================================================================ *
 *  指标2: Block I/O延迟
 *  挂载点: kprobe/blk_mq_start_request + kprobe/blk_update_request
 * ================================================================ */

SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(blk_mq_start_request_entry, struct request *rq)
{
    __u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&blk_start, &rq, &ts, BPF_ANY);
    return 0;
}

SEC("kprobe/blk_update_request")
int BPF_KPROBE(blk_update_request_entry, struct request *rq)
{
    __u64 *tsp;

    tsp = bpf_map_lookup_elem(&blk_start, &rq);
    if (!tsp)
        return 0;

    __u64 delta = bpf_ktime_get_ns() - *tsp;
    bpf_map_delete_elem(&blk_start, &rq);

    __u32 key = 0;
    struct lat_val *val = bpf_map_lookup_elem(&blk_lat, &key);
    if (val) {
        val->total_ns += delta;
        val->count += 1;
        if (delta > val->max_ns)
            val->max_ns = delta;
        if (delta < val->min_ns)
            val->min_ns = delta;
    } else {
        struct lat_val new_val = {};
        new_val.total_ns = delta;
        new_val.count = 1;
        new_val.max_ns = delta;
        new_val.min_ns = delta;
        bpf_get_current_comm(&new_val.comm, sizeof(new_val.comm));
        bpf_map_update_elem(&blk_lat, &key, &new_val, BPF_ANY);
    }

    return 0;
}


/* ================================================================ *
 *  指标3: I/O等待时间
 *  挂载点: kprobe/blk_account_io_start + kprobe/blk_account_io_done
 *  测量I/O从提交到完成的总等待时间
 * ================================================================ */

SEC("kprobe/blk_account_io_start")
int BPF_KPROBE(blk_account_io_start_entry, struct request *rq)
{
    __u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&io_wait_start, &rq, &ts, BPF_ANY);
    return 0;
}


/* ================================================================ *
 *  指标4: IOPS
 *  挂载点: kprobe/blk_account_io_done
 *  在blk_account_io_done中同时完成: I/O等待时间统计 + IOPS计数
 * ================================================================ */

SEC("kprobe/blk_account_io_done")
int BPF_KPROBE(blk_account_io_done_entry, struct request *rq)
{
    __u32 key = 0;
    struct io_stats *stats;
    __u64 *tsp;

    stats = bpf_map_lookup_elem(&io_stats, &key);
    if (!stats)
        return 0;

    /* IOPS: 计数I/O完成次数 */
    stats->io_count += 1;

    /* 指标3: 计算I/O等待时间 */
    tsp = bpf_map_lookup_elem(&io_wait_start, &rq);
    if (!tsp)
        return 0;

    __u64 delta = bpf_ktime_get_ns() - *tsp;
    bpf_map_delete_elem(&io_wait_start, &rq);

    stats->io_wait_total_ns += delta;
    stats->io_wait_count += 1;
    if (delta > stats->io_wait_max_ns)
        stats->io_wait_max_ns = delta;
    if (delta < stats->io_wait_min_ns)
        stats->io_wait_min_ns = delta;

    return 0;
}


char LICENSE[] SEC("license") = "GPL";
