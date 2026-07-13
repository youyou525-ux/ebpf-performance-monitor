// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2024 西安邮电大学 */
/* 内存性能监控 eBPF 内核态程序 */
/* 监控指标：
 *   1. 缺页异常次数 - tracepoint/exceptions/page_fault_user
 *   2. 内存分配延迟 - kprobe/kretprobe __alloc_pages_nodemask
 *   3. 页面回收次数 - kprobe/shrink_lruvec
 *   4. OOM事件计数  - kprobe/oom_kill_process
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "mem_stats.h"

/* GPL许可证声明 */
char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* ============================================================
 * BPF Map 定义
 * ============================================================ */

/* 缺页异常统计 Map - 按PID聚合 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, __u32);            /* 键：进程PID */
	__type(value, struct cnt_val); /* 值：计数统计 */
} page_fault_map SEC(".maps");

/* 内存分配起始时间戳 Map - 临时存储kprobe入口时间 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, __u32);   /* 键：进程PID */
	__type(value, __u64); /* 值：纳秒级时间戳 */
} alloc_start SEC(".maps");

/* 内存分配延迟统计 Map - 按PID聚合 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, __u32);           /* 键：进程PID */
	__type(value, struct lat_val); /* 值：延迟统计 */
} alloc_lat_map SEC(".maps");

/* 页面回收统计 Map - 按PID聚合 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, __u32);            /* 键：进程PID */
	__type(value, struct cnt_val); /* 值：计数统计 */
} reclaim_map SEC(".maps");

/* OOM事件统计 Map - 按PID聚合 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, __u32);            /* 键：进程PID */
	__type(value, struct cnt_val); /* 值：计数统计 */
} oom_map SEC(".maps");

/* ============================================================
 * 辅助函数
 * ============================================================ */

/* 获取或创建计数统计条目
 * 在Map中查找指定PID的统计条目，不存在则创建
 * 返回条目指针，失败返回NULL
 */
static __always_inline struct cnt_val *
get_or_create_cnt_stat(void *map, __u32 pid)
{
	struct cnt_val *val;

	/* 查找已有条目 */
	val = bpf_map_lookup_elem(map, &pid);
	if (val)
		return val;

	/* 创建新条目，初始化为零值 */
	struct cnt_val new_val = {};
	bpf_get_current_comm(&new_val.comm, sizeof(new_val.comm));
	bpf_map_update_elem(map, &pid, &new_val, BPF_ANY);

	/* 重新查找返回指针 */
	return bpf_map_lookup_elem(map, &pid);
}

/* 获取或创建延迟统计条目
 * 在Map中查找指定PID的延迟统计条目，不存在则创建
 * min_ns初始化为最大值，便于后续比较
 * 返回条目指针，失败返回NULL
 */
static __always_inline struct lat_val *
get_or_create_lat_stat(void *map, __u32 pid)
{
	struct lat_val *val;

	/* 查找已有条目 */
	val = bpf_map_lookup_elem(map, &pid);
	if (val)
		return val;

	/* 创建新条目，min_ns初始化为最大值 */
	struct lat_val new_val = {};
	new_val.min_ns = ~0ULL;
	bpf_get_current_comm(&new_val.comm, sizeof(new_val.comm));
	bpf_map_update_elem(map, &pid, &new_val, BPF_ANY);

	/* 重新查找返回指针 */
	return bpf_map_lookup_elem(map, &pid);
}

/* ============================================================
 * BPF 程序 - 监控4个内存性能指标
 * ============================================================ */

/* 1. 缺页异常监控
 * 挂载点：tracepoint/exceptions/page_fault_user
 * 功能：统计用户态缺页异常次数，按PID聚合
 * 说明：当进程访问的虚拟地址未映射到物理页时触发
 */
SEC("tp/exceptions/page_fault_user")
int handle_page_fault(void *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct cnt_val *val;

	val = get_or_create_cnt_stat(&page_fault_map, pid);
	if (!val)
		return 0;

	/* 原子递增缺页计数 */
	__sync_fetch_and_add(&val->count, 1);
	return 0;
}

/* 2. 内存分配延迟监控 - kprobe入口
 * 挂载点：kprobe/__alloc_pages_nodemask
 * 功能：记录内存分配开始的纳秒级时间戳
 * 说明：__alloc_pages_nodemask是Linux内核伙伴系统的核心分配函数
 *       注意：部分新内核（5.13+）可能改名为__alloc_pages，如需适配请修改SEC名称
 */
SEC("kprobe/__alloc_pages")
int BPF_KPROBE(handle_alloc_entry)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 ts  = bpf_ktime_get_ns();

	/* 记录分配起始时间戳 */
	bpf_map_update_elem(&alloc_start, &pid, &ts, BPF_ANY);
	return 0;
}

/* 2. 内存分配延迟监控 - kretprobe出口
 * 挂载点：kretprobe/__alloc_pages_nodemask
 * 功能：计算内存分配延迟，更新延迟统计（total/count/max/min）
 */
SEC("kretprobe/__alloc_pages")
int BPF_KRETPROBE(handle_alloc_exit)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 *start_ts;
	__u64 delta;
	struct lat_val *val;

	/* 查找起始时间戳 */
	start_ts = bpf_map_lookup_elem(&alloc_start, &pid);
	if (!start_ts)
		return 0;

	/* 计算分配延迟（纳秒） */
	delta = bpf_ktime_get_ns() - *start_ts;

	/* 删除临时时间戳记录 */
	bpf_map_delete_elem(&alloc_start, &pid);

	/* 获取或创建延迟统计条目 */
	val = get_or_create_lat_stat(&alloc_lat_map, pid);
	if (!val)
		return 0;

	/* 原子更新延迟统计 */
	__sync_fetch_and_add(&val->total_ns, delta);
	__sync_fetch_and_add(&val->count, 1);

	/* 更新最大延迟 */
	if (delta > val->max_ns)
		val->max_ns = delta;

	/* 更新最小延迟 */
	if (delta < val->min_ns)
		val->min_ns = delta;

	/* 刷新进程名 */
	bpf_get_current_comm(&val->comm, sizeof(val->comm));
	return 0;
}

/* 3. 页面回收监控
 * 挂载点：kprobe/shrink_lruvec
 * 功能：统计页面回收次数，按PID聚合
 * 说明：shrink_lruvec是LRU链表收缩的核心函数，在内存压力时被调用
 *       替代方案：tracepoint/vmscan/mm_vmscan_reclaim_page
 */
SEC("kprobe/shrink_lruvec")
int BPF_KPROBE(handle_reclaim)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct cnt_val *val;

	val = get_or_create_cnt_stat(&reclaim_map, pid);
	if (!val)
		return 0;

	/* 原子递增回收计数 */
	__sync_fetch_and_add(&val->count, 1);
	return 0;
}

/* 4. OOM事件监控
 * 挂载点：kprobe/oom_kill_process
 * 功能：统计OOM Kill事件次数，按PID聚合
 * 说明：oom_kill_process在内核决定杀死进程以释放内存时调用
 *       替代方案：kprobe/out_of_memory
 */
SEC("kprobe/oom_kill_process")
int BPF_KPROBE(handle_oom_kill)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct cnt_val *val;

	val = get_or_create_cnt_stat(&oom_map, pid);
	if (!val)
		return 0;

	/* 原子递增OOM计数 */
	__sync_fetch_and_add(&val->count, 1);
	return 0;
}
