/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2024 西安邮电大学 */
/* 内存性能监控工具 - 共享头文件 */

#ifndef __MEM_STATS_H
#define __MEM_STATS_H

/* 进程名最大长度 */
#define TASK_COMM_LEN 16

/* Map最大条目数 */
#define MAX_ENTRIES 1024

/* 计数统计值结构体 - 用于缺页异常、页面回收、OOM事件 */
struct cnt_val {
	__u64 count;                /* 发生次数 */
	char  comm[TASK_COMM_LEN];  /* 进程名 */
};

/* 延迟统计值结构体 - 用于内存分配延迟 */
struct lat_val {
	__u64 total_ns;             /* 总延迟（纳秒） */
	__u64 count;                /* 发生次数 */
	__u64 max_ns;               /* 最大延迟（纳秒） */
	__u64 min_ns;               /* 最小延迟（纳秒） */
	char  comm[TASK_COMM_LEN];  /* 进程名 */
};

/* 用户态进程统计聚合结构体 - 合并4个Map的数据 */
struct proc_stat {
	__u32 pid;                  /* 进程ID */
	char  comm[TASK_COMM_LEN];  /* 进程名 */
	__u64 page_faults;          /* 缺页异常次数 */
	__u64 alloc_count;          /* 分配次数 */
	__u64 alloc_total_ns;       /* 分配总延迟（纳秒） */
	__u64 alloc_max_ns;         /* 分配最大延迟（纳秒） */
	__u64 alloc_min_ns;         /* 分配最小延迟（纳秒） */
	__u64 reclaims;             /* 页面回收次数 */
	__u64 oom_kills;            /* OOM事件次数 */
};

#endif /* __MEM_STATS_H */
