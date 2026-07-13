/* SPDX-License-Identifier: GPL-2.0 */
/*
 * disk_monitor.h — 磁盘性能监控工具共享头文件
 *
 * 基于 libbpf-bootstrap 框架，使用 vmlinux.h + CO-RE
 * 监控4个指标：VFS写入延迟、Block I/O延迟、I/O等待时间、IOPS
 */

#ifndef __DISK_MONITOR_H
#define __DISK_MONITOR_H

/* 延迟统计结构体（用于VFS写入延迟和Block I/O延迟） */
struct lat_val {
    __u64 total_ns;   /* 总延迟（纳秒） */
    __u64 count;       /* 采样次数 */
    __u64 max_ns;      /* 最大延迟（纳秒） */
    __u64 min_ns;      /* 最小延迟（纳秒） */
    char  comm[16];    /* 进程名 */
};

/* I/O统计结构体（I/O等待时间 + IOPS，使用 PERCPU_ARRAY） */
struct io_stats {
    __u64 io_wait_total_ns;  /* I/O等待总时间（纳秒） */
    __u64 io_wait_count;     /* I/O等待采样次数 */
    __u64 io_wait_max_ns;    /* I/O等待最大延迟（纳秒） */
    __u64 io_wait_min_ns;    /* I/O等待最小延迟（纳秒） */
    __u64 io_count;          /* I/O完成次数（IOPS） */
};

/* 默认配置 */
#define DEFAULT_INTERVAL  2     /* 默认采样间隔（秒） */
#define DEFAULT_TOP       10    /* 默认显示Top条目数 */
#define MAX_LAT_ENTRIES   1024  /* 延迟表最大缓存条目数 */

#endif /* __DISK_MONITOR_H */
