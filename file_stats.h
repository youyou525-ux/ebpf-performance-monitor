/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2024 西安邮电大学 */
#ifndef __FILE_STATS_H
#define __FILE_STATS_H

#define TASK_COMM_LEN 16
#define MAX_ENTRIES 1024

/* 延迟统计结构体 */
struct lat_val {
    __u64 total_ns;             /* 总延迟（纳秒） */
    __u64 count;                /* 操作次数 */
    __u64 max_ns;               /* 最大延迟（纳秒） */
    __u64 min_ns;               /* 最小延迟（纳秒） */
    char comm[TASK_COMM_LEN];   /* 进程名 */
};

/* 文件操作统计结构体（按PID聚合） */
struct file_stat {
    __u64 open_count;           /* 文件打开次数 */
    __u64 read_bytes;           /* 读取总字节数 */
    __u64 write_bytes;          /* 写入总字节数 */
    struct lat_val read_lat;    /* 读操作延迟统计 */
    struct lat_val write_lat;   /* 写操作延迟统计 */
};

#endif /* __FILE_STATS_H */
