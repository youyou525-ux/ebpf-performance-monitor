/* SPDX-License-Identifier: GPL-2.0 */
/* net_monitor.h — 网络性能监控工具共享头文件 */
#ifndef __NET_MONITOR_H
#define __NET_MONITOR_H

/* 任务名称最大长度 */
#define TASK_COMM_LEN 16

/* TCP协议号 */
#define IPPROTO_TCP 6

/* 地址族 */
#define AF_INET    2
#define AF_INET6   10

/* TCP状态枚举值由 vmlinux.h 提供，此处不再重复定义 */

/* 传输统计结构体 — 每个socket的统计数据 */
struct transmit {
    __u32 saddr;                    /* 源地址（网络字节序） */
    __u32 daddr;                    /* 目的地址（网络字节序） */
    __u16 lport;                    /* 本地端口 */
    __u16 dport;                    /* 目的端口 */
    __u32 pid;                      /* 进程ID */
    char  comm[TASK_COMM_LEN];      /* 进程名 */
    __u32 lost;                     /* 丢包计数 */
    __u32 count;                    /* 发包计数 */
    __u32 recount;                  /* 重传计数 */
    __u32 connects;                 /* 连接建立计数 */
};

/* 用户态运行参数（仅用户态使用，BPF代码不引用） */
struct env {
    int   csv;                      /* 是否输出CSV文件（0=否, 1=是） */
    int   interval;                 /* 轮询间隔（秒） */
    int   top;                      /* 只显示前N条记录 */
};

#endif /* __NET_MONITOR_H */
