// SPDX-License-Identifier: GPL-2.0
// net_monitor.bpf.c — 网络性能监控工具内核态代码
//
// 基于 libbpf-bootstrap 框架，使用 vmlinux.h 进行 BPF CO-RE 开发
// 监控4个网络指标：
//   1. TCP发包计数 (kprobe/__tcp_transmit_skb)
//   2. TCP重传计数 (kprobe/tcp_retransmit_skb)
//   3. TCP丢包计数 (kprobe/tcp_mark_skb_lost)
//   4. TCP连接建立数 (tracepoint/sock/inet_sock_set_state)
//
// 编译: clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -c net_monitor.bpf.c -o net_monitor.bpf.o

/* __TARGET_ARCH_x86 由 Makefile 或编译命令传入，此处不重复定义 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "net_monitor.h"

/* ============================================================
 * tracepoint/sock/inet_sock_set_state 上下文结构体
 * 该 tracepoint 在 Linux 4.16 引入，覆盖所有TCP状态转换
 * 字段顺序与内核 trace_event 定义一致
 * ============================================================ */
struct inet_sock_set_state_ctx {
    __u64 pad;                    /* 公共追踪头填充 */
    const void *skaddr;           /* socket地址指针 */
    int oldstate;                 /* 之前的TCP状态 */
    int newstate;                 /* 新的TCP状态 */
    __u16 sport;                  /* 源端口（主机字节序） */
    __u16 dport;                  /* 目的端口（主机字节序） */
    __u16 family;                 /* 地址族 AF_INET/AF_INET6 */
    __u8  protocol;               /* 协议号 IPPROTO_TCP=6 */
    __u8  saddr[4];               /* 源IPv4地址（网络字节序） */
    __u8  daddr[4];               /* 目的IPv4地址（网络字节序） */
    __u8  saddr_v6[16];           /* 源IPv6地址 */
    __u8  daddr_v6[16];           /* 目的IPv6地址 */
};

/* ============================================================
 * BPF Map 定义
 * ============================================================ */

/* 传输统计Map — 以socket指针为键，聚合4个指标 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct sock *);       /* 键: socket指针 */
    __type(value, struct transmit);   /* 值: 统计结构体 */
} transmit_map SEC(".maps");

/* ============================================================
 * 辅助函数: 从sock结构提取五元组信息
 * ============================================================ */
static __always_inline void fill_sock_info(struct sock *sk, struct transmit *val)
{
    /* 读取源地址（网络字节序） */
    val->saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    /* 读取目的地址（网络字节序） */
    val->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    /* 本地端口（主机字节序） */
    val->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
    /* 目的端口（skc_dport为网络字节序，需转换） */
    val->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    /* 进程ID */
    val->pid = bpf_get_current_pid_tgid() >> 32;
    /* 进程名 */
    bpf_get_current_comm(&val->comm, sizeof(val->comm));
}

/* ============================================================
 * 指标1: TCP发包计数
 * 挂载点: kprobe/__tcp_transmit_skb
 * 函数原型: int __tcp_transmit_skb(struct sock *sk, struct sk_buff *skb,
 *                                   int clone_it, gfp_t gfp_mask, __u32 rcv_nxt)
 * ============================================================ */
SEC("kprobe/__tcp_transmit_skb")
int BPF_KPROBE(tcp_transmit_skb, struct sock *sk)
{
    struct transmit *val;
    struct transmit new_val = {};

    /* 查找Map中是否已有该socket的统计条目 */
    val = bpf_map_lookup_elem(&transmit_map, &sk);
    if (val) {
        /* 已有条目，递增发包计数 */
        __sync_fetch_and_add(&val->count, 1);
        return 0;
    }

    /* 创建新条目 */
    fill_sock_info(sk, &new_val);
    new_val.count = 1;
    bpf_map_update_elem(&transmit_map, &sk, &new_val, BPF_ANY);

    return 0;
}

/* ============================================================
 * 指标2: TCP重传计数
 * 挂载点: kprobe/tcp_retransmit_skb
 * 函数原型: int tcp_retransmit_skb(struct sock *sk, struct sk_buff *skb, int segs)
 * ============================================================ */
SEC("kprobe/tcp_retransmit_skb")
int BPF_KPROBE(tcp_retransmit_skb, struct sock *sk)
{
    struct transmit *val;
    struct transmit new_val = {};

    /* 查找Map中是否已有该socket的统计条目 */
    val = bpf_map_lookup_elem(&transmit_map, &sk);
    if (val) {
        /* 已有条目，递增重传计数 */
        __sync_fetch_and_add(&val->recount, 1);
        return 0;
    }

    /* 创建新条目 */
    fill_sock_info(sk, &new_val);
    new_val.recount = 1;
    bpf_map_update_elem(&transmit_map, &sk, &new_val, BPF_ANY);

    return 0;
}

/* ============================================================
 * 指标3: TCP丢包计数
 * 挂载点: kprobe/tcp_mark_skb_lost
 * 函数原型: void tcp_mark_skb_lost(struct sock *sk, struct sk_buff *skb)
 * ============================================================ */
SEC("kprobe/tcp_mark_skb_lost")
int BPF_KPROBE(tcp_mark_skb_lost, struct sock *sk)
{
    struct transmit *val;
    struct transmit new_val = {};

    /* 查找Map中是否已有该socket的统计条目 */
    val = bpf_map_lookup_elem(&transmit_map, &sk);
    if (val) {
        /* 已有条目，递增丢包计数 */
        __sync_fetch_and_add(&val->lost, 1);
        return 0;
    }

    /* 创建新条目 */
    fill_sock_info(sk, &new_val);
    new_val.lost = 1;
    bpf_map_update_elem(&transmit_map, &sk, &new_val, BPF_ANY);

    return 0;
}

/* ============================================================
 * 指标4: TCP连接建立数（新增）
 * 挂载点: tracepoint/sock/inet_sock_set_state
 * 当TCP状态转换为 ESTABLISHED(1) 时递增连接计数
 * 该tracepoint在Linux 4.16引入，可观察所有TCP状态转换
 * ============================================================ */
SEC("tracepoint/sock/inet_sock_set_state")
int trace_inet_sock_set_state(struct inet_sock_set_state_ctx *ctx)
{
    struct transmit *val;
    struct transmit new_val = {};
    struct sock *sk;

    /* 仅关注TCP协议 */
    if (ctx->protocol != IPPROTO_TCP)
        return 0;

    /* 仅当新状态为 ESTABLISHED 时统计 */
    if (ctx->newstate != TCP_ESTABLISHED)
        return 0;

    /* 获取socket指针作为Map键 */
    sk = (struct sock *)ctx->skaddr;

    /* 查找Map中是否已有该socket的统计条目 */
    val = bpf_map_lookup_elem(&transmit_map, &sk);
    if (val) {
        /* 已有条目，递增连接建立计数 */
        __sync_fetch_and_add(&val->connects, 1);
        return 0;
    }

    /* 创建新条目 — 从tracepoint上下文直接提取五元组信息 */
    /* 源地址和目的地址：tracepoint中为4字节数组（网络字节序），拷贝到__u32 */
    __builtin_memcpy(&new_val.saddr, ctx->saddr, sizeof(__u32));
    __builtin_memcpy(&new_val.daddr, ctx->daddr, sizeof(__u32));
    /* 端口：tracepoint中已通过ntohs转换为主机字节序 */
    new_val.lport = ctx->sport;
    new_val.dport = ctx->dport;
    /* 进程ID和名称 */
    new_val.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&new_val.comm, sizeof(new_val.comm));
    /* 连接建立计数 */
    new_val.connects = 1;
    bpf_map_update_elem(&transmit_map, &sk, &new_val, BPF_ANY);

    return 0;
}

/* 许可证声明 */
char LICENSE[] SEC("license") = "GPL";
