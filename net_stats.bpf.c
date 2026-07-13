#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#define TASK_COMM_LEN 16
#define MAX_ENTRIES 1024
struct transmit {
    __u32 saddr; __u32 daddr; __u16 lport; __u16 dport;
    __u32 pid; char comm[TASK_COMM_LEN];
    __u32 lost; __u32 count; __u32 recount;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct sock *);
    __type(value, struct transmit);
    __uint(max_entries, MAX_ENTRIES);
} transmit_map SEC(".maps");
static __always_inline int _tcp_transmit_skb(struct sock *sk) {
    __u32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    __u16 dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
    __u16 lport = BPF_CORE_READ(sk, __sk_common.skc_num);
    __u32 pid   = bpf_get_current_pid_tgid() >> 32;
    struct transmit *e = bpf_map_lookup_elem(&transmit_map, &sk);
    if (e) { __sync_fetch_and_add(&e->count, 1); }
    else {
        struct transmit n = {.saddr=saddr,.daddr=daddr,.lport=lport,.dport=dport,.pid=pid,.count=1};
        bpf_get_current_comm(&n.comm, sizeof(n.comm));
        bpf_map_update_elem(&transmit_map, &sk, &n, BPF_ANY);
    }
    return 0;
}
static __always_inline int _tcp_retransmit_skb(struct sock *sk) {
    struct transmit *e = bpf_map_lookup_elem(&transmit_map, &sk);
    if (e) { __sync_fetch_and_add(&e->recount, 1); }
    else { struct transmit n = {.recount=1}; bpf_map_update_elem(&transmit_map, &sk, &n, BPF_ANY); }
    return 0;
}
static __always_inline int _tcp_mark_skb_lost(struct sock *sk) {
    struct transmit *e = bpf_map_lookup_elem(&transmit_map, &sk);
    if (e) { __sync_fetch_and_add(&e->lost, 1); }
    else { struct transmit n = {.lost=1}; bpf_map_update_elem(&transmit_map, &sk, &n, BPF_ANY); }
    return 0;
}
SEC("kprobe/__tcp_transmit_skb")
int BPF_KPROBE(trace_tcp_transmit, struct sock *sk) { return _tcp_transmit_skb(sk); }
SEC("kprobe/tcp_retransmit_skb")
int BPF_KPROBE(trace_tcp_retransmit, struct sock *sk) { return _tcp_retransmit_skb(sk); }
SEC("kprobe/tcp_mark_skb_lost")
int BPF_KPROBE(trace_tcp_lost, struct sock *sk) { return _tcp_mark_skb_lost(sk); }
char LICENSE[] SEC("license") = "GPL";
