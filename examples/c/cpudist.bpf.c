// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, u32);
    __type(value, u64);
} start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 32);
    __type(key, u32);
    __type(value, u64);
} hist SEC(".maps");

static const u32 slots[] = {0,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,65536};

static __always_inline u32 get_slot(u64 delta)
{
    int i;
    for (i = 0; i < 15; i++) {
        if (delta < slots[i+1] * 1000)
            return i;
    }
    return 15;
}

SEC("tracepoint/sched/sched_switch")
int sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    u64 *tsp, delta, ts;
    u32 pid = ctx->prev_pid;
    u32 slot;
    ts = bpf_ktime_get_ns();

    // 跳过Idle进程，不统计CPU空闲时间
    if (pid != 0) {
        tsp = bpf_map_lookup_elem(&start, &pid);
        if (tsp) {
            delta = ts - *tsp;
            slot = get_slot(delta);
            u64 *count = bpf_map_lookup_elem(&hist, &slot);
            if (count)
                __sync_fetch_and_add(count, 1);
            bpf_map_delete_elem(&start, &pid);
        }
    }

    // 记录新进程的开始时间
    pid = ctx->next_pid;
    bpf_map_update_elem(&start, &pid, &ts, BPF_ANY);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
