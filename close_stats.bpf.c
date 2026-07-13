// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} close_count_map SEC(".maps");

SEC("kprobe/__x64_sys_close")
int BPF_KPROBE(__x64_sys_close) {
    u32 key = 0;
    u64 *val;

    val = bpf_map_lookup_elem(&close_count_map, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    } else {
        u64 init_val = 1;
        bpf_map_update_elem(&close_count_map, &key, &init_val, BPF_ANY);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
