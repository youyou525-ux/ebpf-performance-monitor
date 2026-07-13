// disk_stats.bpf.c - eBPF内核态程序
// 监测文件写入缓存和缓存回写磁盘的两阶段延时

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct lat_val {
__u64 total_ns;
__u64 count;
__u64 max_ns;
__u64 min_ns;
char  comm[16];
};

/* Phase 1: VFS Write → Page Cache 延时 */
struct {
__uint(type, BPF_MAP_TYPE_HASH);
__uint(max_entries, 10240);
__type(key, __u64);
__type(value, __u64);
} vfs_start SEC(".maps");

struct {
__uint(type, BPF_MAP_TYPE_HASH);
__uint(max_entries, 1024);
__type(key, __u32);
__type(value, struct lat_val);
} vfs_lat SEC(".maps");

/* Phase 2: Page Cache → Disk 回写延时 */
struct {
__uint(type, BPF_MAP_TYPE_HASH);
__uint(max_entries, 10240);
__type(key, __u64);
__type(value, __u64);
} blk_start SEC(".maps");

struct {
__uint(type, BPF_MAP_TYPE_HASH);
__uint(max_entries, 1024);
__type(key, __u32);
__type(value, struct lat_val);
} blk_lat SEC(".maps");

/* Phase 1: 记录 vfs_write 入口时间 */
SEC("kprobe/vfs_write")
int BPF_KPROBE(vfs_write_entry)
{
__u64 pid_tgid = bpf_get_current_pid_tgid();
__u64 ts = bpf_ktime_get_ns();
bpf_map_update_elem(&vfs_start, &pid_tgid, &ts, BPF_ANY);
return 0;
}

/* Phase 1: ext4_file_write_iter 返回时计算延时 */
SEC("kretprobe/ext4_file_write_iter")
int BPF_KRETPROBE(ext4_file_write_iter_ret, int ret)
{
__u64 pid_tgid = bpf_get_current_pid_tgid();
__u32 pid = pid_tgid >> 32;
__u64 ts = bpf_ktime_get_ns();

__u64 *tsp = bpf_map_lookup_elem(&vfs_start, &pid_tgid);
if (!tsp)
return 0;

__u64 delta = ts - *tsp;
bpf_map_delete_elem(&vfs_start, &pid_tgid);

struct lat_val *v = bpf_map_lookup_elem(&vfs_lat, &pid);
if (v) {
v->total_ns += delta;
v->count++;
if (delta > v->max_ns) v->max_ns = delta;
if (delta < v->min_ns) v->min_ns = delta;
} else {
struct lat_val newv = {
.total_ns = delta, .count = 1,
.max_ns = delta, .min_ns = delta,
};
bpf_get_current_comm(&newv.comm, sizeof(newv.comm));
bpf_map_update_elem(&vfs_lat, &pid, &newv, BPF_ANY);
}
return 0;
}

/* Phase 2: 记录 blk 请求开始时间 */
SEC("kprobe/blk_mq_start_request")
int BPF_KPROBE(blk_mq_start_request_entry, struct request *rq)
{
__u64 rq_key = (__u64)rq;
__u64 ts = bpf_ktime_get_ns();
bpf_map_update_elem(&blk_start, &rq_key, &ts, BPF_ANY);
return 0;
}

/* Phase 2: blk 请求完成时计算延时 */
SEC("kprobe/blk_update_request")
int BPF_KPROBE(blk_update_request_entry, struct request *rq)
{
__u64 rq_key = (__u64)rq;
__u32 pid = bpf_get_current_pid_tgid() >> 32;
__u64 ts = bpf_ktime_get_ns();

__u64 *tsp = bpf_map_lookup_elem(&blk_start, &rq_key);
if (!tsp)
return 0;

__u64 delta = ts - *tsp;
bpf_map_delete_elem(&blk_start, &rq_key);

struct lat_val *v = bpf_map_lookup_elem(&blk_lat, &pid);
if (v) {
v->total_ns += delta;
v->count++;
if (delta > v->max_ns) v->max_ns = delta;
if (delta < v->min_ns) v->min_ns = delta;
} else {
struct lat_val newv = {
.total_ns = delta, .count = 1,
.max_ns = delta, .min_ns = delta,
};
bpf_get_current_comm(&newv.comm, sizeof(newv.comm));
bpf_map_update_elem(&blk_lat, &pid, &newv, BPF_ANY);
}
return 0;
}

char LICENSE[] SEC("license") = "GPL";
