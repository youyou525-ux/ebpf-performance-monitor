#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include "disk_stats.skel.h"

static volatile bool exiting = false;
static void sig_handler(int sig) { exiting = true; }

struct lat_val {
__u64 total_ns;
__u64 count;
__u64 max_ns;
__u64 min_ns;
char  comm[16];
};

static void print_lat_table(int fd, const char *title)
{
__u32 next_key;
struct lat_val val;
int count = 0;

printf("\n%s\n", title);
printf("%-8s %-16s %-8s %-12s %-12s %-12s\n",
       "PID", "COMM", "COUNT", "AVG(us)", "MAX(us)", "MIN(us)");
printf("-------- ---------------- -------- "
       "------------ ------------ ------------\n");

while (bpf_map_get_next_key(fd, NULL, &next_key) == 0) {
if (bpf_map_lookup_elem(fd, &next_key, &val) == 0
    && val.count > 0) {
double avg = (double)val.total_ns
     / (double)val.count / 1000.0;
printf("%-8u %-16s %-8llu %-12.2f %-12.2f %-12.2f\n",
       next_key, val.comm,
       (unsigned long long)val.count,
       avg,
       (double)val.max_ns / 1000.0,
       (double)val.min_ns / 1000.0);
count++;
}
bpf_map_delete_elem(fd, &next_key);
if (count > 200) break;
}
if (count == 0)
printf("(no data in this period)\n");
}

int main(int argc, char **argv)
{
struct disk_stats_bpf *skel;
int err;

signal(SIGINT, sig_handler);
signal(SIGTERM, sig_handler);

skel = disk_stats_bpf__open();
if (!skel) {
fprintf(stderr, "Failed to open BPF skeleton\n");
return 1;
}

err = disk_stats_bpf__load(skel);
if (err) {
fprintf(stderr, "Failed to load BPF skeleton: %d\n", err);
goto cleanup;
}

err = disk_stats_bpf__attach(skel);
if (err) {
fprintf(stderr, "Failed to attach BPF skeleton: %d\n", err);
goto cleanup;
}

printf("========================================\n");
printf(" eBPF Disk I/O Latency Observer\n");
printf(" Phase1: VFS Write -> Page Cache\n");
printf(" Phase2: Page Cache -> Disk (Block I/O)\n");
printf(" Press Ctrl-C to stop.\n");
printf("========================================\n");

while (!exiting) {
sleep(2);
print_lat_table(bpf_map__fd(skel->maps.vfs_lat),
"[Phase1] VFS Write Latency (write to page cache)");
print_lat_table(bpf_map__fd(skel->maps.blk_lat),
"[Phase2] Block I/O Latency (page cache -> disk)");
printf("\n");
}

cleanup:
disk_stats_bpf__destroy(skel);
return err != 0;
}
