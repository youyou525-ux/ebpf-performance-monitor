#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <stdint.h>
#include "close_stats.skel.h"

// 标准类型定义
typedef uint32_t u32;
typedef uint64_t u64;

static volatile bool exiting = false;

static void sig_handler(int sig) {
    exiting = true;
}

int main(int argc, char **argv) {
    struct close_stats_bpf *skel;
    u32 key = 0;
    u64 cnt;
    FILE *f;

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    // 加载并挂载 eBPF 程序
    skel = close_stats_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }

    if (close_stats_bpf__attach(skel) < 0) {
        fprintf(stderr, "Failed to attach BPF skeleton\n");
        close_stats_bpf__destroy(skel);
        return 1;
    }

    printf("Monitoring close() syscall...\n");

    // 循环读取 map 并写入指标文件
    while (!exiting) {
        // 修复：使用 libbpf 正确的函数名 bpf_map__lookup_elem
        if (bpf_map__lookup_elem(skel->maps.close_count_map, &key, sizeof(key), &cnt, sizeof(cnt), 0) == 0) {
            f = fopen("/var/lib/node_exporter/textfile_collector/ebpf_file.prom", "w");
            if (f) {
                fprintf(f, "ebpf_file_close_total %lu\n", (unsigned long)cnt);
                fclose(f);
            }
        }
        sleep(1);
    }

    close_stats_bpf__destroy(skel);
    return 0;
}
