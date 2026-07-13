// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2024 西安邮电大学 */
/* cpu_stats.c — eBPF CPU性能监控工具（极简安全版） */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "cpu_stats.h"
#include "cpu_stats.skel.h"

#define MAX_DISPLAY 128  /* 最多显示128个进程，栈上足够安全 */

static volatile sig_atomic_t exiting = 0;
static int cfg_interval = 2;
static int cfg_top_n = 10;
static char cfg_csv_path[256] = "";

static void sig_handler(int sig) { exiting = 1; }

static int libbpf_print_fn(enum libbpf_print_level level,
                           const char *format, va_list args)
{
    if (level >= LIBBPF_WARN)
        return vfprintf(stderr, format, args);
    return 0;
}

static void bump_memlock_rlimit(void)
{
    struct rlimit rlim_new = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    if (setrlimit(RLIMIT_MEMLOCK, &rlim_new)) {
        fprintf(stderr, "警告: setrlimit 失败: %s\n", strerror(errno));
    }
}

static void parse_args(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--csv") == 0 && i + 1 < argc) {
            strncpy(cfg_csv_path, argv[++i], sizeof(cfg_csv_path) - 1);
        } else if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) {
            cfg_interval = atoi(argv[++i]);
            if (cfg_interval < 1) cfg_interval = 2;
        } else if (strcmp(argv[i], "--top") == 0 && i + 1 < argc) {
            cfg_top_n = atoi(argv[++i]);
            if (cfg_top_n < 1) cfg_top_n = 10;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("用法: sudo ./cpu_stats [选项]\n");
            printf("  --csv <path>     CSV输出文件路径\n");
            printf("  --interval <sec> 轮询间隔（默认2秒）\n");
            printf("  --top <n>        显示Top-N进程（默认10）\n");
            exit(0);
        }
    }
}

struct map_entry {
    __u32 pid;
    struct cpu_stat_val stat;
};

static int cmp_cpu_time(const void *a, const void *b)
{
    __u64 ta = ((const struct map_entry *)a)->stat.cpu_time_ns;
    __u64 tb = ((const struct map_entry *)b)->stat.cpu_time_ns;
    if (ta < tb) return 1;
    if (ta > tb) return -1;
    return 0;
}

static void read_proc_schedstat(void)
{
    FILE *f = fopen("/proc/schedstat", "r");
    if (!f) {
        printf("  [无法读取 /proc/schedstat]\n");
        return;
    }
    char line[512];
    printf("  指标3: 运行队列统计 (/proc/schedstat):\n");
    printf("  %-6s %-12s %-12s %-12s %-18s %-18s\n",
           "CPU", "sched_count", "go_idle", "ttwu_count",
           "rq_cpu_time(ns)", "run_delay(ns)");
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "cpu", 3) != 0)
            continue;
        if (line[3] < '0' || line[3] > '9')
            continue;  /* 跳过 "cpu" (全局行)，只处理 "cpu0" "cpu1" 等 */
        int cpu;
        unsigned long long v0, v1, v2, v3, v4, v5, v6;
        int n = sscanf(line, "cpu%d %llu %llu %llu %llu %llu %llu %llu",
                       &cpu, &v0, &v1, &v2, &v3, &v4, &v5, &v6);
        if (n >= 7) {
            /* 字段含义: yld sched_count goidle ttwu ttwu_local rq_cpu_time run_delay */
            printf("  %-6d %-12llu %-12llu %-12llu %-18llu %-18llu\n",
                   cpu, v1, v2, v3, v5, v6);
        }
    }
    fclose(f);
}

static void poll_and_print(struct cpu_stats_bpf *skel, FILE *csv_fp, int round)
{
    int map_fd = bpf_map__fd(skel->maps.pid_stats);
    __u32 key, next_key;
    struct map_entry entries[MAX_DISPLAY];
    int count = 0;
    char ts_str[32];
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    strftime(ts_str, sizeof(ts_str), "%Y-%m-%d %H:%M:%S", tm_info);

    /* 遍历 pid_stats HASH Map */
    key = 0;
    while (bpf_map_get_next_key(map_fd, &key, &next_key) == 0) {
        struct cpu_stat_val val;
        if (bpf_map_lookup_elem(map_fd, &next_key, &val) == 0) {
            if (count < MAX_DISPLAY) {
                entries[count].pid = next_key;
                entries[count].stat = val;
                count++;
            }
        }
        key = next_key;
    }

    /* 按CPU时间降序排序 */
    qsort(entries, count, sizeof(struct map_entry), cmp_cpu_time);

    /* 计算总CPU时间 */
    __u64 total_cpu_time = 0;
    for (int i = 0; i < count; i++)
        total_cpu_time += entries[i].stat.cpu_time_ns;

    int display_count = count < cfg_top_n ? count : cfg_top_n;

    /* 终端输出 */
    printf("\n========================================\n");
    printf(" CPU性能监控报告 第%d轮 %s 间隔:%ds Top-%d\n",
           round, ts_str, cfg_interval, display_count);
    printf("========================================\n");
    printf(" %-6s %-16s %-12s %-12s %-12s %-8s\n",
           "PID", "进程名", "上下文切换", "CPU时间(ms)", "系统调用", "CPU占比");
    printf("----------------------------------------\n");
    for (int i = 0; i < display_count; i++) {
        struct cpu_stat_val *s = &entries[i].stat;
        double pct = total_cpu_time > 0 ?
            (double)s->cpu_time_ns * 100.0 / (double)total_cpu_time : 0.0;
        /* 确保 comm 安全打印 */
        char comm_safe[17];
        memcpy(comm_safe, s->comm, 16);
        comm_safe[16] = '\0';
        printf(" %-6u %-16s %-12lu %-12.2f %-12lu %6.2f%%\n",
               entries[i].pid,
               comm_safe[0] ? comm_safe : "(unknown)",
               s->ctx_switches,
               (double)s->cpu_time_ns / 1000000.0,
               s->syscall_count,
               pct);
    }
    printf("----------------------------------------\n");
    printf(" 合计 %d 个进程 | 总CPU时间: %.2f ms\n", count,
           (double)total_cpu_time / 1000000.0);

    __u64 total_ctx = 0, total_sysc = 0;
    for (int i = 0; i < count; i++) {
        total_ctx += entries[i].stat.ctx_switches;
        total_sysc += entries[i].stat.syscall_count;
    }
    printf(" 总上下文切换: %lu | 总系统调用: %lu\n\n", total_ctx, total_sysc);

    /* 指标3: 运行队列统计 */
    read_proc_schedstat();
    printf("\n");

    /* CSV 写入 */
    if (csv_fp) {
        if (round == 1) {
            fprintf(csv_fp, "timestamp,round,pid,comm,ctx_switches,"
                    "cpu_time_ns,cpu_time_ms,syscall_count,"
                    "cpu_time_pct,total_cpu_time_ns\n");
        }
        for (int i = 0; i < count; i++) {
            struct cpu_stat_val *s = &entries[i].stat;
            double pct = total_cpu_time > 0 ?
                (double)s->cpu_time_ns * 100.0 / (double)total_cpu_time : 0.0;
            char comm_safe[17];
            memcpy(comm_safe, s->comm, 16);
            comm_safe[16] = '\0';
            fprintf(csv_fp, "%s,%d,%u,%s,%lu,%lu,%.2f,%lu,%.2f,%lu\n",
                    ts_str, round, entries[i].pid,
                    comm_safe[0] ? comm_safe : "(unknown)",
                    s->ctx_switches, s->cpu_time_ns,
                    (double)s->cpu_time_ns / 1000000.0,
                    s->syscall_count, pct, total_cpu_time);
        }
        fflush(csv_fp);
    }
}

int main(int argc, char **argv)
{
    struct cpu_stats_bpf *skel;
    FILE *csv_fp = NULL;
    int err, round = 0;

    parse_args(argc, argv);
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    libbpf_set_print(libbpf_print_fn);
    bump_memlock_rlimit();

    if (cfg_csv_path[0] != '\0') {
        csv_fp = fopen(cfg_csv_path, "w");
        if (!csv_fp) {
            fprintf(stderr, "错误: 无法创建CSV文件 '%s': %s\n",
                    cfg_csv_path, strerror(errno));
            return 1;
        }
        fprintf(stderr, "CSV输出: %s\n", cfg_csv_path);
    }

    skel = cpu_stats_bpf__open();
    if (!skel) {
        fprintf(stderr, "错误: 无法打开 BPF skeleton\n");
        goto cleanup;
    }

    err = cpu_stats_bpf__load(skel);
    if (err) {
        fprintf(stderr, "错误: 加载BPF程序失败: %d\n", err);
        goto cleanup;
    }

    err = cpu_stats_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "错误: attach失败: %d\n", err);
        goto cleanup;
    }

    printf("=== eBPF CPU性能监控工具 v1.0 (西安邮电大学) ===\n");
    printf("监控指标:\n");
    printf("  1. 上下文切换次数   tp/sched/sched_switch\n");
    printf("  2. 进程CPU占用时间   kprobe/finish_task_switch\n");
    printf("  3. 运行队列长度       /proc/schedstat\n");
    printf("  4. 系统调用频率       tp/raw_syscalls/sys_enter\n");
    printf("间隔: %ds  Top: %d  CSV: %s  (Ctrl-C退出)\n\n",
           cfg_interval, cfg_top_n,
           cfg_csv_path[0] ? cfg_csv_path : "(无)");

    while (!exiting) {
        round++;
        poll_and_print(skel, csv_fp, round);
        sleep(cfg_interval);
    }

    printf("\n正在退出...\n");

cleanup:
    if (csv_fp) fclose(csv_fp);
    if (skel) cpu_stats_bpf__destroy(skel);
    return err != 0 ? 1 : 0;
}
