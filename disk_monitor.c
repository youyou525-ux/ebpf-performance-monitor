// SPDX-License-Identifier: GPL-2.0
//
// disk_monitor.c — 磁盘性能监控 eBPF 用户态程序
//
// 基于 libbpf-bootstrap 框架
// 功能：
//   - 每 interval 秒轮询 BPF Map，输出4项磁盘指标
//   - 支持终端表格输出和 CSV 文件存储
//   - 命令行参数: --csv --interval N --top N
//
// 用法:
//   sudo ./disk_monitor                    # 默认2秒间隔，终端输出
//   sudo ./disk_monitor --csv              # 启用CSV输出
//   sudo ./disk_monitor --interval 5       # 5秒间隔
//   sudo ./disk_monitor --top 20           # 显示Top 20
//   sudo ./disk_monitor --csv --interval 1 --top 5
//

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <getopt.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "disk_monitor.h"
#include "disk_monitor.skel.h"

/* ===== 全局变量 ===== */
static volatile sig_atomic_t exiting = 0;

/* 命令行参数 */
static int   g_interval = DEFAULT_INTERVAL;  /* 采样间隔（秒） */
static int   g_top      = DEFAULT_TOP;       /* Top N 条目数 */
static int   g_csv      = 0;                 /* 是否启用CSV输出 */
static FILE *g_csv_fp   = NULL;              /* CSV文件指针 */

/* ===== 信号处理 ===== */
static void sig_int(int signo)
{
    exiting = 1;
}

/* ===== 辅助函数 ===== */

/* 获取当前时间字符串 */
static void get_time_str(char *buf, size_t size)
{
    time_t t;
    struct tm *tm;

    time(&t);
    tm = localtime(&t);
    strftime(buf, size, "%Y-%m-%d %H:%M:%S", tm);
}

/* 纳秒转微秒 */
static double ns_to_us(__u64 ns)
{
    return (double)ns / 1000.0;
}

/* ===== PERCPU_ARRAY 读取：I/O等待时间 + IOPS ===== */
static int read_io_stats(int map_fd, struct io_stats *total)
{
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus < 0) {
        fprintf(stderr, "[错误] 无法获取CPU数量: %s\n", strerror(errno));
        return -1;
    }

    struct io_stats *values;
    values = calloc(ncpus, sizeof(struct io_stats));
    if (!values) {
        fprintf(stderr, "[错误] 内存分配失败\n");
        return -1;
    }

    __u32 key = 0;
    int err = bpf_map_lookup_elem(map_fd, &key, values);
    if (err) {
        fprintf(stderr, "[错误] 查询 io_stats Map失败: %s\n", strerror(errno));
        free(values);
        return -1;
    }

    /* 汇总所有CPU的值 */
    memset(total, 0, sizeof(*total));
    total->io_wait_min_ns = ~0ULL;
    for (int i = 0; i < ncpus; i++) {
        total->io_wait_total_ns += values[i].io_wait_total_ns;
        total->io_wait_count   += values[i].io_wait_count;
        if (values[i].io_wait_max_ns > total->io_wait_max_ns)
            total->io_wait_max_ns = values[i].io_wait_max_ns;
        if (values[i].io_wait_min_ns < total->io_wait_min_ns)
            total->io_wait_min_ns = values[i].io_wait_min_ns;
        total->io_count += values[i].io_count;
    }
    if (total->io_wait_count == 0)
        total->io_wait_min_ns = 0;

    /* 清零 Map（为下一个采样周期准备） */
    struct io_stats *zeros = calloc(ncpus, sizeof(struct io_stats));
    if (zeros) {
        bpf_map_update_elem(map_fd, &key, zeros, BPF_ANY);
        free(zeros);
    }

    free(values);
    return 0;
}

/* ===== HASH Map 读取：延迟统计 ===== */

/* 延迟条目缓存（用于排序输出） */
struct lat_entry {
    __u32 key;
    struct lat_val val;
};

/* 读取 HASH Map 中所有延迟条目，返回条目数 */
static int read_lat_map(int map_fd, struct lat_entry *entries, int max_entries)
{
    __u32 key, *prev_key = NULL;
    int count = 0;

    while (count < max_entries) {
        int err = bpf_map_get_next_key(map_fd, prev_key, &key);
        if (err)
            break;

        struct lat_val val;
        err = bpf_map_lookup_elem(map_fd, &key, &val);
        if (err == 0 && val.count > 0) {
            entries[count].key = key;
            entries[count].val = val;
            count++;
        }
        prev_key = &key;
    }

    return count;
}

/* 清空 HASH Map（删除所有条目） */
static void clear_lat_map(int map_fd, struct lat_entry *entries, int count)
{
    for (int i = 0; i < count; i++)
        bpf_map_delete_elem(map_fd, &entries[i].key);
}

/* 按 total_ns 降序排序 */
static void sort_lat_entries(struct lat_entry *entries, int count)
{
    for (int i = 0; i < count - 1; i++) {
        int max_idx = i;
        for (int j = i + 1; j < count; j++) {
            if (entries[j].val.total_ns > entries[max_idx].val.total_ns)
                max_idx = j;
        }
        if (max_idx != i) {
            struct lat_entry tmp = entries[i];
            entries[i] = entries[max_idx];
            entries[max_idx] = tmp;
        }
    }
}

/* ===== 终端输出 ===== */
static void print_terminal(const char *time_str, struct io_stats *io,
                           struct lat_entry *vfs_entries, int vfs_count,
                           struct lat_entry *blk_entries, int blk_count)
{
    /* IOPS计算 */
    __u64 total_iops = io->io_count / g_interval;

    /* I/O等待时间计算 */
    double wait_avg_us = 0.0;
    if (io->io_wait_count > 0)
        wait_avg_us = ns_to_us(io->io_wait_total_ns) / io->io_wait_count;

    printf("\n");
    printf("============================================================\n");
    printf("              磁盘性能监控工具 (eBPF)\n");
    printf("============================================================\n");
    printf("[%s]  采样间隔: %ds\n\n", time_str, g_interval);

    /* --- I/O等待时间 --- */
    printf("--- I/O 等待时间 ---\n");
    printf("  平均: %.2f us  最大: %.2f us  最小: %.2f us  采样: %llu 次\n",
           wait_avg_us,
           ns_to_us(io->io_wait_max_ns),
           ns_to_us(io->io_wait_min_ns),
           io->io_wait_count);
    printf("\n");

    /* --- IOPS --- */
    printf("--- IOPS ---\n");
    printf("  总 IOPS: %llu  (I/O完成数: %llu)\n\n",
           total_iops, io->io_count);

    /* --- VFS写入延迟 (Top N) --- */
    if (vfs_count > 0) {
        sort_lat_entries(vfs_entries, vfs_count);
        int show = vfs_count < g_top ? vfs_count : g_top;

        printf("--- VFS 写入延迟 (Top %d) ---\n", show);
        printf("  %-8s %-16s %10s %10s %10s %8s\n",
               "PID", "进程名", "平均(us)", "最大(us)", "最小(us)", "次数");
        printf("  %-8s %-16s %10s %10s %10s %8s\n",
               "------", "----------", "----------", "----------",
               "----------", "------");

        for (int i = 0; i < show; i++) {
            struct lat_val *v = &vfs_entries[i].val;
            char comm_safe[17];

            memcpy(comm_safe, v->comm, 16);
            comm_safe[16] = '\0';

            double avg = ns_to_us(v->total_ns) / v->count;
            printf("  %-8u %-16s %10.2f %10.2f %10.2f %8llu\n",
                   vfs_entries[i].key, comm_safe,
                   avg, ns_to_us(v->max_ns), ns_to_us(v->min_ns),
                   v->count);
        }
        printf("\n");
    } else {
        printf("--- VFS 写入延迟 ---\n  (本周期无数据)\n\n");
    }

    /* --- Block I/O延迟 --- */
    if (blk_count > 0) {
        struct lat_val *v = &blk_entries[0].val;
        double avg = ns_to_us(v->total_ns) / v->count;

        printf("--- Block I/O 延迟 ---\n");
        printf("  %10s %10s %10s %8s\n",
               "平均(us)", "最大(us)", "最小(us)", "次数");
        printf("  %10s %10s %10s %8s\n",
               "----------", "----------", "----------", "------");
        printf("  %10.2f %10.2f %10.2f %8llu\n",
               avg, ns_to_us(v->max_ns), ns_to_us(v->min_ns), v->count);
    } else {
        printf("--- Block I/O 延迟 ---\n  (本周期无数据)\n");
    }

    printf("============================================================\n");
    fflush(stdout);
}

/* ===== CSV输出 ===== */
static void csv_write_header(FILE *fp)
{
    fprintf(fp, "timestamp,interval_s,");
    fprintf(fp, "io_wait_avg_ns,io_wait_max_ns,io_wait_min_ns,io_wait_count,");
    fprintf(fp, "io_count,iops,");
    fprintf(fp, "vfs_avg_ns,vfs_max_ns,vfs_min_ns,vfs_count,");
    fprintf(fp, "blk_avg_ns,blk_max_ns,blk_min_ns,blk_count\n");
    fflush(fp);
}

static void csv_write_row(FILE *fp, const char *time_str,
                          struct io_stats *io,
                          struct lat_entry *vfs_entries, int vfs_count,
                          struct lat_entry *blk_entries, int blk_count)
{
    __u64 total_iops = io->io_count / g_interval;
    __u64 wait_avg = io->io_wait_count > 0 ?
                     io->io_wait_total_ns / io->io_wait_count : 0;

    /* VFS延迟聚合 */
    __u64 vfs_total = 0, vfs_count_sum = 0, vfs_max = 0, vfs_min = ~0ULL;
    for (int i = 0; i < vfs_count; i++) {
        vfs_total    += vfs_entries[i].val.total_ns;
        vfs_count_sum += vfs_entries[i].val.count;
        if (vfs_entries[i].val.max_ns > vfs_max)
            vfs_max = vfs_entries[i].val.max_ns;
        if (vfs_entries[i].val.min_ns < vfs_min)
            vfs_min = vfs_entries[i].val.min_ns;
    }
    if (vfs_count_sum == 0)
        vfs_min = 0;

    /* Block I/O延迟聚合 */
    __u64 blk_avg = 0, blk_max = 0, blk_min = 0, blk_cnt = 0;
    if (blk_count > 0) {
        blk_cnt = blk_entries[0].val.count;
        blk_avg = blk_cnt > 0 ? blk_entries[0].val.total_ns / blk_cnt : 0;
        blk_max = blk_entries[0].val.max_ns;
        blk_min = blk_entries[0].val.min_ns;
    }

    fprintf(fp, "%s,%d,", time_str, g_interval);
    fprintf(fp, "%llu,%llu,%llu,%llu,",
            wait_avg, io->io_wait_max_ns, io->io_wait_min_ns, io->io_wait_count);
    fprintf(fp, "%llu,%llu,", io->io_count, total_iops);
    fprintf(fp, "%llu,%llu,%llu,%llu,",
            vfs_count_sum > 0 ? vfs_total / vfs_count_sum : 0,
            vfs_max, vfs_min, vfs_count_sum);
    fprintf(fp, "%llu,%llu,%llu,%llu\n",
            blk_avg, blk_max, blk_min, blk_cnt);
    fflush(fp);
}

/* ===== 命令行参数解析 ===== */
static void parse_args(int argc, char **argv)
{
    static struct option long_opts[] = {
        {"csv",      no_argument,       0, 'c'},
        {"interval", required_argument, 0, 'i'},
        {"top",      required_argument, 0, 't'},
        {"help",     no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "ci:t:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'c':
            g_csv = 1;
            break;
        case 'i':
            g_interval = atoi(optarg);
            if (g_interval < 1) {
                fprintf(stderr, "[错误] 间隔必须 >= 1秒，使用默认值 %d\n",
                        DEFAULT_INTERVAL);
                g_interval = DEFAULT_INTERVAL;
            }
            break;
        case 't':
            g_top = atoi(optarg);
            if (g_top < 1) {
                fprintf(stderr, "[错误] Top数必须 >= 1，使用默认值 %d\n",
                        DEFAULT_TOP);
                g_top = DEFAULT_TOP;
            }
            break;
        case 'h':
            printf("用法: sudo ./disk_monitor [选项]\n\n");
            printf("选项:\n");
            printf("  --csv           启用CSV文件输出 (disk_monitor.csv)\n");
            printf("  --interval N    采样间隔秒数 (默认: %d)\n", DEFAULT_INTERVAL);
            printf("  --top N         显示Top N条延迟记录 (默认: %d)\n", DEFAULT_TOP);
            printf("  --help          显示帮助信息\n");
            exit(0);
        default:
            fprintf(stderr, "使用 --help 查看用法\n");
            exit(1);
        }
    }
}

/* ===== 主函数 ===== */
int main(int argc, char **argv)
{
    struct disk_monitor_bpf *skel;
    int err;

    /* 解析命令行参数 */
    parse_args(argc, argv);

    /* 设置信号处理 */
    if (signal(SIGINT, sig_int) == SIG_ERR) {
        fprintf(stderr, "[错误] 无法设置信号处理: %s\n", strerror(errno));
        return 1;
    }
    if (signal(SIGTERM, sig_int) == SIG_ERR) {
        fprintf(stderr, "[错误] 无法设置信号处理: %s\n", strerror(errno));
        return 1;
    }

    /* 打开并加载BPF程序 */
    skel = disk_monitor_bpf__open();
    if (!skel) {
        fprintf(stderr, "[错误] 打开BPF skeleton失败: %s\n", strerror(errno));
        return 1;
    }

    err = disk_monitor_bpf__load(skel);
    if (err) {
        fprintf(stderr, "[错误] 加载BPF程序失败: %s\n", strerror(errno));
        fprintf(stderr, "       请确认:\n");
        fprintf(stderr, "       1. 以root权限运行\n");
        fprintf(stderr, "       2. 内核支持BPF (>= 5.4)\n");
        goto cleanup;
    }

    /* 挂载BPF程序 */
    err = disk_monitor_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "[错误] 挂载BPF程序失败: %s\n", strerror(errno));
        fprintf(stderr, "       可能原因: 内核函数不存在或已被重命名\n");
        goto cleanup;
    }

    /* 获取Map文件描述符 */
    int io_stats_fd = bpf_map__fd(skel->maps.io_stats);
    int vfs_lat_fd  = bpf_map__fd(skel->maps.vfs_lat);
    int blk_lat_fd  = bpf_map__fd(skel->maps.blk_lat);

    /* 打开CSV文件 */
    if (g_csv) {
        g_csv_fp = fopen("disk_monitor.csv", "w");
        if (!g_csv_fp) {
            fprintf(stderr, "[警告] 无法创建CSV文件: %s\n", strerror(errno));
            g_csv = 0;
        } else {
            csv_write_header(g_csv_fp);
            printf("[信息] CSV输出已启用: disk_monitor.csv\n");
        }
    }

    /* 打印启动信息 */
    printf("[信息] 磁盘性能监控已启动 (间隔=%ds, Top=%d, CSV=%s)\n",
           g_interval, g_top, g_csv ? "是" : "否");
    printf("[信息] 监控指标: VFS写入延迟 | Block I/O延迟 | I/O等待时间 | IOPS\n");
    printf("[信息] 按 Ctrl+C 停止\n\n");

    /* 分配延迟条目缓存 */
    struct lat_entry *vfs_entries = calloc(MAX_LAT_ENTRIES, sizeof(*vfs_entries));
    struct lat_entry *blk_entries = calloc(MAX_LAT_ENTRIES, sizeof(*blk_entries));
    if (!vfs_entries || !blk_entries) {
        fprintf(stderr, "[错误] 内存分配失败\n");
        goto cleanup;
    }

    /* ===== 主循环：轮询Map并输出 ===== */
    while (!exiting) {
        sleep(g_interval);

        char time_str[32];
        get_time_str(time_str, sizeof(time_str));

        /* 读取I/O等待时间+IOPS (PERCPU_ARRAY) */
        struct io_stats io_total;
        if (read_io_stats(io_stats_fd, &io_total) < 0)
            continue;

        /* 读取VFS写入延迟 (HASH) */
        int vfs_count = read_lat_map(vfs_lat_fd, vfs_entries, MAX_LAT_ENTRIES);

        /* 读取Block I/O延迟 (HASH) */
        int blk_count = read_lat_map(blk_lat_fd, blk_entries, MAX_LAT_ENTRIES);

        /* 终端输出 */
        print_terminal(time_str, &io_total,
                       vfs_entries, vfs_count,
                       blk_entries, blk_count);

        /* CSV输出 */
        if (g_csv && g_csv_fp) {
            csv_write_row(g_csv_fp, time_str, &io_total,
                          vfs_entries, vfs_count,
                          blk_entries, blk_count);
        }

        /* 清空延迟Map（为下一个采样周期准备） */
        clear_lat_map(vfs_lat_fd, vfs_entries, vfs_count);
        clear_lat_map(blk_lat_fd, blk_entries, blk_count);
    }

    /* ===== 清理退出 ===== */
    printf("\n[信息] 监控已停止\n");
    if (g_csv_fp)
        fclose(g_csv_fp);
    free(vfs_entries);
    free(blk_entries);

cleanup:
    disk_monitor_bpf__destroy(skel);
    return err != 0;
}
