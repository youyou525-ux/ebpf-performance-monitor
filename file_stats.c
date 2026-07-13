// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2024 西安邮电大学 */
/*
 * 基于eBPF的文件系统性能监控工具 - 用户态程序
 *
 * 功能：
 *   - 每N秒轮询BPF Map获取文件操作统计数据
 *   - 终端表格输出（按操作总数排序）
 *   - 支持CSV文件数据存储
 *   - 支持命令行参数: --csv --interval --top
 *
 * 基于 libbpf-bootstrap 框架开发
 */
#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "file_stats.h"
#include "file_stats.skel.h"

/* ============================================================
 * 命令行参数定义
 * ============================================================ */

static struct env {
    bool verbose;           /* 详细调试输出 */
    int interval;          /* 刷新间隔（秒） */
    int top;               /* 显示前N条记录 */
    const char *csv_file;  /* CSV文件路径（NULL表示不写CSV） */
} env = {
    .interval = 2,
    .top = 10,
    .csv_file = NULL,
};

const char *argp_program_version = "file_stats 1.0";
const char *argp_program_bug_address = "<bpf@vger.kernel.org>";
const char argp_program_doc[] =
"file_stats - 基于eBPF的文件系统性能监控工具\n"
"\n"
"监控文件打开次数、读写字节数和文件操作延迟，按PID聚合统计。\n"
"\n"
"USAGE: sudo ./file_stats [--csv FILE] [--interval N] [--top N] [-v]\n"
"\n"
"示例:\n"
"  sudo ./file_stats                      # 默认每2秒刷新，显示前10条\n"
"  sudo ./file_stats --csv data.csv        # 同时将数据写入CSV文件\n"
"  sudo ./file_stats --interval 5         # 每5秒刷新一次\n"
"  sudo ./file_stats --top 20              # 显示前20条记录\n"
"  sudo ./file_stats -v                    # 显示详细调试信息\n";

static const struct argp_option opts[] = {
    { "verbose", 'v', NULL, 0, "详细调试输出" },
    { "csv", 'c', "FILE", 0, "将统计数据写入CSV文件" },
    { "interval", 'i', "SECONDS", 0, "刷新间隔（秒，默认2）" },
    { "top", 't', "N", 0, "显示前N条记录（默认10）" },
    {},
};

static error_t parse_arg(int key, char *arg, struct argp_state *state)
{
    switch (key) {
    case 'v':
        env.verbose = true;
        break;
    case 'c':
        env.csv_file = arg;
        break;
    case 'i':
        errno = 0;
        env.interval = strtol(arg, NULL, 10);
        if (errno || env.interval <= 0) {
            fprintf(stderr, "无效的间隔: %s\n", arg);
            argp_usage(state);
        }
        break;
    case 't':
        errno = 0;
        env.top = strtol(arg, NULL, 10);
        if (errno || env.top <= 0) {
            fprintf(stderr, "无效的top值: %s\n", arg);
            argp_usage(state);
        }
        break;
    case ARGP_KEY_ARG:
        argp_usage(state);
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}

static const struct argp argp = {
    .options = opts,
    .parser = parse_arg,
    .doc = argp_program_doc,
};

/* ============================================================
 * 工具函数
 * ============================================================ */

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    if (level == LIBBPF_DEBUG && !env.verbose)
        return 0;
    return vfprintf(stderr, format, args);
}

static volatile bool exiting = false;

static void sig_handler(int sig)
{
    exiting = true;
}

/*
 * format_bytes - 将字节数格式化为人类可读格式
 * 如: 1536 -> "1.50K", 1048576 -> "1.00M"
 */
static void format_bytes(__u64 bytes, char *buf, size_t size)
{
    if (bytes >= 1073741824ULL)
        snprintf(buf, size, "%.2fG", (double)bytes / 1073741824.0);
    else if (bytes >= 1048576ULL)
        snprintf(buf, size, "%.2fM", (double)bytes / 1048576.0);
    else if (bytes >= 1024ULL)
        snprintf(buf, size, "%.2fK", (double)bytes / 1024.0);
    else
        snprintf(buf, size, "%lluB", bytes);
}

/*
 * format_ns - 将纳秒格式化为人类可读格式
 * 如: 1500000 -> "1.50ms", 500 -> "500ns"
 */
static void format_ns(__u64 ns, char *buf, size_t size)
{
    if (ns >= 1000000000ULL)
        snprintf(buf, size, "%.2fs", (double)ns / 1000000000.0);
    else if (ns >= 1000000ULL)
        snprintf(buf, size, "%.2fms", (double)ns / 1000000.0);
    else if (ns >= 1000ULL)
        snprintf(buf, size, "%.2fus", (double)ns / 1000.0);
    else
        snprintf(buf, size, "%lluns", ns);
}

/*
 * format_time - 获取当前时间字符串
 */
static void format_time(char *buf, size_t size)
{
    time_t t;
    struct tm *tm;

    time(&t);
    tm = localtime(&t);
    strftime(buf, size, "%H:%M:%S", tm);
}

/* ============================================================
 * 排序相关
 * ============================================================ */

/* 用于排序的临时结构体 */
struct pid_stat {
    __u32 pid;
    struct file_stat stat;
};

/*
 * cmp_stats - 比较函数，按总操作数降序排列
 */
static int cmp_stats(const void *a, const void *b)
{
    const struct pid_stat *sa = a;
    const struct pid_stat *sb = b;
    __u64 total_a, total_b;

    total_a = sa->stat.open_count + sa->stat.read_lat.count + sa->stat.write_lat.count;
    total_b = sb->stat.open_count + sb->stat.read_lat.count + sb->stat.write_lat.count;

    if (total_a < total_b)
        return 1;
    if (total_a > total_b)
        return -1;
    return 0;
}

/* ============================================================
 * 输出函数
 * ============================================================ */

/* 打印表格头部 */
static void print_header(void)
{
    printf("%-8s %-16s %-8s %-10s %-10s %-10s %-10s %-10s %-10s %-8s\n",
           "PID", "COMM", "OPEN", "READ_B", "WRITE_B",
           "R_AVG", "W_AVG", "R_MAX", "W_MAX", "TOTAL");
    printf("----------------------------------------------------------------------------------------\n");
}

/* 将一条统计记录写入CSV文件 */
static void write_csv_row(FILE *fp, const char *timestamp, __u32 pid,
                          const struct file_stat *stat)
{
    __u64 read_avg, write_avg;
    char comm_safe[17];

    memcpy(comm_safe, stat->read_lat.comm, 16);
    comm_safe[16] = '\0';

    read_avg = stat->read_lat.count ? stat->read_lat.total_ns / stat->read_lat.count : 0;
    write_avg = stat->write_lat.count ? stat->write_lat.total_ns / stat->write_lat.count : 0;

    fprintf(fp, "%s,%u,%s,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
            timestamp, pid, comm_safe,
            stat->open_count,
            stat->read_bytes, stat->write_bytes,
            read_avg, write_avg,
            stat->read_lat.max_ns, stat->write_lat.max_ns,
            stat->read_lat.min_ns, stat->write_lat.min_ns,
            stat->read_lat.count, stat->write_lat.count);
}

/* ============================================================
 * 主函数
 * ============================================================ */

int main(int argc, char **argv)
{
    struct file_stats_bpf *skel;
    FILE *csv_fp = NULL;
    int err;
    int map_fd;

    /* 解析命令行参数 */
    err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
    if (err)
        return err;

    /* 设置libbpf严格模式和打印回调 */
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    libbpf_set_print(libbpf_print_fn);

    /* 注册信号处理函数，优雅处理Ctrl-C */
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    /* 打开BPF skeleton */
    skel = file_stats_bpf__open();
    if (!skel) {
        fprintf(stderr, "无法打开BPF skeleton\n");
        return 1;
    }

    /* 加载并验证BPF程序 */
    err = file_stats_bpf__load(skel);
    if (err) {
        fprintf(stderr, "加载BPF程序失败: %d\n", err);
        goto cleanup;
    }

    /* 附加BPF探针 */
    err = file_stats_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "附加BPF探针失败: %d\n", err);
        goto cleanup;
    }

    /* 获取file_stats Map的文件描述符 */
    map_fd = bpf_map__fd(skel->maps.file_stats);
    if (map_fd < 0) {
        fprintf(stderr, "获取Map文件描述符失败\n");
        goto cleanup;
    }

    /* 如果指定了CSV文件，打开并写入表头 */
    if (env.csv_file) {
        csv_fp = fopen(env.csv_file, "w");
        if (!csv_fp) {
            fprintf(stderr, "无法打开CSV文件: %s\n", env.csv_file);
            goto cleanup;
        }
        fprintf(csv_fp, "TIMESTAMP,PID,COMM,OPEN_COUNT,READ_BYTES,WRITE_BYTES,"
                        "READ_AVG_NS,WRITE_AVG_NS,READ_MAX_NS,WRITE_MAX_NS,"
                        "READ_MIN_NS,WRITE_MIN_NS,READ_COUNT,WRITE_COUNT\n");
    }

    printf("文件系统性能监控工具已启动！按Ctrl-C退出。\n");
    printf("刷新间隔: %d秒, 显示前%d条记录\n", env.interval, env.top);
    printf("CSV输出: %s\n\n", env.csv_file ? env.csv_file : "未启用");

    /* 主循环：每interval秒轮询Map并输出 */
    while (!exiting) {
        sleep(env.interval);

        char ts[32];
        struct pid_stat *stats = NULL;
        int n = 0, capacity = 0;
        __u32 prev_key_val, key;
        void *prev_key = NULL;

        format_time(ts, sizeof(ts));

        /* 遍历file_stats Map中的所有条目 */
        while (bpf_map_get_next_key(map_fd, prev_key, &key) == 0) {
            struct file_stat stat;

            if (bpf_map_lookup_elem(map_fd, &key, &stat) == 0) {
                /* 动态扩展数组 */
                if (n >= capacity) {
                    capacity = capacity ? capacity * 2 : 64;
                    stats = realloc(stats, capacity * sizeof(*stats));
                    if (!stats) {
                        fprintf(stderr, "内存分配失败\n");
                        goto cleanup;
                    }
                }
                stats[n].pid = key;
                stats[n].stat = stat;
                n++;
            }
            prev_key_val = key;
            prev_key = &prev_key_val;
        }

        /* 按总操作数排序 */
        if (n > 1)
            qsort(stats, n, sizeof(*stats), cmp_stats);

        /* 清屏并输出表格 */
        printf("\033[2J\033[H");  /* ANSI清屏+光标归位 */
        printf("=== 文件系统性能监控 (时间: %s) ===\n\n", ts);
        print_header();

        /* 显示前top条记录 */
        int show = n < env.top ? n : env.top;
        for (int i = 0; i < show; i++) {
            char read_b[16], write_b[16];
            char read_avg[16], write_avg[16];
            char read_max[16], write_max[16];
            char comm_safe[17];
            __u64 r_avg, w_avg, total_op;

            memcpy(comm_safe, stats[i].stat.read_lat.comm, 16);
            comm_safe[16] = '\0';

            r_avg = stats[i].stat.read_lat.count ?
                    stats[i].stat.read_lat.total_ns / stats[i].stat.read_lat.count : 0;
            w_avg = stats[i].stat.write_lat.count ?
                    stats[i].stat.write_lat.total_ns / stats[i].stat.write_lat.count : 0;
            total_op = stats[i].stat.open_count +
                       stats[i].stat.read_lat.count +
                       stats[i].stat.write_lat.count;

            format_bytes(stats[i].stat.read_bytes, read_b, sizeof(read_b));
            format_bytes(stats[i].stat.write_bytes, write_b, sizeof(write_b));
            format_ns(r_avg, read_avg, sizeof(read_avg));
            format_ns(w_avg, write_avg, sizeof(write_avg));
            format_ns(stats[i].stat.read_lat.max_ns, read_max, sizeof(read_max));
            format_ns(stats[i].stat.write_lat.max_ns, write_max, sizeof(write_max));

            printf("%-8u %-16s %-8llu %-10s %-10s %-10s %-10s %-10s %-10s %-8llu\n",
                   stats[i].pid,
                   comm_safe,
                   stats[i].stat.open_count,
                   read_b, write_b,
                   read_avg, write_avg,
                   read_max, write_max,
                   total_op);
        }

        printf("----------------------------------------------------------------------------------------\n");
        printf("共 %d 个进程，显示前 %d 条\n", n, show);

        /* 写入CSV数据 */
        if (csv_fp) {
            for (int i = 0; i < show; i++) {
                write_csv_row(csv_fp, ts, stats[i].pid, &stats[i].stat);
            }
            fflush(csv_fp);
        }

        free(stats);
    }

cleanup:
    /* 清理资源 */
    if (csv_fp)
        fclose(csv_fp);
    file_stats_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}
