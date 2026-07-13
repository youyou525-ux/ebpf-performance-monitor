// SPDX-License-Identifier: GPL-2.0
// net_monitor.c — 网络性能监控工具用户态代码
//
// 基于 libbpf-bootstrap 框架，使用 skeleton 自动加载 BPF 程序
// 功能：
//   - 每 N 秒轮询 transmit_map，输出终端表格
//   - 支持 CSV 文件存储
//   - 命令行参数: --csv --interval N --top N
//
// 编译: clang -g -O2 -Wall -c net_monitor.c -o net_monitor.o
// 链接: clang -g -O2 -Wall net_monitor.o -lbpf -lelf -lz -o net_monitor
//
// 用法:
//   sudo ./net_monitor                      # 默认2秒间隔，终端输出
//   sudo ./net_monitor --interval 5         # 5秒间隔
//   sudo ./net_monitor --csv                # 同时输出CSV文件
//   sudo ./net_monitor --top 10             # 只显示前10条
//   sudo ./net_monitor --csv --interval 3 --top 20

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "net_monitor.h"
#include "net_monitor.skel.h"

/* ============================================================
 * 全局变量
 * ============================================================ */

/* 运行参数 */
static struct env env = {
    .csv      = 0,       /* 默认不输出CSV */
    .interval = 2,       /* 默认2秒轮询 */
    .top      = 0,       /* 0=显示全部 */
};

/* 退出标志 */
static volatile sig_atomic_t exiting = 0;

/* CSV文件指针 */
static FILE *csv_fp = NULL;

/* ============================================================
 * 信号处理
 * ============================================================ */
static void sig_handler(int sig)
{
    exiting = 1;
}

/* ============================================================
 * libbpf 日志回调
 * ============================================================ */
static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    /* 仅在WARN及以上级别输出 */
    if (level >= LIBBPF_WARN)
        return vfprintf(stderr, format, args);
    return 0;
}

/* ============================================================
 * 命令行参数解析
 * 格式: --csv --interval N --top N
 * ============================================================ */
static void parse_args(int argc, char **argv)
{
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--csv") == 0) {
            env.csv = 1;
        } else if (strcmp(argv[i], "--interval") == 0) {
            if (i + 1 < argc) {
                env.interval = atoi(argv[++i]);
                if (env.interval <= 0) {
                    fprintf(stderr, "错误: --interval 必须为正整数\n");
                    exit(1);
                }
            } else {
                fprintf(stderr, "错误: --interval 需要参数\n");
                exit(1);
            }
        } else if (strcmp(argv[i], "--top") == 0) {
            if (i + 1 < argc) {
                env.top = atoi(argv[++i]);
                if (env.top <= 0) {
                    fprintf(stderr, "错误: --top 必须为正整数\n");
                    exit(1);
                }
            } else {
                fprintf(stderr, "错误: --top 需要参数\n");
                exit(1);
            }
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("用法: sudo ./net_monitor [选项]\n\n");
            printf("选项:\n");
            printf("  --csv          启用CSV文件输出（net_monitor.csv）\n");
            printf("  --interval N   轮询间隔秒数（默认: 2）\n");
            printf("  --top N        只显示活跃度前N条记录（默认: 全部）\n");
            printf("  --help, -h     显示帮助信息\n");
            exit(0);
        } else {
            fprintf(stderr, "未知参数: %s（使用 --help 查看用法）\n", argv[i]);
            exit(1);
        }
    }
}

/* ============================================================
 * 初始化CSV文件
 * ============================================================ */
static int init_csv(void)
{
    csv_fp = fopen("net_monitor.csv", "a");
    if (!csv_fp) {
        fprintf(stderr, "错误: 无法创建CSV文件: %s\n", strerror(errno));
        return -1;
    }

    /* 检查文件是否为空，为空则写入表头 */
    fseek(csv_fp, 0, SEEK_END);
    if (ftell(csv_fp) == 0) {
        fprintf(csv_fp, "timestamp,saddr,daddr,lport,dport,pid,comm,lost,count,recount,connects\n");
    }
    fseek(csv_fp, 0, SEEK_END);

    return 0;
}

/* ============================================================
 * 获取当前时间字符串
 * ============================================================ */
static void get_timestamp(char *buf, size_t len)
{
    time_t now;
    struct tm *tm_info;

    time(&now);
    tm_info = localtime(&now);
    strftime(buf, len, "%Y-%m-%d %H:%M:%S", tm_info);
}

/* ============================================================
 * 将网络字节序地址转换为字符串
 * ============================================================ */
static const char *ip_to_str(__u32 addr, char *buf, size_t len)
{
    struct in_addr in;
    in.s_addr = addr;
    inet_ntop(AF_INET, &in, buf, len);
    return buf;
}

/* ============================================================
 * 比较函数 — 用于排序（按总活跃度降序）
 * ============================================================ */
struct map_entry {
    struct transmit val;
};

static int compare_entries(const void *a, const void *b)
{
    const struct map_entry *ea = (const struct map_entry *)a;
    const struct map_entry *eb = (const struct map_entry *)b;

    /* 总活跃度 = 发包 + 重传 + 丢包 + 连接 */
    __u32 total_a = ea->val.count + ea->val.recount + ea->val.lost + ea->val.connects;
    __u32 total_b = eb->val.count + eb->val.recount + eb->val.lost + eb->val.connects;

    if (total_a < total_b) return 1;
    if (total_a > total_b) return -1;
    return 0;
}

/* ============================================================
 * 轮询Map并输出结果
 * ============================================================ */
static int poll_map(int map_fd)
{
    struct transmit *val;
    /* Map键 — 对应内核态 struct sock* 指针，用户态使用 __u64 存储 */
    __u64 key = 0;
    __u64 next_key = 0;
    char ts[32];
    char saddr_buf[INET_ADDRSTRLEN];
    char daddr_buf[INET_ADDRSTRLEN];
    int entries_count = 0;
    int max_entries = 1024;
    struct map_entry *entries = NULL;
    int err;
    int i;

    /* 分配条目数组 */
    entries = calloc(max_entries, sizeof(struct map_entry));
    if (!entries) {
        fprintf(stderr, "错误: 内存分配失败\n");
        return -1;
    }

    /* 获取时间戳 */
    get_timestamp(ts, sizeof(ts));

    /* 遍历Map — key=0作为起始值，内核会返回第一个有效键 */
    while (1) {
        err = bpf_map_get_next_key(map_fd, &key, &next_key);
        if (err) {
            if (errno == ENOENT)
                break;  /* 遍历完成 */
            fprintf(stderr, "错误: bpf_map_get_next_key 失败: %s\n", strerror(errno));
            break;
        }

        /* 读取条目值 */
        struct transmit v;
        err = bpf_map_lookup_elem(map_fd, &next_key, &v);
        if (err) {
            /* 条目可能已被删除，跳过 */
            key = next_key;
            continue;
        }

        /* 保存到数组 */
        if (entries_count < max_entries) {
            entries[entries_count].val = v;
            entries_count++;
        }

        /* 删除已读条目 — 每个间隔只显示增量 */
        bpf_map_delete_elem(map_fd, &next_key);

        key = next_key;
    }

    /* 如果没有数据，输出提示 */
    if (entries_count == 0) {
        printf("\n[%s] 暂无网络活动数据\n", ts);
        free(entries);
        return 0;
    }

    /* 排序（如果需要 top N） */
    if (env.top > 0 && entries_count > env.top) {
        qsort(entries, entries_count, sizeof(struct map_entry), compare_entries);
    }

    /* 限制显示数量 */
    int display_count = entries_count;
    if (env.top > 0 && display_count > env.top)
        display_count = env.top;

    /* 输出表格标题 */
    printf("\n[%s] 网络性能监控 (共%d条, 显示%d条)\n", ts, entries_count, display_count);
    printf("%-15s %-15s %-6s %-6s %-7s %-16s %-8s %-8s %-8s %-8s\n",
           "源地址", "目的地址", "本地端口", "目的端口", "PID", "进程名",
           "发包", "重传", "丢包", "连接");
    printf("--------------------------------------------------------------------------------------------------------\n");

    /* 输出每条记录 */
    for (i = 0; i < display_count; i++) {
        val = &entries[i].val;
        char comm_safe[17];

        memcpy(comm_safe, val->comm, 16);
        comm_safe[16] = '\0';

        ip_to_str(val->saddr, saddr_buf, sizeof(saddr_buf));
        ip_to_str(val->daddr, daddr_buf, sizeof(daddr_buf));

        printf("%-15s %-15s %-6u %-6u %-7u %-16s %-8u %-8u %-8u %-8u\n",
               saddr_buf, daddr_buf,
               val->lport, val->dport,
               val->pid, comm_safe,
               val->count, val->recount, val->lost, val->connects);

        /* CSV输出 */
        if (env.csv && csv_fp) {
            fprintf(csv_fp, "%s,%s,%s,%u,%u,%u,%s,%u,%u,%u,%u\n",
                    ts,
                    saddr_buf, daddr_buf,
                    val->lport, val->dport,
                    val->pid, comm_safe,
                    val->lost, val->count, val->recount, val->connects);
        }
    }

    /* 刷新CSV缓冲区 */
    if (env.csv && csv_fp)
        fflush(csv_fp);

    free(entries);
    return 0;
}

/* ============================================================
 * 主函数
 * ============================================================ */
int main(int argc, char **argv)
{
    struct net_monitor_bpf *skel;
    int map_fd;
    int err;

    /* 解析命令行参数 */
    parse_args(argc, argv);

    /* 设置信号处理 */
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    /* 设置内存锁限制 */
    struct rlimit rlim = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    if (setrlimit(RLIMIT_MEMLOCK, &rlim)) {
        fprintf(stderr, "警告: setrlimit 失败: %s\n", strerror(errno));
    }

    /* 设置libbpf严格模式 */
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    /* 设置libbpf日志回调 */
    libbpf_set_print(libbpf_print_fn);

    /* 打开BPF skeleton */
    skel = net_monitor_bpf__open();
    if (!skel) {
        fprintf(stderr, "错误: 无法打开BPF skeleton\n");
        return 1;
    }

    /* 加载并验证BPF程序 */
    err = net_monitor_bpf__load(skel);
    if (err) {
        fprintf(stderr, "错误: 加载BPF skeleton失败: %s\n", strerror(-err));
        goto cleanup;
    }

    /* 挂载BPF程序 */
    err = net_monitor_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "错误: 挂载BPF程序失败: %s\n", strerror(-err));
        goto cleanup;
    }

    /* 获取Map文件描述符 */
    map_fd = bpf_map__fd(skel->maps.transmit_map);
    if (map_fd < 0) {
        fprintf(stderr, "错误: 无法获取Map文件描述符\n");
        goto cleanup;
    }

    /* 初始化CSV文件 */
    if (env.csv) {
        if (init_csv() < 0)
            goto cleanup;
        printf("CSV输出已启用: net_monitor.csv\n");
    }

    /* 打印启动信息 */
    printf("网络性能监控工具已启动\n");
    printf("轮询间隔: %d秒 | Top: %s | CSV: %s\n",
           env.interval,
           env.top > 0 ? "启用" : "关闭",
           env.csv ? "启用" : "关闭");
    printf("监控指标: 发包计数 | 重传计数 | 丢包计数 | 连接建立数\n");
    printf("按 Ctrl+C 退出\n\n");

    /* 主循环 — 定时轮询Map */
    while (!exiting) {
        poll_map(map_fd);
        sleep(env.interval);
    }

    printf("\n\n监控已停止，清理资源...\n");

cleanup:
    /* 关闭CSV文件 */
    if (csv_fp)
        fclose(csv_fp);

    /* 销毁BPF skeleton */
    net_monitor_bpf__destroy(skel);

    return err < 0 ? -err : 0;
}
