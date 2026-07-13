// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2024 西安邮电大学 */
/* 内存性能监控 eBPF 用户态程序 */
/* 功能：加载BPF程序，轮询Map数据，终端表格输出 + CSV数据存储 */
/* 用法：sudo ./mem_stats [--csv 文件名] [--interval 秒数] [--top N] */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <getopt.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "mem_stats.skel.h"
#include "mem_stats.h"

/* ============================================================
 * 全局配置
 * ============================================================ */

/* 退出标志 - 信号处理函数设置 */
static volatile sig_atomic_t exiting = 0;

/* CSV文件指针 */
static FILE *csv_fp = NULL;

/* 轮询间隔（秒），默认2秒 */
static int interval = 2;

/* 只显示前N个进程，0表示显示全部 */
static int top_n = 0;

/* ============================================================
 * 信号处理与日志回调
 * ============================================================ */

/* 信号处理函数 - Ctrl+C优雅退出 */
static void sig_handler(int sig)
{
	exiting = 1;
}

/* libbpf日志回调函数 */
static int libbpf_print_fn(enum libbpf_print_level level,
			   const char *format, va_list args)
{
	/* 仅显示警告和错误 */
	if (level >= LIBBPF_WARN)
		return vfprintf(stderr, format, args);
	return 0;
}

/* ============================================================
 * 命令行参数解析
 * ============================================================ */

/* 打印使用帮助 */
static void usage(const char *prog)
{
	fprintf(stderr,
		"内存性能监控工具 (基于eBPF)\n"
		"\n"
		"用法: %s [选项]\n"
		"\n"
		"选项:\n"
		"  --csv <文件名>    将数据写入CSV文件 (默认: 不写CSV)\n"
		"  --interval <秒>   轮询间隔，单位秒 (默认: 2)\n"
		"  --top <N>         只显示事件数最多的前N个进程 (默认: 全部)\n"
		"  --help            显示帮助信息\n"
		"\n"
		"示例:\n"
		"  sudo %s                          每2秒输出一次，显示全部进程\n"
		"  sudo %s --interval 5 --top 10    每5秒输出，仅显示Top 10进程\n"
		"  sudo %s --csv mem.csv --interval 1  每秒输出并写入CSV文件\n",
		prog, prog, prog, prog);
}

/* 解析命令行参数 */
static int parse_args(int argc, char **argv)
{
	static struct option long_opts[] = {
		{"csv",      required_argument, 0, 'c'},
		{"interval", required_argument, 0, 'i'},
		{"top",      required_argument, 0, 't'},
		{"help",     no_argument,       0, 'h'},
		{0, 0, 0, 0}
	};
	int opt, idx;

	while ((opt = getopt_long(argc, argv, "c:i:t:h",
				  long_opts, &idx)) != -1) {
		switch (opt) {
		case 'c':
			csv_fp = fopen(optarg, "w");
			if (!csv_fp) {
				fprintf(stderr, "无法打开CSV文件 %s: %s\n",
					optarg, strerror(errno));
				return -1;
			}
			/* 写入CSV表头 */
			fprintf(csv_fp, "timestamp,pid,comm,page_faults,"
				"alloc_count,alloc_avg_ns,alloc_max_ns,"
				"alloc_min_ns,reclaims,oom_kills\n");
			break;
		case 'i':
			interval = atoi(optarg);
			if (interval <= 0) {
				fprintf(stderr, "间隔必须大于0\n");
				return -1;
			}
			break;
		case 't':
			top_n = atoi(optarg);
			if (top_n <= 0) {
				fprintf(stderr, "--top参数必须大于0\n");
				return -1;
			}
			break;
		case 'h':
			usage(argv[0]);
			exit(0);
		default:
			usage(argv[0]);
			return -1;
		}
	}
	return 0;
}

/* ============================================================
 * Map数据收集与聚合
 * ============================================================ */

/* 在统计数组中查找或创建指定PID的条目 */
static struct proc_stat *find_or_create_stat(struct proc_stat *stats,
					      int *nr, int max_nr,
					      __u32 pid)
{
	int i;

	/* 线性查找已有条目 */
	for (i = 0; i < *nr; i++) {
		if (stats[i].pid == pid)
			return &stats[i];
	}

	/* 数组已满 */
	if (*nr >= max_nr)
		return NULL;

	/* 创建新条目 */
	stats[*nr].pid = pid;
	stats[*nr].alloc_min_ns = ~0ULL;
	(*nr)++;
	return &stats[*nr - 1];
}

/* 遍历计数类型Map，收集数据 */
static int collect_cnt_map(int map_fd, struct proc_stat *stats,
			   int *nr, int max_nr, int field)
{
	__u32 prev_key, next_key;
	int err;
	struct cnt_val val;
	struct proc_stat *s;

	/* 获取第一个key */
	err = bpf_map_get_next_key(map_fd, NULL, &next_key);
	while (err == 0) {
		prev_key = next_key;

		/* 查找Map值 */
		if (bpf_map_lookup_elem(map_fd, &next_key, &val) == 0) {
			s = find_or_create_stat(stats, nr, max_nr, next_key);
			if (s) {
				/* 根据field更新对应字段 */
				switch (field) {
				case 0: /* page_faults */
					s->page_faults = val.count;
					memcpy(s->comm, val.comm, TASK_COMM_LEN);
					break;
				case 1: /* reclaims */
					s->reclaims = val.count;
					if (s->comm[0] == '\0')
						memcpy(s->comm, val.comm, TASK_COMM_LEN);
					break;
				case 2: /* oom_kills */
					s->oom_kills = val.count;
					if (s->comm[0] == '\0')
						memcpy(s->comm, val.comm, TASK_COMM_LEN);
					break;
				}
			}
		}
		err = bpf_map_get_next_key(map_fd, &prev_key, &next_key);
	}
	return 0;
}

/* 遍历延迟类型Map，收集数据 */
static int collect_lat_map(int map_fd, struct proc_stat *stats,
			   int *nr, int max_nr)
{
	__u32 prev_key, next_key;
	int err;
	struct lat_val val;
	struct proc_stat *s;

	err = bpf_map_get_next_key(map_fd, NULL, &next_key);
	while (err == 0) {
		prev_key = next_key;

		if (bpf_map_lookup_elem(map_fd, &next_key, &val) == 0) {
			s = find_or_create_stat(stats, nr, max_nr, next_key);
			if (s) {
				s->alloc_count    = val.count;
				s->alloc_total_ns = val.total_ns;
				s->alloc_max_ns   = val.max_ns;
				s->alloc_min_ns   = val.min_ns;
				memcpy(s->comm, val.comm, TASK_COMM_LEN);
			}
		}
		err = bpf_map_get_next_key(map_fd, &prev_key, &next_key);
	}
	return 0;
}

/* ============================================================
 * 排序比较函数
 * ============================================================ */

/* 按总事件数降序排序 */
static int cmp_stat(const void *a, const void *b)
{
	const struct proc_stat *sa = a, *sb = b;
	__u64 total_a, total_b;

	total_a = sa->page_faults + sa->alloc_count +
		  sa->reclaims + sa->oom_kills;
	total_b = sb->page_faults + sb->alloc_count +
		  sb->reclaims + sb->oom_kills;

	if (total_a < total_b) return 1;
	if (total_a > total_b) return -1;
	return 0;
}

/* ============================================================
 * 输出函数
 * ============================================================ */

/* 获取当前时间字符串 */
static void get_timestamp(char *buf, int size)
{
	time_t t;
	struct tm *tm;

	t = time(NULL);
	tm = localtime(&t);
	strftime(buf, size, "%Y-%m-%d %H:%M:%S", tm);
}

/* 打印终端表格 */
static void print_table(struct proc_stat *stats, int nr, const char *ts)
{
	int i;
	__u64 total_pf = 0, total_alloc = 0, total_reclaim = 0, total_oom = 0;
	int display_nr = (top_n > 0 && top_n < nr) ? top_n : nr;

	/* 清屏 */
	printf("\033[2J\033[H");

	/* 表头 */
	printf(" [%s] 内存性能监控 (间隔: %ds)\n", ts, interval);
	printf("=============================================="
	       "==============================================\n");
	printf(" %6s  %-16s %8s  %8s  %12s  %12s  %8s  %8s\n",
	       "PID", "进程名", "缺页次数", "分配次数",
	       "平均延迟(us)", "最大延迟(us)", "回收次数", "OOM次数");
	printf("----------------------------------------------"
	       "----------------------------------------------\n");

	/* 数据行 */
	for (i = 0; i < display_nr; i++) {
		double avg_us = 0.0, max_us = 0.0;
		char comm_safe[17];

		memcpy(comm_safe, stats[i].comm, 16);
		comm_safe[16] = '\0';

		if (stats[i].alloc_count > 0) {
			avg_us = (double)stats[i].alloc_total_ns /
				 (double)stats[i].alloc_count / 1000.0;
			max_us = (double)stats[i].alloc_max_ns / 1000.0;
		}

		printf(" %6u  %-16s %8llu  %8llu  %12.2f  %12.2f  %8llu  %8llu\n",
		       stats[i].pid,
		       comm_safe,
		       stats[i].page_faults,
		       stats[i].alloc_count,
		       avg_us, max_us,
		       stats[i].reclaims,
		       stats[i].oom_kills);

		total_pf     += stats[i].page_faults;
		total_alloc  += stats[i].alloc_count;
		total_reclaim += stats[i].reclaims;
		total_oom    += stats[i].oom_kills;
	}

	/* 汇总行 */
	printf("----------------------------------------------"
	       "----------------------------------------------\n");
	printf(" 合计: %d个进程 | 缺页: %llu | 分配: %llu | "
	       "回收: %llu | OOM: %llu\n",
	       nr, total_pf, total_alloc, total_reclaim, total_oom);
	printf("=============================================="
	       "==============================================\n");
	printf(" Ctrl+C 退出");
	if (csv_fp)
		printf(" | CSV: 正在记录");
	printf("\n");
	fflush(stdout);
}

/* 写入CSV数据 */
static void write_csv(struct proc_stat *stats, int nr, const char *ts)
{
	int i;

	for (i = 0; i < nr; i++) {
		__u64 avg_ns = 0;
		char comm_safe[17];

		memcpy(comm_safe, stats[i].comm, 16);
		comm_safe[16] = '\0';

		if (stats[i].alloc_count > 0)
			avg_ns = stats[i].alloc_total_ns / stats[i].alloc_count;

		fprintf(csv_fp, "%s,%u,%s,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
			ts,
			stats[i].pid,
			comm_safe,
			stats[i].page_faults,
			stats[i].alloc_count,
			avg_ns,
			stats[i].alloc_max_ns,
			stats[i].alloc_min_ns,
			stats[i].reclaims,
			stats[i].oom_kills);
	}
	fflush(csv_fp);
}

/* ============================================================
 * 主函数
 * ============================================================ */

int main(int argc, char **argv)
{
	struct mem_stats_bpf *skel;
	int err;
	char ts[32];

	/* 解析命令行参数 */
	if (parse_args(argc, argv) < 0)
		return 1;

	/* 设置libbpf日志回调 */
	libbpf_set_print(libbpf_print_fn);

	/* 注册信号处理 */
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	/* 打开并加载BPF程序 */
	skel = mem_stats_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		goto cleanup_csv;
	}

	/* 附加BPF程序到内核挂载点 */
	err = mem_stats_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton: %d\n", err);
		fprintf(stderr, "提示: 部分内核函数可能不存在，"
			"请检查内核版本兼容性\n");
		goto cleanup;
	}

	printf("内存性能监控已启动！\n");
	printf("监控指标: 缺页异常 | 内存分配延迟 | 页面回收 | OOM事件\n");
	printf("轮询间隔: %d秒 | Top: %s\n",
	       interval, top_n > 0 ? "启用" : "全部");
	if (csv_fp)
		printf("CSV存储: 已启用\n");
	printf("按 Ctrl+C 退出...\n\n");
	sleep(1);

	/* 主轮询循环 */
	while (!exiting) {
		struct proc_stat stats[MAX_ENTRIES];
		int nr = 0;

		/* 清零统计数组 */
		memset(stats, 0, sizeof(stats));

		/* 收集4个Map的数据 */
		collect_cnt_map(bpf_map__fd(skel->maps.page_fault_map),
				stats, &nr, MAX_ENTRIES, 0);
		collect_lat_map(bpf_map__fd(skel->maps.alloc_lat_map),
				stats, &nr, MAX_ENTRIES);
		collect_cnt_map(bpf_map__fd(skel->maps.reclaim_map),
				stats, &nr, MAX_ENTRIES, 1);
		collect_cnt_map(bpf_map__fd(skel->maps.oom_map),
				stats, &nr, MAX_ENTRIES, 2);

		/* 按总事件数降序排序 */
		if (nr > 1)
			qsort(stats, nr, sizeof(struct proc_stat), cmp_stat);

		/* 获取时间戳 */
		get_timestamp(ts, sizeof(ts));

		/* 终端表格输出 */
		print_table(stats, nr, ts);

		/* CSV数据写入 */
		if (csv_fp)
			write_csv(stats, nr, ts);

		/* 等待下一次轮询 */
		sleep(interval);
	}

	printf("\n监控已停止。\n");

cleanup:
	/* 清理BPF资源 */
	mem_stats_bpf__destroy(skel);

cleanup_csv:
	/* 关闭CSV文件 */
	if (csv_fp)
		fclose(csv_fp);

	return err < 0 ? -err : 0;
}
