// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2020 Facebook */
#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include "bootstrap.h"
#include "bootstrap.skel.h"

#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>

static struct env {
	bool verbose;
	long min_duration_ms;
} env;

#define MAX_FILE_SIZE (1024 * 1024 * 100)
#define MAX_QUEUE_SIZE 1024

static FILE *log_file = NULL;
static long file_size = 0;

struct log_node {
    char *msg;
    struct log_node *next;
};

static struct log_node *log_queue_head = NULL;
static struct log_node *log_queue_tail = NULL;
static int queue_size = 0;
static pthread_mutex_t queue_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t queue_cond = PTHREAD_COND_INITIALIZER;
static pthread_t log_writer_thread;
static volatile bool writer_exiting = false;

// 指标 + 线程锁（修复问题3）
static int ebpf_process_exec_total = 0;
static int ebpf_process_exit_total = 0;
static pthread_mutex_t metric_mutex = PTHREAD_MUTEX_INITIALIZER;

static volatile bool exiting = false;

static void split_log_file(void) {
    if (!log_file) return;

    fclose(log_file);

    char old_fn[256], time_suffix[32];
    time_t now = time(NULL);
    struct tm *tm = localtime(&now);
    strftime(time_suffix, sizeof(time_suffix), "%Y%m%d_%H%M%S", tm);
    snprintf(old_fn, sizeof(old_fn), "./log/ebpf_process_%s.log", time_suffix);
    rename("./log/ebpf_process.log", old_fn);

    log_file = fopen("./log/ebpf_process.log", "a");
    file_size = 0;

    system("find ./log -name 'ebpf_process_*.log' -mtime +7 -delete");
}

static void *log_writer_func(void *arg) {
    while (!writer_exiting || log_queue_head) {
        pthread_mutex_lock(&queue_mutex);
        while (!log_queue_head && !writer_exiting)
            pthread_cond_wait(&queue_cond, &queue_mutex);

        struct log_node *node = log_queue_head;
        log_queue_head = log_queue_tail = NULL;
        queue_size = 0;
        pthread_mutex_unlock(&queue_mutex);

        while (node) {
            struct log_node *next = node->next;
            if (log_file && node->msg) {
                int len = fprintf(log_file, "%s", node->msg);
                fflush(log_file);
                file_size += len;
                if (file_size >= MAX_FILE_SIZE)
                    split_log_file();
            }
            free(node->msg);
            free(node);
            node = next;
        }
    }
    return NULL;
}

static void enqueue_log(char *msg) {
    if (writer_exiting) return;

    struct log_node *node = malloc(sizeof(*node));
    node->msg = strdup(msg);
    node->next = NULL;

    pthread_mutex_lock(&queue_mutex);
    if (!log_queue_tail)
        log_queue_head = log_queue_tail = node;
    else {
        log_queue_tail->next = node;
        log_queue_tail = node;
    }
    queue_size++;
    pthread_cond_signal(&queue_cond);
    pthread_mutex_unlock(&queue_mutex);
}

// 修复问题1、2：标准Prometheus格式 + 每次重新打开覆盖
static void *prometheus_metric_thread(void *arg) {
    while (!exiting) {
        FILE *f = fopen("/var/lib/prometheus/ebpf_metrics.prom", "w");
        if (f) {
            pthread_mutex_lock(&metric_mutex);
            int exec = ebpf_process_exec_total;
            int exit_cnt = ebpf_process_exit_total;
            pthread_mutex_unlock(&metric_mutex);

            // 标准格式（修复问题1）
            fprintf(f, "# TYPE ebpf_process_exec_total counter\n");
            fprintf(f, "ebpf_process_exec_total %d\n", exec);
            fprintf(f, "# TYPE ebpf_process_exit_total counter\n");
            fprintf(f, "ebpf_process_exit_total %d\n", exit_cnt);

            fclose(f);
        }
        sleep(1);
    }
    return NULL;
}

const char *argp_program_version = "bootstrap 0.0";
const char *argp_program_bug_address = "<bpf@vger.kernel.org>";
const char argp_program_doc[] =
"BPF bootstrap demo application.\n"
"\n"
"It traces process start and exits and shows associated\n"
"information (filename, process duration, PID and PPID, etc).\n"
"\n"
"USAGE: ./bootstrap [-d <min-duration-ms>] [-v]\n";

static const struct argp_option opts[] = {
	{ "verbose", 'v', NULL, 0, "Verbose debug output" },
	{ "duration", 'd', "DURATION-MS", 0, "Minimum process duration (ms) to report" },
	{},
};

static error_t parse_arg(int key, char *arg, struct argp_state *state) {
	switch (key) {
	case 'v':
		env.verbose = true;
		break;
	case 'd':
		errno = 0;
		env.min_duration_ms = strtol(arg, NULL, 10);
		if (errno || env.min_duration_ms <= 0) {
			fprintf(stderr, "Invalid duration: %s\n", arg);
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

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args) {
	if (level == LIBBPF_DEBUG && !env.verbose)
		return 0;
	return vfprintf(stderr, format, args);
}

static void sig_handler(int sig) {
	exiting = true;
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
	const struct event *e = data;
	struct tm *tm;
	char ts[32];
	time_t t;

	time(&t);
	tm = localtime(&t);
	strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm);

	if (e->exit_event) {
        // 加锁（修复问题3）
		pthread_mutex_lock(&metric_mutex);
		ebpf_process_exit_total++;
		pthread_mutex_unlock(&metric_mutex);

		printf("%-8s %-5s %-16s %-7d %-7d [%u]",
		       ts, "EXIT", e->comm, e->pid, e->ppid, e->exit_code);
		if (e->duration_ns)
			printf(" (%llums)", e->duration_ns / 1000000);
		printf("\n");
	} else {
        // 加锁（修复问题3）
		pthread_mutex_lock(&metric_mutex);
		ebpf_process_exec_total++;
		pthread_mutex_unlock(&metric_mutex);

		printf("%-8s %-5s %-16s %-7d %-7d %s\n",
		       ts, "EXEC", e->comm, e->pid, e->ppid, e->filename);
	}

	if (log_file) {
		char log_msg[512];
		if (e->exit_event) {
			if (e->duration_ns)
				snprintf(log_msg, sizeof(log_msg),
				         "[%s] EVENT=EXIT COMM=%s PID=%d PPID=%d EXIT_CODE=%u DURATION=%llums\n",
				         ts, e->comm, e->pid, e->ppid, e->exit_code,
				         e->duration_ns / 1000000);
			else
				snprintf(log_msg, sizeof(log_msg),
				         "[%s] EVENT=EXIT COMM=%s PID=%d PPID=%d EXIT_CODE=%u\n",
				         ts, e->comm, e->pid, e->ppid, e->exit_code);
		} else {
			snprintf(log_msg, sizeof(log_msg),
			         "[%s] EVENT=EXEC COMM=%s PID=%d PPID=%d FILENAME=%s\n",
			         ts, e->comm, e->pid, e->ppid, e->filename);
		}
		enqueue_log(log_msg);
	}

	return 0;
}

int main(int argc, char **argv) {
	struct ring_buffer *rb = NULL;
	struct bootstrap_bpf *skel;
	int err;

	err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
	if (err) return err;

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	// 日志初始化
	log_file = fopen("./log/ebpf_process.log", "a");
	if (!log_file) {
		system("mkdir -p ./log");
		log_file = fopen("./log/ebpf_process.log", "a");
	}
	if (log_file) {
		fseek(log_file, 0, SEEK_END);
		file_size = ftell(log_file);
		pthread_create(&log_writer_thread, NULL, log_writer_func, NULL);
	}

	// Prometheus指标线程
	pthread_t prom_thread;
	pthread_create(&prom_thread, NULL, prometheus_metric_thread, NULL);

	skel = bootstrap_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		err = 1;
		goto cleanup;
	}

	skel->rodata->min_duration_ns = env.min_duration_ms * 1000000ULL;

	err = bootstrap_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load BPF skeleton\n");
		goto cleanup;
	}

	err = bootstrap_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton\n");
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
	if (!rb) {
		err = -1;
		fprintf(stderr, "Failed to create ring buffer\n");
		goto cleanup;
	}

	printf("%-8s %-5s %-16s %-7s %-7s %s\n",
	       "TIME", "EVENT", "COMM", "PID", "PPID", "FILENAME/EXIT CODE");

	while (!exiting) {
		err = ring_buffer__poll(rb, 100);
		if (err == -EINTR) { err = 0; break; }
		if (err < 0) { printf("ring_buffer__poll failed: %d\n", err); break; }
	}

cleanup:
	// 安全退出日志线程
	if (log_file) {
		writer_exiting = true;
		pthread_cond_signal(&queue_cond);
		pthread_join(log_writer_thread, NULL);
		fclose(log_file);
	}

	// 等待指标线程退出
	pthread_join(prom_thread, NULL);

	ring_buffer__free(rb);
	bootstrap_bpf__destroy(skel);
	return err < 0 ? -err : 0;
}