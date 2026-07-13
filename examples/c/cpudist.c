#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <stdarg.h>
#include <bpf/libbpf.h>
#include "cpudist.skel.h"
typedef uint32_t u32;
typedef uint64_t u64;

static volatile int exiting = 0;
static const char *slot_names[] = {
    "0-3us", "4-7us", "8-15us", "16-31us", "32-63us",
    "64-127us", "128-255us", "256-511us", "512-1023us", "1024-2047us",
    "2048-4095us", "4096-8191us", "8192-16383us", "16384-32767us", "32768-65535us", "65536us+"
};

static void sig_handler(int sig) {
    exiting = 1;
}

// libbpf日志打印函数
static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    return vfprintf(stderr, format, args);
}

int main(int argc, char **argv) {
    struct cpudist_bpf *skel;
    int err;
    int hist_map_fd;

    // 注册信号处理，捕获Ctrl+C退出
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    // 初始化libbpf的打印功能
    libbpf_set_print(libbpf_print_fn);

    // 1. 打开BPF对象
    skel = cpudist_bpf__open();
    if (!skel) {
        fprintf(stderr, "错误：无法打开BPF对象，请检查BPF字节码是否存在\n");
        return 1;
    }

    // 2. 加载BPF字节码到内核
    err = cpudist_bpf__load(skel);
    if (err) {
        fprintf(stderr, "错误：加载BPF字节码失败，错误码：%d\n", err);
        goto cleanup;
    }

    // 3. 挂载BPF程序到tracepoint
    err = cpudist_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "错误：挂载BPF追踪程序失败，错误码：%d\n", err);
        goto cleanup;
    }

    // 获取直方图map的文件描述符，用于后续读取数据
    hist_map_fd = bpf_map__fd(skel->maps.hist);

    printf("=== cpudist 运行成功 ===\n");
    printf("正在统计CPU任务运行时间分布...\n");
    printf("按 Ctrl+C 停止并查看统计结果\n\n");

    // 等待用户退出
    while (!exiting) {
        sleep(1);
    }

    // 退出时读取并打印统计结果
    printf("\n==================== CPU运行时间分布统计结果 ====================\n");
    printf("%-18s | 任务次数\n", "时间范围");
    printf("--------------------------------------------------------\n");
    for (u32 i = 0; i < 16; i++) {
        u64 count = 0;
        // 从内核map中读取每个分桶的计数
        if (bpf_map_lookup_elem(hist_map_fd, &i, &count) == 0 && count > 0) {
            printf("%-18s | %llu\n", slot_names[i], count);
        }
    }

    printf("\n=== 实验完成！===\n");

cleanup:
    // 清理BPF对象，释放资源
    cpudist_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}
