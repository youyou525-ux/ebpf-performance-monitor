---
AIGC:
    Label: "1"
    ContentProducer: 001191110102MACQD9K64018705
    ProduceID: 2728356814795668_0/project_7655245746056413486-files/README.md
    ReservedCode1: ""
    ContentPropagator: 001191110102MACQD9K64028705
    PropagateID: 2728356814795668#1783935961193
    ReservedCode2: ""
---
# 基于 eBPF 的 Linux 性能监控工具

> 基于 libbpf + CO-RE 技术的轻量级 Linux 性能监控系统，覆盖 **CPU、内存、磁盘、文件、网络** 五大维度共 **20 项性能指标**，提供实时终端监控、CSV 数据导出、Prometheus 指标暴露和 Grafana 可视化能力。

## 项目简介

传统性能监控工具（如 `top`、`iostat`、`sar`）大多基于 `/proc` 文件系统轮询，存在延迟高、开销大、粒度粗等问题。本项目利用 eBPF（Extended Berkeley Packet Filter）技术，在内核态直接捕获性能事件，实现**纳秒级延迟、近零开销**的性能监控。

### 核心优势

- **全栈覆盖**：5 维度 20 指标，从硬件 I/O 到网络协议栈全链路监控
- **CO-RE 技术**：基于 BTF 的 Compile Once - Run Everywhere，无需为目标内核单独编译
- **低开销**：内核态聚合 + 用户态轮询，避免高频用户态采样
- **多格式输出**：终端表格、CSV 文件、Prometheus 指标、Grafana 仪表盘

## 技术栈

| 层级 | 技术 | 说明 |
|------|------|------|
| 内核态 BPF 程序 | libbpf + BPF CO-RE | 使用 vmlinux.h 内核头文件，kprobe/kretprobe/tracepoint 挂载 |
| 用户态程序 | C + libbpf-bootstrap | Map 轮询、数据聚合、终端输出 |
| 数据导出 | Python | CSV 文件、Prometheus textfile collector |
| 可视化 | Grafana + Prometheus | 时序数据存储 + 仪表盘展示 |
| Web 仪表盘 | Python + Flask | 实时 Web 可视化界面 |

## 指标总览

### CPU 监控（4 项）

| 指标 | 挂载方式 | 挂载点 | 说明 |
|------|---------|--------|------|
| 上下文切换次数 | kprobe | `finish_task_switch` | 统计进程切换频率 |
| 进程 CPU 占用时间 | BPF_CORE_READ | `task_struct->se.sum_exec_runtime` | 精确 CPU 使用时长 |
| 运行队列长度 | /proc/schedstat | — | 就绪等待运行的进程数 |
| 系统调用频率 | kprobe | `__x64_sys_*` | 单位时间内系统调用次数 |

### 内存监控（4 项）

| 指标 | 挂载方式 | 挂载点 | 说明 |
|------|---------|--------|------|
| 缺页异常次数 | kprobe | `__alloc_pages` | 页面分配失败计数 |
| 内存分配延迟 | kprobe+kretprobe | `__alloc_pages` | 页面分配耗时分布 |
| 页面回收次数 | kprobe | `shrink_lruvec` | LRU 页面回收频率 |
| OOM 事件计数 | kprobe | `oom_kill_process` | OOM Killer 触发次数 |

### 磁盘 I/O 监控（4 项）

| 指标 | 挂载方式 | 挂载点 | 说明 |
|------|---------|--------|------|
| VFS 写入延迟 | kprobe+kretprobe | `vfs_write` / `ext4_file_write_iter` | 虚拟文件系统写入耗时 |
| Block I/O 延迟 | kprobe | `blk_mq_start_request` / `blk_update_request` | 块设备 I/O 延迟 |
| I/O 等待时间 | kprobe | `blk_account_io_start` / `blk_account_io_done` | I/O 请求等待时长 |
| IOPS | kprobe | `blk_account_io_done` | 每秒 I/O 操作数 |

### 文件系统监控（4 项）

| 指标 | 挂载方式 | 挂载点 | 说明 |
|------|---------|--------|------|
| 文件打开次数 | kprobe | `do_sys_openat2` | 文件打开频率 |
| 文件读取字节数 | kprobe | `vfs_read` | 读 I/O 吞吐量 |
| 文件写入字节数 | kprobe | `vfs_write` | 写 I/O 吞吐量 |
| 文件操作延迟 | kprobe+kretprobe | `vfs_read` / `vfs_write` | 文件操作耗时分布 |

### 网络监控（4 项）

| 指标 | 挂载方式 | 挂载点 | 说明 |
|------|---------|--------|------|
| TCP 发包计数 | kprobe | `__tcp_transmit_skb` | TCP 报文发送总数 |
| TCP 重传计数 | kprobe | `tcp_retransmit_skb` | TCP 重传报文数 |
| TCP 丢包计数 | kprobe | `tcp_mark_skb_lost` | TCP 丢包事件数 |
| TCP 连接建立数 | tracepoint | `sock/inet_sock_set_state` | TCP 连接状态变迁 |

## 项目结构

```
.
├── cpu/                    # CPU 监控工具
│   ├── cpu_stats.bpf.c     # 内核态 BPF 程序
│   ├── cpu_stats.c          # 用户态程序
│   └── cpu_stats.h          # 共享头文件
├── mem/                    # 内存监控工具
│   ├── mem_stats.bpf.c
│   ├── mem_stats.c
│   └── mem_stats.h
├── disk/                   # 磁盘 I/O 监控工具
│   ├── disk_monitor.bpf.c
│   ├── disk_monitor.c
│   └── disk_monitor.h
├── file/                   # 文件系统监控工具
│   ├── file_stats.bpf.c
│   ├── file_stats.c
│   └── file_stats.h
├── net/                    # 网络监控工具
│   ├── net_monitor.bpf.c
│   ├── net_monitor.c
│   └── net_monitor.h
├── scripts/
│   ├── monitor.sh          # 交互式监控菜单
│   ├── ebpf_collect.sh     # 数据采集脚本
│   ├── ebpf_exporter.py    # Prometheus 指标导出
│   ├── csv_to_prom.py      # CSV 转 Prometheus 格式
│   └── ebpf_web_dashboard.py  # Web 可视化仪表盘
├── Makefile                # 构建脚本
└── README.md
```

## 快速开始

### 环境要求

- Linux 内核 >= 5.4（需支持 BTF）
- root 权限
- clang >= 12
- libbpf + libbpf-bootstrap 框架

### 编译

```bash
# 在项目根目录执行
make
```

### 运行

```bash
# 方式一：交互式菜单
bash scripts/monitor.sh

# 方式二：单独运行某个工具
# CPU 监控
sudo ./cpu/cpu_stats

# 网络监控
sudo ./net/net_monitor

# 磁盘 I/O 监控
sudo ./disk/disk_monitor

# 内存监控
sudo ./mem/mem_stats

# 文件系统监控
sudo ./file/file_stats
```

### 数据导出与可视化

```bash
# 启动 Prometheus 指标导出
python3 scripts/ebpf_exporter.py

# 启动 Web 仪表盘（默认端口 8088）
python3 scripts/ebpf_web_dashboard.py

# Grafana 仪表盘
# 导入 Grafana 配置，访问 localhost:3000
```

## 工作原理

```
┌─────────────────────────────────────────────────┐
│                   用户态 (User Space)            │
│                                                   │
│  monitor.sh  ──→  用户态程序 (.c)  ──→  CSV 导出   │
│                        ↕ BPF Map                   │
│                  Prometheus Exporter ──→ Grafana  │
├─────────────────────────────────────────────────┤
│                  内核态 (Kernel Space)            │
│                                                   │
│  BPF 程序 (.bpf.c)                                │
│    ├── kprobe / kretprobe  → 函数入口/返回拦截     │
│    ├── tracepoint          → 内核静态追踪点        │
│    └── BPF_CORE_READ       → 安全读取内核结构体    │
│                                                   │
│  挂载点: finish_task_switch, __alloc_pages,       │
│          vfs_read/write, __tcp_transmit_skb,       │
│          blk_mq_start_request, ...                │
└─────────────────────────────────────────────────┘
```

## 开发规范

- 基于 libbpf-bootstrap 框架，使用 vmlinux.h 内核头文件
- PERCPU_MAP 遍历使用 `libbpf_num_possible_cpus()` 获取 CPU 数
- 栈上禁止分配大于 100KB 的数组，大内存需求用 `calloc` 动态分配
- 用户态输出不使用 Unicode 多字节制表符
- 每个工具独立编译、独立运行，互不依赖

## License

MIT

---

> 本内容由 Coze AI 生成，请遵循相关法律法规及《人工智能生成合成内容标识办法》使用与传播。
