#!/bin/bash
# eBPF数据采集 + Prometheus textfile 写入 循环脚本
# 每2秒读取一次CSV，更新.prom文件
# 用法: nohup bash ebpf_collect.sh &

DATA_DIR="/root/libbpf-bootstrap/examples/c/monitor_data"
PROM_FILE="/var/lib/node_exporter/textfile/ebpf.prom"
INTERVAL=2

mkdir -p /var/lib/node_exporter/textfile
mkdir -p "$DATA_DIR"

echo "eBPF collector started, interval=${INTERVAL}s, output=${PROM_FILE}"

while true; do
    python3 /root/libbpf-bootstrap/examples/c/csv_to_prom.py 2>/dev/null
    sleep $INTERVAL
done
