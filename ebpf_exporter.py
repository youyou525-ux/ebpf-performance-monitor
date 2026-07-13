#!/usr/bin/env python3
"""
eBPF性能监控 Prometheus Exporter
功能: 读取monitor_data/目录下的CSV文件，转换为Prometheus格式
使用: python3 ebpf_exporter.py
Prometheus采集: http://localhost:9101/metrics
"""

import os
import glob
import csv
import time
from http.server import HTTPServer, BaseHTTPRequestHandler

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "monitor_data")
PORT = 9101


def read_csv(filepath):
    try:
        with open(filepath, 'r', newline='', encoding='utf-8') as f:
            reader = csv.reader(f)
            headers = next(reader, [])
            rows = list(reader)
        return headers, rows
    except Exception:
        return [], []


def find_latest_csv(tool_name):
    pattern = os.path.join(DATA_DIR, f"{tool_name}_*.csv")
    files = sorted(glob.glob(pattern))
    # disk_monitor和net_monitor的固定文件名
    if not files:
        fixed = os.path.join(DATA_DIR, f"{tool_name}.csv")
        if os.path.exists(fixed):
            return fixed
        fixed2 = os.path.join(os.path.dirname(DATA_DIR), f"{tool_name}.csv")
        if os.path.exists(fixed2):
            return fixed2
    return files[-1] if files else None


def collect_metrics():
    lines = []
    now = str(int(time.time()))

    # ============ CPU ============
    f = find_latest_csv("cpu_stats")
    if f:
        headers, rows = read_csv(f)
        if headers and rows:
            col = {h.strip().lower(): i for i, h in enumerate(headers)}
            # 聚合每个时间戳的数据
            ts_agg = {}
            for row in rows:
                ts = row[col.get('timestamp', 0)] if 'timestamp' in col and len(row) > col['timestamp'] else ''
                if ts not in ts_agg:
                    ts_agg[ts] = {'ctx': 0, 'cpu': 0, 'runq': 0, 'syscall': 0}
                for key in ['ctx_switches', 'cpu_time', 'run_queue', 'syscall']:
                    if key in col and len(row) > col[key]:
                        try:
                            v = float(row[col[key]])
                            k2 = {'ctx_switches': 'ctx', 'cpu_time': 'cpu', 'run_queue': 'runq', 'syscall': 'syscall'}[key]
                            ts_agg[ts][k2] += v
                        except ValueError:
                            pass
            if ts_agg:
                last_ts = sorted(ts_agg.keys())[-1]
                d = ts_agg[last_ts]
                lines.append(f'# HELP ebpf_cpu_context_switches Total context switches')
                lines.append(f'# TYPE ebpf_cpu_context_switches gauge')
                lines.append(f'ebpf_cpu_context_switches {d["ctx"]}')
                lines.append(f'# HELP ebpf_cpu_time_us CPU time in microseconds')
                lines.append(f'# TYPE ebpf_cpu_time_us gauge')
                lines.append(f'ebpf_cpu_time_us {d["cpu"]}')
                lines.append(f'# HELP ebpf_cpu_run_queue_length Run queue length')
                lines.append(f'# TYPE ebpf_cpu_run_queue_length gauge')
                lines.append(f'ebpf_cpu_run_queue_length {d["runq"]}')
                lines.append(f'# HELP ebpf_cpu_syscall_freq Syscall frequency')
                lines.append(f'# TYPE ebpf_cpu_syscall_freq gauge')
                lines.append(f'ebpf_cpu_syscall_freq {d["syscall"]}')

    # ============ Memory ============
    f = find_latest_csv("mem_stats")
    if f:
        headers, rows = read_csv(f)
        if headers and rows:
            col = {h.strip().lower(): i for i, h in enumerate(headers)}
            ts_agg = {}
            for row in rows:
                ts = row[col.get('timestamp', 0)] if 'timestamp' in col and len(row) > col['timestamp'] else ''
                if ts not in ts_agg:
                    ts_agg[ts] = {'pf': 0, 'lat': 0, 'reclaim': 0, 'oom': 0}
                for key in ['page_faults', 'alloc_latency', 'reclaim', 'oom']:
                    if key in col and len(row) > col[key]:
                        try:
                            v = float(row[col[key]])
                            k2 = {'page_faults': 'pf', 'alloc_latency': 'lat', 'reclaim': 'reclaim', 'oom': 'oom'}[key]
                            ts_agg[ts][k2] += v
                        except ValueError:
                            pass
            if ts_agg:
                last_ts = sorted(ts_agg.keys())[-1]
                d = ts_agg[last_ts]
                lines.append(f'# HELP ebpf_mem_page_faults Page faults count')
                lines.append(f'# TYPE ebpf_mem_page_faults gauge')
                lines.append(f'ebpf_mem_page_faults {d["pf"]}')
                lines.append(f'# HELP ebpf_mem_alloc_latency_us Memory allocation latency (us)')
                lines.append(f'# TYPE ebpf_mem_alloc_latency_us gauge')
                lines.append(f'ebpf_mem_alloc_latency_us {d["lat"]}')
                lines.append(f'# HELP ebpf_mem_page_reclaim Page reclaim count')
                lines.append(f'# TYPE ebpf_mem_page_reclaim gauge')
                lines.append(f'ebpf_mem_page_reclaim {d["reclaim"]}')
                lines.append(f'# HELP ebpf_mem_oom_events OOM events count')
                lines.append(f'# TYPE ebpf_mem_oom_events gauge')
                lines.append(f'ebpf_mem_oom_events {d["oom"]}')

    # ============ Disk ============
    f = find_latest_csv("disk_monitor")
    if f:
        headers, rows = read_csv(f)
        if headers and rows:
            col = {h.strip().lower(): i for i, h in enumerate(headers)}
            last = rows[-1] if rows else None
            if last:
                def get_val(key_list):
                    for k in key_list:
                        if k in col and len(last) > col[k]:
                            try:
                                return float(last[col[k]])
                            except ValueError:
                                pass
                    return 0
                vfs_lat = get_val(['vfs_latency_us', 'vfs_write_latency'])
                blk_lat = get_val(['block_latency_us', 'block_io_latency'])
                io_wait = get_val(['io_wait_us', 'io_wait_avg_us'])
                iops = get_val(['iops'])
                lines.append(f'# HELP ebpf_disk_vfs_latency_us VFS write latency (us)')
                lines.append(f'# TYPE ebpf_disk_vfs_latency_us gauge')
                lines.append(f'ebpf_disk_vfs_latency_us {vfs_lat}')
                lines.append(f'# HELP ebpf_disk_block_latency_us Block I/O latency (us)')
                lines.append(f'# TYPE ebpf_disk_block_latency_us gauge')
                lines.append(f'ebpf_disk_block_latency_us {blk_lat}')
                lines.append(f'# HELP ebpf_disk_io_wait_us I/O wait time (us)')
                lines.append(f'# TYPE ebpf_disk_io_wait_us gauge')
                lines.append(f'ebpf_disk_io_wait_us {io_wait}')
                lines.append(f'# HELP ebpf_disk_iops IOPS')
                lines.append(f'# TYPE ebpf_disk_iops gauge')
                lines.append(f'ebpf_disk_iops {iops}')

    # ============ File ============
    f = find_latest_csv("file_stats")
    if f:
        headers, rows = read_csv(f)
        if headers and rows:
            col = {h.strip().lower(): i for i, h in enumerate(headers)}
            ts_agg = {}
            for row in rows:
                ts = row[col.get('timestamp', 0)] if 'timestamp' in col and len(row) > col['timestamp'] else ''
                if ts not in ts_agg:
                    ts_agg[ts] = {'open': 0, 'read': 0, 'write': 0, 'lat': 0}
                for key in ['open_count', 'read_bytes', 'write_bytes', 'op_latency']:
                    if key in col and len(row) > col[key]:
                        try:
                            v = float(row[col[key]])
                            k2 = {'open_count': 'open', 'read_bytes': 'read', 'write_bytes': 'write', 'op_latency': 'lat'}[key]
                            ts_agg[ts][k2] += v
                        except ValueError:
                            pass
            if ts_agg:
                last_ts = sorted(ts_agg.keys())[-1]
                d = ts_agg[last_ts]
                lines.append(f'# HELP ebpf_file_open_count File open count')
                lines.append(f'# TYPE ebpf_file_open_count gauge')
                lines.append(f'ebpf_file_open_count {d["open"]}')
                lines.append(f'# HELP ebpf_file_read_bytes File read bytes')
                lines.append(f'# TYPE ebpf_file_read_bytes gauge')
                lines.append(f'ebpf_file_read_bytes {d["read"]}')
                lines.append(f'# HELP ebpf_file_write_bytes File write bytes')
                lines.append(f'# TYPE ebpf_file_write_bytes gauge')
                lines.append(f'ebpf_file_write_bytes {d["write"]}')
                lines.append(f'# HELP ebpf_file_op_latency_us File operation latency (us)')
                lines.append(f'# TYPE ebpf_file_op_latency_us gauge')
                lines.append(f'ebpf_file_op_latency_us {d["lat"]}')

    # ============ Network ============
    f = find_latest_csv("net_monitor")
    if f:
        headers, rows = read_csv(f)
        if headers and rows:
            col = {h.strip().lower(): i for i, h in enumerate(headers)}
            ts_agg = {}
            for row in rows:
                ts = row[col.get('timestamp', 0)] if 'timestamp' in col and len(row) > col['timestamp'] else ''
                if ts not in ts_agg:
                    ts_agg[ts] = {'send': 0, 'retrans': 0, 'lost': 0, 'connect': 0}
                for key in ['send_count', 'retrans_count', 'lost_count', 'connect_count', 'count', 'recount', 'lost', 'connects']:
                    if key in col and len(row) > col[key]:
                        try:
                            v = float(row[col[key]])
                            k2 = {'send_count': 'send', 'count': 'send', 'retrans_count': 'retrans', 'recount': 'retrans',
                                  'lost_count': 'lost', 'lost': 'lost', 'connect_count': 'connect', 'connects': 'connect'}[key]
                            ts_agg[ts][k2] += v
                        except ValueError:
                            pass
            if ts_agg:
                last_ts = sorted(ts_agg.keys())[-1]
                d = ts_agg[last_ts]
                lines.append(f'# HELP ebpf_net_send_count TCP send count')
                lines.append(f'# TYPE ebpf_net_send_count gauge')
                lines.append(f'ebpf_net_send_count {d["send"]}')
                lines.append(f'# HELP ebpf_net_retrans_count TCP retransmit count')
                lines.append(f'# TYPE ebpf_net_retrans_count gauge')
                lines.append(f'ebpf_net_retrans_count {d["retrans"]}')
                lines.append(f'# HELP ebpf_net_lost_count TCP lost packet count')
                lines.append(f'# TYPE ebpf_net_lost_count gauge')
                lines.append(f'ebpf_net_lost_count {d["lost"]}')
                lines.append(f'# HELP ebpf_net_connect_count TCP connections established')
                lines.append(f'# TYPE ebpf_net_connect_count gauge')
                lines.append(f'ebpf_net_connect_count {d["connect"]}')

    # 通用元数据
    lines.append(f'# HELP ebpf_exporter_up Exporter status')
    lines.append(f'# TYPE ebpf_exporter_up gauge')
    lines.append(f'ebpf_exporter_up 1')

    return '\n'.join(lines) + '\n'


class ExporterHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/metrics':
            metrics = collect_metrics()
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; version=0.0.4')
            self.end_headers()
            self.wfile.write(metrics.encode('utf-8'))
        elif self.path == '/':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b'<h1>eBPF Exporter</h1><a href="/metrics">Metrics</a>')
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass


def main():
    print(f"eBPF Exporter running on :{PORT}/metrics")
    print(f"Data dir: {DATA_DIR}")
    server = HTTPServer(('0.0.0.0', PORT), ExporterHandler)
    server.serve_forever()


if __name__ == '__main__':
    main()
