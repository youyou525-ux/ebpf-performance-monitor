#!/usr/bin/env python3
"""
eBPF CSV → Prometheus textfile collector
读取monitor_data/下的CSV，生成.prom文件供node_exporter采集
"""
import os, glob, csv, time

DATA_DIR = "/root/libbpf-bootstrap/examples/c/monitor_data"
OUTPUT = "/var/lib/node_exporter/textfile_collector/ebpf.prom"

os.makedirs(os.path.dirname(OUTPUT), exist_ok=True)

def read_csv(filepath):
    try:
        with open(filepath, 'r', newline='', encoding='utf-8') as f:
            reader = csv.reader(f)
            headers = next(reader, [])
            rows = list(reader)
        return headers, rows
    except:
        return [], []

def find_latest(tool):
    files = sorted(glob.glob(os.path.join(DATA_DIR, f"{tool}_*.csv")))
    if not files:
        for p in [os.path.join(DATA_DIR, f"{tool}.csv"),
                  os.path.join(os.path.dirname(DATA_DIR), f"{tool}.csv")]:
            if os.path.exists(p):
                return p
    return files[-1] if files else None

def safe_float(val):
    try: return float(val)
    except: return 0.0

def main():
    lines = []
    ts = str(int(time.time()))

    # CPU
    f = find_latest("cpu_stats")
    if f:
        h, r = read_csv(f)
        if h and r:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            agg = {}
            for row in r:
                t = row[col['timestamp']] if 'timestamp' in col and len(row)>col['timestamp'] else ''
                if t not in agg: agg[t] = {}
                for k2, ks in [('ctx','ctx_switches'),('cpu','cpu_time'),('runq','run_queue'),('sys','syscall')]:
                    if ks in col and len(row)>col[ks]:
                        agg[t][k2] = agg[t].get(k2,0) + safe_float(row[col[ks]])
            if agg:
                d = agg[sorted(agg.keys())[-1]]
                lines.append(f'ebpf_cpu_context_switches {d.get("ctx",0)}')
                lines.append(f'ebpf_cpu_time_us {d.get("cpu",0)}')
                lines.append(f'ebpf_cpu_run_queue_length {d.get("runq",0)}')
                lines.append(f'ebpf_cpu_syscall_freq {d.get("sys",0)}')

    # Memory
    f = find_latest("mem_stats")
    if f:
        h, r = read_csv(f)
        if h and r:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            agg = {}
            for row in r:
                t = row[col['timestamp']] if 'timestamp' in col and len(row)>col['timestamp'] else ''
                if t not in agg: agg[t] = {}
                for k2, ks in [('pf','page_faults'),('lat','alloc_latency'),('rc','reclaim'),('oom','oom')]:
                    if ks in col and len(row)>col[ks]:
                        agg[t][k2] = agg[t].get(k2,0) + safe_float(row[col[ks]])
            if agg:
                d = agg[sorted(agg.keys())[-1]]
                lines.append(f'ebpf_mem_page_faults {d.get("pf",0)}')
                lines.append(f'ebpf_mem_alloc_latency_us {d.get("lat",0)}')
                lines.append(f'ebpf_mem_page_reclaim {d.get("rc",0)}')
                lines.append(f'ebpf_mem_oom_events {d.get("oom",0)}')

    # Disk
    f = find_latest("disk_monitor")
    if f:
        h, r = read_csv(f)
        if h and r:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            if r:
                row = r[-1]
                def gv(ks):
                    for k in ks:
                        if k in col and len(row)>col[k]: return safe_float(row[col[k]])
                    return 0
                lines.append(f'ebpf_disk_vfs_latency_us {gv(["vfs_latency_us","vfs_write_latency"])}')
                lines.append(f'ebpf_disk_block_latency_us {gv(["block_latency_us","block_io_latency"])}')
                lines.append(f'ebpf_disk_io_wait_us {gv(["io_wait_us","io_wait_avg_us"])}')
                lines.append(f'ebpf_disk_iops {gv(["iops"])}')

    # File
    f = find_latest("file_stats")
    if f:
        h, r = read_csv(f)
        if h and r:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            agg = {}
            for row in r:
                t = row[col['timestamp']] if 'timestamp' in col and len(row)>col['timestamp'] else ''
                if t not in agg: agg[t] = {}
                for k2, ks in [('open','open_count'),('rd','read_bytes'),('wr','write_bytes'),('lat','op_latency')]:
                    if ks in col and len(row)>col[ks]:
                        agg[t][k2] = agg[t].get(k2,0) + safe_float(row[col[ks]])
            if agg:
                d = agg[sorted(agg.keys())[-1]]
                lines.append(f'ebpf_file_open_count {d.get("open",0)}')
                lines.append(f'ebpf_file_read_bytes {d.get("rd",0)}')
                lines.append(f'ebpf_file_write_bytes {d.get("wr",0)}')
                lines.append(f'ebpf_file_op_latency_us {d.get("lat",0)}')

    # Network
    f = find_latest("net_monitor")
    if f:
        h, r = read_csv(f)
        if h and r:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            agg = {}
            for row in r:
                t = row[col['timestamp']] if 'timestamp' in col and len(row)>col['timestamp'] else ''
                if t not in agg: agg[t] = {}
                for k2, ks in [('send','send_count'),('rt','retrans_count'),('lost','lost_count'),('conn','connect_count'),
                               ('send2','count'),('rt2','recount'),('lost2','lost'),('conn2','connects')]:
                    if ks in col and len(row)>col[ks]:
                        real_k = k2.rstrip('012') if k2[-1].isdigit() else k2
                        agg[t][real_k] = agg[t].get(real_k,0) + safe_float(row[col[ks]])
            if agg:
                d = agg[sorted(agg.keys())[-1]]
                lines.append(f'ebpf_net_send_count {d.get("send",0)}')
                lines.append(f'ebpf_net_retrans_count {d.get("rt",0)}')
                lines.append(f'ebpf_net_lost_count {d.get("lost",0)}')
                lines.append(f'ebpf_net_connect_count {d.get("conn",0)}')

    lines.append(f'ebpf_exporter_up 1')

    # 写入临时文件再原子替换，避免node_exporter读到半截文件
    tmp = OUTPUT + '.tmp'
    with open(tmp, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    os.rename(tmp, OUTPUT)

    print(f"[{time.strftime('%H:%M:%S')}] wrote {len(lines)} metrics to {OUTPUT}")

if __name__ == '__main__':
    main()
