#!/usr/bin/env python3
"""
eBPF性能监控 Web可视化仪表盘
纯Python内置库实现，无需安装任何依赖
启动: python3 ebpf_web_dashboard.py
访问: http://localhost:8088
"""

import os
import glob
import csv
import json
import time
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler

# ============ 配置 ============
DATA_DIR = "/root/libbpf-bootstrap/examples/c/monitor_data"
PORT = 8088
REFRESH_INTERVAL = 3  # 前端刷新间隔(秒)

# ============ 数据读取 ============
def safe_float(val):
    try:
        return float(val)
    except:
        return 0.0

def read_csv_file(filepath):
    """读取CSV文件，返回(headers, rows)"""
    try:
        with open(filepath, 'r', newline='', encoding='utf-8', errors='ignore') as f:
            reader = csv.reader(f)
            headers = next(reader, [])
            rows = list(reader)
        return headers, rows
    except:
        return [], []

def find_latest(pattern):
    """在DATA_DIR中查找匹配的最新CSV文件"""
    # 先找 pattern_*.csv
    files = sorted(glob.glob(os.path.join(DATA_DIR, f"{pattern}_*.csv")))
    if files:
        return files[-1]
    # 再找 pattern.csv
    p = os.path.join(DATA_DIR, f"{pattern}.csv")
    if os.path.exists(p):
        return p
    # 找上级目录
    parent = os.path.dirname(DATA_DIR)
    p2 = os.path.join(parent, f"{pattern}.csv")
    if os.path.exists(p2):
        return p2
    return None

def collect_metrics():
    """收集所有维度的最新指标数据"""
    metrics = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "cpu": {},
        "memory": {},
        "disk": {},
        "file": {},
        "network": {}
    }

    # ---- CPU ----
    f = find_latest("cpu_stats")
    if f:
        h, rows = read_csv_file(f)
        if h and rows:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            agg = {}
            for row in rows:
                t = row[col['timestamp']] if 'timestamp' in col and len(row) > col['timestamp'] else ''
                if t not in agg:
                    agg[t] = {}
                for key, csv_key in [('ctx', 'ctx_switches'), ('cpu', 'cpu_time'),
                                     ('runq', 'run_queue'), ('sys', 'syscall')]:
                    if csv_key in col and len(row) > col[csv_key]:
                        agg[t][key] = agg[t].get(key, 0) + safe_float(row[col[csv_key]])
            if agg:
                d = agg[sorted(agg.keys())[-1]]
                metrics['cpu'] = {
                    'name': 'CPU监控',
                    'icon': '🖥️',
                    'data': [
                        {'label': '上下文切换次数', 'value': int(d.get('ctx', 0)), 'unit': '次'},
                        {'label': '进程CPU时间', 'value': d.get('cpu', 0), 'unit': 'μs'},
                        {'label': '运行队列长度', 'value': int(d.get('runq', 0)), 'unit': '个'},
                        {'label': '系统调用频率', 'value': int(d.get('sys', 0)), 'unit': '次'}
                    ]
                }

    # ---- Memory ----
    f = find_latest("mem_stats")
    if f:
        h, rows = read_csv_file(f)
        if h and rows:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            agg = {}
            for row in rows:
                t = row[col['timestamp']] if 'timestamp' in col and len(row) > col['timestamp'] else ''
                if t not in agg:
                    agg[t] = {}
                for key, csv_key in [('pf', 'page_faults'), ('lat', 'alloc_latency'),
                                     ('rc', 'reclaim'), ('oom', 'oom')]:
                    if csv_key in col and len(row) > col[csv_key]:
                        agg[t][key] = agg[t].get(key, 0) + safe_float(row[col[csv_key]])
            if agg:
                d = agg[sorted(agg.keys())[-1]]
                metrics['memory'] = {
                    'name': '内存监控',
                    'icon': '💾',
                    'data': [
                        {'label': '缺页异常次数', 'value': int(d.get('pf', 0)), 'unit': '次'},
                        {'label': '内存分配延迟', 'value': d.get('lat', 0), 'unit': 'μs'},
                        {'label': '页面回收次数', 'value': int(d.get('rc', 0)), 'unit': '次'},
                        {'label': 'OOM事件计数', 'value': int(d.get('oom', 0)), 'unit': '次'}
                    ]
                }

    # ---- Disk ----
    f = find_latest("disk_monitor")
    if f:
        h, rows = read_csv_file(f)
        if h and rows:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            if rows:
                row = rows[-1]
                def gv(keys):
                    for k in keys:
                        if k in col and len(row) > col[k]:
                            return safe_float(row[col[k]])
                    return 0
                metrics['disk'] = {
                    'name': '磁盘监控',
                    'icon': '💿',
                    'data': [
                        {'label': 'VFS写入延迟', 'value': gv(['vfs_latency_us', 'vfs_write_latency']), 'unit': 'μs'},
                        {'label': 'Block I/O延迟', 'value': gv(['block_latency_us', 'block_io_latency']), 'unit': 'μs'},
                        {'label': 'I/O等待时间', 'value': gv(['io_wait_us', 'io_wait_avg_us']), 'unit': 'μs'},
                        {'label': '每秒I/O操作数', 'value': int(gv(['iops'])), 'unit': 'IOPS'}
                    ]
                }

    # ---- File ----
    f = find_latest("file_stats")
    if f:
        h, rows = read_csv_file(f)
        if h and rows:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            agg = {}
            for row in rows:
                t = row[col['timestamp']] if 'timestamp' in col and len(row) > col['timestamp'] else ''
                if t not in agg:
                    agg[t] = {}
                for key, csv_key in [('open', 'open_count'), ('rd', 'read_bytes'),
                                     ('wr', 'write_bytes'), ('lat', 'op_latency')]:
                    if csv_key in col and len(row) > col[csv_key]:
                        agg[t][key] = agg[t].get(key, 0) + safe_float(row[col[csv_key]])
            if agg:
                d = agg[sorted(agg.keys())[-1]]
                metrics['file'] = {
                    'name': '文件监控',
                    'icon': '📁',
                    'data': [
                        {'label': '文件打开次数', 'value': int(d.get('open', 0)), 'unit': '次'},
                        {'label': '文件读取字节', 'value': int(d.get('rd', 0)), 'unit': 'Bytes'},
                        {'label': '文件写入字节', 'value': int(d.get('wr', 0)), 'unit': 'Bytes'},
                        {'label': '文件操作延迟', 'value': d.get('lat', 0), 'unit': 'μs'}
                    ]
                }

    # ---- Network ----
    f = find_latest("net_monitor")
    if f:
        h, rows = read_csv_file(f)
        if h and rows:
            col = {x.strip().lower(): i for i, x in enumerate(h)}
            agg = {}
            for row in rows:
                t = row[col['timestamp']] if 'timestamp' in col and len(row) > col['timestamp'] else ''
                if t not in agg:
                    agg[t] = {}
                # count=发包, recount=重传, lost=丢包, connects=连接建立
                for key, csv_key in [('send', 'count'), ('retrans', 'recount'),
                                     ('lost', 'lost'), ('connects', 'connects'),
                             ('send2', 'send_count'), ('retrans2', 'retrans_count'),
                             ('lost2', 'lost_count'), ('connects2', 'connect_count')]:
                    if csv_key in col and len(row) > col[csv_key]:
                        real_key = key.rstrip('012') if key[-1].isdigit() else key
                        agg[t][real_key] = agg[t].get(real_key, 0) + safe_float(row[col[csv_key]])
            if agg:
                d = agg[sorted(agg.keys())[-1]]
                metrics['network'] = {
                    'name': '网络监控',
                    'icon': '🌐',
                    'data': [
                        {'label': 'TCP发包计数', 'value': int(d.get('send', 0)), 'unit': '个'},
                        {'label': 'TCP重传计数', 'value': int(d.get('retrans', 0)), 'unit': '个'},
                        {'label': 'TCP丢包计数', 'value': int(d.get('lost', 0)), 'unit': '个'},
                        {'label': 'TCP连接建立数', 'value': int(d.get('connects', 0)), 'unit': '次'}
                    ]
                }

    return metrics

# ============ 历史数据缓存(用于趋势图) ============
HISTORY_MAX = 30
history = {
    'timestamps': [],
    'cpu': {'ctx': [], 'cpu': [], 'runq': [], 'sys': []},
    'memory': {'pf': [], 'lat': [], 'rc': [], 'oom': []},
    'disk': {'vfs': [], 'block': [], 'iowait': [], 'iops': []},
    'file': {'open': [], 'rd': [], 'wr': [], 'lat': []},
    'network': {'send': [], 'retrans': [], 'lost': [], 'conn': []}
}

def update_history(metrics):
    """更新历史数据，用于绘制趋势图"""
    ts = metrics['timestamp'].split(' ')[-1] if metrics['timestamp'] else ''
    history['timestamps'].append(ts)
    if len(history['timestamps']) > HISTORY_MAX:
        history['timestamps'].pop(0)

    def push(dim_key, data_idx, hist_key):
        dims = ['cpu', 'memory', 'disk', 'file', 'network']
        dim = metrics.get(dims[dim_key // 4], {})
        data_list = dim.get('data', [])
        val = data_list[data_idx % 4]['value'] if data_idx % 4 < len(data_list) else 0
        history[hist_key][list(history[hist_key].keys())[data_idx % 4]].append(val)
        if len(history[hist_key][list(history[hist_key].keys())[data_idx % 4]]) > HISTORY_MAX:
            history[hist_key][list(history[hist_key].keys())[data_idx % 4]].pop(0)

    if 'data' in metrics.get('cpu', {}):
        for i in range(4):
            push(0, i, 'cpu')
    if 'data' in metrics.get('memory', {}):
        for i in range(4):
            push(1, i, 'memory')
    if 'data' in metrics.get('disk', {}):
        for i in range(4):
            push(2, i, 'disk')
    if 'data' in metrics.get('file', {}):
        for i in range(4):
            push(3, i, 'file')
    if 'data' in metrics.get('network', {}):
        for i in range(4):
            push(4, i, 'network')

# ============ Web页面 HTML ============
HTML_PAGE = '''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>eBPF性能监控仪表盘</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
    background: #0a0e1a;
    color: #e0e6ed;
    font-family: -apple-system, "Microsoft YaHei", sans-serif;
    min-height: 100vh;
}
.header {
    background: linear-gradient(135deg, #1a1f3a 0%, #0d1326 100%);
    padding: 20px 30px;
    border-bottom: 2px solid #2a3454;
    display: flex;
    justify-content: space-between;
    align-items: center;
}
.header h1 {
    font-size: 24px;
    background: linear-gradient(90deg, #4fc3f7, #81d4fa);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}
.header .status {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 14px;
    color: #8892b0;
}
.header .dot {
    width: 10px; height: 10px;
    border-radius: 50%;
    background: #4caf50;
    animation: pulse 1.5s infinite;
}
@keyframes pulse {
    0% { box-shadow: 0 0 0 0 rgba(76,175,80,0.7); }
    70% { box-shadow: 0 0 0 10px rgba(76,175,80,0); }
    100% { box-shadow: 0 0 0 0 rgba(76,175,80,0); }
}
.container { max-width: 1400px; margin: 0 auto; padding: 20px; }
.grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
}
.section-title {
    font-size: 18px;
    font-weight: 600;
    margin: 20px 0 12px 0;
    padding-left: 12px;
    border-left: 4px solid #4fc3f7;
    color: #a0b3cc;
}
.card {
    background: #141b2d;
    border: 1px solid #1e2940;
    border-radius: 10px;
    padding: 16px;
    transition: transform 0.2s, border-color 0.2s;
}
.card:hover {
    transform: translateY(-2px);
    border-color: #2a3454;
}
.card .label {
    font-size: 13px;
    color: #8892b0;
    margin-bottom: 8px;
}
.card .value {
    font-size: 28px;
    font-weight: 700;
    color: #e0e6ed;
}
.card .unit {
    font-size: 14px;
    color: #5c6885;
    margin-left: 4px;
    font-weight: 400;
}
.card .bar-container {
    margin-top: 10px;
    height: 4px;
    background: #1e2940;
    border-radius: 2px;
    overflow: hidden;
}
.card .bar {
    height: 100%;
    border-radius: 2px;
    transition: width 0.5s ease;
}
.color-blue .value { color: #4fc3f7; }
.color-blue .bar { background: linear-gradient(90deg, #4fc3f7, #29b6f6); }
.color-green .value { color: #66bb6a; }
.color-green .bar { background: linear-gradient(90deg, #66bb6a, #4caf50); }
.color-orange .value { color: #ffa726; }
.color-orange .bar { background: linear-gradient(90deg, #ffa726, #ff9800); }
.color-purple .value { color: #ab47bc; }
.color-purple .bar { background: linear-gradient(90deg, #ab47bc, #9c27b0); }
.empty {
    text-align: center;
    padding: 40px;
    color: #5c6885;
    font-size: 14px;
}
.footer {
    text-align: center;
    padding: 20px;
    color: #5c6885;
    font-size: 12px;
    border-top: 1px solid #1e2940;
    margin-top: 20px;
}
</style>
</head>
<body>
<div class="header">
    <h1>🖥️ eBPF性能监控仪表盘</h1>
    <div class="status">
        <span class="dot"></span>
        <span>实时监控中</span>
        <span style="margin-left:12px" id="updateTime"></span>
    </div>
</div>
<div class="container" id="dashboard">
    <div class="empty">正在加载数据...</div>
</div>
<div class="footer">
    eBPF Performance Monitoring Dashboard | 基于libbpf-bootstrap | 5维度20指标
</div>

<script>
const COLORS = ['blue', 'green', 'orange', 'purple'];
const DIMENSIONS = ['cpu', 'memory', 'disk', 'file', 'network'];

async function fetchData() {
    try {
        const resp = await fetch('/api/metrics');
        const data = await resp.json();
        render(data);
    } catch(e) {
        document.getElementById('dashboard').innerHTML = '<div class="empty">数据获取失败，请确保eBPF工具已运行并生成CSV数据</div>';
    }
}

function formatValue(v) {
    if (v >= 1000000) return (v/1000000).toFixed(2) + 'M';
    if (v >= 1000) return (v/1000).toFixed(1) + 'K';
    return v.toFixed(0);
}

function render(data) {
    document.getElementById('updateTime').textContent = '更新于: ' + data.timestamp;
    let html = '';
    let totalMetrics = 0;

    DIMENSIONS.forEach(dim => {
        const d = data[dim];
        if (d && d.data && d.data.length > 0) {
            html += '<div class="section-title">' + d.icon + ' ' + d.name + '</div>';
            html += '<div class="grid">';
            // 找最大值用于进度条
            const maxVal = Math.max(...d.data.map(m => m.value), 1);
            d.data.forEach((m, i) => {
                const pct = Math.min((m.value / maxVal) * 100, 100);
                const color = COLORS[i % 4];
                html += '<div class="card color-' + color + '">';
                html += '<div class="label">' + m.label + '</div>';
                html += '<div class="value">' + formatValue(m.value) + '<span class="unit">' + m.unit + '</span></div>';
                html += '<div class="bar-container"><div class="bar" style="width:' + pct + '%"></div></div>';
                html += '</div>';
                totalMetrics++;
            });
            html += '</div>';
        }
    });

    if (totalMetrics === 0) {
        html = '<div class="empty">暂无监控数据。请先运行eBPF工具生成CSV数据：<br><br>' +
               '<code style="color:#4fc3f7">cd /root/libbpf-bootstrap/examples/c/</code><br>' +
               '<code style="color:#4fc3f7">timeout 10 ./cpu_stats --csv monitor_data/test_cpu.csv</code><br>' +
               '<code style="color:#4fc3f7">timeout 10 ./net_monitor --csv</code><br>' +
               '<code style="color:#4fc3f7">timeout 10 ./mem_stats --csv monitor_data/mem_test.csv</code><br>' +
               '<code style="color:#4fc3f7">timeout 10 ./disk_monitor --csv</code><br>' +
               '<code style="color:#4fc3f7">timeout 10 ./file_stats --csv monitor_data/file_test.csv</code></div>';
    }

    document.getElementById('dashboard').innerHTML = html;
}

fetchData();
setInterval(fetchData, ''' + str(REFRESH_INTERVAL * 1000) + ''');
</script>
</body>
</html>'''

# ============ HTTP Handler ============
class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/' or self.path == '/index.html':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode('utf-8'))
        elif self.path == '/api/metrics':
            data = collect_metrics()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps(data, ensure_ascii=False).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass  # 静默日志

# ============ 主函数 ============
def main():
    # 检查数据目录
    if not os.path.exists(DATA_DIR):
        os.makedirs(DATA_DIR, exist_ok=True)
        print(f"[提示] 已创建数据目录: {DATA_DIR}")

    print("=" * 50)
    print("  eBPF性能监控 Web仪表盘")
    print("=" * 50)
    print(f"  数据目录: {DATA_DIR}")
    print(f"  访问地址: http://localhost:{PORT}")
    print(f"  刷新间隔: {REFRESH_INTERVAL}秒")
    print("  按 Ctrl+C 停止")
    print("=" * 50)
    print()
    print("[启动中] 正在启动HTTP服务器...")

    server = HTTPServer(('0.0.0.0', PORT), DashboardHandler)
    print(f"[成功] 服务已启动! 浏览器访问 http://localhost:{PORT}")
    print()
    print("提示: 先运行eBPF工具生成CSV数据，仪表盘会自动读取并展示")
    print("  cd /root/libbpf-bootstrap/examples/c/")
    print("  timeout 10 ./cpu_stats --csv monitor_data/test_cpu.csv")
    print("  timeout 10 ./net_monitor --csv")
    print()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[停止] 服务已关闭")
        server.server_close()

if __name__ == '__main__':
    main()
