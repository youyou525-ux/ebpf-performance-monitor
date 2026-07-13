#!/bin/bash
# ============================================================
# eBPF性能监控工具集 — 统一交互界面
# 适用课程: 服务器运维与性能优化
# 功能: 提供5个维度的性能监控工具的统一入口
# 使用: sudo bash monitor.sh
# ============================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# 数据输出目录
DATA_DIR="${SCRIPT_DIR}/monitor_data"
mkdir -p "$DATA_DIR"

# 检查root权限
check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo -e "${RED}错误: 需要root权限运行eBPF工具${NC}"
        echo -e "${YELLOW}请使用: sudo bash monitor.sh${NC}"
        exit 1
    fi
}

# 查找工具二进制文件
find_tool() {
    local tool_name="$1"
    for path in "${SCRIPT_DIR}/${tool_name}" "${SCRIPT_DIR}/.output/${tool_name}" "${SCRIPT_DIR}/examples/c/${tool_name}"; do
        if [ -f "$path" ]; then
            echo "$path"
            return
        fi
    done
    echo ""
}

# 显示横幅
show_banner() {
    clear
    echo -e "${CYAN}"
    echo "============================================================"
    echo "   eBPF Linux性能监控工具集 v1.0"
    echo "   服务器运维与性能优化课程大作业"
    echo "============================================================"
    echo -e "${NC}"
}

# 显示主菜单
show_menu() {
    echo -e "${BOLD}请选择监控维度:${NC}"
    echo ""
    echo -e "  ${GREEN}[1]${NC} CPU监控    - 上下文切换/进程CPU占用/运行队列/系统调用频率"
    echo -e "  ${GREEN}[2]${NC} 内存监控   - 缺页异常/内存分配延迟/页面回收/OOM事件"
    echo -e "  ${GREEN}[3]${NC} 磁盘监控   - VFS写入延迟/Block I/O延迟/I/O等待/IOPS"
    echo -e "  ${GREEN}[4]${NC} 文件监控   - 文件打开/读取字节/写入字节/操作延迟"
    echo -e "  ${GREEN}[5]${NC} 网络监控   - TCP发包/重传/丢包/连接建立"
    echo ""
    echo -e "  ${YELLOW}[6]${NC} 压力测试   - 一键启动压力测试"
    echo -e "  ${YELLOW}[7]${NC} 批量运行   - 同时运行全部5个工具(后台)"
    echo -e "  ${YELLOW}[8]${NC} 查看数据   - 查看已保存的CSV数据文件"
    echo ""
    echo -e "  ${RED}[0]${NC} 退出"
    echo ""
    echo -n "请输入选择 [0-8]: "
}

# 获取运行参数
get_params() {
    local tool_label="$1"
    echo ""
    echo -e "${BOLD}--- ${tool_label} 参数设置 ---${NC}"
    echo ""
    echo -e "  ${GREEN}[1]${NC} 实时监控 (持续运行, Ctrl+C停止)"
    echo -e "  ${GREEN}[2]${NC} 定时采集 (指定秒数后自动停止)"
    echo -e "  ${GREEN}[3]${NC} 采集并保存CSV (自动保存到monitor_data/)"
    echo ""
    echo -n "请选择模式 [1-3, 默认1]: "
    read -r mode
    mode=${mode:-1}

    INTERVAL_ARG=""
    CSV_MODE=0
    DURATION=""

    echo -n "轮询间隔(秒, 默认2): "
    read -r intv
    local interval_val=${intv:-2}
    INTERVAL_ARG="--interval ${interval_val}"

    case $mode in
        2)
            echo -n "运行时长(秒, 默认10): "
            read -r dur
            DURATION=${dur:-10}
            ;;
        3)
            CSV_MODE=1
            echo -n "运行时长(秒, 默认10, 0=持续): "
            read -r dur
            DURATION=${dur:-10}
            ;;
    esac

    echo ""
    echo -e "${CYAN}提示: 运行中按 Ctrl+C 可随时停止${NC}"
    echo ""
}

# 运行工具
run_tool() {
    local tool_name="$1"
    local tool_label="$2"
    # CSV参数类型: "takes_arg" = --csv <filename>, "flag" = --csv (无参数)
    local csv_type="$3"

    local tool_path
    tool_path=$(find_tool "$tool_name")
    if [ -z "$tool_path" ]; then
        echo -e "${RED}错误: 未找到 ${tool_name}, 请先编译${NC}"
        echo -e "${YELLOW}编译方法: 在 libbpf-bootstrap/examples/c/ 目录执行 make ${tool_name}${NC}"
        echo ""
        read -rp "按回车返回菜单..."
        return 1
    fi

    get_params "$tool_label"

    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)

    # 构建CSV参数
    local csv_arg=""
    local csv_file=""
    if [ "$CSV_MODE" -eq 1 ]; then
        csv_file="${DATA_DIR}/${tool_name}_${timestamp}.csv"
        if [ "$csv_type" = "takes_arg" ]; then
            csv_arg="--csv ${csv_file}"
        else
            # flag类型: 工具会在当前目录写固定文件名, 运行后重命名
            local fixed_csv="${tool_name}.csv"
            csv_arg="--csv"
        fi
    fi

    echo -e "${GREEN}>>> 启动 ${tool_label} ...${NC}"
    echo -e "${GREEN}>>> 工具: ${tool_path}${NC}"
    if [ -n "$csv_file" ]; then
        echo -e "${GREEN}>>> 数据: ${csv_file}${NC}"
    fi
    echo ""

    # 运行工具
    if [ -n "$DURATION" ] && [ "$DURATION" != "0" ]; then
        timeout "$DURATION" "$tool_path" $INTERVAL_ARG $csv_arg 2>/dev/null
    else
        "$tool_path" $INTERVAL_ARG $csv_arg 2>/dev/null
    fi

    # flag类型CSV: 运行后重命名固定文件到目标路径
    if [ "$CSV_MODE" -eq 1 ] && [ "$csv_type" = "flag" ] && [ -f "${tool_name}.csv" ]; then
        mv "${tool_name}.csv" "$csv_file"
    fi

    echo ""
    echo -e "${GREEN}>>> ${tool_label} 已停止${NC}"
    if [ -n "$csv_file" ] && [ -f "$csv_file" ]; then
        echo -e "${GREEN}>>> 数据已保存: ${csv_file}${NC}"
    fi
    echo ""
    read -rp "按回车返回菜单..."
}

# 压力测试
run_stress_test() {
    echo ""
    echo -e "${BOLD}--- 压力测试工具 ---${NC}"
    echo ""
    echo -e "  ${GREEN}[1]${NC} CPU压力测试     - stress-ng (多核满载)"
    echo -e "  ${GREEN}[2]${NC} 内存压力测试    - stress-ng (内存分配)"
    echo -e "  ${GREEN}[3]${NC} 磁盘I/O压测     - fio (随机读写)"
    echo -e "  ${GREEN}[4]${NC} 网络压测        - iperf3 (TCP带宽)"
    echo -e "  ${GREEN}[5]${NC} 文件系统压测    - fio (文件读写)"
    echo -e "  ${GREEN}[6]${NC} 综合压测        - CPU+内存+磁盘+网络"
    echo ""
    echo -e "  ${RED}[0]${NC} 返回主菜单"
    echo ""
    echo -n "请选择 [0-6]: "
    read -r choice

    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)

    case $choice in
        1)
            command -v stress-ng &>/dev/null || apt install -y stress-ng 2>/dev/null
            echo -e "${GREEN}>>> CPU压力测试 (4核满载, 30秒)...${NC}"
            echo -e "${YELLOW}请在另一个终端运行CPU监控工具观察${NC}"
            stress-ng --cpu 4 --timeout 30s --metrics-brief 2>&1 | tee "${DATA_DIR}/stress_cpu_${timestamp}.log"
            echo -e "${GREEN}>>> CPU压测完成${NC}"
            ;;
        2)
            command -v stress-ng &>/dev/null || apt install -y stress-ng 2>/dev/null
            echo -e "${GREEN}>>> 内存压力测试 (2GB, 30秒)...${NC}"
            echo -e "${YELLOW}请在另一个终端运行内存监控工具观察${NC}"
            stress-ng --vm 2 --vm-bytes 1G --timeout 30s --metrics-brief 2>&1 | tee "${DATA_DIR}/stress_mem_${timestamp}.log"
            echo -e "${GREEN}>>> 内存压测完成${NC}"
            ;;
        3)
            command -v fio &>/dev/null || apt install -y fio 2>/dev/null
            echo -e "${GREEN}>>> 磁盘I/O压测 (随机读写, 30秒)...${NC}"
            echo -e "${YELLOW}请在另一个终端运行磁盘监控工具观察${NC}"
            fio --name=disk-test --rw=randrw --rwmixread=70 --bs=4k --size=256M \
                --runtime=30 --time_based --directory=/tmp 2>&1 | tee "${DATA_DIR}/stress_disk_${timestamp}.log"
            echo -e "${GREEN}>>> 磁盘压测完成${NC}"
            ;;
        4)
            command -v iperf3 &>/dev/null || apt install -y iperf3 2>/dev/null
            echo -n "服务器IP (留空本机自测): "
            read -r iperf_ip
            if [ -z "$iperf_ip" ]; then
                iperf3 -s -D
                sleep 1
                echo -e "${GREEN}>>> 网络自测 (30秒)...${NC}"
                iperf3 -c 127.0.0.1 -t 30 2>&1 | tee "${DATA_DIR}/stress_net_${timestamp}.log"
                pkill iperf3 2>/dev/null
            else
                echo -n "测试时长(秒, 默认30): "
                read -r net_dur
                net_dur=${net_dur:-30}
                echo -e "${GREEN}>>> 连接 ${iperf_ip} (${net_dur}秒)...${NC}"
                iperf3 -c "$iperf_ip" -t "$net_dur" 2>&1 | tee "${DATA_DIR}/stress_net_${timestamp}.log"
            fi
            echo -e "${GREEN}>>> 网络压测完成${NC}"
            ;;
        5)
            command -v fio &>/dev/null || apt install -y fio 2>/dev/null
            echo -e "${GREEN}>>> 文件系统压测 (顺序读写, 30秒)...${NC}"
            echo -e "${YELLOW}请在另一个终端运行文件监控工具观察${NC}"
            fio --name=file-test --rw=readwrite --bs=64k --size=128M \
                --runtime=30 --time_based --directory=/tmp 2>&1 | tee "${DATA_DIR}/stress_file_${timestamp}.log"
            echo -e "${GREEN}>>> 文件系统压测完成${NC}"
            ;;
        6)
            command -v stress-ng &>/dev/null || apt install -y stress-ng 2>/dev/null
            command -v fio &>/dev/null || apt install -y fio 2>/dev/null
            command -v iperf3 &>/dev/null || apt install -y iperf3 2>/dev/null
            echo -e "${GREEN}>>> 综合压测 (30秒)...${NC}"
            echo -e "${YELLOW}请在另一个终端运行监控工具观察${NC}"
            # CPU + 内存
            stress-ng --cpu 2 --vm 1 --vm-bytes 512M --timeout 30s --metrics-brief &>/dev/null &
            # 磁盘 + 文件
            fio --name=combo --rw=randrw --bs=4k --size=128M \
                --runtime=30 --time_based --directory=/tmp &>/dev/null &
            # 网络
            iperf3 -s -D 2>/dev/null; sleep 1
            iperf3 -c 127.0.0.1 -t 30 &>/dev/null &
            echo -e "${CYAN}压测运行中... (30秒)${NC}"
            wait 2>/dev/null
            pkill iperf3 2>/dev/null
            echo -e "${GREEN}>>> 综合压测完成${NC}"
            ;;
        0) return ;;
        *) echo -e "${RED}无效选择${NC}" ;;
    esac
    echo ""
    read -rp "按回车返回菜单..."
}

# 批量运行全部工具
run_all_tools() {
    echo ""
    echo -e "${BOLD}--- 批量运行全部5个监控工具 ---${NC}"
    echo ""
    echo -n "轮询间隔(秒, 默认2): "
    read -r intv
    local interval_val=${intv:-2}
    echo -n "运行时长(秒, 默认30): "
    read -r dur
    dur=${dur:-30}

    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)

    # 工具配置: name|label|csv_type
    local configs=(
        "cpu_stats|CPU监控|takes_arg"
        "mem_stats|内存监控|takes_arg"
        "disk_monitor|磁盘监控|flag"
        "file_stats|文件监控|takes_arg"
        "net_monitor|网络监控|flag"
    )
    local pids=()

    for cfg in "${configs[@]}"; do
        IFS='|' read -r tool label csv_type <<< "$cfg"
        local tool_path
        tool_path=$(find_tool "$tool")
        if [ -z "$tool_path" ]; then
            echo -e "${RED}跳过 ${label}: 未找到 ${tool}${NC}"
            continue
        fi
        local csv_file="${DATA_DIR}/${tool}_${timestamp}.csv"
        local csv_arg=""
        if [ "$csv_type" = "takes_arg" ]; then
            csv_arg="--csv ${csv_file}"
        else
            csv_arg="--csv"
        fi
        echo -e "${GREEN}>>> 后台启动 ${label}${NC}"
        cd "$SCRIPT_DIR"
        timeout "$dur" "$tool_path" --interval "$interval_val" $csv_arg &>/dev/null &
        pids+=($!)
        # flag类型: 后台运行完后重命名
        if [ "$csv_type" = "flag" ]; then
            (
                wait $! 2>/dev/null
                if [ -f "${tool}.csv" ]; then
                    mv "${tool}.csv" "$csv_file" 2>/dev/null
                fi
            ) &
        fi
    done

    echo ""
    echo -e "${CYAN}全部工具已后台运行, ${dur}秒后自动停止...${NC}"
    echo -e "${YELLOW}数据保存到: ${DATA_DIR}/${NC}"
    echo ""

    for pid in "${pids[@]}"; do
        wait "$pid" 2>/dev/null
    done

    # 重命名flag类型的固定CSV文件
    for cfg in "${configs[@]}"; do
        IFS='|' read -r tool label csv_type <<< "$cfg"
        if [ "$csv_type" = "flag" ] && [ -f "${tool}.csv" ]; then
            mv "${tool}.csv" "${DATA_DIR}/${tool}_${timestamp}.csv" 2>/dev/null
        fi
    done

    echo -e "${GREEN}>>> 全部监控工具运行完毕${NC}"
    echo -e "${GREEN}>>> 数据文件:${NC}"
    ls -lh "${DATA_DIR}"/*"${timestamp}"* 2>/dev/null
    echo ""
    read -rp "按回车返回菜单..."
}

# 查看数据
view_data() {
    echo ""
    echo -e "${BOLD}--- 已保存的监控数据 ---${NC}"
    echo ""
    if [ -z "$(ls -A "$DATA_DIR" 2>/dev/null)" ]; then
        echo -e "${YELLOW}暂无数据文件${NC}"
    else
        echo -e "${GREEN}数据目录: ${DATA_DIR}/${NC}"
        echo ""
        ls -lh "$DATA_DIR" 2>/dev/null

        local csv_files
        csv_files=$(find "$DATA_DIR" -name "*.csv" | sort)
        if [ -n "$csv_files" ]; then
            echo ""
            echo -e "${BOLD}CSV文件预览:${NC}"
            echo ""
            local idx=1
            local files=()
            while IFS= read -r f; do
                echo -e "  ${GREEN}[${idx}]${NC} $(basename "$f")"
                files+=("$f")
                ((idx++))
            done <<< "$csv_files"
            echo ""
            echo -n "要预览哪个? (回车跳过): "
            read -r fc
            if [ -n "$fc" ] && [ "$fc" -ge 1 ] && [ "$fc" -le "${#files[@]}" ] 2>/dev/null; then
                echo ""
                head -20 "${files[$((fc-1))]}"
                echo ""
            fi
        fi

        local log_files
        log_files=$(find "$DATA_DIR" -name "*.log" | sort)
        if [ -n "$log_files" ]; then
            echo ""
            echo -e "${BOLD}压力测试日志:${NC}"
            ls -lh "$DATA_DIR"/*.log 2>/dev/null
        fi
    fi
    echo ""
    read -rp "按回车返回菜单..."
}

# 主循环
main() {
    check_root
    while true; do
        show_banner
        show_menu
        read -r choice
        case $choice in
            1) run_tool "cpu_stats" "CPU监控" "takes_arg" ;;
            2) run_tool "mem_stats" "内存监控" "takes_arg" ;;
            3) run_tool "disk_monitor" "磁盘监控" "flag" ;;
            4) run_tool "file_stats" "文件监控" "takes_arg" ;;
            5) run_tool "net_monitor" "网络监控" "flag" ;;
            6) run_stress_test ;;
            7) run_all_tools ;;
            8) view_data ;;
            0) echo -e "${GREEN}感谢使用, 再见!${NC}"; exit 0 ;;
            *) echo -e "${RED}无效选择${NC}"; sleep 1 ;;
        esac
    done
}

main "$@"
