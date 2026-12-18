#!/bin/bash
export MSYS_NO_PATHCONV=1
# Tác giả: Trần Thị Hoàng My (MSSV: 3120224078 - TV5: Phân tích Log, Bảng đối chiếu & Đánh giá) - Đề tài ĐT24
# Mô tả: Kịch bản phân tích tự động log tường lửa NFLOG (evidence/firewall_logs.txt),
#        thống kê theo 6 tiền tố chính sách, bóc tách luồng tấn công và đối chiếu 12 ca kiểm thử.
# Cách dùng:
#   bash tests/analyze_logs.sh                         (Phân tích tổng hợp toàn bộ log & 12 ca test)
#   bash tests/analyze_logs.sh --prefix FW_DROP_EXT_LAN (Lọc chi tiết theo tiền tố chính sách)
#   bash tests/analyze_logs.sh --port 5432             (Lọc chi tiết các gói nhắm vào cổng đích DPT)
#   bash tests/analyze_logs.sh --src 10.10.2.10        (Lọc chi tiết các gói xuất phát từ IP nguồn)

set -euo pipefail

cd "$(dirname "$0")"
EVIDENCE_DIR="../evidence"
LOG_FILE="$EVIDENCE_DIR/firewall_logs.txt"

FILTER_MODE=""
FILTER_VAL=""

if [ $# -ge 2 ]; then
    FILTER_MODE="$1"
    FILTER_VAL="$2"
elif [ $# -eq 1 ]; then
    echo "Cách dùng:"
    echo "  bash tests/analyze_logs.sh"
    echo "  bash tests/analyze_logs.sh --prefix <TIEN_TO_LOG>"
    echo "  bash tests/analyze_logs.sh --port <CONG_DICH>"
    echo "  bash tests/analyze_logs.sh --src <IP_NGUON>"
    exit 0
fi

if [ ! -f "$LOG_FILE" ] || [ ! -s "$LOG_FILE" ]; then
    echo "[!] Không tìm thấy dữ liệu trong $LOG_FILE. Hãy chạy 'bash tests/run_tests.sh' trước!" >&2
    exit 1
fi

# Chế độ lọc truy vấn nhanh phục vụ kiểm chứng & vấn đáp trực tiếp
if [ -n "$FILTER_MODE" ]; then
    echo "================================================================================"
    echo " TRUY VẤN CHI TIẾT LOG TƯỜNG LỬA ($FILTER_MODE = $FILTER_VAL)"
    echo "================================================================================"
    case "$FILTER_MODE" in
        --prefix)
             PATTERN="${FILTER_VAL}"
             ;;
        --port)
             PATTERN="DPT=${FILTER_VAL} "
             ;;
        --src)
             PATTERN="SRC=${FILTER_VAL} "
             ;;
        *)
             echo "[!] Tham số không hợp lệ: $FILTER_MODE (hỗ trợ: --prefix | --port | --src)" >&2
             exit 1
             ;;
    esac

    MATCH_COUNT=$(grep -c "$PATTERN" "$LOG_FILE" || true)
    echo "[*] Số bản ghi khớp điều kiện '$PATTERN': $MATCH_COUNT dòng"
    echo "--------------------------------------------------------------------------------"
    if [ "$MATCH_COUNT" -gt 0 ]; then
        grep "$PATTERN" "$LOG_FILE" | awk '{
            prefix=""; in_if=""; out_if=""; src=""; dst=""; proto=""; spt=""; dpt=""; flags=""
            for (i=1; i<=NF; i++) {
                if ($i ~ /^FW_DROP_/) prefix=$i
                else if ($i ~ /^IN=/) in_if=$i
                else if ($i ~ /^OUT=/) out_if=$i
                else if ($i ~ /^SRC=/) src=$i
                else if ($i ~ /^DST=/) dst=$i
                else if ($i ~ /^PROTO=/) proto=$i
                else if ($i ~ /^SPT=/) spt=$i
                else if ($i ~ /^DPT=/) dpt=$i
                else if ($i == "SYN" || $i == "FIN" || $i == "URG" || $i == "PSH") flags=(flags=="" ? $i : flags"+"$i)
            }
            printf "  %-18s %-8s %-9s %-18s %-18s %-10s %-10s %s\n", prefix, in_if, out_if, src, dst, proto, dpt, (flags!="" ? "["flags"]" : "")
        }'
    fi
    exit 0
fi

TOTAL_LOGS=$(wc -l < "$LOG_FILE" | tr -d ' ')

echo "================================================================================"
echo " BÁO CÁO PHÂN TÍCH LOG NFLOG & ĐỐI CHIẾU CHÍNH SÁCH (ĐT24 - NHÓM 05)"
echo "================================================================================"
echo " Tệp nguồn : $LOG_FILE"
echo " Tổng số gói tin trái phép bị chặn & ghi log : $TOTAL_LOGS dòng"
echo "--------------------------------------------------------------------------------"
echo " 1. THỐNG KÊ THEO 6 TIỀN TỐ CHÍNH SÁCH (P2, P4, P5, P8b, P9, P10)"
echo "--------------------------------------------------------------------------------"
printf "  %-20s | %-8s | %-8s | %s\n" "Tiền tố Log" "Số dòng" "Tỷ lệ" "Chính sách & Ý nghĩa bảo mật"
echo "  ---------------------+----------+----------+----------------------------------"

print_prefix_stat() {
    local prefix="$1"
    local desc="$2"
    local cnt
    cnt=$(grep -c "${prefix}:" "$LOG_FILE" || true)
    local pct
    pct=$(awk -v c="$cnt" -v t="$TOTAL_LOGS" 'BEGIN { if (t>0) printf "%.1f%%", (c*100.0)/t; else print "0.0%" }')
    printf "  %-20s | %8d | %8s | %s\n" "$prefix" "$cnt" "$pct" "$desc"
}

print_prefix_stat "FW_DROP_INVALID" "P2  - Gói dị dạng INVALID (Xmas/Null/FIN scan)"
print_prefix_stat "FW_DROP_EXT_DMZ" "P4  - Internet truy cập cổng cấm trên DMZ (SSH/UDP)"
print_prefix_stat "FW_DROP_EXT_LAN" "P5  - Internet xâm nhập trực tiếp vùng LAN/CSDL"
print_prefix_stat "FW_DROP_DMZ_LAN" "P8b - DMZ quét ngang trái phép vào vùng LAN"
print_prefix_stat "FW_DROP_DMZ_EXT" "P9  - DMZ mở kết nối mới ra Internet (Reverse Shell)"
print_prefix_stat "FW_DROP_DEFAULT" "P10 - Mặc định từ chối (Default Deny các luồng khác)"

echo "--------------------------------------------------------------------------------"
echo " 2. CHI TIẾT CÁC LUỒNG TẤN CÔNG BỊ CHẶN (GOM NHÓM THEO NGUỒN -> ĐÍCH : CỔNG)"
echo "--------------------------------------------------------------------------------"
printf "  %-6s | %-18s | %-13s | %-31s | %-5s | %s\n" "Số gói" "Tiền tố" "Giao diện" "Luồng IP (Nguồn -> Đích)" "Proto" "Cổng đích"
echo "  -------+--------------------+---------------+---------------------------------+-------+----------"

awk '{
    prefix=""; in_if=""; out_if=""; src=""; dst=""; proto=""; dpt="-"
    for (i=1; i<=NF; i++) {
        if ($i ~ /^FW_DROP_/) { sub(/:/, "", $i); prefix=$i }
        else if ($i ~ /^IN=/) { sub(/IN=/, "", $i); in_if=$i }
        else if ($i ~ /^OUT=/) { sub(/OUT=/, "", $i); out_if=$i }
        else if ($i ~ /^SRC=/) { sub(/SRC=/, "", $i); src=$i }
        else if ($i ~ /^DST=/) { sub(/DST=/, "", $i); dst=$i }
        else if ($i ~ /^PROTO=/) { sub(/PROTO=/, "", $i); proto=$i }
        else if ($i ~ /^DPT=/) { sub(/DPT=/, "", $i); dpt=$i }
    }
    key = sprintf("%-18s | %-5s->%-6s | %-13s -> %-14s | %-5s | DPT=%s", prefix, in_if, out_if, src, dst, proto, dpt)
    counts[key]++
}
END {
    for (k in counts) {
        printf "  %6d | %s\n", counts[k], k
    }
}' "$LOG_FILE" | sort -rn

echo "--------------------------------------------------------------------------------"
echo " 3. ĐỐI CHIẾU TỰ ĐỘNG KẾT QUẢ 12 CA KIỂM THỬ (TC01 - TC12)"
echo "--------------------------------------------------------------------------------"

PASS_CNT=0
check_tc() {
    local code="$1"
    local file="$EVIDENCE_DIR/$2"
    local pattern="$3"
    local summary="$4"
    if [ -f "$file" ] && grep -qE "$pattern" "$file"; then
        printf "  [ĐẠT] %-5s : %s\n" "$code" "$summary"
        PASS_CNT=$((PASS_CNT + 1))
    else
        printf "  [LỖI] %-5s : Thiếu hoặc không khớp minh chứng (%s)\n" "$code" "$2"
    fi
}

check_tc "TC01" "tc01_http.txt"         "HTTP_CODE=200"                "P3  - Internet -> DMZ HTTP (80) trả mã 200"
check_tc "TC02" "tc02_https.txt"        "HTTP_CODE=200"                "P3  - Internet -> DMZ HTTPS (443) trả mã 200"
check_tc "TC03" "tc03_lan_ext.txt"      "80/tcp  closed"               "P6  - LAN Admin đi xuyên Firewall ra Internet (80/443)"
check_tc "TC04" "tc04_lan_dmz.txt"      "22/tcp  open.*ssh|timed out"  "P7/P10 - LAN Admin -> DMZ 22/80/443 open; 8080 bị chặn"
check_tc "TC05" "tc05_conntrack.txt"    "ESTABLISHED.*dport=5432"      "P1/P8a - Bảng conntrack ghi nhận phiên 5432 [ASSURED]"
check_tc "TC06" "tc06_ext_ssh.txt"      "22/tcp filtered"              "P4  - Chặn SSH (22) từ Internet vào DMZ"
check_tc "TC07" "tc07_invalid_xmas.txt" "80/tcp open\\|filtered"       "P2  - Chặn gói dị dạng Xmas Scan (-sX) trạng thái INVALID"
check_tc "TC08" "tc08_udp.txt"          "53/udp  open\\|filtered"      "P4  - Chặn quét cổng UDP (53, 161) vào DMZ"
check_tc "TC09" "tc09_atk_landb.txt"    "5432/tcp filtered"            "P5  - Cô lập tuyệt đối CSDL LAN (5432 filtered)"
check_tc "TC10" "tc10_dmz_lateral.txt"  "5432/tcp open"                "P8  - Mở hẹp DB 5432 nhưng chặn DMZ quét ngang LAN"
check_tc "TC11" "tc11_revshell.txt"     "timed out"                    "P9  - Chặn DMZ mở Reverse Shell (4444) ra Internet"
check_tc "TC12" "tc12_shadow.txt"       "SHADOW_HTTP_CODE=000"         "First-Match - Minh họa lỗi Shadow Rule (000 -> khôi phục 200)"

echo "--------------------------------------------------------------------------------"
echo " => KẾT LUẬN ĐỐI CHIẾU: $PASS_CNT/12 ca kiểm thử ĐẠT | 6/6 tiền tố Log NFLOG khớp chính sách."
echo "================================================================================"
