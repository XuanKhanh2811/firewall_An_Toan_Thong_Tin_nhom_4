#!/bin/bash
export MSYS_NO_PATHCONV=1
# Tác giả: Lê Khanh (MSSV: 3120224013 - TV6: Cấu hình Logging, Kiểm chứng & Đóng gói) - Đề tài ĐT24
# Mô tả: Kịch bản tự động kiểm tra tính toàn vẹn của gói nộp theo Rubric RH3 (kiểm tra tĩnh)
#        và kiểm tra sức khỏe môi trường mạng Lab 5 container khi đang chạy (kiểm tra động).
# Cách dùng:
#   bash tests/verify_lab.sh           (Chạy kiểm tra tĩnh + kiểm tra động nếu Docker lab đang bật)
#   bash tests/verify_lab.sh --static  (Chỉ kiểm tra cấu trúc tệp, chuẩn LF, chứng chỉ demo & an toàn IP)

set -euo pipefail

cd "$(dirname "$0")/.."
MODE="${1:-auto}"

ERRORS=0
ok()   { echo "  [OK]   $1"; }
warn() { echo "  [WARN] $1"; }
fail() { echo "  [FAIL] $1"; ERRORS=$((ERRORS + 1)); }

echo "================================================================================"
echo " KIỂM CHỨNG MÔI TRƯỜNG LAB & QUY CHUẨN GÓI NỘP RUBRIC RH3 (ĐT24 - NHÓM 05)"
echo "================================================================================"

echo "[1/3] Kiểm tra cấu trúc tệp bắt buộc & định dạng dòng lệnh (LF)..."
REQUIRED_FILES=(
    "README.txt"
    "src/Dockerfile"
    "src/docker-compose.yml"
    "src/run.sh"
    "src/stop.sh"
    "config/firewall.sh"
    "config/nginx.conf"
    "config/ulogd.conf"
    "tests/run_tests.sh"
    "tests/analyze_logs.sh"
    "tests/verify_lab.sh"
    "data/index.html"
    "data/demo_keys/dmz-web.crt"
    "data/demo_keys/dmz-web.key"
    "data/demo_keys/README_DEMO_ONLY.txt"
    "evidence/network_topology.png"
    "evidence/bang_doi_chieu_TV5.csv"
    "evidence/firewall_logs.txt"
    "BaoCao.pdf"
    "Slide.pdf"
)

for f in "${REQUIRED_FILES[@]}"; do
    if [ -s "$f" ]; then
        ok "Đã có tệp: $f"
    else
        fail "Thiếu hoặc rỗng tệp bắt buộc: $f"
    fi
done

# Kiểm tra không có ký tự CRLF (\r) trong các script nạp vào Linux container
CRLF_COUNT=0
for shf in src/*.sh config/*.sh config/*.conf tests/*.sh; do
    if LC_ALL=C grep -q $'\r' "$shf" 2>/dev/null; then
        fail "Tệp '$shf' đang chứa ký tự xuống dòng CRLF (sẽ gây lỗi trong Linux container)"
        CRLF_COUNT=$((CRLF_COUNT + 1))
    fi
done
if [ "$CRLF_COUNT" -eq 0 ]; then
    ok "Toàn bộ script (.sh) và tệp cấu hình (.conf) đạt chuẩn xuống dòng Unix LF"
fi

echo "--------------------------------------------------------------------------------"
echo "[2/3] Kiểm tra quy tắc thực hành an toàn & đạo đức thực nghiệm (Rubric TC3)..."
if grep -qi "DEMO" "data/demo_keys/README_DEMO_ONLY.txt"; then
    ok "Thư mục data/demo_keys/ có nhãn xác nhận chứng chỉ chỉ dùng để demo"
else
    fail "Thiếu nhãn xác nhận demo trong data/demo_keys/README_DEMO_ONLY.txt"
fi

# Đảm bảo mọi lệnh thực thi nmap trong kịch bản kiểm thử chỉ quét trong dải IP lab nội bộ 10.10.x.x
UNSAFE_NMAP=$(grep -E "^[[:space:]]*docker exec .* nmap " tests/run_tests.sh | grep -v "10\.10\." || true)
if [ -z "$UNSAFE_NMAP" ]; then
    ok "Mọi lệnh quét cổng nmap đều nằm gọn trong dải mạng lab nội bộ 10.10.0.0/16"
else
    fail "Phát hiện lệnh nmap nằm ngoài dải 10.10.x.x: $UNSAFE_NMAP"
fi

if [ "$MODE" = "--static" ]; then
    echo "--------------------------------------------------------------------------------"
    if [ "$ERRORS" -eq 0 ]; then
        echo " => KẾT QUẢ KIỂM TRA TĨNH: ĐẠT 100% (0 lỗi). Sẵn sàng đóng gói Nhom05_DT24.zip!"
        exit 0
    else
        echo " => KẾT QUẢ KIỂM TRA TĨNH: Phát hiện $ERRORS lỗi cần khắc phục."
        exit 1
    fi
fi

echo "--------------------------------------------------------------------------------"
echo "[3/3] Kiểm tra trạng thái hoạt động trực tiếp của Lab 5 Container..."
if ! command -v docker >/dev/null 2>&1; then
    warn "Máy hiện tại chưa mở Docker CLI -> Bỏ qua bước kiểm tra container động."
elif [ "$(docker inspect -f '{{.State.Running}}' fw-router 2>/dev/null || echo false)" != "true" ]; then
    warn "Lab Docker hiện đang tắt (chạy 'bash src/run.sh' để bật lab khi cần demo trực tiếp)."
else
    for c in fw-router ext-client dmz-web lan-admin lan-db; do
        if [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null || echo false)" = "true" ]; then
            ok "Container '$c' đang chạy ổn định"
        else
            fail "Container '$c' chưa chạy"
        fi
    done

    IP_FWD=$(docker exec fw-router sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)
    if [ "$IP_FWD" = "1" ]; then
        ok "fw-router đã bật định tuyến liên vùng (net.ipv4.ip_forward = 1)"
    else
        fail "fw-router chưa bật net.ipv4.ip_forward"
    fi

    if docker exec fw-router pgrep -x ulogd >/dev/null 2>&1; then
        ok "Tiến trình ulogd2 (NFLOG group 1) đang hoạt động trên fw-router"
    else
        fail "Tiến trình ulogd2 chưa chạy trên fw-router"
    fi

    if docker exec fw-router iptables -L FORWARD -n | head -n 1 | grep -q "policy DROP"; then
        ok "Chuỗi FORWARD đang thực thi nguyên tắc Default Deny (policy DROP)"
    else
        warn "Chuỗi FORWARD hiện không ở chế độ policy DROP (kiểm tra chế độ firewall.sh)"
    fi
fi

echo "================================================================================"
if [ "$ERRORS" -eq 0 ]; then
    echo " => HOÀN TẤT KIỂM CHỨNG: HỆ THỐNG ĐẠT CHUẨN (0 lỗi)!"
    exit 0
else
    echo " => PHÁT HIỆN $ERRORS LỖI CẦN KIỂM TRA LẠI!"
    exit 1
fi
