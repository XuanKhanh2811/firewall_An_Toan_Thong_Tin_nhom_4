#!/bin/bash
export MSYS_NO_PATHCONV=1
# Tác giả: Bùi Xuân Khánh (MSSV: 3120224073 - TV1: Nhóm trưởng) - Đề tài ĐT24
# Mô tả: Dựng toàn bộ lab 3 vùng mạng, tạo chứng chỉ demo, cấu hình ulogd2 và bật tường lửa bằng 1 lệnh

set -euo pipefail
cd "$(dirname "$0")"

mkdir -p ../data/demo_keys ../evidence

# 1. Tạo trang web mẫu và chứng chỉ HTTPS tự ký (chỉ dùng để demo)
if [ ! -s ../data/index.html ]; then
    cat <<'EOF' > ../data/index.html
<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <title>DMZ Web Server - Nhóm 05 ĐT24</title>
</head>
<body>
  <h1>DMZ Web Server (HTTP/HTTPS) - Lab DT24 (Nhom 05)</h1>
  <p>May chu Web vung DMZ (10.10.2.10) phuc vu cong 80 (HTTP) va 443 (HTTPS demo).</p>
</body>
</html>
EOF
fi

if [ ! -f ../data/demo_keys/dmz-web.crt ] || [ ! -f ../data/demo_keys/dmz-web.key ]; then
    echo "[0/4] Sinh khóa & chứng chỉ HTTPS thử nghiệm tại data/demo_keys/..."
    openssl req -x509 -nodes -days 30 -newkey rsa:2048 \
        -keyout ../data/demo_keys/dmz-web.key \
        -out ../data/demo_keys/dmz-web.crt \
        -subj "/C=VN/ST=DaNang/L=DaNang/O=DT24_DEMO_ONLY/CN=dmz-web.local" 2>/dev/null
    echo "CHỈ DÙNG ĐỂ DEMO - Chứng chỉ tự ký phục vụ mô phỏng HTTPS trong lab ĐT24." > ../data/demo_keys/README_DEMO_ONLY.txt
fi

echo "[1/4] Build và khởi tạo 5 container mạng 3 vùng..."
# Dọn mạng cũ (nếu nâng cấp từ bản net_internet/net_dmz/net_lan trước đó) để tránh lỗi trùng dải IP
if docker network inspect src_net_internet >/dev/null 2>&1 || \
   docker network inspect src_net_dmz >/dev/null 2>&1 || \
   docker network inspect src_net_lan >/dev/null 2>&1; then
    docker rm -f fw-router ext-client dmz-web lan-admin lan-db 2>/dev/null || true
    docker network rm src_net_internet src_net_dmz src_net_lan 2>/dev/null || true
fi
docker compose up -d --build

echo "[2/4] Cấu hình định tuyến liên vùng qua fw-router..."
docker exec ext-client ip route replace 10.10.0.0/16 via 10.10.1.254
docker exec dmz-web ip route replace 10.10.0.0/16 via 10.10.2.254
docker exec lan-admin ip route replace 10.10.0.0/16 via 10.10.3.254
docker exec lan-db ip route replace 10.10.0.0/16 via 10.10.3.254

echo "[3/4] Nạp cấu hình /config/ulogd.conf ghi log trực tiếp ra /evidence/firewall_logs.txt..."
docker exec fw-router bash -c '
PLUGIN_DIR=$(dirname "$(find /usr/lib -name "ulogd_inppkt_NFLOG.so" -print -quit)")
sed "s|__PLUGIN_DIR__|${PLUGIN_DIR}|g" /config/ulogd.conf > /etc/ulogd.conf
pkill -x ulogd 2>/dev/null || true
sleep 0.2
ulogd -d -c /etc/ulogd.conf
'

echo "[4/4] Áp dụng bộ luật tường lửa có trạng thái..."
docker exec fw-router bash /config/firewall.sh on

echo "=== HOÀN TẤT! Môi trường ĐT24 đã sẵn sàng. ==="
echo "Chạy kiểm thử tự động: bash ../tests/run_tests.sh"
echo "Dọn dẹp lab khi xong:  bash ./stop.sh"
