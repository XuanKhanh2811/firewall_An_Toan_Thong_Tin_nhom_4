#!/bin/bash
export MSYS_NO_PATHCONV=1
# Tác giả: Bùi Xuân Khánh (MSSV: 3120224073 - TV1: Nhóm trưởng) - Đề tài ĐT24
# Mô tả: Tắt và dọn dẹp 5 container cùng các mạng ảo lab ĐT24

set -euo pipefail
cd "$(dirname "$0")"
docker compose down --remove-orphans
docker network rm src_net_internet src_net_dmz src_net_lan 2>/dev/null || true
echo "=== Đã tắt và dọn dẹp 5 container + mạng ảo lab ĐT24 ==="
