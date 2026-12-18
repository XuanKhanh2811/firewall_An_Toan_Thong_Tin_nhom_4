#!/bin/bash
# Tác giả: Trương Quốc Anh (MSSV: 3120224005 - TV2: Phụ trách Firewall Core) - Đề tài ĐT24
# Mô tả: Bộ luật lọc gói có trạng thái (Stateful) P1-P10 + ghi log trực tiếp qua NFLOG
# Tham số: on (mặc định) | off (tắt để quét nền) | status (xem luật) | shadow (demo lỗi shadow rule)

set -euo pipefail

MODE=${1:-on}

NET_EXT="10.10.1.0/24"
NET_DMZ="10.10.2.0/24"
NET_LAN="10.10.3.0/24"

IP_FW_EXT="10.10.1.254"
IP_FW_DMZ="10.10.2.254"
IP_FW_LAN="10.10.3.254"

IP_DMZ_WEB="10.10.2.10"
IP_LAN_ADMIN="10.10.3.10"
IP_LAN_DB="10.10.3.20"

# Tự động ánh xạ tên card mạng theo IP gateway của mỗi vùng (chống lệch ethX & chống IP spoofing)
resolve_iface() {
    ip -o -4 addr show | awk -v ip="$1" '{split($4, a, "/"); if (a[1] == ip) {print $2; exit}}'
}

IF_EXT=$(resolve_iface "$IP_FW_EXT")
IF_DMZ=$(resolve_iface "$IP_FW_DMZ")
IF_LAN=$(resolve_iface "$IP_FW_LAN")

if [ "$MODE" = "status" ]; then
    echo "[*] Ánh xạ interface: EXT=${IF_EXT:-?} ($IP_FW_EXT) | DMZ=${IF_DMZ:-?} ($IP_FW_DMZ) | LAN=${IF_LAN:-?} ($IP_FW_LAN)"
    iptables -L -v -n --line-numbers
    exit 0
fi

if [ "$MODE" = "off" ]; then
    iptables -F
    iptables -X
    iptables -t nat -F
    iptables -P INPUT ACCEPT
    iptables -P FORWARD ACCEPT
    iptables -P OUTPUT ACCEPT
    echo "[!] Đã TẮT tường lửa (Chế độ quét nền trước phòng thủ)."
    exit 0
fi

if [ "$MODE" != "on" ] && [ "$MODE" != "shadow" ]; then
    echo "Cách dùng: $0 {on|off|status|shadow}" >&2
    exit 1
fi

if [ -z "$IF_EXT" ] || [ -z "$IF_DMZ" ] || [ -z "$IF_LAN" ]; then
    echo "[!] LỖI: Không tìm thấy đủ 3 interface ($IP_FW_EXT, $IP_FW_DMZ, $IP_FW_LAN)." >&2
    exit 1
fi

iptables -F
iptables -X
iptables -t nat -F

# Nguyên tắc mặc định từ chối (Default Deny)
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Cho phép loopback và phiên quản trị hợp lệ vào chính router
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# ==============================================================================
# CHUỖI FORWARD (DUYỆT TUẦN TỰ FIRST-MATCH)
# ==============================================================================

# [P1] Cho phép gói phản hồi của kết nối hợp lệ đã thiết lập (Stateful)
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# [P2] Chặn & log gói tin trạng thái INVALID (Xmas/Null/FIN scan)
iptables -A FORWARD -m conntrack --ctstate INVALID -j NFLOG --nflog-group 1 --nflog-prefix "FW_DROP_INVALID: "
iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP

if [ "$MODE" = "shadow" ]; then
    # [DEMO SHADOW RULE] Đặt luật DROP (P4) lên TRƯỚC luật ALLOW (P3) -> P3 bị che khuất hoàn toàn!
    iptables -A FORWARD -i "$IF_EXT" -o "$IF_DMZ" -s "$NET_EXT" -d "$NET_DMZ" -j NFLOG --nflog-group 1 --nflog-prefix "FW_DROP_EXT_DMZ: "
    iptables -A FORWARD -i "$IF_EXT" -o "$IF_DMZ" -s "$NET_EXT" -d "$NET_DMZ" -j DROP
    iptables -A FORWARD -i "$IF_EXT" -o "$IF_DMZ" -s "$NET_EXT" -d "$IP_DMZ_WEB" -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW -j ACCEPT
else
    # [P3] Internet -> DMZ Web: Cho phép HTTP (80) và HTTPS (443)
    iptables -A FORWARD -i "$IF_EXT" -o "$IF_DMZ" -s "$NET_EXT" -d "$IP_DMZ_WEB" -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW -j ACCEPT

    # [P4] Internet -> DMZ: Chặn & log SSH (22) và mọi cổng khác
    iptables -A FORWARD -i "$IF_EXT" -o "$IF_DMZ" -s "$NET_EXT" -d "$NET_DMZ" -j NFLOG --nflog-group 1 --nflog-prefix "FW_DROP_EXT_DMZ: "
    iptables -A FORWARD -i "$IF_EXT" -o "$IF_DMZ" -s "$NET_EXT" -d "$NET_DMZ" -j DROP
fi

# [P5] Internet -> LAN: Cách ly tuyệt đối mạng nội bộ & CSDL
iptables -A FORWARD -i "$IF_EXT" -o "$IF_LAN" -s "$NET_EXT" -d "$NET_LAN" -j NFLOG --nflog-group 1 --nflog-prefix "FW_DROP_EXT_LAN: "
iptables -A FORWARD -i "$IF_EXT" -o "$IF_LAN" -s "$NET_EXT" -d "$NET_LAN" -j DROP

# [P6] LAN -> Internet: Cho phép Web (80, 443) và DNS (53) (lưu ý: có thể thu hẹp về $IP_LAN_ADMIN nếu cần cô lập lan-db)
iptables -A FORWARD -i "$IF_LAN" -o "$IF_EXT" -s "$NET_LAN" -d "$NET_EXT" -p tcp -m multiport --dports 53,80,443 -m conntrack --ctstate NEW -j ACCEPT
iptables -A FORWARD -i "$IF_LAN" -o "$IF_EXT" -s "$NET_LAN" -d "$NET_EXT" -p udp --dport 53 -m conntrack --ctstate NEW -j ACCEPT

# [P7] LAN Admin -> DMZ Web: Cho phép quản trị SSH (22) và truy cập Web (80, 443)
iptables -A FORWARD -i "$IF_LAN" -o "$IF_DMZ" -s "$IP_LAN_ADMIN" -d "$IP_DMZ_WEB" -p tcp -m multiport --dports 22,80,443 -m conntrack --ctstate NEW -j ACCEPT

# [P8] DMZ -> LAN: Chỉ mở hẹp TCP 5432 tới LAN DB; chặn quét ngang sang các máy/cổng LAN khác
iptables -A FORWARD -i "$IF_DMZ" -o "$IF_LAN" -s "$IP_DMZ_WEB" -d "$IP_LAN_DB" -p tcp --dport 5432 -m conntrack --ctstate NEW -j ACCEPT
iptables -A FORWARD -i "$IF_DMZ" -o "$IF_LAN" -s "$NET_DMZ" -d "$NET_LAN" -j NFLOG --nflog-group 1 --nflog-prefix "FW_DROP_DMZ_LAN: "
iptables -A FORWARD -i "$IF_DMZ" -o "$IF_LAN" -s "$NET_DMZ" -d "$NET_LAN" -j DROP

# [P9] DMZ -> Internet: Chặn kết nối khởi tạo mới từ DMZ ra ngoài (Reverse Shell)
iptables -A FORWARD -i "$IF_DMZ" -o "$IF_EXT" -s "$NET_DMZ" -d "$NET_EXT" -j NFLOG --nflog-group 1 --nflog-prefix "FW_DROP_DMZ_EXT: "
iptables -A FORWARD -i "$IF_DMZ" -o "$IF_EXT" -s "$NET_DMZ" -d "$NET_EXT" -j DROP

# [P10] Chính sách mặc định từ chối (Default Deny) kèm log
iptables -A FORWARD -j NFLOG --nflog-group 1 --nflog-prefix "FW_DROP_DEFAULT: "
iptables -A FORWARD -j DROP

if [ "$MODE" = "shadow" ]; then
    echo "[!] Đã nạp chế độ SHADOW RULE (P4 che khuất P3) phục vụ kiểm thử lỗi cấu hình."
else
    echo "[+] Đã nạp bộ luật Stateful Firewall (P1-P10) với NFLOG group 1 [EXT=$IF_EXT, DMZ=$IF_DMZ, LAN=$IF_LAN]."
fi
