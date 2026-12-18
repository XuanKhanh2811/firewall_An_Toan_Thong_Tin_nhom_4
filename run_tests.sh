#!/bin/bash
export MSYS_NO_PATHCONV=1
# Tác giả: Trần Thanh Hằng (MSSV: 3120224047 - TV4: Kiểm thử & Tấn công mô phỏng) - Đề tài ĐT24
# Mô tả: Chạy đối chiếu trước/sau tường lửa cho đủ 12 ca kiểm thử (gồm P8 allow & shadow rule)

set -euo pipefail

cd "$(dirname "$0")"
EVIDENCE_DIR="../evidence"
mkdir -p "$EVIDENCE_DIR"

# Kiểm tra đủ 5 container đang chạy trước khi xóa log cũ để tránh mất minh chứng nếu lab chưa lên
for c in fw-router ext-client dmz-web lan-admin lan-db; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null || echo false)" != "true" ]; then
        echo "[!] LỖI: Container '$c' chưa chạy. Hãy chạy 'bash src/run.sh' thành công trước khi kiểm thử!" >&2
        exit 1
    fi
done

: > "$EVIDENCE_DIR/firewall_logs.txt"

echo "=== PHA 1: QUÉT NỀN TRƯỚC KHI BẬT TƯỜNG LỬA ==="
docker exec fw-router bash /config/firewall.sh off
docker exec ext-client nmap -Pn -sS -p 22,80,443 10.10.2.10 > "$EVIDENCE_DIR/nmap_before_dmz.txt"
docker exec ext-client nmap -Pn -sS -p 22,80,5432 10.10.3.20 > "$EVIDENCE_DIR/nmap_before_landb.txt"
echo "[+] Đã lưu kết quả trước phòng thủ tại evidence/nmap_before_*.txt"

echo "=== PHA 2: BẬT TƯỜNG LỬA & KIỂM CHỨNG 12 CA KIỂM THỬ ==="
docker exec fw-router bash /config/firewall.sh on
sleep 1

echo "[TC01] Internet -> DMZ HTTP (80) [Kỳ vọng: HTTP_CODE=200]"
docker exec ext-client curl -s -o /dev/null -w "HTTP_CODE=%{http_code}\n" http://10.10.2.10 | tee "$EVIDENCE_DIR/tc01_http.txt"

echo "[TC02] Internet -> DMZ HTTPS (443) [Kỳ vọng: HTTP_CODE=200]"
docker exec ext-client curl -sk -o /dev/null -w "HTTP_CODE=%{http_code}\n" https://10.10.2.10 | tee "$EVIDENCE_DIR/tc02_https.txt"

echo "[TC03] LAN Admin -> Internet (80, 443) [Kỳ vọng: cho phép đi qua firewall]"
docker exec lan-admin nmap -Pn -sS -p 80,443 10.10.1.10 | tee "$EVIDENCE_DIR/tc03_lan_ext.txt"

echo "[TC04] LAN Admin -> DMZ Web (22, 80, 443 open; 8080 bị Default Deny) [Kỳ vọng: 22/80/443 open + log FW_DROP_DEFAULT]"
docker exec lan-admin nmap -Pn -sS -p 22,80,443 10.10.2.10 | tee "$EVIDENCE_DIR/tc04_lan_dmz.txt"
docker exec lan-admin nc -zv -w 1 10.10.2.10 8080 >> "$EVIDENCE_DIR/tc04_lan_dmz.txt" 2>&1 || true

echo "[TC05] Kiểm tra kết nối DMZ -> LAN DB (5432) & bảng trạng thái conntrack [Kỳ vọng: ESTABLISHED / ASSURED]"
docker exec -d dmz-web sh -c "sleep 3 | nc -w 3 10.10.3.20 5432"
sleep 1
docker exec fw-router conntrack -L > "$EVIDENCE_DIR/tc05_conntrack.txt" 2>/dev/null || true
head -n 10 "$EVIDENCE_DIR/tc05_conntrack.txt"

echo "[TC06] Internet -> DMZ SSH (22) [Kỳ vọng: filtered + log FW_DROP_EXT_DMZ DPT=22]"
docker exec ext-client nmap -Pn -sS -p 22 10.10.2.10 | tee "$EVIDENCE_DIR/tc06_ext_ssh.txt"

echo "[TC07] Internet -> DMZ Xmas Scan (INVALID) [Kỳ vọng: open|filtered + log FW_DROP_INVALID]"
docker exec ext-client nmap -Pn -sX -p 80 10.10.2.10 | tee "$EVIDENCE_DIR/tc07_invalid_xmas.txt"

echo "[TC08] Internet -> DMZ UDP Scan [Kỳ vọng: open|filtered + log FW_DROP_EXT_DMZ]"
docker exec ext-client nmap -Pn -sU -p 53,161 10.10.2.10 | tee "$EVIDENCE_DIR/tc08_udp.txt"

echo "[TC09] Tấn công: Internet -> LAN DB (22, 80, 5432) [Kỳ vọng: filtered + log FW_DROP_EXT_LAN DPT=5432]"
docker exec ext-client nmap -Pn -sS -p 22,80,5432 10.10.3.20 | tee "$EVIDENCE_DIR/tc09_atk_landb.txt"

echo "[TC10] Tấn công & P8: DMZ mở hẹp DB (5432 open) nhưng chặn quét ngang LAN (22/80 filtered + log FW_DROP_DMZ_LAN)"
{
  echo "--- DMZ -> LAN DB (22, 5432) ---"
  docker exec dmz-web nmap -Pn -sS -p 22,5432 10.10.3.20
  echo "--- DMZ -> LAN Admin (22, 80) ---"
  docker exec dmz-web nmap -Pn -sS -p 22,80 10.10.3.10
} | tee "$EVIDENCE_DIR/tc10_dmz_lateral.txt"

echo "[TC11] Tấn công: DMZ mở Reverse Shell ra Internet (4444) [Kỳ vọng: Timeout + log FW_DROP_DMZ_EXT DPT=4444]"
docker exec dmz-web nc -zv -w 2 10.10.1.10 4444 2>&1 | tee "$EVIDENCE_DIR/tc11_revshell.txt" || true

echo "[TC12] Quét đối chiếu tổng hợp sau phòng thủ & Thử nghiệm lỗi Shadow Rule"
docker exec ext-client nmap -Pn -sS -p 22,80,443 10.10.2.10 > "$EVIDENCE_DIR/nmap_after_dmz.txt"
docker exec ext-client nmap -Pn -sS -p 22,80,5432 10.10.3.20 > "$EVIDENCE_DIR/nmap_after_landb.txt"

{
  echo "=== KIEM TRA SHADOW RULE (P4 dat truoc P3) ==="
  docker exec fw-router bash /config/firewall.sh shadow
  docker exec ext-client curl -s -o /dev/null --max-time 2 -w "SHADOW_HTTP_CODE=%{http_code}\n" http://10.10.2.10 || true
  echo "=== KHOI PHUC BO LUAT CHUAN (P3 dat truoc P4) ==="
  docker exec fw-router bash /config/firewall.sh on
  docker exec ext-client curl -s -o /dev/null --max-time 2 -w "RESTORED_HTTP_CODE=%{http_code}\n" http://10.10.2.10
} | tee "$EVIDENCE_DIR/tc12_shadow.txt"

sleep 1
echo "=== TỔNG HỢP TIỀN TỐ LOG TRONG evidence/firewall_logs.txt ==="
for prefix in FW_DROP_INVALID FW_DROP_EXT_DMZ FW_DROP_EXT_LAN FW_DROP_DMZ_LAN FW_DROP_DMZ_EXT FW_DROP_DEFAULT; do
    count=$(grep -c "$prefix" "$EVIDENCE_DIR/firewall_logs.txt" || true)
    echo "  - $prefix: $count dòng"
done
echo "=== HOÀN TẤT 12 CA KIỂM THỬ! Chạy 'bash tests/analyze_logs.sh' để xem báo cáo phân tích chi tiết ==="
