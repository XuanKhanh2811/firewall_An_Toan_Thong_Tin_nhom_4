<!-- Tác giả: Lê Văn Bình (MSSV: 3120224012 - TV3: Dịch vụ DMZ/LAN & Mô hình mối đe dọa) - Đề tài ĐT24 -->

# 3.2. THREAT MODEL – MÔ HÌNH ĐE DỌA

## 3.2.1. Tài sản cần bảo vệ

Hệ thống mạng mô phỏng 3 vùng (`Internet: 10.10.1.0/24`, `DMZ: 10.10.2.0/24`, `LAN: 10.10.3.0/24`) bao gồm các tài sản trọng yếu sau:

- **Máy chủ CSDL `lan-db` (`10.10.3.20` – TCP `5432`):** Tài sản quan trọng nhất trong vùng LAN, cần được cách ly tuyệt đối khỏi vùng Internet và chỉ cho phép truy cập đúng luồng nghiệp vụ từ `dmz-web`.
- **Máy quản trị nội bộ `lan-admin` (`10.10.3.10`):** Trạm quản trị có quyền SSH (`22/tcp`) và kiểm tra Web (`80/443`) sang `dmz-web`, cũng như truy cập Web/DNS ra Internet.
- **Máy chủ Web vùng DMZ `dmz-web` (`10.10.2.10` – TCP `80, 443, 22`):** Cung cấp dịch vụ Web công khai qua Nginx (HTTP/HTTPS) và cổng SSH phục vụ quản trị từ `lan-admin`.
- **Tường lửa trung tâm `fw-router` (`10.10.1.254`, `10.10.2.254`, `10.10.3.254`):** Bộ lọc gói có trạng thái (`iptables` + `conntrack` + `ulogd2`), bảo đảm chỉ các luồng hợp lệ được chuyển tiếp giữa 3 vùng.
- **Chứng chỉ SSL/TLS thử nghiệm & tệp cấu hình:** Chứng chỉ tự ký đặt tại `data/demo_keys/` (chỉ dùng cho demo) và các tệp cấu hình dịch vụ, luật tường lửa trong `config/` và `src/`.

## 3.2.2. Mục tiêu bảo mật (Bí mật, Toàn vẹn, Sẵn sàng & Xác thực)

- **Confidentiality (Tính bí mật):** Ngăn chặn truy cập trái phép từ Internet hoặc từ vùng DMZ bị chiếm quyền vào cơ sở dữ liệu `lan-db` (`5432`), máy quản trị `lan-admin`, dịch vụ SSH (`22`) trên DMZ và khóa riêng demo.
- **Integrity (Tính toàn vẹn):** Bảo đảm tệp cấu hình tường lửa, cấu hình Nginx, nội dung website và dữ liệu trên `lan-db` không bị sửa đổi hoặc chiếm quyền trái phép; phát hiện và loại bỏ gói tin dị dạng (`INVALID`).
- **Availability (Tính sẵn sàng):** Bảo đảm người dùng từ Internet truy cập ổn định dịch vụ Web công khai (`80/443`) trên `dmz-web`, đồng thời `lan-admin` vẫn quản trị được DMZ và truy cập Web/DNS hợp lệ.
- **Authentication (Tính xác thực):** Chỉ cho phép kết nối quản trị SSH (`22/tcp`) xuất phát từ máy `lan-admin` (`eth2` + IP `10.10.3.10`), xác thực danh tính máy chủ Web qua chứng chỉ X.509 tại `data/demo_keys/` trên HTTPS (`443`), và chỉ chấp nhận kết nối DB `5432` xuất phát đúng từ `dmz-web` (`eth1` + IP `10.10.2.10`).

## 3.2.3. Năng lực kẻ tấn công (Kẻ tấn công biết gì và làm được gì?)

1. **Kẻ tấn công từ Internet (`ext-client` – `10.10.1.10`):**
   - *Biết gì:* Biết địa chỉ và dịch vụ Web công khai của `dmz-web` (`10.10.2.10:80,443`), có thể thử dò quét dải địa chỉ/cổng qua `nmap`, gửi gói dị dạng (`Xmas/Null/FIN`) hoặc gói giả mạo IP nguồn nội bộ. Không biết cấu trúc dịch vụ bên trong vùng LAN chừng nào lưu lượng bị tường lửa chặn im lặng (`DROP`).
   - *Làm được gì:* Chỉ mở được phiên HTTP/HTTPS tới `dmz-web`; không thể kết nối SSH (`22`) lên DMZ, không thể kết nối tới `lan-db` (`5432`) hay `lan-admin` — mọi nỗ lực dò quét trái phép đều trả `filtered` / `open|filtered` và bị ghi log.
2. **Kẻ tấn công đã chiếm quyền `dmz-web` (`10.10.2.10` qua lỗ hổng lớp 7):**
   - *Biết gì:* Khi đã có shell trên `dmz-web`, kẻ tấn công đọc được tệp cấu hình tại máy Web để biết sự tồn tại của vùng LAN và địa chỉ máy CSDL `lan-db` (`10.10.3.20:5432`), đồng thời sử dụng được các công cụ mạng có sẵn trên máy DMZ.
   - *Làm được gì:* Có thể thực hiện truy vấn hợp lệ vào `lan-db:5432` (nếu khai thác lỗi ứng dụng lớp 7), nhưng **không thể** quét ngang sang `lan-admin` (`10.10.3.10`), không thể truy cập cổng quản trị (`22`) của `lan-db`, và **không thể** mở kết nối Reverse Shell (`4444`) ra ngoài Internet nhờ P8 và P9.
3. **Người dùng/tiến trình nội bộ vượt quyền (`LAN`) & Lỗi cấu hình:**
   - Có thể vô tình hoặc cố ý truy cập ngoài dải cổng `53/80/443`, hoặc gây lỗi *Shadow Rule* nếu đặt sai thứ tự luật trong `config/firewall.sh`.

## 3.2.4. Hai kịch bản tấn công mô phỏng trọng tâm

1. **Kịch bản 1 – Tấn công từ Internet vào DMZ và xâm nhập trực tiếp CSDL LAN:**
   - *Bối cảnh:* Kẻ tấn công tại `ext-client` (`10.10.1.10`) thực hiện quét cổng SSH (`22/tcp`), quét gói dị dạng Xmas (`-sX`), quét UDP (`-sU`) vào `dmz-web` (`10.10.2.10`), sau đó tấn công trực tiếp vào `lan-db` (`10.10.3.20:5432`).
   - *Cơ chế phòng vệ của `fw-router`:* Gói qua `eth0` bị kiểm tra theo thứ tự *First-Match*: gói Xmas rơi vào **P2** (`FW_DROP_INVALID`), lưu lượng trái phép vào DMZ ngoài cổng `80/443` bị chặn tại **P4** (`FW_DROP_EXT_DMZ`), và toàn bộ truy cập từ Internet vào LAN bị chặn tuyệt đối tại **P5** (`FW_DROP_EXT_LAN`). Kết quả `nmap` hiển thị `filtered` (hoặc `open|filtered` với Xmas/UDP), bảo vệ hoàn toàn CSDL.
2. **Kịch bản 2 – Máy chủ DMZ bị chiếm quyền, di chuyển ngang vào LAN và mở Reverse Shell:**
   - *Bối cảnh:* Giả định `dmz-web` (`10.10.2.10`) đã bị khai thác ở tầng ứng dụng. Kẻ tấn công thực hiện: (a) quét ngang sang `lan-admin` (`10.10.3.10:22,80`) và quét cổng quản trị (`22/tcp`) trên `lan-db`; (b) mở Reverse Shell từ `dmz-web` ra `ext-client` (`10.10.1.10:4444`).
   - *Cơ chế phòng vệ của `fw-router`:* Chính sách **P8** chỉ mở hẹp `dmz-web -> lan-db:5432` và chặn toàn bộ luồng DMZ → LAN khác (`FW_DROP_DMZ_LAN`), cô lập hoàn toàn `lan-admin`. Đồng thời, chính sách **P9** chặn mọi kết nối `NEW` từ DMZ ra Internet (`FW_DROP_DMZ_EXT`), khiến phiên Reverse Shell bị timeout, trong khi luồng phản hồi HTTP/HTTPS hợp lệ cho người dùng vẫn hoạt động bình thường nhờ **P1** (`ESTABLISHED,RELATED`).

## 3.2.5. Tổng hợp biện pháp phòng vệ & Giới hạn lớp 3/4

- Áp dụng nguyên tắc **Default Deny** (`INPUT DROP`, `FORWARD DROP`) kết hợp lọc gói có trạng thái (`conntrack`).
- Phân tách 3 vùng mạng riêng biệt (`Internet – DMZ – LAN`) nhằm chặn di chuyển ngang và cô lập `lan-db`.
- Ghi log mọi gói bị chặn qua `NFLOG` + `ulogd2` với 6 tiền tố chuẩn (`FW_DROP_*`) để giám sát và truy vết.
- Quản lý chứng chỉ thử nghiệm tập trung tại `data/demo_keys/` kèm ghi chú chỉ dùng demo, không viết cứng khóa/mật khẩu thật trong mã nguồn.
- **Lưu ý giới hạn:** Tường lửa L3/L4 không kiểm tra nội dung payload lớp 7 (như SQL Injection hay XSS đi qua cổng `80/443` hợp lệ); trong thực tế cần kết hợp thêm WAF hoặc IDS/IPS (Snort/Suricata).

## 3.2.6. Kết luận

Việc xác định rõ tài sản, 4 mục tiêu an toàn (CIA + Xác thực), năng lực kẻ tấn công và 2 kịch bản tấn công đặc thù là cơ sở trực tiếp để thiết kế bộ 10 chính sách truy cập **P1–P10** và kiểm chứng đối chiếu trước/sau khi bật tường lửa.
