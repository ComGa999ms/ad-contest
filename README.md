# WannaGame Redline 2026 — Sổ tay đội thi Attack-Defense

Tài liệu nội bộ của đội, tổng hợp từ `rule.md` và `WannaGame-Redline-2026-Rules-20261227.pdf`. Dùng để chuẩn bị trước giờ thi và tra cứu nhanh trong lúc làm bài.

> **Nguyên tắc tuân thủ:** quy chế cấm sử dụng AI/LLM/chatbot/trợ lý lập trình AI dưới mọi hình thức trong giờ thi (kể cả chạy cục bộ). Không chia sẻ tài liệu, flag, khoá, mã nguồn, hồ sơ VPN hoặc thông tin đề ra bên ngoài. Khi có vướng mắc về đề/hệ thống, mở ticket riêng trên Discord WannaGame Redline; không thảo luận chi tiết kỹ thuật ở kênh chung.

---

## 1. Tóm tắt cuộc thi

- **07 đội**, mỗi đội được cấp 01 VM `10.60.N.10` (N = 01..07) thuộc VLAN `10.60.N.0/24`.
- Thí sinh kết nối qua **OpenVPN cá nhân** (dải `10.202.0.0/24`); không chia sẻ hồ sơ VPN.
- **Scoreboard:** `http://10.201.0.1:18083/competition/scoreboard/`.
- **Nộp flag:** TCP `10.201.0.1:6666`, từ đúng địa chỉ VPN của đội, mỗi flag một dòng.
- **Định dạng flag:** `W1{...}`.
- Tài khoản đội trên VM **không có root/sudo, không có Docker**; mọi thay đổi service, cấu hình, hạ tầng phải do giảng viên thực hiện.

### Lịch thi ngày 28/12/2026 (giờ Việt Nam)

| Giờ | Nội dung |
|---|---|
| 07:15 | Nhận hồ sơ VPN cá nhân qua email riêng; kết nối VPN và Cloudflare Access; kiểm tra scoreboard; SSH vào VM đội |
| 08:00 – 08:45 | **Recovery** — xử lý sự cố ransomware, khôi phục cụm 4 node trên máy cá nhân; hoàn thành trong 45 phút đầu được tối đa +10 000 điểm |
| 08:45 – 09:00 | **Late Recovery** — tiếp tục hoàn tất cụm local và nộp minh chứng; điểm giảm dần theo thời gian |
| 09:00 – 10:50 | **Attack-Defense pha 1** — 10 round, mỗi round 10 phút thi và 1 phút nghỉ |
| 10:50 – 11:26 | **Attack-Defense pha 2** — 6 round, mỗi round 5 phút thi và 1 phút nghỉ |
| 11:26 – 11:30 | Chốt và công bố kết quả |

- Tổng thời gian A-D: **16 tick**.
- 08:00: gói `WannaGame-Redline-recovery.zip` được gửi qua email riêng; làm theo `README.txt` trong gói.
- Chậm nhất 08:58, hệ thống tự giải mã/mở khoá các service còn lại trên VM để chuẩn bị A-D; mốc này không làm thay đổi hạn nộp Recovery.
- Trong giai đoạn Recovery: hệ thống chưa phát hành flag A-D, chưa mở tài liệu đề A-D; **cấm mọi hành vi tấn công sang đội khác**.

---

## 2. Kiến trúc hệ thống

### 2.1. Bốn node tấn công/phòng thủ

| Node | Cổng | Giao thức | Vai trò | Kill-chain | Flag tấn công |
|---|---|---|---|---|---|
| **Gateway** | 9200 | HTTP/JSON | Đơn hàng | Initial Access | Không |
| **Ember** | 7070 | TCP dòng lệnh | Sản xuất | Lateral Movement | Có |
| **Depot** | 9003 | TCP | Kho vận | Privilege Escalation | Có |
| **Vault** | 61551 | TCP dòng lệnh | Lưu trữ / Đối soát | Actions on Objectives | Có |

Hạ tầng phụ trợ (không phải service tấn công, không có flag):
- **Orchestrator** cổng 8090: `/health` kiểm tra 4 node, `/e2e` kiểm tra luồng nghiệp vụ.
- **imds**: metadata nội bộ, không mở cổng, không phải flag.

### 2.2. Luồng nghiệp vụ

Orchestrator `/e2e` kiểm tra chuỗi 4 bước và manifest gồm `order`, `ref`, `lot`, `stage`:

```
Gateway (order)
   → Ember (ref)
      → Depot (lot / stage)
         → Vault (lưu trữ / đối soát)
```

Luồng là một chiều: lỗi hoặc thông tin khai thác được ở node trước có thể cung cấp dữ liệu, credential, endpoint để đi tiếp node sau. Khi nhận source/tài liệu đề, cần đối chiếu đúng định dạng dữ liệu thực tế của từng node.

Chi tiết từng node: `01-Gateway/README.md`, `02-Ember/README.md`, `03-Depot/README.md`, `04-Vault/README.md`.

---

## 3. Cơ chế flag và nộp flag

- Đầu mỗi round/tick, FAUST phát hành và đặt **flag mới** vào cả 4 node Gateway, Ember, Depot, Vault của tất cả các đội.
- Flag chỉ có giá trị trong tick/round phát hành; sang tick kế tiếp flag cũ hết hạn và bị từ chối `OLD`.
- Không nộp flag của chính đội mình (`OWN`, không được tính điểm); không nộp lại flag đã nộp (`DUP`).
- Điểm tấn công chỉ tính trên 3 service **Ember, Depot, Vault**. Gateway là node phi-offense: không có flag tấn công nhưng vẫn tính SLA/Defense và phải UP.

### 3.1. Giao thức nộp

Kết nối TCP tới `10.201.0.1:6666` từ đúng địa chỉ VPN `10.202.0.x` của đội; gửi mỗi flag trên một dòng; chờ phản hồi:

| Phản hồi | Ý nghĩa | Được tính điểm |
|---|---|---|
| `OK` | Flag hợp lệ, được chấp nhận | Có |
| `DUP` | Flag đã nộp trước đó | Không |
| `OWN` | Flag của chính đội mình | Không |
| `OLD` | Flag đã hết hạn | Không |
| `INV` | Flag không hợp lệ | Không |
| `ERR` | Game chưa chạy hoặc đã kết thúc | Không |

### 3.2. Script hỗ trợ nộp flag

`scripts/submit_flags.py` gửi lần lượt từng flag, tự loại trùng, giãn cách nhẹ để không spam, in phản hồi cho từng flag.

```bash
python3 scripts/submit_flags.py --flag 'W1{...}'
python3 scripts/submit_flags.py --file flags.txt
```

- File đầu vào: mỗi dòng một flag; dòng bắt đầu bằng `#` là comment.
- Mặc định kết nối `10.201.0.1:6666`; có thể đổi bằng `--host`, `--port`.
- Có thể chạy trực tiếp trên Windows hoặc trong WSL2, miễn là máy đang kết nối VPN và tới được `10.201.0.1:6666`.
- Không dùng `--dry-run` trong lúc nộp thật; `--dry-run` chỉ để kiểm tra danh sách flag.

---

## 4. Cách tính điểm

### 4.1. Điểm trên scoreboard FAUST

**Tổng điểm = Offense + Defense + SLA**

| Thành phần | Cách tính |
|---|---|
| **Offense** | Mỗi flag đối thủ nộp thành công được tính cho service tương ứng. Nếu một flag bị **k đội** đối thủ thu thập thành công, mỗi đội thu thập nhận `1 + 1/k` điểm. Không tính khi tự nộp flag của mình. |
| **Defense** | Nếu flag của đội bị **k đội** đối thủ thu thập thành công, đội bị trừ `0,75 × k` điểm cho service tương ứng. |
| **SLA** | Mỗi tick, mỗi service: `up` cộng `√7 ≈ 2,6458` điểm; `recovering` cộng một nửa `≈ 1,3229`; `down`, `faulty`, `flag not found`, `timeout` không cộng. |

- Mỗi đội tối đa `4 × 2,6458 ≈ 10,58` điểm SLA/tick; 16 tick tối đa `≈ 169,33` điểm SLA.
- Cột `DEF` trên scoreboard gộp Defense + SLA.
- Offense tối đa 288 flag = 6 đối thủ × 3 service tính tấn công (Ember, Depot, Vault) × 16 tick.
- Ví dụ: một flag chỉ mình đội bạn lấy được → `1 + 1/1 = 2` điểm; 2 đội cùng lấy → mỗi đội `1,5` điểm. Flag Ember của đội bạn bị 2 đội lấy → bị trừ `1,5` điểm.

### 4.2. Quy đổi điểm học phần (10 điểm)

| Hạng mục | Tối đa | Công thức / tiêu chí |
|---|---|---|
| **Khôi phục hệ thống** | 4 | `4 × điểm_thô / 10 000`. Hoàn thành trong 45 phút đầu: điểm mốc 10 000. Chậm từ sau 45 phút đến trước A-D: `10 000 × (1 − 0,75 × n/15)`, n tối đa 15, tối thiểu 2 500 (chậm 5 phút → 7 500; chậm 10 phút → 5 000). Nếu giảng viên hỗ trợ: trừ 3 000 vào điểm mốc. Không có minh chứng hợp lệ trước 09:00: 0 điểm. |
| **Duy trì dịch vụ (SLA)** | 2 | `2 × (số tick UP / tổng tick)`, trung bình 4 node. Ngoại lệ: tối đa 4 tick đầu pha 2, nếu toàn bộ 28 service của 7 đội cùng ở trạng thái `recovering` do quy trình chuyển pha, các tick đó được tính là UP khi quy đổi điểm SLA học phần; điểm SLA trên FAUST giữ nguyên. |
| **Kết quả tấn công (ATK)** | 2 | `2 × flag_team / 288`, với `flag_max = 288`. Gateway không tính flag tấn công. |
| **Báo cáo ứng cứu sự cố** | 2 | Timeline 0,5 · Root-cause mỗi node 0,5 · Hành động + bằng chứng 0,5 · Bài học 0,5. |

- Điểm Recovery được quy đổi riêng, không cộng vào tổng FAUST.
- Chỉ giữ service chạy + có Recovery hợp lệ đạt tối đa `4 + 2 = 6/10`; muốn 10/10 cần thêm ATK và báo cáo.
- Giảng viên có thể tạm dừng cuộc thi; thời gian tạm dừng không tính vào thời gian thi.
- Scoreboard có thể cập nhật chậm hơn thời điểm tính điểm nhưng FAUST vẫn ghi nhận điểm.

---

## 5. Quy trình theo giai đoạn

### 5.1. Trước 07:15 — chuẩn bị môi trường

Máy cá nhân cần cài sẵn và kiểm tra hoạt động:
- **OpenVPN** (Windows: OpenVPN Community; macOS/Linux: OpenVPN Connect hoặc OpenVPN).
- **cloudflared** chính thức bản `2026.12.2`; kiểm tra `cloudflared --version` phải ra đúng phiên bản.
- **Docker Engine** hoặc **Docker Desktop**; với Windows/macOS cần WSL2 hoặc Linux container. Kiểm tra `docker version` (Server `OS/Arch: linux/amd64`), `docker compose version`, `docker run --rm hello-world`.
- Nếu dùng Mac chip Apple Silicon: đặt `DOCKER_DEFAULT_PLATFORM=linux/amd64` khi build và chạy cụm Recovery. `redline.bin` cần môi trường Linux x86-64 hoặc giả lập tương thích.
- Môi trường Linux/WSL2 có công cụ phân tích binary (`file`, `strings`, `objdump`, `readelf`, `gdb`, `strace`, Ghidra nếu cần) và các cổng local `8090, 9200, 7070, 9003, 61551` đang trống.
- Đăng nhập sẵn Discord WannaGame Redline và email cá nhân; kiểm tra cả hộp thư spam.

### 5.2. 07:15 — nhận hồ sơ VPN và kết nối

- Nhận hồ sơ OpenVPN cá nhân qua email riêng; dùng đúng hồ sơ của mình, không chia sẻ.
- Kết nối VPN và Cloudflare Access theo hướng dẫn.
- Kiểm tra scoreboard tại `http://10.201.0.1:18083/competition/scoreboard/`.
- SSH thử vào VM đội `10.60.N.10` để xác nhận truy cập; không thay đổi gì trên VM.

### 5.3. 08:00 – 09:00 — Recovery (xử lý sự cố ransomware)

1. Nhận `WannaGame-Redline-recovery.zip` qua email riêng và đọc `README.txt`.
2. Reverse `redline.bin` để lấy flag recovery (flag này chỉ dùng để giải mã gói đề, không phải flag tấn công A-D).
3. Dùng flag recovery giải mã `cluster.locked`.
4. Triển khai cụm 4 node **trên máy cá nhân** (không triển khai trên VM đội, không cần quyền root/Docker trên VM) theo hướng dẫn trong gói.
5. Chạy checker recovery kèm `--base http://127.0.0.1:8090` (chạy mỗi 60 giây hoặc `--once`).
6. Cụm local được công nhận khôi phục thành công khi:
   - Cả 4 node Gateway, Ember, Depot, Vault đều `up` qua `/health`;
   - `/e2e` trả HTTP 200 với `overall: OK`, đủ 4/4 bước và manifest đầy đủ `order/ref/lot/stage`.
7. Nộp minh chứng gồm **log JSON của checker có dòng `RECOGNIZED=YES`** và **flag recovery** qua kênh giảng viên thông báo, trước 09:00.
8. Lưu ý thời điểm ghi nhận: máy chủ tính giờ theo lúc nhận minh chứng hợp lệ. Nộp lại khi đang chờ: nếu giữ nguyên minh chứng và flag thì giữ giờ nộp đầu tiên; nếu đổi minh chứng hoặc flag thì lấy giờ nộp mới; bị từ chối rồi nộp lại thì lấy giờ mới. Giảng viên có thể yêu cầu chạy lại hoặc kiểm tra trực tiếp.
9. Không sửa minh chứng/flag sau khi đã nộp nếu muốn giữ giờ cũ. Minh chứng giả mạo, khôi phục một phần hoặc chỉ giữ VM chạy mà cụm local không đạt `/e2e` đều nhận 0 điểm Recovery.

Công cụ hỗ trợ quan sát cụm local: `scripts/check_cluster.py` gọi `/health` và `/e2e` để xem trạng thái; log minh chứng chính thức vẫn phải lấy từ checker trong gói đề.

Trong thời gian chờ xác nhận, đội có thể tiếp tục hoàn tất cụm local; VM đội vẫn bị khoá cho tới khi được xác nhận hoặc tự mở lúc 08:58. Không tấn công đội khác, không can thiệp VM/hạ tầng.

### 5.4. 09:00 – 11:26 — Attack-Defense

Chuẩn bị trước khi vào round:
- Xác định IP 6 đội khác (`10.60.1.10` … `10.60.7.10`, trừ đội mình) và danh sách 3 service tấn công mỗi đội: Ember 7070, Depot 9003, Vault 61551.
- Có sẵn script khai thác đã kiểm chứng, file ghi flag theo round, công cụ nộp flag, nơi lưu bằng chứng (log, ảnh chụp scoreboard).

Trình tự mỗi round:
1. Chạy khai thác trên Ember/Depot/Vault của các đội khác để thu thập flag của tick hiện tại.
2. Kiểm tra flag thu được đúng định dạng `W1{...}`, không phải flag đội mình.
3. Nộp ngay qua `10.201.0.1:6666` trước khi hết tick; ghi lại phản hồi (`OK`, `OLD`, `DUP`, …).
4. Không làm gián đoạn, sửa, xoá hay restart service/VM của đội khác; chỉ thu thập flag.
5. Ghi bằng chứng: thời gian, IP đội, service, flag, phản hồi, ảnh chụp/log.
6. Theo dõi trạng thái 4 service đội mình và scoreboard; ghi chú sự cố phục vụ báo cáo.
7. Hết round nghỉ 1 phút, chuẩn bị round kế tiếp.

Đặc điểm hai pha:
- **Pha 1 (10 round × 10 phút):** round dài, phù hợp để thăm dò, hoàn thiện exploit và tối ưu script; ưu tiên tìm lỗi ban đầu.
- **Pha 2 (6 round × 5 phút):** round ngắn, ưu tiên chạy lại exploit đã ổn định và nộp nhanh trước khi hết tick; chú ý ngoại lệ SLA 4 tick đầu pha 2.

### 5.5. 11:26 – 11:30 — Chốt kết quả

Tổng hợp bằng chứng, hoàn thiện báo cáo ứng cứu sự cố theo hướng dẫn của giảng viên và chuẩn bị nộp.

---

## 6. Chiến lược Attack-Defense

### 6.1. Tấn công

- Vì service thường giữ nguyên mã nguồn qua các tick, chỉ flag xoay vòng, một exploit ổn định có thể tái sử dụng cho nhiều round và nhiều đội. Ưu tiên tìm một lỗ hổng khai thác được, chạy ổn định, không làm hỏng service đối thủ.
- Thứ tự ưu tiên khi chưa có exploit: lỗi xác thực/phân quyền → đọc file/path traversal → command injection → deserialization → injection DB → lỗi logic → memory corruption (nếu binary).
- Luôn kiểm tra trên dịch vụ/phiên bản local hoặc trên input nhỏ trước khi gửi payload nặng tới đội khác; không gửi payload có khả năng gây crash, ghi/xoá dữ liệu hoặc treo service.
- Với mỗi service, gom flag của tất cả đối thủ vào file theo round rồi nộp bằng `scripts/submit_flags.py`. Không nộp lại flag cũ, không nộp flag của đội mình.
- Khi phát hiện một đội đã vá/không còn dính lỗi, không mất thời gian cố định; chuyển sang đội khác hoặc service khác.

### 6.2. Phòng thủ

- Điểm Defense bị trừ khi flag của đội bị đối thủ lấy; điểm SLA bị mất khi service `down/faulty/flag not found/timeout`. Do đó cần giữ 4 node hoạt động ổn định và tránh làm lộ flag/secret qua lỗi, log, cấu hình.
- Theo quy chế, đội không có quyền root/sudo/Docker trên VM và mọi thay đổi service/cấu hình/hạ tầng do giảng viên thực hiện. Vì vậy trong A-D cần tuân thủ giới hạn này; tập trung vào việc không làm hỏng service, theo dõi trạng thái, ghi bằng chứng và ghi rõ khuyến nghị khắc phục trong báo cáo. Nếu có cơ chế tiếp nhận bản vá, gửi qua ticket riêng cho giảng viên.
- Tài liệu từng node có phần hướng dẫn vá và hardening chi tiết để dùng cho báo cáo, phân tích lỗ hổng và cấu hình cụm local.

### 6.3. Ghi bằng chứng và báo cáo

- Ghi theo thời gian thực: mốc thời gian, hành động, node/service, IP đối thủ, flag, phản hồi nộp, log lệnh, ảnh chụp scoreboard.
- Báo cáo ứng cứu sự cố gồm 4 phần theo thang điểm:
  - **Timeline (0,5 điểm):** các mốc từ nhận gói Recovery, reverse, giải mã, dựng cụm, nộp minh chứng, bắt đầu A-D, các phát hiện/khai thác chính, chuyển pha, kết thúc.
  - **Root-cause mỗi node (0,5 điểm):** với Gateway, Ember, Depot, Vault: chức năng, lỗ hổng/nguyên nhân gốc, vị trí trong source, mức độ ảnh hưởng.
  - **Hành động + bằng chứng (0,5 điểm):** hành động khôi phục, giữ service, khai thác/nộp flag, đề xuất vá lỗi; kèm bằng chứng (output, log, ảnh).
  - **Bài học (0,5 điểm):** điểm làm tốt, điểm chưa tốt, cải thiện lần sau, ghi chú tuân thủ quy chế.
- Không bịa root-cause; nếu chưa xác định rõ thì ghi giả thuyết kèm bằng chứng hiện có.

---

## 7. Phương pháp phân tích source service

Khi nhận source/tài liệu đề, đọc theo thứ tự sau để nhanh chóng xác định bề mặt tấn công:

1. **Entrypoint và giao thức:** service nhận input qua HTTP route, dòng lệnh TCP hay frame nhị phân; có banner/prompt không; danh sách lệnh/route.
2. **Parser:** cách tách lệnh/đối số, giới hạn độ dài, kiểm tra kiểu dữ liệu, xử lý ký tự đặc biệt (`;`, `|`, `..`, `\0`, newline, Unicode).
3. **Xác thực và phân quyền:** có middleware/auth gate không; token/session lưu ở đâu; role kiểm tra phía server hay lấy từ client; lệnh/route nào bị quên bảo vệ.
4. **Các sink nguy hiểm:** tìm `os.system`, `subprocess`, `popen`, `shell=True`, `eval`, `exec`, `pickle`, `yaml.load`, `marshal`, `open`, `os.path.join`, câu SQL nối chuỗi, `sprintf/strcpy/system` (binary C).
5. **Vị trí flag và secret:** flag nằm ở file/env/DB/biến nào; lệnh/route nào đọc được; quyền của tiến trình service; dữ liệu nào khác trong tầm với (credential node khác, token nội bộ).
6. **Luồng dữ liệu liên node:** endpoint/hostname/port của node khác, định dạng `order/ref/lot/stage`, thông tin dùng để đi tiếp node sau.
7. **Xử lý lỗi và log:** lỗi có trả stack trace/đường dẫn file/SQL/secret không; log có ghi flag/token không.
8. **Cấu hình và dependency:** Dockerfile, compose, `.env`, quyền user, volume mount, phiên bản thư viện.

Lệnh grep tham khảo cho source Python/C:

```bash
grep -RniE "system\(|subprocess|popen|shell=True|eval\(|exec\(|pickle|yaml\.load|os\.path|open\(|flag|W1\{|secret|password|SELECT |INSERT |UPDATE |strcpy|sprintf|gets\(" .
```

---

## 8. Tổng hợp lỗ hổng thường gặp theo node

| Node | Ưu tiên 1 | Ưu tiên 2 | Ưu tiên 3 |
|---|---|---|---|
| **Gateway** (HTTP/JSON) | Missing auth / IDOR / mass assignment | SQLi/NoSQLi, command injection, SSRF | JWT/session yếu, path traversal, SSTI, deserialization, debug error, race condition |
| **Ember** (TCP dòng lệnh) | Command injection, path traversal / đọc file | Argument injection, SSTI, deserialization | Buffer overflow / format string (binary), logic bug, auth bypass, rò rỉ thông tin |
| **Depot** (TCP) | Auth/role bypass, leo quyền logic | Integer overflow/underflow, negative quantity, IDOR | Deserialization, injection, path traversal, buffer overflow, race/TOCTOU |
| **Vault** (TCP dòng lệnh) | Path traversal / arbitrary file read (flag) | Command injection, deserialization RCE | Auth bypass, logic đối soát, SQLi, buffer overflow, race condition |

Mỗi node có tài liệu chi tiết về kỹ thuật khai thác, cách vá và hardening:
- `01-Gateway/README.md` — phân tích source, fix/hardening; `01-Gateway/Attack.md` — hướng dẫn viết script khai thác
- `02-Ember/README.md` — phân tích source, fix/hardening; `02-Ember/Attack.md` — hướng dẫn viết script khai thác
- `03-Depot/README.md` — phân tích source, fix/hardening; `03-Depot/Attack.md` — hướng dẫn viết script khai thác
- `04-Vault/README.md` — phân tích source, fix/hardening; `04-Vault/Attack.md` — hướng dẫn viết script khai thác

---

## 9. Công cụ và script hỗ trợ

- `TOOLS.md`: danh mục công cụ, repo GitHub tham khảo, cách cài đặt trong WSL2 và cheat sheet lệnh.
- `scripts/submit_flags.py`: nộp flag tới `10.201.0.1:6666`.
- `scripts/check_cluster.py`: quan sát `/health` và `/e2e` của cụm local (không thay thế checker chính thức).
- `scripts/tcp_cli.py`: client TCP dòng lệnh để khám phá service local.

```bash
python3 scripts/submit_flags.py --file flags.txt
python3 scripts/check_cluster.py --once
python3 scripts/check_cluster.py --interval 60
python3 scripts/tcp_cli.py 127.0.0.1 61551
python3 scripts/tcp_cli.py 127.0.0.1 7070 --send HELP
```

- Trong giờ thi không dùng bất kỳ công cụ AI/LLM nào, kể cả plugin AI trong Docker Desktop/IDE/browser.
- Không dùng công cụ quét/flood mạnh ngoài phạm vi; chỉ truy cập 4 cổng service của các đội, scoreboard và cổng submission theo quy chế.

---

## 10. Mẫu code hỗ trợ vận hành

### 10.1. Nộp flag bằng socket

```python
import socket

def submit_flag(flag: str, host: str = "10.201.0.1", port: int = 6666) -> str:
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall((flag.strip() + "\n").encode())
        s.settimeout(5)
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(1024)
            if not chunk:
                break
            data += chunk
        return data.decode("utf-8", "replace").strip()
```

Trong thực tế dùng `scripts/submit_flags.py` để nộp nhiều flag, tự loại trùng và giãn cách nhẹ.

### 10.2. Quan sát cụm local

```bash
curl -sS http://127.0.0.1:8090/health | jq .
curl -sS -i http://127.0.0.1:8090/e2e
```

```python
import json, urllib.request
base = "http://127.0.0.1:8090"
with urllib.request.urlopen(base + "/health", timeout=5) as r:
    print(r.status, json.loads(r.read()))
with urllib.request.urlopen(base + "/e2e", timeout=5) as r:
    body = json.loads(r.read())
    print(r.status, body.get("overall"))
```

Điều kiện đạt Recovery: `/health` báo cả 4 node Gateway, Ember, Depot, Vault đều `up`; `/e2e` trả HTTP 200, `overall: OK`, đủ 4/4 bước và manifest có đủ `order`, `ref`, `lot`, `stage`. Log JSON minh chứng có `RECOGNIZED=YES` lấy từ checker chính thức trong gói đề.

### 10.3. Trích xuất và lưu flag theo round

```python
import re

FLAG_RE = re.compile(r"W1\{[^{}\r\n]+\}")

def extract_flags(text: str) -> list[str]:
    return sorted(set(FLAG_RE.findall(text)))

def save_flags(flags, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for flag in flags:
            f.write(flag + "\n")
```

- Lưu mỗi round một file (ví dụ `flags_round_01.txt`), chỉ ghi các flag chưa nộp.
- Kiểm tra loại bỏ flag của đội mình trước khi nộp (nếu biết flag đội mình không nộp; phản hồi `OWN` sẽ không tính điểm).
- Không ghi đè file bằng chứng cũ.

### 10.4. Khung giao tiếp TCP dòng lệnh

```python
import socket, time

def tcp_exchange(host: str, port: int, lines: list[str],
                 wait: float = 0.8, timeout: float = 5.0) -> str:
    out = []
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(wait)
        try:
            out.append(s.recv(4096))
        except socket.timeout:
            pass
        for line in lines:
            s.sendall((line + "\n").encode())
            time.sleep(0.05)
            buf = b""
            while True:
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                except socket.timeout:
                    break
            out.append(buf)
    return b"".join(out).decode("utf-8", "replace")
```

Mỗi node có thêm tài liệu khai thác chi tiết trong `Attack.md` cùng thư mục.

---

## 11. Quy trình reverse `redline.bin` và khôi phục cụm local

Phần này mô tả phương pháp chung; luôn làm theo `README.txt` trong gói đề khi nhận được.

### 11.1. Nhận dạng và phân tích tĩnh

```bash
file redline.bin
checksec --file=redline.bin 2>/dev/null || true
strings -n 6 redline.bin | head -100
readelf -h redline.bin
objdump -d -M intel redline.bin | less
# Hoặc import vào Ghidra để decompile
```

Trọng tâm khi đọc binary:
- Hàm `main`, chuỗi thông báo (usage, correct/incorrect, nhập flag, tên file…).
- Chỗ so sánh input với giá trị/mã hoá; chỗ sinh khoá; chỗ giải mã.
- Thuật toán có thể đơn giản: XOR, cộng/trừ byte, đảo chuỗi, base64/hex, RLE… Kiểm tra bằng CyberChef hoặc script Python nhỏ.
- Nếu binary nhận/gọi file: tìm tên file, chế độ mở, đường dẫn hardcode.

### 11.2. Phân tích động

```bash
# Chạy thử với input mẫu (trong thư mục làm việc riêng, giữ bản gốc)
cp redline.bin /tmp/work/ && cd /tmp/work
./redline.bin
./redline.bin test
strace -f -s 200 ./redline.bin test
ltrace -f -s 200 ./redline.bin test
gdb ./redline.bin
```

- Quan sát syscall/library call: đọc file gì, so sánh chuỗi bằng hàm nào (`strcmp`, `memcmp`…), có gọi `sleep`/`puts` thông báo đúng/sai không.
- Trong gdb: đặt breakpoint tại hàm so sánh/kiểm tra để xem giá trị mong đợi; thử tìm chuỗi flag hoặc khoá trong bộ nhớ/rodata.
- Không brute-force mù; ưu tiên đọc logic từ disassembly/decompiler.

### 11.3. Dùng flag recovery giải mã `cluster.locked`

- Lấy flag recovery tìm được ở bước trên; đọc `README.txt` trong gói để biết công cụ/định dạng giải mã (có thể là script/checker đi kèm hoặc lệnh cụ thể).
- Giữ nguyên bản gốc `cluster.locked`; giải mã ra thư mục riêng.
- Sau khi giải mã, kiểm tra cấu trúc thư mục, file `compose`, `README` và cấu hình 4 node; không sửa dữ liệu/flag của cụm nếu không được hướng dẫn.

### 11.4. Triển khai cụm local và kiểm tra

```bash
# Theo README trong gói đã giải mã; thường là docker compose
docker compose up -d --build
docker compose ps
python3 scripts/check_cluster.py --once
```

- Chờ các container khởi động xong; nếu lỗi, xem `docker compose logs` để chẩn đoán (cổng trùng, thiếu biến môi trường, thiếu quyền…).
- Chạy checker chính thức trong gói với `--base http://127.0.0.1:8090` cho tới khi `/health` 4/4 node `up` và `/e2e` `overall: OK`.
- Lưu log JSON checker có dòng `RECOGNIZED=YES`; nộp kèm flag recovery qua kênh giảng viên trước 09:00; không sửa file minh chứng sau khi đã nộp.
- Nếu hoàn thành sau 08:45, nộp ngay khi đạt; điểm giảm dần theo phút chậm (xem mục 4.2).

---

## 12. Quy định được phép, bị cấm và xử lý sự cố

### 12.1. Được phép

- Kết nối VPN bằng hồ sơ cá nhân; truy cập scoreboard, cổng submission và 4 cổng service của tất cả đội.
- Nghiên cứu mã nguồn, tài liệu dịch vụ do giảng viên cung cấp; phân tích giao thức, hành vi service.
- Trong A-D: khai thác lỗ hổng trên Gateway, Ember, Depot, Vault của đội khác để thu thập flag; được dùng công cụ hoặc script tự động.
- Gửi flag hợp lệ tới `10.201.0.1:6666` theo đúng giao thức; theo dõi scoreboard; ghi nhận bằng chứng và viết báo cáo.
- Trong Recovery: thực hiện giải mã, triển khai, kiểm tra cụm 4 node trên máy cá nhân/môi trường local được phép; không thay đổi VM, service, cấu hình hoặc hạ tầng do giảng viên quản trị; không tìm cách tự mở khoá service trên VM; không truy cập hoặc lấy khoá quản trị/stack mã hoá trên VM.

### 12.2. Bị cấm

1. Tấn công, xâm nhập hoặc can thiệp trái phép vào hạ tầng giảng viên: gateway quản trị, OpenVPN/Cloudflare, scoreboard, submission, controller, cơ sở dữ liệu và hạ tầng mạng.
2. Tấn công từ chối dịch vụ (DoS/DDoS), gây quá tải hệ thống/đường truyền, flood hoặc spam cổng submission dưới mọi hình thức.
3. Phá hoại, sửa, xoá, vô hiệu hoá, restart hoặc gây gián đoạn service/VM của đội khác ngoài việc thu thập flag; khi chiếm quyền thành công chỉ được thu thập flag.
4. Trong giai đoạn Recovery: mọi hành vi tấn công sang hệ thống của đội thi khác.
5. Thay đổi, xoá hoặc vô hiệu hoá cấu trúc, cấu hình, thiết lập của đề thi và hệ thống; can thiệp tài khoản, khoá, container, mã nguồn hoặc vượt quá quyền được cấp.
6. Chặn kết nối theo địa chỉ IP dưới mọi hình thức; thay đổi định tuyến hoặc tường lửa để cắt kết nối của đội khác/hệ thống.
7. Sử dụng bất kỳ công cụ, mô hình AI, LLM, chatbot, trợ lý mã nguồn AI hoặc dịch vụ/API AI dưới mọi hình thức (kể cả chạy cục bộ hay trực tuyến).
8. Hợp tác, thông đồng giữa các đội; nhận trợ giúp từ xa; để cá nhân/tổ chức bên ngoài hỗ trợ, can thiệp; trao đổi, chia sẻ hoặc đăng tải công khai bất kỳ thông tin, dữ liệu, tài nguyên nào thuộc phạm vi giải đấu (gợi ý, lời giải, phương thức khai thác, flag, khoá giải mã, cấu hình VPN, thông tin đăng nhập, mã nguồn đề thi…).
9. Gian lận, lợi dụng kẽ hở kỹ thuật hoặc quy chế nhằm qua mặt checker/scoreboard, làm sai lệch kết quả chấm điểm hoặc ảnh hưởng công bằng cuộc thi.
10. Nộp flag của chính đội mình, flag hết hạn/giả mạo, gửi dữ liệu độc hại hoặc spam tới cổng submission; tấn công, quét hệ thống ngoài phạm vi cuộc thi (Internet, hạ tầng trường, Cloudflare…).

### 12.3. Xử lý sự cố và chế tài

- Giữ thái độ văn minh, lịch sự, tôn trọng trên mọi kênh giao tiếp.
- Khi gặp sự cố về đề thi, VPN, hệ thống hoặc bảng điểm: mở ticket riêng trên Discord WannaGame Redline để liên hệ giảng viên; không đăng chi tiết kỹ thuật lên kênh chung.
- Vi phạm quy chế, tùy tính chất và mức độ, có thể bị cảnh cáo, trừ điểm, thu hồi số điểm liên quan hoặc truất quyền thi đấu.
- Giảng viên có toàn quyền kiểm tra, giám sát hệ thống của bất kỳ đội thi nào vào bất kỳ thời điểm nào trong suốt thời gian diễn ra cuộc thi.
