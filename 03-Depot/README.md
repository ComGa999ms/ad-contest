# Node 03 — Depot (port 9003)

| Thuộc tính | Giá trị |
|---|---|
| Cổng | 9003 |
| Giao thức | TCP (text hoặc binary/frame tuỳ protocol thực tế) |
| Vai trò | Kho vận — Privilege Escalation |
| Vị trí kill-chain | Bước 3: leo quyền |
| Flag tấn công | Có (1 trong 3 service tính ATK) |
| SLA / Defense | Có tính; mất flag bị trừ `0,75` điểm/đội lấy được |

Depot là mục tiêu ưu tiên săn flag mỗi tick. Chủ đề "Privilege Escalation" gợi ý service có phân quyền (user/staff/admin) hoặc lỗi logic cho phép lấy quyền cao hơn. Đồng thời cần giữ node UP để tính SLA/Defense.

Tài liệu khai thác và mẫu script tấn công: `03-Depot/Attack.md`.

---

## 1. Chức năng và vị trí trong hệ thống

- Quản lý kho vận: lô hàng (`lot`), công đoạn (`stage`), tồn kho, điều chuyển, nhập/xuất dữ liệu.
- Có thể có khái niệm người dùng/vai trò (user → admin), lệnh đặc quyền.
- Giao thức TCP: có thể text theo dòng hoặc binary (length-prefix, struct, opcode) — cần quan sát banner/byte đầu để xác định đúng định dạng.

---

## 2. Trọng tâm phân tích source

- Định dạng frame: text theo dòng (`\n`) hay binary (magic, version, opcode, length-prefix)? Có kiểm tra độ dài/version?
- Bảng lệnh/opcode và tham số từng lệnh; lệnh nào cần quyền admin.
- Cơ chế xác thực/phân quyền: role lưu ở đâu (biến, file, DB), có nhận `role`/`user`/`admin` từ client không, so sánh token/password thế nào.
- Parse số: int overflow/underflow, số âm, giới hạn biên (quantity, lot size, delta).
- Nơi nguy hiểm: SQL, `system`/`popen`, path file, deserialize (`pickle`, `yaml.load`), parse struct/binary với length từ input, `strcpy`/`memcpy`.
- Nơi lưu flag và đường dẫn/lệnh nào chạm tới.
- Tài nguyên chia sẻ: file tạm, lock, transaction (race/TOCTOU).

---

## 3. Kỹ thuật kiểm tra và khai thác thường gặp

| Nhóm lỗ hổng | Dấu hiệu | Cách kiểm tra |
|---|---|---|
| Privilege escalation logic | Role lấy từ input/field, thiếu check ở lệnh admin, đổi được role | Gửi field `role=admin`, `is_admin=true`; gọi lệnh admin khi chưa auth |
| Auth bypass | So sánh password/token yếu, bỏ qua nếu thiếu header/lệnh | Thử lệnh đặc quyền trước login; token rỗng; default creds |
| Integer overflow/underflow, số âm | Nhân/chia số lượng, `quantity - n`, cộng tràn biến | `quantity = -1`, `2**63-1`, `0`, chuỗi số rất dài, delta cực lớn |
| IDOR / truy cập lot người khác | Nhận `lot_id`/`order_id` không kiểm tra chủ sở hữu | Đổi ID tuần tự, ID âm, ID của bản ghi khác |
| Deserialization / parse binary lỗi | Unpickle, đọc struct theo độ dài input không kiểm tra | Frame length lớn/nhỏ bất thường; dữ liệu dư; pickle payload (kiểm tra local) |
| Command injection | `system`/`popen` với tên lô, ghi chú, stage | `; id`, `$(id)`, backtick |
| Path traversal | Mở file theo `lot`/`stage`/tên file | `../../etc/passwd`, hướng tới file flag |
| SQL/NoSQL injection | Nối chuỗi truy vấn DB | `' OR 1=1--`; JSON object nếu NoSQL |
| Buffer overflow / off-by-one (binary C) | `strcpy`, `memcpy` length từ input, mảng cố định | Chuỗi dài tăng dần trên local; kiểm tra crash/offset |
| Format string | `printf(user_input)` | `%x.%x.%p`, `%n` (local) |
| Race condition / TOCTOU | Kiểm tra tồn kho rồi trừ sau, không lock | Hai kết nối gửi lệnh đồng thời trên local |
| Symlink / file tạm | Tạo file theo tên đoán được, quyền rộng | Quan sát tên file trong container local |

Gợi ý khai thác theo chủ đề "leo quyền":
- Tìm bảng lệnh trong source: lệnh nào chỉ admin gọi được? Có đường vòng (alias, lệnh tổng hợp, tham số ẩn)?
- Tìm chỗ gán role: nếu client gửi role → gửi `admin`; nếu role lưu file/DB → thử ghi đè qua path traversal/command injection trước.
- Nếu binary: sau khi tìm được crash local, xác định offset điều khiển return address, tận dụng hàm đọc flag có sẵn trong binary (`strings`, `objdump`).
- Không gửi payload gây crash tới đội khác; chỉ gửi payload đã kiểm chứng trên local.

---

## 4. Hướng dẫn vá và hardening chi tiết

### 4.1. Xác thực, phân quyền và chống leo quyền (CWE-287, CWE-306, CWE-269, CWE-639)

Role phải lưu server-side theo session, không lấy từ input; lệnh đặc quyền kiểm tra quyền tường minh; fail closed.

```python
import hmac, secrets
ADMIN_COMMANDS = {"ADMIN_AUDIT", "RESET_STOCK", "EXPORT_ALL"}

def handle_command(session, cmd, args):
    if cmd not in ALLOWED_COMMANDS:
        return "ERR unknown command"
    if cmd in ADMIN_COMMANDS and session.role != "admin":
        return "ERR forbidden"
    # ... xử lý lệnh ...
```

- Auth gate trung tâm trước dispatch mọi lệnh nhạy cảm; chỉ `HELP`/`AUTH`/`QUIT` được miễn.
- Token sinh bằng `secrets.token_urlsafe(32)`, lưu hash server-side, hết hạn, thu hồi; so sánh bằng `hmac.compare_digest`; delay nhẹ (0,2 s) khi sai auth; rate limit.
- Không nhận `role`, `is_admin`, `user` từ payload; nếu có field đó trong import thì từ chối/bỏ qua.
- Kiểm tra quyền sở hữu từng `lot`/`stage` (IDOR) ở server; trả lỗi chung `ERR not found`/`ERR forbidden`.

### 4.2. Chống insecure deserialization và lỗi parse binary (CWE-502, CWE-20, CWE-190)

**Text/JSON:** không dùng `pickle`/`yaml.load`; nhận JSON (có thể base64) + schema allowlist.

```python
import base64, json, re
LOT_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
MAX_B64, MAX_JSON = 2048, 4096

def parse_import(b64: str) -> dict:
    if not isinstance(b64, str) or len(b64) > MAX_B64:
        raise ValueError("bad payload")
    raw = base64.b64decode(b64, validate=True)
    if len(raw) > MAX_JSON:
        raise ValueError("bad payload")
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("bad payload")
    allowed = {"lot", "ref", "stage"}
    if set(obj) - allowed or "lot" not in obj:
        raise ValueError("bad payload")
    if not isinstance(obj["lot"], str) or not LOT_RE.fullmatch(obj["lot"]):
        raise ValueError("bad payload")
    for k in ("ref", "stage"):
        if k in obj and (not isinstance(obj[k], str) or not REF_RE.fullmatch(obj[k])):
            raise ValueError("bad payload")
    return {k: obj[k] for k in obj}
```

**Protocol binary (nếu có):** kiểm tra magic/version/opcode, độ dài nằm trong `[min, MAX]`, `offset + len <= frame_len` (tránh tràn khi cộng — dùng kiểm tra `len > total - off`), từ chối trailing bytes; không cấp phát theo length chưa validate.

```c
if (frame_len < sizeof(struct header) || frame_len > MAX_FRAME) return ERR;
uint32_t n;
memcpy(&n, buf + OFF_LEN, 4);
n = ntohl(n);
if (n > MAX_FIELD || n > frame_len - OFF_DATA) return ERR;
if (magic != 0x44505431u) return ERR;
void *p = malloc(n);
if (!p) return ERR;
memcpy(p, buf + OFF_DATA, n);
```

### 4.3. Chống integer overflow/underflow và lỗi logic kho vận (CWE-190, CWE-191, CWE-840)

**Python:** kiểm tra kiểu, giới hạn biên, kiểm tra kết quả sau phép tính.

```python
MAX_QTY = 1_000_000

def adjust_stock(cur: int, delta: int) -> int:
    if not isinstance(delta, int) or isinstance(delta, bool):
        raise ValueError("bad request")
    if delta < -100 or delta > 100:
        raise ValueError("out of range")
    new = cur + delta
    if new < 0 or new > MAX_QTY:
        raise ValueError("out of range")
    return new
```

**C:** kiểm tra tràn trước khi cộng/trừ.

```c
int64_t delta;
if (!parse_i64(arg, &delta)) return ERR;
if (delta < -100 || delta > 100) return ERR;
int64_t cur = stock_get(lot);
if ((delta > 0 && cur > MAX_QTY - delta) ||
    (delta < 0 && cur < -delta)) return ERR;
int64_t next = cur + delta;
if (next < 0 || next > MAX_QTY) return ERR;
```

- Dùng transaction + lock (`BEGIN IMMEDIATE`/`SELECT ... FOR UPDATE`/mutex/`flock`) cho kiểm tra + cập nhật, hoặc cập nhật atomic có điều kiện `UPDATE ... SET qty = qty + ? WHERE qty + ? BETWEEN 0 AND MAX` rồi kiểm tra số dòng affected.
- Idempotency key cho thao tác import/adjust; kiểm tra invariant tổng/trạng thái; từ chối field lạ, số dạng chuỗi kỳ lạ, `NaN`/`Infinity` (nếu float), số cực lớn.

### 4.4. Chống command injection, SQL injection, path traversal (CWE-78, CWE-89, CWE-22)

- **Command injection:** không `os.system`/`popen`/`shell=True`/`eval` với input; dùng `subprocess.run([...], shell=False, timeout=...)`; allowlist tham số; dùng `--` trước input nếu gọi binary.
- **SQLi:** truy vấn tham số hoá `cur.execute("SELECT ... WHERE lot = ?", (lot,))`; không nối chuỗi; không cho client chọn tên bảng/cột/ORDER BY.
- **Path traversal:** không dùng tên file do client; nếu buộc: allowlist `^[A-Za-z0-9_-]{1,64}$` + `realpath` + `commonpath` containment + chặn symlink + `O_NOFOLLOW`.

### 4.5. Chống buffer overflow, format string (nếu là binary C/C++) (CWE-121, CWE-122, CWE-134, CWE-787)

- Không `strcpy`/`strcat`/`sprintf`/`gets`/`scanf("%s")`; dùng `snprintf`, `strlcpy`, kiểm tra `sizeof`.
- Kiểm tra độ dài trước `memcpy`/`memmove`; không dùng length từ input trực tiếp.
- `printf("%s", buf)` thay vì `printf(buf)`.
- Giới hạn độ dài input ngay từ parser; cẩn thận tràn khi nhân/cộng kích thước.
- Biên dịch và kiểm tra:

```bash
gcc -O2 -Wall -Wextra -Werror \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 \
  -fPIE -pie -Wl,-z,relro,-z,now \
  depot.c -o depot
```
- Bật ASLR, NX, PIE, RELRO, stack canary; `checksec --file=depot`; kiểm tra local với chuỗi dài, `%p.%p`, dữ liệu nhị phân.

### 4.6. Race condition, TOCTOU, symlink, file tạm (CWE-367, CWE-362, CWE-59)

- Transaction/lock cho kiểm tra tồn kho rồi cập nhật; thao tác atomic.
- File tạm: `tempfile.mkstemp` hoặc `O_CREAT|O_EXCL` quyền 0600; tên ngẫu nhiên.
- `O_NOFOLLOW`, kiểm tra `islink`, kiểm tra và dùng cùng file descriptor; ghi atomic `os.replace`.
- Thư mục dữ liệu `0700` user service; không cho user khác ghi.

### 4.7. Chống DoS đầu vào xấu (CWE-400, CWE-770)

- Giới hạn độ dài dòng (text) hoặc `MAX_FRAME` (binary); dòng quá dài → xả bỏ và trả `ERR line too long`.
- `connection.settimeout(30)`; timeout đọc/ghi; giới hạn kích thước response.
- Giới hạn kết nối đồng thời (`request_queue_size`, semaphore, `daemon_threads=True`).
- Bắt mọi exception trong handler, trả lỗi chung, không làm chết thread/process; không cấp phát bộ nhớ theo length chưa kiểm tra; không đệ quy theo input; giới hạn collection.

### 4.8. Rò rỉ thông tin và log (CWE-209, CWE-200)

- Client chỉ nhận `ERR bad request`, `ERR invalid`, `ERR not found`, `ERR unknown command`; không stack trace/đường dẫn/SQL/secret.
- Log chi tiết phía server vào file quyền hẹp; không log flag/token; che input nhạy cảm.
- Không để lệnh debug (`DUMP`, `ENV`, `EXEC`, `FLAG`) trong production; `HELP` chỉ liệt kê lệnh cần thiết; không echo nội dung file/flag trong lỗi.

### 4.9. Dependency và hardening triển khai

- Tối thiểu thư viện, pin version, quét lỗ hổng (`pip-audit`, `trivy`).
- Không để secret/flag trong image/Dockerfile/repo; env quyền hẹp; data dir `0700`; flag quyền tối thiểu.

```dockerfile
FROM python:3.12-slim
RUN useradd --system --create-home --uid 10004 depot
WORKDIR /app
COPY --chown=root:root service.py /app/
COPY --chown=root:root data /app/data
RUN chmod -R a-w /app/service.py /app/data
USER depot
EXPOSE 9003
ENTRYPOINT ["python3", "-u", "/app/service.py", "9003"]
```

- Container: `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `mem_limit: 256m`, `pids_limit: 64`, `cpus`; không mount Docker socket/host path; chỉ expose 9003; mạng nội bộ hạn chế egress.
- Nếu cần thao tác đặc quyền: tách helper riêng quyền tối thiểu, không cấp all capability cho service chính.
- systemd (nếu chạy binary trực tiếp): `User=depot`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `RestrictAddressFamilies=AF_INET AF_INET6`, `MemoryDenyWriteExecute=true`, `LimitNOFILE=64`, `TasksMax=32`, `ReadWritePaths=/var/lib/depot`.
- Giám sát: log kết nối/lệnh/opcode (không log token/flag); cảnh báo dữ liệu base64 dài, pickle magic (`\x80\x04`/`\x80\x05`), frame length bất thường, chuỗi dài, `%p`, `;`, `..`, auth fail liên tiếp, lệnh admin bị từ chối; healthcheck bằng lệnh hợp lệ (`STATUS`).

### 4.10. Khung dispatch và parse an toàn tham khảo

```python
import base64, hmac, json, re

LOT_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
ALLOWED_COMMANDS = {"HELP", "AUTH", "STATUS", "IMPORT", "STOCK", "ADJUST", "QUIT", "EXIT"}
PUBLIC_COMMANDS = {"HELP", "AUTH", "QUIT", "EXIT"}
ADMIN_COMMANDS = {"RESET_STOCK", "EXPORT_ALL"}

def handle_line(session, line: str) -> str:
    if len(line.encode("utf-8", "replace")) > MAX_LINE:
        return "ERR line too long"
    parts = line.split(" ", 2)
    cmd = parts[0].upper()
    arg1 = parts[1].strip() if len(parts) > 1 else ""
    arg2 = parts[2].strip() if len(parts) > 2 else ""

    if cmd not in ALLOWED_COMMANDS:
        return "ERR unknown command"
    if cmd not in PUBLIC_COMMANDS and not session.authed:
        return "ERR auth required"
    if cmd in ADMIN_COMMANDS and session.role != "admin":
        return "ERR forbidden"
    if cmd in ("QUIT", "EXIT"):
        return "__CLOSE__"
    if cmd == "HELP":
        return "Commands: HELP | AUTH <token> | STATUS | IMPORT <b64-json> | STOCK <lot> | ADJUST <lot> <delta> | QUIT"
    if cmd == "STATUS":
        return "status: ok"
    if cmd == "ADJUST":
        if not LOT_RE.fullmatch(arg1):
            return "ERR bad request"
        try:
            delta = int(arg2, 10)
        except ValueError:
            return "ERR bad request"
        if delta < -100 or delta > 100:
            return "ERR out of range"
        # new_value = adjust_stock(stock[arg1], delta) trong transaction/lock
        return "OK"
    return "ERR"
```

**Parser frame binary an toàn (Python):**

```python
import struct

MAGIC = 0x44505431      # thay bằng magic thật của protocol theo source/tài liệu
MAX_FRAME = 4096
MIN_FRAME = 12          # header tối thiểu: magic(4) + opcode(4) + length(4)

def parse_frame(data: bytes):
    if not (MIN_FRAME <= len(data) <= MAX_FRAME):
        raise ValueError("bad frame length")
    magic, opcode, length = struct.unpack("!III", data[:12])
    if magic != MAGIC:
        raise ValueError("bad magic")
    if length > len(data) - 12:
        raise ValueError("length out of bounds")
    if length == 0 or length > 2048:
        raise ValueError("bad field length")
    body = data[12:12 + length]
    if 12 + length != len(data):
        raise ValueError("trailing bytes")
    return opcode, body
```

- Kiểm tra `length` theo mẫu `length > total - offset` để tránh tràn khi cộng; kiểm tra magic/version/opcode; giới hạn kích thước trước khi cấp phát.
- Mọi lỗi parse trả `ERR bad request` chung cho client; log chi tiết ở server.

---

## 5. Mapping CWE/OWASP

| Lỗ hổng | CWE | Ghi chú |
|---|---|---|
| Auth bypass / missing auth | CWE-306/287 | Auth gate trung tâm, constant-time compare |
| Privilege escalation logic | CWE-269 | Role server-side, không tin client |
| IDOR / object authz | CWE-639 | Kiểm tra owner của lot/stage |
| Insecure deserialization | CWE-502 | JSON schema thay pickle/yaml |
| Binary parse lỗi / cấp phát sai | CWE-20/190 | Validate magic/version/length/bounds |
| Integer overflow/underflow | CWE-190/191 | Kiểm tra biên, toán tử chống tràn |
| OS command injection | CWE-78 | Bỏ shell, allowlist |
| SQL injection | CWE-89 | Parameterized query |
| Path traversal | CWE-22 | Allowlist + realpath + O_NOFOLLOW |
| Buffer overflow | CWE-121/122/787 | API an toàn + bảo vệ binary |
| Format string | CWE-134 | `printf("%s", x)` |
| Race/TOCTOU/symlink | CWE-367/362/59 | Transaction, lock, atomic, fd |
| Resource exhaustion/DoS | CWE-400/770 | Giới hạn dòng/frame/timeout/thread |
| Info exposure | CWE-209/200 | Lỗi chung + log an toàn |
| Logic nghiệp vụ | CWE-840 | Invariant, idempotency |

---

## 6. Ghi chú vận hành trong thi

- Khi có source Depot thật: xác định protocol (text/binary), bảng lệnh/opcode, chỗ auth/role, chỗ parse số/độ dài, `pickle`/`system`/`open`/SQL; thử lỗi cơ bản trước (auth bypass, số âm, IDOR, path traversal, deserialize) rồi mới tới binary exploitation.
- Depot có flag ATK: khi có exploit ổn định, đóng gói script chạy mỗi tick cho mọi đối thủ, nộp ngay qua `submit_flags.py` trước khi hết tick; không gửi payload làm crash service đối thủ.
- Phòng thủ: theo quy chế không tự sửa VM; giữ Depot UP, không để lộ flag/credential; ghi bằng chứng; đề xuất vá theo mục 4 gửi ticket/báo cáo.
- Không DoS/flood, không phá hoại dữ liệu đội khác (chỉ đọc flag), không tấn công hạ tầng giảng viên, không dùng AI trong giờ thi, không chia sẻ thông tin đề.
