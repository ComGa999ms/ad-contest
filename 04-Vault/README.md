# Node 04 — Vault (port 61551)

| Thuộc tính | Giá trị |
|---|---|
| Cổng | 61551 |
| Giao thức | TCP dòng lệnh |
| Vai trò | Lưu trữ / Đối soát — Actions on Objectives |
| Vị trí kill-chain | Bước 4: mục tiêu cuối |
| Flag tấn công | Có (1 trong 3 service tính ATK) |
| SLA / Defense | Có tính; mất flag bị trừ `0,75` điểm/đội lấy được |

Vault là node cuối chuỗi và là nơi khả năng cao chứa/lộ flag của tick. Đây là mục tiêu ưu tiên săn flag mỗi round; đồng thời cần giữ node UP để tính SLA/Defense.

Tài liệu khai thác và mẫu script tấn công: `04-Vault/Attack.md`.

---

## 1. Chức năng và vị trí trong hệ thống

- Nhận lệnh dạng dòng qua TCP: lưu trữ, tra cứu, đối soát (reconciliation) dữ liệu theo `order/ref/lot/stage`.
- Có thể có các lệnh kiểu `HELP`, `LIST`, `GET`, `RECON`, `STORE`, `VERIFY`, `EXPORT`… (theo tài liệu/source thực tế).
- Vì là "Actions on Objectives", có thể cần thông tin/credential từ các node trước mới khai thác được; tuy nhiên vẫn phải kiểm tra các lỗi cơ bản trước (parser, đọc file, injection).

---

## 2. Trọng tâm phân tích source

- Bảng lệnh đầy đủ; lệnh nào trả dữ liệu/file; cú pháp từng lệnh; lệnh ẩn/debug.
- Cách xử lý input: split dòng, tokenize, cho phép đường dẫn/ký tự đặc biệt không.
- Nơi mở file/đọc dữ liệu: đường dẫn ghép từ input? `..`? đọc được file ngoài thư mục?
- Nơi chạy lệnh hệ thống / `eval` / deserialize (`pickle`, `yaml`, `jsonpickle`).
- Logic đối soát: so sánh record theo field nào; có thể gửi record giả để lộ/gỡ flag không; chuẩn hoá dữ liệu thế nào.
- Nơi flag nằm: file riêng, biến môi trường, biến trong process, DB; lệnh nào chạm tới flag.
- Nếu binary C: `checksec`, `strings`, `objdump`, tìm hàm đọc flag/`system`/`execve`.
- Quyền user chạy service; quyền file dữ liệu và flag.

---

## 3. Kỹ thuật kiểm tra và khai thác thường gặp

| Nhóm lỗ hổng | Dấu hiệu | Cách kiểm tra |
|---|---|---|
| Path traversal / arbitrary file read | Lệnh `GET/LOAD/READ <file>` ghép path | `../../../../etc/passwd`, tiến tới file flag, `..././`, encoded |
| Command injection | `os.system`/`popen`/`shell=True` khi xử lý lệnh | `; id`, `$(id)`, backtick, `| id` |
| Insecure deserialization | `pickle.loads`, `yaml.load`, `jsonpickle` | Gửi payload pickle/YAML đặc biệt (kiểm tra local) |
| Auth bypass / thiếu auth | Không kiểm tra trước lệnh; so sánh token thường | Gọi lệnh nhạy cảm không auth; token rỗng/đoán được |
| Logic đối soát | So sánh record không chuẩn hoá; tin dữ liệu client | Tạo record giả khớp điều kiện để lộ dữ liệu/flag |
| SQL/NoSQL injection | Nối chuỗi truy vấn ở lệnh `SEARCH/FIND` | `' OR 1=1--`, JSON object |
| SSTI / format string | Render template/printf | `{{7*7}}`, `%x.%p` |
| Buffer overflow (binary C) | `strcpy/gets/sprintf` | Chuỗi dài tăng dần trên local, kiểm tra offset |
| Race / symlink / file tạm | File tạm đoán được, lock thiếu | Hai kết nối đồng thời; thay file tạm trong local |
| Rò rỉ qua log/error | In full path, env, config | Gửi lệnh sai → đọc lỗi |
| Replay / token yếu | Token dùng lại được, không hết hạn | Dùng lại token cũ; đoán token tuần tự |
| Dependency CVE | Thư viện cũ | Kiểm tra version, CVE đã biết |

Chiến lược săn flag ở Vault:
1. Thử đường đọc file trước — nếu chức năng lưu trữ cho phép truyền tên file/key, rất dễ có path traversal đọc flag.
2. Thử command injection ở mọi field text (tên file, key, ghi chú đối soát).
3. Nếu là binary: chạy local, tìm lỗi nhớ; nếu khó quá, quay lại chú ý lỗi logic/parse.
4. Kiểm tra mối liên hệ với node trước: `order` (Gateway) + `ref` (Ember) + `lot/stage` (Depot) có thể là input cần thiết cho lệnh đối soát.
5. Không đọc flag của chính đội mình để nộp (`OWN` không tính); đọc trên local để hiểu cơ chế khi làm Recovery/ôn tập thì được.
6. Không gửi payload gây crash tới đội khác; chỉ gửi payload đã kiểm chứng trên local.

---

## 4. Hướng dẫn vá và hardening chi tiết

### 4.1. Chống path traversal / đọc file tuỳ ý (CWE-22) — ưu tiên số 1

Nguyên nhân: `GET <key>` ghép `os.path.join(VAULT_DIR, key)` rồi `open()` mà không kiểm tra `..`, đường dẫn tuyệt đối, symlink.

```python
import os, re
VAULT_DIR = os.path.realpath("/app/vault_data")
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

def safe_get(key: str) -> bytes:
    if not isinstance(key, str) or not KEY_RE.fullmatch(key):
        raise ValueError("invalid key")
    path = os.path.realpath(os.path.join(VAULT_DIR, key))
    if os.path.commonpath([VAULT_DIR, path]) != VAULT_DIR:
        raise ValueError("invalid key")
    if os.path.islink(path) or not os.path.isfile(path):
        raise ValueError("invalid key")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        return f.read(4096)
```

- Tốt nhất thay `GET <tên-file>` bằng `GET <id>` và tra bảng ánh xạ `id -> file` cố định trong code/DB; client không bao giờ chạm tên file thật.
- Test các trường hợp: `../`, `..%2f`, `....//`, `/etc/passwd`, `\x00`, Unicode đặc biệt, key dài 10 000 ký tự, symlink trỏ ra ngoài, thư mục thay vì file.

### 4.2. Chống OS command injection (CWE-78)

Không dùng `os.system`, `subprocess(..., shell=True)`, `popen`, `eval` với input; nếu buộc gọi binary thì truyền list tham số, allowlist ký tự, dùng `--` trước input.

```python
import re, subprocess
REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

def reconcile(ref: str) -> str:
    if not REF_RE.fullmatch(ref):
        raise ValueError("invalid ref")
    p = subprocess.run(
        ["/usr/local/bin/reconcile", "--ref", ref],
        shell=False, capture_output=True, text=True, timeout=2,
    )
    if p.returncode != 0:
        raise RuntimeError("reconcile failed")
    return p.stdout[:4096]
```

- Tốt nhất viết logic thuần Python/C, không gọi chương trình ngoài.
- Không dùng `eval`/`exec`/`compile`.
- Test payload: `; id`, `| id`, `$(id)`, backtick, `&& id`, xuống dòng `\nid`, `%0a`, `$IFS`.

### 4.3. Chống insecure deserialization (CWE-502)

Không dùng `pickle.loads`, `yaml.load` (không safe), `jsonpickle.decode`, `marshal.loads` với dữ liệu mạng. Chỉ dùng JSON + kiểm tra schema chặt, giới hạn kích thước.

```python
import base64, json

def import_record(b64: str) -> dict:
    if not isinstance(b64, str) or len(b64) > 4096:
        raise ValueError("too large")
    try:
        raw = base64.b64decode(b64, validate=True)
        obj = json.loads(raw.decode("utf-8"))
    except Exception as e:
        raise ValueError("bad payload") from e
    if not isinstance(obj, dict):
        raise ValueError("bad payload")
    allowed = {"lot": str, "stage": str, "ref": str}
    out = {}
    for k, typ in allowed.items():
        if k in obj:
            if not isinstance(obj[k], typ) or len(obj[k]) > 64:
                raise ValueError("bad payload")
            out[k] = obj[k]
    return out
```

- Nếu bắt buộc dùng serialization phức tạp: ký HMAC-SHA256 bằng key server giữ, verify trước khi parse; hoặc `yaml.safe_load` với allowlist kiểu dữ liệu đơn giản.

### 4.4. Chống SQL/NoSQL injection (CWE-89, CWE-943)

- Dùng truy vấn tham số hoá: `cursor.execute("SELECT ... WHERE ref = ?", (ref,))`.
- Không cho client chọn tên bảng/cột/ORDER BY; nếu cần, allowlist hằng số.
- Validate `ref/lot/stage` theo regex + độ dài trước khi query.
- ORM: dùng API tham số, tránh raw query.

### 4.5. Xác thực và phân quyền (CWE-287, CWE-306, CWE-639)

Auth gate trung tâm trước dispatch lệnh (trừ `HELP`/`AUTH`/`QUIT`); so sánh secret constant-time; token đủ ngẫu nhiên; phân quyền server-side; fail closed.

```python
if cmd not in ("HELP", "AUTH", "QUIT", "EXIT") and not self.authed:
    self._send("ERR auth required")
    continue
```

- Token: `secrets.token_urlsafe(32)`, lưu hash server-side, hết hạn ngắn, thu hồi khi sai nhiều lần/rate-limit; `hmac.compare_digest` để so sánh.
- Không nhận `role=admin` từ client; mọi lệnh đặc quyền kiểm tra lại quyền; delay nhẹ (0,2 s) khi sai auth.

### 4.6. Chống lỗi logic đối soát (CWE-20, CWE-840)

- Định nghĩa schema chặt cho từng field: `order` (`^ORD-[0-9]{4,12}$`), `ref` (`^REF-[0-9A-Za-z-]{1,32}$`), `lot` (`^LOT-[0-9A-Za-z-]{1,32}$`), `stage` (allowlist như `PACK`, `STORE`, …).
- Từ chối field lạ, giới hạn độ dài/kích thước, ép kiểu rõ ràng.
- Kiểm tra invariant (tổng số lượng, chuyển trạng thái hợp lệ, idempotency key); transaction + lock khi cập nhật; ghi log đối soát; không dùng `eval`.
- Lỗi sai schema trả `ERR` chung, log chi tiết nội bộ (không chứa flag).

### 4.7. Chống memory corruption (nếu là binary C/C++) (CWE-121, CWE-122, CWE-134, CWE-787)

- Không dùng `strcpy/strcat/sprintf/gets/scanf("%s")`; dùng `snprintf`, kiểm tra độ dài trước mọi `memcpy/memmove`; `printf("%s", buf)` thay vì `printf(buf)`.
- Giới hạn độ dài input ngay từ parser; kiểm tra tràn số khi tính `len`/`size`; cẩn thận `size_t`.
- Biên dịch và kiểm tra:

```bash
gcc -O2 -Wall -Wextra -Werror \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 \
  -fPIE -pie -Wl,-z,relro,-z,now \
  vault.c -o vault
```
- Bật ASLR, NX, PIE, RELRO, stack canary; `checksec --file=vault`; test local chuỗi dài, format `%p.%p.%n`, dữ liệu nhị phân.

### 4.8. Race condition, TOCTOU, symlink, file tạm (CWE-367, CWE-362, CWE-59)

- File tạm: `tempfile.NamedTemporaryFile`/`mkstemp` (0600) hoặc `os.open(..., O_CREAT|O_EXCL, 0o600)`; tên không đoán được.
- Kiểm tra và sử dụng trên cùng file descriptor, không kiểm tra path rồi mở lại path.
- `O_NOFOLLOW`, từ chối symlink, kiểm tra `islink`.
- Ghi atomic: temp cùng thư mục → `fsync` → `os.replace`; lock (`fcntl.flock`/mutex) cho cập nhật dữ liệu dùng chung; transaction DB; thư mục dữ liệu `0700` user service.

### 4.9. Chống DoS / đầu vào xấu làm sập service (CWE-400, CWE-770)

- Giới hạn độ dài dòng (ví dụ 1024 bytes): `rfile.readline(MAX_LINE + 1)`; dòng quá dài → xả hết phần còn lại rồi trả `ERR line too long`.
- Timeout kết nối rỗi (`connection.settimeout(30)`), timeout đọc/ghi.
- Giới hạn kết nối đồng thời (`semaphore` hoặc `max_children`), `request_queue_size` hợp lý, `daemon_threads=True`.
- Giới hạn kích thước response (`MAX_REPLY`), cắt dữ liệu trả về (ví dụ 4096 bytes).
- Bắt mọi exception trong handler, trả lỗi chung; không đệ quy theo input; giới hạn collection/danh sách; giới hạn tài nguyên container.

### 4.10. Rò rỉ thông tin và log (CWE-209, CWE-200)

- Client chỉ nhận thông báo chung: `ERR invalid key`, `ERR not found`, `ERR bad request`; không lộ đường dẫn file, stack trace, tên biến.
- Log chi tiết phía server (file quyền 0600) nhưng không log flag/token/secret; che input nhạy cảm.
- Không lưu flag trong biến toàn cục lâu hơn cần thiết; không echo flag qua lỗi/help/list.
- `LIST` chỉ liệt kê key hợp lệ trong `vault_data`, không liệt kê `.`/`..`/file lạ.

### 4.11. SSTI/format string/eval (CWE-1336, CWE-134, CWE-95)

- Không render template từ input; template cố định, dữ liệu truyền qua biến đã escape.
- Không `eval`/`exec`/`compile`; không `f"..."` rồi cho `eval`.
- Binary C dùng `printf("%s", input)`.

### 4.12. Dependency và hardening triển khai

- Chỉ cài thư viện cần thiết, pin version, quét lỗ hổng (`pip-audit`, `trivy`).
- Không để secret/flag trong image layer, Dockerfile, repo; data dir `0700`; flag quyền tối thiểu; bảo vệ chính việc đọc/exec (RCE = mất flag).

```dockerfile
FROM python:3.12-slim
RUN useradd --system --create-home --uid 10001 vault
WORKDIR /app
COPY --chown=root:root service.py /app/
COPY --chown=root:root vault_data /app/vault_data
RUN chmod -R a-w /app/service.py /app/vault_data
USER vault
EXPOSE 61551
ENTRYPOINT ["python3", "-u", "/app/service.py", "61551"]
```

- Container: `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `mem_limit: 256m`, `pids_limit: 64`, `cpus`; không mount Docker socket/host path; chỉ expose 61551; mạng nội bộ hạn chế egress.
- systemd (nếu chạy binary trực tiếp): `User=vault`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `RestrictAddressFamilies=AF_INET AF_INET6`, `MemoryDenyWriteExecute=true`, `LimitNOFILE=64`, `TasksMax=32`, `ReadWritePaths=/var/lib/vault`.
- Giám sát: log lệnh (thời gian, IP, tên lệnh, kết quả — không log token/flag); cảnh báo payload dấu hiệu `..`, `/`, `\0`, `;`, `|`, `$(`, backtick, `%x`, base64 dài, dòng quá dài, auth fail liên tiếp; healthcheck bằng `LIST`/`GET` key hợp lệ; theo dõi Orchestrator/scoreboard.

### 4.13. Khung dispatch an toàn tham khảo

```python
import hmac, os, re

KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ALLOWED_COMMANDS = {"HELP", "AUTH", "LIST", "GET", "RECON", "QUIT", "EXIT"}
PUBLIC_COMMANDS = {"HELP", "AUTH", "QUIT", "EXIT"}
VAULT_DIR = os.path.realpath("/app/vault_data")

def dispatch(self, line: str) -> str:
    if len(line.encode("utf-8", "replace")) > MAX_LINE:
        return "ERR line too long"
    parts = line.split(" ", 1)
    cmd = parts[0].upper()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd not in ALLOWED_COMMANDS:
        return "ERR unknown command"
    if cmd not in PUBLIC_COMMANDS and not self.authed:
        return "ERR auth required"
    if cmd in ("QUIT", "EXIT"):
        return "__CLOSE__"
    if cmd == "HELP":
        return "Commands: HELP | AUTH <token> | LIST | GET <key> | RECON <ref> | QUIT"
    if cmd == "LIST":
        try:
            items = sorted(k for k in os.listdir(VAULT_DIR) if KEY_RE.fullmatch(k))
        except OSError:
            items = []
        return " ".join(items) if items else "(empty)"
    if cmd == "GET":
        if not KEY_RE.fullmatch(arg):
            return "ERR invalid key"
        try:
            data = safe_get(arg)          # hàm allowlist + realpath + O_NOFOLLOW ở mục 4.1
            return "DATA: " + data.decode("utf-8", "replace").strip()
        except (ValueError, OSError):
            return "ERR not found"
    if cmd == "RECON":
        if not REF_RE.fullmatch(arg):
            return "ERR invalid ref"
        return f"reconciled {arg}"
    return "ERR"
```

- Dispatch chỉ nhận lệnh trong allowlist; kiểm tra auth trước mọi lệnh không công khai; lỗi trả chung chung, không ném exception ra client.
- `AUTH` so sánh token bằng `hmac.compare_digest`; nếu chưa cấu hình token thì từ chối lệnh nhạy cảm, không fail open.
- `safe_get` phải được gọi trên đúng thư mục dữ liệu đã `realpath`; không dùng trực tiếp `open()` với input.

---

## 5. Mapping CWE/OWASP

| Lỗ hổng | CWE | Ghi chú báo cáo |
|---|---|---|
| Path traversal / arbitrary file read | CWE-22 | Kiểm tra containment + allowlist + tránh tên file từ client |
| OS command injection | CWE-78 | Bỏ shell, allowlist, truyền tham số dạng list |
| Code injection / eval | CWE-95 | Không eval/exec input |
| Insecure deserialization | CWE-502 | JSON schema thay pickle/yaml |
| SQL injection | CWE-89 | Parameterized query |
| Missing authentication | CWE-306 | Auth gate trung tâm trước dispatch |
| Improper authorization | CWE-285/639 | Kiểm tra quyền server-side, không tin role client |
| Buffer overflow | CWE-121/122 | API an toàn + bật bảo vệ binary |
| Format string | CWE-134 | `printf("%s", x)` |
| Race/TOCTOU | CWE-367/362 | Atomic, lock, fd |
| Resource exhaustion/DoS | CWE-400/770 | Giới hạn length/timeout/thread/resource |
| Info exposure qua lỗi | CWE-209/200 | Thông báo chung + log an toàn |
| Logic đối soát | CWE-20/840 | Schema + invariant + transaction |

---

## 6. Ghi chú vận hành trong thi

- Khi có source Vault thật: ưu tiên xem `GET/READ/LOAD`, auth, xử lý file/path, có `pickle`/`subprocess`/`eval` không; thử path traversal/file read trước khi thử các lớp khó hơn.
- Vault có flag ATK: khi có exploit ổn định, ưu tiên chạy đầu tiên mỗi tick (flag xoay vòng, nộp sớm tránh `OLD`); nếu Vault khó quá, vẫn tận dụng 2 service Ember + Depot để có điểm đều mỗi round.
- Phòng thủ: theo quy chế không tự sửa VM; giữ Vault UP, không để lộ flag/credential; ghi bằng chứng; đề xuất vá theo mục 4 gửi ticket/báo cáo.
- Không DoS/flood, không phá hoại dữ liệu đội khác (chỉ đọc flag), không tấn công hạ tầng giảng viên, không dùng AI trong giờ thi, không chia sẻ thông tin đề.
