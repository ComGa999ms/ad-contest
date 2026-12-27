# Node 02 — Ember (port 7070)

| Thuộc tính | Giá trị |
|---|---|
| Cổng | 7070 |
| Giao thức | TCP dòng lệnh (line-oriented) |
| Vai trò | Sản xuất — Lateral Movement |
| Vị trí kill-chain | Bước 2: di chuyển ngang |
| Flag tấn công | Có (1 trong 3 service tính ATK) |
| SLA / Defense | Có tính; mất flag bị trừ `0,75` điểm/đội lấy được |

Ember là mục tiêu ưu tiên săn flag mỗi tick (6 đối thủ × 16 tick) và có thể lộ đường đi tiếp sang Depot/Vault. Đồng thời cần giữ node UP để có SLA/Defense cho đội.

Tài liệu khai thác và mẫu script tấn công: `02-Ember/Attack.md`.

---

## 1. Chức năng và vị trí trong hệ thống

- Nhận lệnh dạng dòng qua TCP: thường có banner/prompt, các lệnh kiểu `HELP`, `LIST`, `STATUS`, `RUN`, `PRODUCE`, `JOB`… (theo tài liệu/source thực tế).
- Quản lý "sản xuất": tạo job/lô, xem trạng thái, tương tác file/template, có thể gọi dịch vụ khác hoặc đọc/ghi file.
- Vai trò Lateral Movement: có thể chứa credential/kết nối nội bộ tới Depot/Vault hoặc cho phép đọc file cấu hình, thông tin nội bộ.

---

## 2. Trọng tâm phân tích source

- Bảng lệnh (dispatch): mỗi lệnh nhận tham số gì; lệnh nào không cần xác thực; lệnh ẩn/debug.
- Cách parse: `split()`, `shlex`, regex, độ dài buffer, xử lý ký tự đặc biệt `\n`, `\0`, `\r`.
- Nơi thực thi: `os.system`, `subprocess`, `popen`, `eval`, `exec`, `pickle`, `yaml`.
- Nơi mở/ghi file: đường dẫn ghép từ input? có `..`? có ghi đè? thư mục/file tạm?
- Nơi gọi mạng ra ngoài/gọi node khác: hostname, port, protocol, credential.
- Quyền user chạy service; vị trí flag (env/file), service có đọc được không.
- Nếu là binary C/C++: `checksec`, `strings`, các hàm `strcpy`, `gets`, `sprintf`, `system`, `popen`, `printf(input)`.

---

## 3. Kỹ thuật kiểm tra và khai thác thường gặp

| Nhóm lỗ hổng | Dấu hiệu | Cách kiểm tra |
|---|---|---|
| OS command injection | `os.system`, `shell=True`, `popen`, `subprocess.getoutput` với tham số lệnh | `; id`, `| id`, `$(id)`, `` `id` ``, xuống dòng + lệnh mới |
| Argument injection | Gọi binary hệ thống với tham số do input điều khiển | Thêm `--option` lạ, `-f`, `--checkpoint-action=exec=...` |
| Path traversal / đọc file | `open(dir + name)`, `cat <name>` | `../../../etc/passwd`, tiến tới file flag, encoded `..`, absolute path |
| SSTI / template injection | Render Jinja/Mako/format string | `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` |
| Deserialization | `pickle.loads`, `yaml.load`, `jsonpickle` | Gửi object/stream đặc biệt ở lệnh nhận dữ liệu |
| Buffer overflow / format string | binary C dùng `strcpy`, `gets`, `sprintf`, `printf(buf)` | Chuỗi dài tăng dần, `%p.%p`, dữ liệu nhị phân (kiểm tra local trước) |
| Auth bypass / thiếu auth | Login so sánh chuỗi thường, bỏ qua bước auth, default creds | `HELP` trước auth; `admin/admin`, `guest/guest`; gọi lệnh nhạy cảm trực tiếp |
| Logic bug | Số âm, tràn số, ghi đè file, race | Số âm/0/rất lớn; gửi lệnh đồng thời |
| Symlink / temp file | File tạm đoán được, quyền ghi rộng | Quan sát tên file trong container local |
| Rò rỉ qua lỗi/log | In đường dẫn, config, secret, hostname/port nội bộ | Lệnh sai cú pháp → đọc thông báo lỗi |
| Dependency lỗi thời | Thư viện cũ trong requirements/package | Kiểm tra version, CVE đã biết |

Kỹ thuật kiểm tra:
- Blind command injection: dùng timing `; sleep 2` trên local, hoặc ghi ra file đọc được qua lệnh `LIST`/download.
- Fuzz lệnh: gửi từng lệnh trong `HELP` với tham số rỗng/sai/số âm/ký tự đặc biệt; quan sát phản hồi khác nhau.
- Nếu có path traversal/file read: thử các path phổ biến trong container (tham khảo README/compose để biết vị trí flag thật, không đoán mò nhiều).
- Service thường giữ nguyên mã nguồn giữa các tick, chỉ flag xoay vòng: khi có exploit ổn định, lưu script để chạy lại mỗi round.
- Không gửi payload gây crash tới đội khác; kiểm tra kỹ trên local trước.

---

## 4. Hướng dẫn vá và hardening chi tiết

### 4.1. Chống OS command injection và argument injection (CWE-78, CWE-88)

Không đưa input vào shell; nếu phải gọi chương trình ngoài thì truyền tham số dạng list, allowlist ký tự, chặn tham số bắt đầu bằng `-`.

```python
import re, subprocess
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

def produce(name: str) -> str:
    if not NAME_RE.fullmatch(name):
        raise ValueError("invalid name")
    p = subprocess.run(
        ["/usr/local/bin/produce", "--name", name],
        shell=False, capture_output=True, text=True, timeout=2,
    )
    if p.returncode != 0:
        raise RuntimeError("produce failed")
    return p.stdout[:4096]
```

- Tốt nhất xử lý thuần trong process, không gọi binary ngoài.
- Không dùng `eval`/`exec`/`compile`/`os.system`/`shell=True`.
- Nếu buộc gọi binary: allowlist tham số, dùng `--` trước input, từ chối chuỗi bắt đầu bằng `-`, bỏ ký tự điều khiển/shell metachar.

### 4.2. Chống path traversal / đọc-ghi file tuỳ ý (CWE-22)

```python
import os, re
PROD_DIR = os.path.realpath("/app/prod_data")
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

def safe_read(key: str) -> bytes:
    if not KEY_RE.fullmatch(key):
        raise ValueError("invalid key")
    path = os.path.realpath(os.path.join(PROD_DIR, key))
    if os.path.commonpath([PROD_DIR, path]) != PROD_DIR:
        raise ValueError("invalid key")
    if os.path.islink(path) or not os.path.isfile(path):
        raise ValueError("invalid key")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        return f.read(4096)
```

- Tốt nhất dùng ID/allowlist cố định thay tên file do client gửi.
- Ghi file: tên do server sinh (`uuid4`), ghi temp rồi `os.replace`, giới hạn dung lượng, thư mục `0700`.
- Từ chối `..`, đường dẫn tuyệt đối, null byte, key quá dài, symlink.

### 4.3. Chống RCE qua eval/template/format string (CWE-95, CWE-1336, CWE-134)

- Không `eval`/`exec` input; không render template từ input; template cố định + autoescape.
- Binary C: dùng `printf("%s", buf)`, không `printf(buf)`/`syslog(buf)` làm format string.

### 4.4. Chống insecure deserialization (CWE-502)

- Không dùng `pickle.loads`, `yaml.load` (không safe), `jsonpickle.decode`, `marshal.loads` trên dữ liệu mạng.
- Chỉ nhận JSON + schema validation; với dữ liệu binary: validate magic/version/length, giới hạn kích thước, không cấp phát theo length chưa kiểm tra.

### 4.5. Xác thực và phân quyền (CWE-287, CWE-306, CWE-639)

Auth gate trung tâm trước mọi lệnh nhạy cảm; chỉ cho phép `HELP`/`AUTH`/`QUIT` khi chưa đăng nhập; so sánh token constant-time; sinh token đủ ngẫu nhiên; rate limit/delay khi sai.

```python
if cmd not in ("HELP", "AUTH", "QUIT", "EXIT") and not self.authed:
    self._send("ERR auth required")
    continue
```

- Token/password: `hmac.compare_digest`; token sinh bằng `secrets.token_urlsafe(32)`, hết hạn, thu hồi.
- Không nhận `role`, `user`, `admin` từ client; phân quyền server-side theo từng lệnh; fail closed với lệnh lạ.

### 4.6. Memory corruption / buffer overflow / format string (nếu là binary C/C++) (CWE-121, CWE-122, CWE-134, CWE-787)

- Không dùng `strcpy`, `strcat`, `sprintf`, `gets`, `scanf("%s")`; dùng `snprintf`, kiểm tra `sizeof(buf)-1`, kiểm tra độ dài trước `memcpy/memmove`.
- Giới hạn độ dài input ngay từ parser; cẩn thận tràn số khi tính `len`/`size`.
- Biên dịch với bảo vệ:

```bash
gcc -O2 -Wall -Wextra -Werror \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 \
  -fPIE -pie -Wl,-z,relro,-z,now \
  ember.c -o ember
```

- Bật ASLR, NX, PIE, RELRO, stack canary; kiểm tra `checksec --file=ember`.
- Kiểm tra local với chuỗi dài, format `%p.%p.%n`, dữ liệu nhị phân; không gửi payload gây crash tới đội khác.

### 4.7. Race condition, symlink, file tạm (CWE-367, CWE-362, CWE-59)

- File tạm: `tempfile.mkstemp` hoặc `os.open(..., O_CREAT|O_EXCL, 0o600)`; tên ngẫu nhiên, không đoán được.
- `O_NOFOLLOW`, kiểm tra `islink`, kiểm tra và sử dụng trên cùng file descriptor.
- Ghi atomic: temp cùng thư mục → `fsync` → `os.replace`; lock (`fcntl.flock`/mutex) cho dữ liệu dùng chung; thư mục dữ liệu `0700` user service.

### 4.8. Chống DoS đầu vào xấu (CWE-400, CWE-770)

- Giới hạn độ dài dòng: `rfile.readline(MAX_LINE + 1)` (ví dụ 512–1024 bytes); dòng quá dài → xả hết phần còn lại rồi trả `ERR line too long`.
- Timeout kết nối rỗi (`connection.settimeout(30)`); timeout đọc/ghi.
- Giới hạn kết nối đồng thời (`request_queue_size`, semaphore, `daemon_threads=True`); giới hạn kích thước response (`MAX_REPLY`).
- Bắt mọi exception trong handler, trả lỗi chung, không làm chết thread/process; không đệ quy theo input; giới hạn collection/list.

### 4.9. Rò rỉ thông tin và log (CWE-209, CWE-200)

- Client chỉ nhận lỗi chung (`ERR invalid name`, `ERR invalid key`, `ERR unknown command`); không stack trace, đường dẫn file, biến, hostname/port nội bộ.
- Log chi tiết phía server vào file quyền hẹp; không log flag/token/secret; che input nhạy cảm.
- `HELP` chỉ liệt kê lệnh công khai cần thiết; không để lệnh debug/ẩn (`DEBUG`, `DUMP`, `ENV`, `EXEC`) trong production; không echo nội dung file/flag trong lỗi.

### 4.10. Hạn chế Lateral Movement

- Không lưu credential không cần thiết; nếu Ember cần gọi Depot, dùng token riêng quyền tối thiểu, không lưu token admin; không để secret trong file config world-readable.
- Hạn chế egress: chỉ cho phép kết nối tới node cần thiết, không cho quét nội bộ; không cài `curl/wget/nc` nếu không cần.
- Không trả hostname/IP/port các node khác qua lệnh/`HELP`/lỗi; tách quyền giữa các service; volume chỉ mount dữ liệu của mình (`read_only` nếu được).
- Vẫn validate dữ liệu nhận từ node khác (`ref` theo regex/độ dài/schema).

### 4.11. Dependency và hardening triển khai

- Tối thiểu thư viện, pin version, quét lỗ hổng (`pip-audit`, `trivy`).
- Dockerfile non-root, code root-owned không ghi được; data dir `0700`; flag quyền tối thiểu.

```dockerfile
FROM python:3.12-slim
RUN useradd --system --create-home --uid 10003 ember
WORKDIR /app
COPY --chown=root:root service.py /app/
COPY --chown=root:root prod_data /app/prod_data
RUN chmod -R a-w /app/service.py /app/prod_data
USER ember
EXPOSE 7070
ENTRYPOINT ["python3", "-u", "/app/service.py", "7070"]
```

- Container: `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `mem_limit: 256m`, `pids_limit: 64`, `cpus`; không mount Docker socket/host path; chỉ expose 7070; mạng nội bộ hạn chế egress.
- systemd (nếu chạy binary trực tiếp): `User=ember`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `RestrictAddressFamilies=AF_INET AF_INET6`, `MemoryDenyWriteExecute=true`, `LimitNOFILE=64`, `TasksMax=32`, `ReadWritePaths=/var/lib/ember`.
- Giám sát: log kết nối/lệnh (không log token/flag); cảnh báo dấu hiệu `;`, `|`, `$(`, backtick, `..`, `/`, `\0`, `%x`, `{{`, `${`, dòng quá dài, auth fail liên tiếp; healthcheck bằng lệnh hợp lệ (`STATUS`).

### 4.12. Khung dispatch an toàn tham khảo

```python
ALLOWED_COMMANDS = {"HELP", "AUTH", "STATUS", "PRODUCE", "QUIT", "EXIT"}
PUBLIC_COMMANDS = {"HELP", "AUTH", "QUIT", "EXIT"}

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
        return "Commands: HELP | AUTH <token> | STATUS | PRODUCE <name> | QUIT"
    if cmd == "STATUS":
        return "status: ok"
    if cmd == "PRODUCE":
        if not NAME_RE.fullmatch(arg):
            return "ERR invalid name"
        return f"OUTPUT: producing {arg}"
    return "ERR"
```

- Mọi lệnh phải nằm trong allowlist; lệnh lạ trả lỗi chung.
- `AUTH` xử lý riêng bằng `hmac.compare_digest`; token sinh đủ ngẫu nhiên; không log token.
- Nếu xử lý C, kiểm tra kết quả `snprintf` trước khi dùng:

```c
char out[128];
int n = snprintf(out, sizeof(out), "producing %s", name);
if (n < 0 || (size_t)n >= sizeof(out)) {
    return ERR_TOO_LONG;
}
```

- Không đưa `line`/`arg` vào `printf` làm format string; luôn `printf("%s", ...)` hoặc `fputs`.

---

## 5. Mapping CWE/OWASP

| Lỗ hổng | CWE | Ghi chú |
|---|---|---|
| OS command injection | CWE-78 | Bỏ shell, allowlist, subprocess list |
| Argument injection | CWE-88 | Dùng `--`, chặn tham số bắt đầu `-` |
| Path traversal / file read | CWE-22 | Allowlist + realpath + `O_NOFOLLOW` |
| Code injection / eval | CWE-95 | Không eval/exec |
| SSTI | CWE-1336 | Template cố định |
| Format string | CWE-134 | `printf("%s", x)` |
| Insecure deserialization | CWE-502 | JSON schema thay pickle/yaml |
| Missing authentication | CWE-306 | Auth gate trung tâm |
| Improper authorization | CWE-285/639 | Kiểm tra quyền server-side |
| Buffer overflow | CWE-121/122/787 | API an toàn + bật bảo vệ binary |
| Race/TOCTOU/symlink | CWE-367/362/59 | Atomic, lock, fd, O_NOFOLLOW |
| Resource exhaustion/DoS | CWE-400/770 | Giới hạn dòng/timeout/thread |
| Info exposure | CWE-209/200 | Lỗi chung + log an toàn |
| Excessive data exposure (lateral) | CWE-200/522 | Least privilege, không lưu credential dư, hạn chế egress |

---

## 6. Ghi chú vận hành trong thi

- Khi có source Ember thật: grep trước `system`, `subprocess`, `popen`, `shell=True`, `eval`, `open`, `pickle`, `os.path.join`; đọc bảng lệnh/`HELP`; xác định lệnh nào không cần auth, lệnh nào đọc file/gọi chương trình.
- Ember có flag ATK: khi có exploit ổn định, đóng gói script chạy mỗi tick cho mọi đối thủ, nộp ngay qua `submit_flags.py` trước khi hết tick; không gửi payload làm crash service đối thủ.
- Phòng thủ: theo quy chế không tự sửa VM; giữ Ember UP, không để lộ flag/credential; ghi bằng chứng; đề xuất vá theo mục 4 gửi ticket/báo cáo.
- Không DoS/flood, không phá hoại dữ liệu đội khác (chỉ đọc flag), không tấn công hạ tầng giảng viên, không dùng AI trong giờ thi, không chia sẻ thông tin đề.
