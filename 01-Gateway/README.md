# Node 01 — Gateway (port 9200)

| Thuộc tính | Giá trị |
|---|---|
| Cổng | 9200 |
| Giao thức | HTTP/JSON |
| Vai trò | Đơn hàng — Initial Access |
| Vị trí kill-chain | Bước 1: cửa vào hệ thống |
| Flag tấn công | Không (node phi-offense) |
| SLA / Defense | Có tính; node phải UP và bị trừ nếu flag bị lấy (nếu có) |

Gateway là node phi-offense, không có flag để nộp. Trong A-D, Gateway chủ yếu dùng để hiểu luồng nghiệp vụ `order/ref/lot/stage`, tìm thông tin/credential/endpoint để đi tiếp Ember, Depot, Vault; đồng thời phải giữ node UP để tính SLA/Defense cho đội.

Tài liệu khai thác và mẫu script tấn công: `01-Gateway/Attack.md`.

---

## 1. Chức năng và vị trí trong hệ thống

- Nhận và quản lý đơn hàng qua HTTP/JSON: tạo, tra cứu, cập nhật đơn hàng.
- Là điểm khởi đầu của luồng nghiệp vụ; dữ liệu tại đây (`order`, `ref`, thông tin khách hàng, callback…) có thể được các node sau tham chiếu.
- Có thể có xác thực (API key/Bearer/JWT/basic/session) hoặc không; có thể gọi dịch vụ nội bộ khác qua webhook/callback/notification.

---

## 2. Trọng tâm phân tích source

- Danh sách route và method (GET/POST/PUT/PATCH/DELETE); route nào thiếu middleware xác thực.
- Schema JSON đầu vào; chỗ deserialize (`pickle`, `yaml.load`, `eval`, `__import__`).
- Middleware xác thực/phân quyền; cách kiểm tra chủ sở hữu đơn hàng; lưu session/token ở đâu.
- Truy vấn DB (SQL/NoSQL): nối chuỗi hay tham số hoá; xử lý `id`, `ORDER BY`, `LIMIT`.
- Chỗ đọc/ghi file, render template, gọi URL ngoài, gọi subprocess/shell.
- Nơi lưu flag và secret; route/lệnh nào chạm tới dữ liệu đó.
- Cấu hình Dockerfile/compose: user chạy, biến môi trường, volume, mạng nội bộ.

---

## 3. Kỹ thuật kiểm tra và khai thác thường gặp

| Nhóm lỗ hổng | Dấu hiệu trong source | Cách kiểm tra |
|---|---|---|
| Missing auth / IDOR | Route thiếu middleware; check `order_id` không kiểm tra chủ sở hữu | Gọi route không token; đổi `/orders/1` → `/orders/2` |
| Mass assignment | Gán thẳng JSON vào model (`Order(**data)`) | Thêm field `role`, `status`, `price`, `owner_id` vào body |
| SQL injection | Chuỗi SQL nối input (`f"SELECT ... WHERE id = {oid}"`) | Thử `'`, `--`, `UNION SELECT` trên query param/body |
| NoSQL injection | Query nhận JSON object | Gửi `{"$ne": null}` thay cho chuỗi ở field lọc/đăng nhập |
| Command injection | `os.system`, `subprocess(..., shell=True)` với field đơn hàng | Field `note/ref`: `; id`, `$(id)`, backtick |
| SSRF | Server fetch URL do client gửi (webhook/callback/avatar) | Trỏ tới `127.0.0.1`, dải nội bộ, metadata |
| Path traversal | `open(base + name)` không chuẩn hoá | `../`, đường dẫn tuyệt đối, encoded |
| SSTI | Render template từ input (Jinja2, Mako) | `{{7*7}}`, `${7*7}` |
| JWT/session yếu | Không verify chữ ký, `alg: none`, secret đoán được | Sửa payload, thử `alg=none`, brute secret yếu |
| Deserialization | `pickle.loads`, `yaml.load` trên body | Gửi payload đặc biệt ở endpoint nhận dữ liệu tuỳ ý |
| Verbose error/debug | Stack trace, endpoint debug, `/actuator`, `/docs` mở | Gọi thử endpoint debug, xem lỗi 500 |
| Race condition/logic | Check rồi update không khoá; tin giá/trạng thái client | Gửi request song song; sửa `price/status` |
| DoS đầu vào | Không giới hạn body, JSON lồng sâu, upload lớn | Gửi body lớn/dị dạng trên local trước |

Lưu ý khi kiểm tra đội khác: chỉ gửi payload gọn, không làm sập service (vi phạm điều 3 quy chế). Ưu tiên kiểm tra các lỗi đọc dữ liệu/chiếm quyền không phá huỷ.

---

## 4. Hướng dẫn vá và hardening chi tiết

### 4.1. Xác thực và phân quyền theo object (CWE-306, CWE-639, CWE-862)

Mọi route nhạy cảm phải qua middleware xác thực; phân quyền kiểm tra ở server theo từng object; không nhận `role`/`is_admin` từ client.

```python
def require_auth(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        user = verify_token(request.headers.get("Authorization", ""))
        if not user:
            abort(401, "unauthorized")
        g.user = user
        return fn(*a, **kw)
    return wrapper

@app.get("/orders/<int:oid>")
@require_auth
def get_order(oid):
    order = db.get_order(oid)
    if not order or order.owner_id != g.user.id:
        abort(404, "not found")
    return order.to_public_dict()
```

- Chỉ để công khai các route thật sự cần (`/health`, đăng nhập); còn lại mặc định yêu cầu auth.
- Trả `404` khi không có quyền với object để tránh dò ID; dùng ID khó đoán (UUID/ULID) nếu có thể.
- Response chỉ trả các field cần thiết, không trả secret/token/internal field.

### 4.2. Chống mass assignment (CWE-915)

Dùng DTO/schema allowlist; từ chối field lạ; gán từng field; field nhạy cảm do server tự set.

```python
ALLOWED = {"ref", "item"}
if not isinstance(data, dict) or set(data) != ALLOWED:
    return jsonify(error="bad request"), 400
if not REF_RE.fullmatch(data["ref"]) or not ITEM_RE.fullmatch(data["item"]):
    return jsonify(error="bad request"), 400
order = Order(ref=data["ref"], item=data["item"], owner_id=current_user.id,
              status="new", price=None)
```

- Với Pydantic: `ConfigDict(extra="forbid")`; không dùng `**kwargs` bừa.
- Không cho client set `status`, `price`, `role`, `owner_id`.

### 4.3. Chống SQLi / NoSQLi (CWE-89, CWE-943)

```python
rows = con.execute("SELECT id, ref, item FROM orders WHERE id = ?", (oid,)).fetchall()
```

- Validate `id` là số nguyên (`^[0-9]{1,12}$`).
- Không cho client chọn tên bảng/cột/ORDER BY; nếu cần sort/filter thì allowlist hằng số.
- NoSQL: ép kiểu string cho field lọc/đăng nhập, từ chối object; kiểm tra `isinstance(x, str)`.

### 4.4. Chống SSRF (CWE-918)

Không cho client cung cấp URL tuỳ ý; nếu bắt buộc phải có allowlist domain, chặn dải nội bộ/metadata, tắt redirect, giới hạn timeout và dung lượng.

```python
import ipaddress, socket, urllib.parse, requests
ALLOWED_HOSTS = {"partner.example.com"}
BLOCKED_NETS = [ipaddress.ip_network(x) for x in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::1/128", "fc00::/7", "fe80::/10", "::ffff:0:0/96",
)]

def safe_fetch(url: str) -> bytes:
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https"):
        raise ValueError("scheme not allowed")
    if u.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    ip = ipaddress.ip_address(socket.gethostbyname(u.hostname))
    if any(ip in net for net in BLOCKED_NETS):
        raise ValueError("private address blocked")
    r = requests.get(url, timeout=3, allow_redirects=False, stream=True)
    data = r.raw.read(1024 * 64 + 1)
    if len(data) > 1024 * 64:
        raise ValueError("response too large")
    return data
```

- Không gửi kèm credential nội bộ; không để SSRF chạm `imds` hoặc hạ tầng phụ trợ.

### 4.5. Command injection, path traversal, SSTI, deserialization

- **Command injection:** không dùng `os.system`/`shell=True`/`popen`/`eval`; dùng `subprocess.run([...], shell=False, timeout=2)`; allowlist tham số.
- **Path traversal:** dùng ID ánh xạ nội bộ thay tên file; nếu buộc dùng tên: allowlist `^[A-Za-z0-9_.-]{1,64}$` (không cho `..`), `realpath` + `commonpath` containment, chặn symlink, `O_NOFOLLOW`. Upload lưu ngoài webroot, tên do server sinh, giới hạn dung lượng/loại file.
- **SSTI/XSS/format string:** không render template từ input; template cố định + autoescape; API JSON đặt `Content-Type: application/json`, `X-Content-Type-Options: nosniff`; C dùng `printf("%s", buf)`.
- **Deserialization:** chỉ `json.loads` với schema; không dùng `pickle.loads`, `yaml.load`, `jsonpickle`, `marshal`; nếu cần YAML thì `yaml.safe_load` và vẫn validate schema.

### 4.6. JWT, session, cookie (CWE-287, CWE-347, CWE-614)

- JWT: cố định thuật toán cho phép (`algorithms=["HS256"]` hoặc RS256), không chấp nhận `alg: none`; kiểm tra `exp`, `nbf`, `iss`, `aud`; secret mạnh lấy từ env.
- Session token: sinh bằng `secrets.token_urlsafe(32)`, lưu hash server-side, hết hạn, thu hồi khi logout; rate limit đăng nhập.
- Cookie: `HttpOnly`, `Secure`, `SameSite=Strict/Lax`; CSRF token nếu dùng cookie auth.
- So sánh secret bằng `hmac.compare_digest`; hash mật khẩu bằng bcrypt/argon2.

### 4.7. Rò rỉ thông tin và xử lý lỗi (CWE-209, CWE-200)

- Client chỉ nhận `{"error": "bad request"}`, `{"error": "not found"}`, `{"error": "internal error"}`; không trả stack trace, tên bảng, đường dẫn file, SQL query.
- Tắt debug mode; không expose `/docs`, `/openapi.json`, `/actuator`, `/metrics`, `/debug` nếu không cần; ẩn `Server` header.
- Log chi tiết phía server vào file quyền hẹp; che secret/flag; không log toàn bộ body nhạy cảm.

### 4.8. Chống race condition và lỗi logic (CWE-362, CWE-840)

- Server tự tính `price`, `total`, `status`; không tin dữ liệu client.
- Transaction + ràng buộc UNIQUE + khoá lạc quan (`version`) cho cập nhật; idempotency key cho tạo đơn.
- Validate `order/ref` theo regex + độ dài; kiểm tra invariant (tổng tiền, số lượng ≥ 0, trạng thái chuyển hợp lệ).

### 4.9. Chống DoS đầu vào (CWE-400, CWE-770)

- Giới hạn `Content-Length` (ví dụ ≤ 4096 bytes cho JSON), từ chối ngay nếu vượt; timeout đọc/ghi; giới hạn số worker/kết nối.
- Bắt mọi exception trong handler, trả lỗi chung, không làm sập worker; trả 404/405 gọn cho method/path lạ.
- Rate limit theo IP ở mức tiết chế để không ảnh hưởng vận hành hợp lệ.

### 4.10. Hardening triển khai

```dockerfile
FROM python:3.12-slim
RUN useradd --system --create-home --uid 10002 gateway
WORKDIR /app
COPY --chown=root:root app.py /app/
RUN chmod a-w /app/app.py
USER gateway
EXPOSE 9200
ENTRYPOINT ["python3", "-u", "/app/app.py"]
```

- Chạy framework bằng gunicorn/uvicorn với `--workers 2 --timeout 10`; không `debug=True`/reload.
- Container: `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `mem_limit`, `pids_limit`, `cpus`.
- Không mount Docker socket/host path; chỉ expose cổng 9200; hạn chế egress tới mạng nội bộ/metadata/Internet nếu không cần.
- Secret qua env/file quyền hạn chế; không hardcode trong image/compose.
- Log request (IP, method, path, status, thời lượng) không chứa token/body nhạy cảm; cảnh báo nhiều 401/400, path chứa `..`, input chứa `'`, `--`, `;`, `{{`, body quá lớn; healthcheck `/health` định kỳ.

### 4.11. Mẫu triển khai an toàn tổng hợp

Schema Pydantic chặt (từ chối field lạ), verify JWT cố định thuật toán, đường dẫn file kiểm tra containment:

```python
import os
import jwt
from pydantic import BaseModel, ConfigDict, constr

class OrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ref: constr(pattern=r"^ORD-[0-9]{4,12}$")
    item: constr(pattern=r"^[A-Za-z0-9 _-]{1,64}$")

def verify_jwt(token: str, secret: str) -> dict:
    return jwt.decode(
        token, secret, algorithms=["HS256"],
        options={"require": ["exp", "iat"]},
    )

INVOICE_DIR = os.path.realpath("/app/invoices")

def safe_invoice_path(order_id: int) -> str:
    if not isinstance(order_id, int) or order_id < 0:
        raise ValueError("invalid id")
    path = os.path.realpath(os.path.join(INVOICE_DIR, f"{order_id}.pdf"))
    if os.path.commonpath([INVOICE_DIR, path]) != INVOICE_DIR:
        raise ValueError("invalid path")
    return path
```

Nguyên tắc bổ sung:
- Khi kiểm tra SSRF bằng hostname, nên resolve IP tại thời điểm kết nối và chặn dải nội bộ tại tầng socket/egress (tránh DNS rebinding); không dùng redirect.
- Mọi exception bất ngờ trong handler trả `500 {"error":"internal error"}`; log chi tiết ở server kèm request id để điều tra.
- Giới hạn kích thước header/body, số kết nối và thời gian xử lý ở tầng server/reverse proxy.
- Khi trả danh sách đơn hàng, chỉ trả các field an toàn của chính user hiện tại; không trả metadata nội bộ.

---

## 5. Mapping CWE/OWASP

| Lỗ hổng | CWE | OWASP Top 10 (2021) |
|---|---|---|
| Missing auth | CWE-306 | A01 Broken Access Control |
| IDOR / object-level authz | CWE-639 | A01 |
| Mass assignment | CWE-915 | A08 Software & Data Integrity |
| SQL injection | CWE-89 | A03 Injection |
| NoSQL injection | CWE-943 | A03 |
| SSRF | CWE-918 | A10 SSRF |
| Command injection | CWE-78 | A03 |
| Path traversal | CWE-22 | A01 |
| SSTI | CWE-1336 | A03 |
| Insecure deserialization | CWE-502 | A08 |
| JWT/session yếu | CWE-287/347/614 | A07 Identification & Auth Failures |
| Info exposure qua lỗi | CWE-209/200 | A05 Security Misconfiguration |
| Race condition/logic | CWE-362/840 | A04 Insecure Design |
| Resource exhaustion | CWE-400/770 | A05/A04 |

---

## 6. Ghi chú vận hành trong thi

- Khi có source Gateway thật: đọc route, middleware auth, chỗ nhận JSON, chỗ gọi DB/URL/file; tìm endpoint nội bộ/webhook để hiểu luồng `order → ref → lot → stage`.
- Gateway không có flag ATK: không dành quá nhiều thời gian săn flag ở Gateway đội khác; dùng thông tin thu được để đi tiếp các node sau hoặc làm bằng chứng báo cáo.
- Phòng thủ: theo quy chế không tự sửa VM; giữ service UP, không để lộ secret/flag qua Gateway, ghi log bằng chứng; đề xuất vá theo mục 4 gửi qua ticket/báo cáo.
- Không tấn công hạ tầng giảng viên/`imds`/scoreboard; không DoS; không dùng AI trong giờ thi; không chia sẻ thông tin đề ra ngoài.
