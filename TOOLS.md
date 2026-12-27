# Công cụ và tài nguyên tham khảo cho WannaGame Redline A-D

Tài liệu nội bộ của đội, liệt kê công cụ và repo GitHub phổ biến trong các cuộc thi Attack-Defense/CTF, cách cài đặt trong môi trường WSL2 và các lệnh tra cứu nhanh. Mọi công cụ chỉ được dùng đúng phạm vi quy chế: 4 cổng service của các đội, scoreboard và cổng submission.

> **Giới hạn bắt buộc:** không sử dụng bất kỳ công cụ, mô hình AI/LLM/chatbot/trợ lý mã nguồn AI nào trong giờ thi, kể cả tính năng AI tích hợp trong Docker Desktop (Ask Gordon), IDE, trình duyệt hay mô hình chạy cục bộ. Không dùng công cụ DoS/flood/brute-force gây tải; không quét hạ tầng ngoài phạm vi; không gửi payload ghi/xoá/restart service đối thủ.

---

## 1. Nguyên tắc sử dụng công cụ

- Ưu tiên script Python tự viết gọn, chủ động; công cụ đóng gói chỉ hỗ trợ từng phần.
- Kiểm tra payload trên môi trường local trước khi gửi tới đội khác.
- Chỉ đọc flag từ service đối thủ; không sửa/xoá dữ liệu, không làm service đối thủ crash hoặc treo.
- Giới hạn tần suất gửi request; không scan toàn dải, không flood cổng submission.
- Không tải/git clone tuỳ tiện trong giờ thi; chuẩn bị đầy đủ công cụ từ trước.

---

## 2. Công cụ theo nhóm

### 2.1. Khám phá và tương tác mạng

| Tool | Dùng để | Ghi chú |
|---|---|---|
| `nc` (netcat-openbsd) | Kết nối TCP thủ công | `nc -v 10.60.N.10 7070` |
| `socat` | Kết nối TCP linh hoạt, chuyển tiếp byte thô | Hữu ích khi cần gửi/nhận raw byte |
| `curl` / `httpie` (`http`) | Gọi HTTP/JSON cho Gateway | `curl -i`, `-X POST -H 'Content-Type: application/json' -d ...` |
| `jq` | Format và lọc JSON trả về | `curl ... \| jq .` |
| `python3` + `socket` | Client TCP dòng lệnh tự viết | Dùng `scripts/tcp_cli.py` nếu cần nhanh |
| **pwntools** | Tương tác TCP ổn định theo prompt, làm việc với binary/ELF | `pip install pwntools` |
| `tmux` | Chia nhiều session làm việc song song | Nên dùng khi chạy nhiều script cùng lúc |
| `tcpdump` / `tshark` | Bắt gói tin debug giao thức (local) | Không bắt gói ngoài phạm vi |

### 2.2. Gateway — HTTP/JSON (9200)

| Tool | Dùng để |
|---|---|
| **Burp Suite Community** | Chỉnh sửa request, Repeater, kiểm tra tham số |
| **OWASP ZAP** | Proxy/quét thụ động endpoint |
| `ffuf` / `gobuster` / `feroxbuster` | Fuzz đường dẫn/endpoint/param với wordlist nhỏ, tốc độ chậm |
| `sqlmap` | Kiểm tra SQL injection ở mức thấp, tránh gây tải |
| `commix` | Kiểm tra command injection |
| `jwt_tool` | Phân tích/kiểm tra JWT (`alg:none`, secret yếu) |
| Python `requests` | Viết script kiểm tra nhanh |
| `httpie` | Gửi request HTTP từ terminal |

### 2.3. Ember / Depot / Vault — TCP (7070 / 9003 / 61551)

| Tool | Dùng để |
|---|---|
| **pwntools** | `remote(host, port)`, gửi/nhận theo prompt, tương tác ổn định |
| `nc` / `socat` | Thăm dò banner, gửi lệnh thủ công |
| Python `socket` + `struct` | Client cho protocol dạng text hoặc binary |
| `xxd` / `hexdump` | Xem byte thô khi protocol binary |
| `strace` / `ltrace` | Theo dõi syscall/library call khi chạy binary local |
| `strings` | Tìm chuỗi ẩn, thông báo lỗi, đường dẫn trong binary |

### 2.4. Reverse Engineering và binary

| Tool | Dùng để |
|---|---|
| `file`, `strings`, `binwalk` | Nhận dạng file, tìm chuỗi, kiểm tra packer |
| `checksec` | Kiểm tra NX/PIE/canary/RELRO |
| `readelf`, `objdump` | Header, section, disassembly (`objdump -d -M intel`) |
| **Ghidra** | Decompile binary, đọc logic mã hoá/giải mã, tìm lỗ hổng |
| **radare2 / rizin / Cutter** | Phân tích, disassemble, decompile |
| **gdb + pwndbg/GEF** | Debug, phân tích crash, tìm offset overflow |
| **pwntools** (cyclic, ROP, ELF) | Tìm offset, ROP chain, tương tác |
| `ROPgadget` / `ropper` / `one_gadget` | Tìm gadget khi khai thác memory corruption |
| `strace` | Theo dõi syscall của binary (mở file, exec) |
| **CyberChef** (offline) | Decode/encode nhanh: base64, hex, XOR, mã hoá đơn giản |
| Python + `xxd` | Tự viết script giải mã khi thuật toán đơn giản |

### 2.5. Quan sát, ghi bằng chứng, báo cáo

| Tool | Dùng để |
|---|---|
| `docker logs -f <container>` | Xem log 4 node local |
| `docker compose ps` | Trạng thái cụm local |
| `docker exec -it <container> sh` | Kiểm tra bên trong container local |
| `script` / `asciinema` | Ghi lại terminal session làm bằng chứng |
| Snipping Tool / ShareX / Flameshot | Chụp ảnh màn hình bằng chứng |
| `tee` | Lưu output quan trọng ra file |
| Markdown editor / git | Ghi chú timeline, quản lý script nội bộ (không push công khai) |

### 2.6. Script có sẵn trong thư mục `scripts/`

| Script | Chức năng |
|---|---|
| `submit_flags.py` | Nộp flag tới `10.201.0.1:6666`, tự loại trùng, giãn cách nhẹ, in phản hồi |
| `check_cluster.py` | Gọi `/health` và `/e2e` của cụm local `http://127.0.0.1:8090` |
| `tcp_cli.py` | Client TCP dòng lệnh để khám phá service local |

`check_cluster.py` chỉ hỗ trợ quan sát; log JSON có `RECOGNIZED=YES` để nộp Recovery phải lấy từ checker chính thức trong gói đề.

---

## 3. Repo GitHub tham khảo

### 3.1. Tương tác TCP và khai thác service

| Tool | GitHub | Dùng cho |
|---|---|---|
| pwntools | https://github.com/Gallopsled/pwntools | Client TCP mạnh, ELF/ROP, cyclic offset |
| pwninit | https://github.com/io12/pwninit | Patch binary/ld/libc khi làm pwn |
| patchelf | https://github.com/NixOS/patchelf | Đổi interpreter/rpath cho binary |
| httpie | https://github.com/httpie/cli | Gọi HTTP/JSON từ terminal |
| mitmproxy | https://github.com/mitmproxy/mitmproxy | Proxy/sửa request HTTP |
| tcpdump | https://github.com/the-tcpdump-group/tcpdump | Bắt gói debug giao thức |
| Wireshark | https://github.com/wireshark/wireshark | Phân tích gói tin |

### 3.2. Web / Gateway

| Tool | GitHub | Dùng cho |
|---|---|---|
| ffuf | https://github.com/ffuf/ffuf | Fuzz endpoint/param/wordlist |
| gobuster | https://github.com/OJ/gobuster | Fuzz thư mục/endpoint |
| feroxbuster | https://github.com/epi052/feroxbuster | Fuzz đệ quy (dùng tiết chế) |
| sqlmap | https://github.com/sqlmapproject/sqlmap | Kiểm tra SQL injection |
| commix | https://github.com/commixproject/commix | Kiểm tra command injection |
| jwt_tool | https://github.com/ticarpi/jwt_tool | Kiểm tra JWT (`alg:none`, secret yếu) |
| OWASP ZAP | https://github.com/zaproxy/zaproxy | Proxy/quét thụ động |
| SecLists | https://github.com/danielmiessler/SecLists | Wordlist cho fuzz |
| PayloadsAllTheThings | https://github.com/swisskyrepo/PayloadsAllTheThings | Cheat sheet payload các loại lỗi |
| HackTricks | https://github.com/HackTricks-wiki/hacktricks | Wiki kỹ thuật khai thác |

### 3.3. Reverse Engineering và binary

| Tool | GitHub | Dùng cho |
|---|---|---|
| Ghidra | https://github.com/NationalSecurityAgency/ghidra | Decompile binary |
| radare2 | https://github.com/radareorg/radare2 | Disassemble/phân tích binary |
| rizin | https://github.com/rizinorg/rizin | CLI phân tích binary |
| Cutter | https://github.com/rizinorg/cutter | GUI cho rizin |
| pwndbg | https://github.com/pwndbg/pwndbg | Plugin gdb debug pwn |
| GEF | https://github.com/hugsy/gef | Plugin gdb khác |
| checksec.sh | https://github.com/slimm609/checksec.sh | Kiểm tra NX/PIE/canary/RELRO |
| ROPgadget | https://github.com/JonathanSalwan/ROPgadget | Tìm gadget ROP |
| Ropper | https://github.com/sashs/Ropper | Tìm gadget/ROP chain |
| one_gadget | https://github.com/david942j/one_gadget | Tìm one-gadget trong libc |
| binwalk | https://github.com/ReFirmLabs/binwalk | Nhận dạng file/packer/embedded |
| Detect It Easy | https://github.com/horsicq/Detect-It-Easy | Nhận dạng file/packer/compiler |
| CyberChef | https://github.com/gchq/CyberChef | Decode/encode |
| angr | https://github.com/angr/angr | Symbolic execution (nâng cao) |
| Frida | https://github.com/frida/frida | Dynamic instrumentation (nâng cao) |

### 3.4. Tổng hợp tài nguyên

| Repo | Link | Nội dung |
|---|---|---|
| awesome-ctf | https://github.com/apsdehal/awesome-ctf | Danh sách tool/học liệu CTF |
| awesome-pentest | https://github.com/enaqx/awesome-pentest | Danh sách tool pentest |
| ctf-tools | https://github.com/zardus/ctf-tools | Script cài nhanh bộ tool CTF |

---

## 4. Cài đặt trong WSL2 (Ubuntu)

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv \
  netcat-openbsd socat curl httpie jq nmap tcpdump \
  gdb strace ltrace binutils file binwalk xxd \
  git tmux gcc make ruby

python3 -m pip install --user --break-system-packages \
  pwntools requests

# pwndbg (tuỳ chọn)
git clone https://github.com/pwndbg/pwndbg ~/pwndbg && cd ~/pwndbg && ./setup.sh
```

- Ghidra: tải bản release và JDK 17/21 từ trang chính thức, giải nén và chạy trực tiếp.
- Burp Suite Community, ZAP, CyberChef: cài trên Windows hoặc chạy bản JAR với Java.
- Kiểm tra nhanh: `python3 -c "import pwn; print(pwn.__version__)"`, `gdb --version`, `checksec --help`, `cloudflared --version`.

---

## 5. Lệnh tra cứu nhanh

```bash
# Gateway
curl -sS -i http://10.60.1.10:9200/
curl -sS -i -X POST http://10.60.1.10:9200/orders \
  -H 'Content-Type: application/json' -d '{"...":"..."}' | jq .

# TCP service
python3 scripts/tcp_cli.py 10.60.1.10 7070 --send HELP
python3 scripts/tcp_cli.py 10.60.1.10 61551
nc -v 10.60.1.10 61551

# pwntools
python3 - <<'EOF'
from pwn import *
context.log_level = 'info'
io = remote('10.60.1.10', 7070)
io.sendlineafter(b'>', b'HELP')
print(io.recvrepeat(1).decode('utf-8', 'replace'))
io.close()
EOF

# Binary / reverse
file redline.bin
strings -n 6 redline.bin | head -100
checksec --file=redline.bin
readelf -h redline.bin
objdump -d -M intel redline.bin | less
strace -f -s 200 ./redline.bin

# Cụm local
docker compose ps
docker compose logs -f
python3 scripts/check_cluster.py --once

# Nộp flag
python3 scripts/submit_flags.py --flag 'W1{...}'
python3 scripts/submit_flags.py --file flags.txt
```

---

## 6. Giới hạn sử dụng công cụ trong giờ thi

| Nhóm | Ví dụ | Lý do không được dùng |
|---|---|---|
| AI/LLM/chatbot | ChatGPT, Claude, Gemini, Copilot, Cursor, Docker AI (Ask Gordon), Ollama/local LLM, AI extension | Quy chế cấm tuyệt đối dưới mọi hình thức |
| DoS/flood/brute-force tải cao | hping3, slowloris, `ab`/`wrk` tải lớn, hydra chạy ồ ạt | Gây quá tải, spam, dễ làm chết service đối thủ |
| Quét toàn diện ầm ĩ | nmap full-port + NSE nặng, masscan toàn dải, nikto ồ ạt | Có thể gây tải/crash; chỉ cần đúng 4 cổng đã biết của các đội |
| Tấn công hạ tầng | quét `10.201.0.1`, OpenVPN/Cloudflare, controller, DB | Cấm theo quy chế |
| Phá hoại/sửa đổi | exploit ghi/xoá dữ liệu, kill/restart service, sửa config | Cấm; chỉ được thu thập flag |
