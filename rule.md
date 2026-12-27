Chào các bạn,

Kỳ thi Thực hành Cơ chế hoạt động của mã độc diễn ra từ 08:00 đến 11:30, thứ Hai, ngày 28/12/2026 (giờ Việt Nam). Các bạn vui lòng có mặt trực tuyến trước 08:00 và đọc bản quy chế 5 trang đính kèm. Bản ngày 27/12/2026 thay thế bản ngày 26/12.

Chuẩn bị trước giờ thi
Cài OpenVPN Community trên Windows hoặc OpenVPN Connect/OpenVPN trên macOS, Linux. Cài thêm cloudflared chính thức bản 2026.12.2 và Docker Engine hoặc Docker Desktop.
07:15 — Mỗi bạn sẽ nhận hồ sơ VPN cá nhân qua email riêng. Dùng đúng hồ sơ của mình, kết nối VPN và Cloudflare Access, sau đó kiểm tra bảng điểm FAUST (http://10.201.0.1:18083/competition/scoreboard/) và SSH vào VM của đội mình. Không chia sẻ hồ sơ VPN.
08:00 — Các đội sẽ nhận gói WannaGame-Redline-recovery.zip qua email riêng. Làm theo README.txt trên máy cá nhân hoặc môi trường được chỉ định.
Nếu dùng Mac chip Apple Silicon, hãy đặt DOCKER_DEFAULT_PLATFORM=linux/amd64 khi build và chạy cụm Recovery. Tệp redline.bin cần môi trường Linux x86-64 hoặc giả lập tương thích.

Lịch thi ngày 28/12
Giờ Việt Nam	Nội dung
08:00 – 08:45	Recovery · Khôi phục hệ thống trong 45 phút đầu
08:45 – 09:00	Late Recovery · Điểm giảm dần theo thời gian nộp
09:00 – 10:50	Attack-Defense pha 1 · 10 round, mỗi round 10 phút thi và 1 phút nghỉ
10:50 – 11:26	Attack-Defense pha 2 · 6 round, mỗi round 5 phút thi và 1 phút nghỉ
11:26 – 11:30	Chốt và công bố kết quả
Những quy định cần lưu ý
Recovery. Khôi phục cả 4 dịch vụ trên máy cá nhân hoặc môi trường được chỉ định. Không triển khai trên VM đội và không tấn công đội khác trong giai đoạn này. Nộp log JSON của checker có dòng RECOGNIZED=YES cùng flag Recovery qua kênh giảng viên thông báo. Máy chủ phải nhận minh chứng hợp lệ trước 09:00. Giảng viên có thể xác nhận sau mốc này. Nếu sửa minh chứng hoặc flag khi đang chờ, hệ thống tính giờ nộp mới.

Bốn dịch vụ trên VM đội bị khóa khi bắt đầu Recovery. Giảng viên mở khóa sau khi xác nhận minh chứng. Chậm nhất 08:58, hệ thống tự mở các dịch vụ còn lại để chuẩn bị cho A-D. Mốc này không thay đổi hạn nộp. Đội được mở khóa hỗ trợ hoặc thiếu minh chứng hợp lệ đúng hạn nhận 0 điểm Recovery.

Attack-Defense. Mỗi flag chỉ có giá trị trong round phát hành. Nộp từng flag trên một dòng qua TCP 10.201.0.1:6666 từ VPN được cấp. Điểm tấn công học phần tính trên Ember, Depot và Vault, tối đa 288 flag. Gateway vẫn phải hoạt động để tính SLA và Defense.

Điểm học phần gồm Recovery (4 điểm), SLA (2 điểm), ATK (2 điểm) và báo cáo ứng cứu sự cố (2 điểm). Điểm Recovery được quy đổi riêng, không cộng vào tổng FAUST. Xem mục 1.5 trong PDF để biết cách tính điểm và ngoại lệ SLA khi chuyển pha.

Nghiêm cấm sử dụng AI, LLM, chatbot và trợ lý lập trình AI dưới mọi hình thức, kể cả chạy cục bộ. Không can thiệp hạ tầng quản trị, tấn công ngoài phạm vi thi hay chia sẻ công khai flag, khóa, mã nguồn hoặc thông tin đăng nhập.

Hỗ trợ — Tham gia Discord WannaGame Redline. Khi gặp sự cố về đề thi, VPN, hệ thống hoặc bảng điểm, hãy mở ticket riêng để liên hệ giảng viên. Không đăng chi tiết kỹ thuật lên kênh chung.

Chúc các bạn thi tốt!

Trân trọng,
Giảng viên Nghi Hoàng Khoa

