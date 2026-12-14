# BinScan — Hướng dẫn tiếng Việt

BinScan là MCP server chạy trên máy của bạn, đọc tệp và lưu bằng chứng theo dự án. Không chỉnh sửa mã thực thi, không chạy tệp đầu vào. Phần lõi không cần Java, Python, tài khoản dịch vụ hoặc khóa API.

**Bản 1.0.0:** phần lõi ổn định gồm giao tiếp MCP, phân tích tĩnh, quản lý dự án, bằng chứng, bộ nhớ mẫu/quy trình và xử lý job. Engine ngoài phụ thuộc phiên bản; chẩn đoán thiết bị thật vẫn ở mức thử nghiệm. Khi nâng cấp từ RC, dừng server, sao lưu `.binscan` và `BINSCAN_HOME`, cài bản mới và giữ nguyên đường dẫn dữ liệu. Nếu kết quả thiếu checksum hoặc bị thay đổi, chạy lại phân tích để tạo kết quả mới. Job bị gián đoạn không tự chạy lại.

## Cài đặt

Cài Node.js 24.14 trở lên kèm npm. Giải nén gói mã nguồn vào thư mục riêng; mở PowerShell tại nơi có `package-lock.json` và chạy:

```powershell
$env:BINSCAN_HOME='D:\BinScanData'
npm ci --ignore-scripts
npm run setup
npm run doctor -- full
npm test
```

Đổi ổ đĩa theo máy. Trên Linux, thay dòng đầu bằng `export BINSCAN_HOME="$HOME/.local/share/binscan"`. Nếu bỏ qua, dữ liệu nằm ở `~/.binscan-data`. Biến môi trường chỉ có hiệu lực trong phiên terminal hiện tại; giữ cùng giá trị khi cấu hình client và chạy các lệnh quản trị.

`setup` không ghi đè config cũ. Chép riêng mục `binscan` từ JSON lệnh in ra vào `mcpServers` của client. Nếu dùng Pi có phần mở rộng MCP tương thích, sửa `mcp.json`, giữ nguyên các mục khác, `/reload` hoặc khởi động lại, rồi xem `pi mcp list`. Không cần chạy server riêng. Nếu chạy thủ công `node scripts/binscan.mjs serve`, việc chờ stdin là bình thường.

## Dùng thử

1. Tạo thư mục trống, ví dụ `D:\Demo`. Gọi `project({"root":"D:/Demo"})` trong MCP client.
2. Chép tệp tự tạo vào `D:\Demo\.binscan\inputs`. Không đặt dữ liệu vào mã nguồn BinScan.
3. Gọi `triage({"name":"demo.js"})`, `binary_view({"name":"demo.js","length":32})`, `web({"name":"demo.js"})`, `pattern({"name":"demo.js"})`. Các đề xuất chỉ có tính tham khảo.
4. Gọi lại `web` để kiểm tra `reused:true`. Dùng `result` với `ref` và `limit:8000` để đọc tiếp. `report({})` tạo báo cáo Markdown trong dự án.
5. Khi có job, dùng `jobs({})` lấy mã, rồi `jobs({"job_id":"..."})`. Nếu `scanned` là `null`, engine chưa báo số chính xác. Không coi đó là 0.

## Bật engine tùy chọn

Mở `BINSCAN_HOME/config/tools.json`. Mỗi mục có `path`, `enabled`, `version`, `role`; một số có `requires` hoặc `sha256`. Đường dẫn tương đối tính từ `BINSCAN_HOME`, không phải thư mục mã nguồn. Không ghi mật khẩu vào file. Cài đúng engine hỗ trợ định dạng cần dùng từ [nguồn chính thức](providers.md), kiểm tra checksum, bật cả các phụ thuộc rồi chạy `npm run doctor -- standard` và khởi động lại MCP. `disabled` là bình thường nếu chỉ dùng lõi. Không có cơ chế tự tải hoặc tự nâng cấp engine.

**Riêng tư:** `.binscan` và `BINSCAN_HOME` có thể chứa dữ liệu nhạy cảm. Dùng thư mục dữ liệu riêng cho từng khách hàng, không đưa cache, snapshot hay tệp thật lên GitHub. Công cụ không tự gửi mẫu đến LLM; MCP client của bạn có thể gửi kết quả. Không mở workspace từ nguồn không tin cậy.

[Danh sách 27 tool](../README.md) · [Nguồn tham khảo](references.md) · [Bảo mật](../SECURITY.md)