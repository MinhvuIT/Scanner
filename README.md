# HocSOC - Công cụ quét mạng

Bộ script Python hỗ trợ kiểm kê thiết bị trong mạng cục bộ, quét cổng/dịch vụ bằng Nmap và chuyển kết quả XML sang JSON để phân tích tiếp.

## Yêu cầu

- Python 3
- Nmap đã cài đặt và gọi được từ `PATH` (kiểm tra bằng `nmap --version`)
- Chỉ sử dụng trên thiết bị và mạng bạn sở hữu hoặc được cho phép kiểm thử

Các script chỉ dùng thư viện có sẵn của Python, không cần cài thêm package Python.

## Các chương trình

| Tệp | Chức năng |
| --- | --- |
| `scanner.py` | Quét dịch vụ của một máy bằng Nmap, xuất XML và văn bản thường. Nếu không truyền địa chỉ, script dùng `192.168.1.131`. |
| `network_scanner.py` | Dò máy đang hoạt động trong một dải mạng, quét cổng/dịch vụ và in báo cáo. Script chạy các Nmap `vuln` NSE script trên máy được quét, ngoại trừ địa chỉ router được cấu hình trong mã. |
| `analyst.py` | Đọc kết quả XML của Nmap, in các cổng mở và ghi danh sách dịch vụ ra JSON. |

## Cách sử dụng

Mở terminal tại thư mục dự án. Trên Windows, có thể gọi `python` hoặc `py` tùy cấu hình Python.

### Quét một máy

```powershell
python scanner.py <IP-duoc-phep>
```

Kết quả được ghi vào `results/scan_result.xml` và `results/scan_result.txt`. Thư mục `results` cần tồn tại trước khi chạy script này.

### Dò và kiểm kê một dải mạng được ủy quyền

```powershell
python network_scanner.py <CIDR-duoc-phep>
```

Ví dụ định dạng CIDR: `192.168.1.0/24`. Script dò host trước, sau đó quét tối đa 200 cổng phổ biến trên từng host; với router được liệt kê trong `ROUTER_IPS`, script chỉ quét 50 cổng phổ biến và không chạy nhóm NSE `vuln`. Kết quả XML được lưu trong `results/`.

> **Lưu ý:** Nhóm NSE `vuln` có thể tạo lưu lượng hoặc ảnh hưởng đến dịch vụ đang chạy. Chỉ chạy trên hệ thống thuộc quyền quản lý của bạn hoặc khi đã có sự cho phép rõ ràng. Không dùng trên mạng công cộng hay mạng của bên thứ ba.

### Phân tích XML

```powershell
python analyst.py results\scan_result.xml
```

Nếu bỏ qua tham số, `analyst.py` đọc `results/scan_result.xml`. JSON được ghi vào `results/report.json`.

## Đọc kết quả

- `scanner.py` lưu kết quả Nmap ở định dạng XML và văn bản.
- `network_scanner.py` in địa chỉ IP, thông tin thiết bị suy đoán, cổng mở và kết quả từ các NSE script.
- `analyst.py` chỉ liệt kê các cổng có trạng thái `open` trong tệp XML được cung cấp.
- Nhãn mức độ rủi ro trong `network_scanner.py` là quy tắc tĩnh dựa trên số cổng; thông tin phiên bản và kết quả NSE cần được xác minh thêm. Kết quả quét không tự nó chứng minh một lỗ hổng có thể khai thác.

## Bảo vệ dữ liệu

Báo cáo có thể chứa địa chỉ IP, địa chỉ MAC, hãng thiết bị, cổng và phiên bản dịch vụ trong mạng nội bộ. Hãy xem xét nội dung trước khi chia sẻ hoặc đưa lên kho mã nguồn công khai.
