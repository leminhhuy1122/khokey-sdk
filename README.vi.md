# KHO KEY · SDK quản lý bản quyền phần mềm

[English](README.md) · [Tài liệu API](https://khokey.xyz/api/docs) · [Trang quản lý](https://khokey.xyz/dashboard) · [Bảo mật](SECURITY.md)

Tích hợp kích hoạt license, kiểm tra thiết bị và quyền tính năng vào phần mềm. Kho này chứa mã phía ứng dụng khách. Việc tạo key thực hiện trong trang quản lý.

Với tool cài trên máy không có đăng nhập, chọn `INSTALLATION_BINDING`. Khách chỉ nhập key. Ứng dụng tự lấy mã thiết bị ổn định và lưu mã bản cài. Đặt `requireAccountId` và `requireDomainMatch` thành false cho cấu hình này. Bỏ trường tài khoản và tên miền trong mọi yêu cầu. Nếu dự án yêu cầu, lấy ID từ phiên đăng nhập hoặc tên miền đã xác minh từ cấu hình tin cậy. Không gửi IP webview cục bộ.

Giấy phép [MIT](LICENSE) áp dụng cho SDK và mã mẫu. Dịch vụ KHO KEY có chính sách sử dụng riêng.

## Ví dụ nâng cấp lên 0.1.1

Mã chạy của SDK giữ nguyên từ bản 0.1.0. Giữ nguyên mã sản phẩm, dấu vân tay thiết bị, ID bản cài và nơi lưu phiên bảo mật. Sau khi nâng cấp, hãy xác thực phiên hiện có. Đổi phiên bản SDK không yêu cầu kích hoạt lại.

Chạy hai lệnh sau trong thư mục trống có PHP 8.1+, cURL và Composer để kiểm tra gói PHP mà không gọi API bản quyền.

```sh
composer require khokey/sdk:0.1.1
php -r "require 'vendor/autoload.php'; exit(class_exists('KhoKey') ? 0 : 1);"
```

## Cài đặt SDK chính thức

| SDK | Lệnh cài đặt |
| --- | --- |
| [Node.js / Electron](https://www.npmjs.com/package/khokey-sdk) | `npm install khokey-sdk` |
| [Python](https://pypi.org/project/khokey-sdk/) | `python -m pip install khokey-sdk` |
| [C#](https://www.nuget.org/packages/KhoKey.Sdk/) | `dotnet add package KhoKey.Sdk` |
| [PHP](https://packagist.org/packages/khokey/sdk) | `composer require khokey/sdk` |

## Chạy thử ngay với Node.js 20 trở lên

Từ thư mục gốc, chạy lệnh sau.

```sh
node --test node/offline-demo.test.mjs
```

Bài thử mô phỏng phản hồi API cho Electron. Ứng dụng bị khóa lúc đầu, được phép chạy sau khi xác thực và bị khóa lại khi thu hồi key. Không cần tài khoản, kết nối mạng hay key thật. Bài thử này chưa kiểm tra bản quyền ngoại tuyến có chữ ký.

## Chọn nền tảng

| Nền tảng | Mã mẫu | Chạy trong thư mục tương ứng |
| --- | --- | --- |
| Python 3.10+ | [python](python/example.py) | `python example.py` |
| C# với .NET SDK 8 | [dotnet](dotnet/Program.cs) | `dotnet run` |
| Node.js 20+ | [node](node/example.mjs) | `node example.mjs` |
| Electron | [Tiến trình chính](node/electron-main.mjs) | [Ví dụ tích hợp](README.md#electron-main-process) |
| PHP 8.1+ CLI có cURL | [php](php/example.php) | `php example.php` |

## Kết nối dự án thử nghiệm

**Chạy ví dụ trực tuyến sẽ kích hoạt thiết bị và có thể thay đổi token. Hãy dùng key thử riêng.**

1. [Đăng ký](https://khokey.xyz/register), tạo dự án, gói bản quyền và một key thử.
2. Sao chép [config.example.json](config.example.json) vào thư mục SDK đã chọn, đổi tên thành `config.json`. Thay `YOUR_PRODUCT_CODE` bằng mã sản phẩm công khai và đặt hai tùy chọn ràng buộc đúng với dự án. Cũng có thể dùng tệp cấu hình tải từ trang quản lý.
3. Đặt `KHOKEY_DEVICE_ID` là mã thiết bị ổn định dài 6–256 ký tự. Đặt `KHOKEY_INSTALLATION_ID` là UUID tạo một lần và lưu lại cho lần cài đặt đó.
4. Nếu dự án yêu cầu, truyền mã tài khoản đã xác thực qua `KHOKEY_ACCOUNT_ID` hoặc tên miền đã xác minh qua `KHOKEY_DOMAIN`.
5. Với Python, nhập key ở lời nhắc ẩn. Với C#, Node.js và PHP, truyền `KHOKEY_LICENSE_KEY` từ kho bí mật vào tiến trình. Tránh dán key vào lệnh, mã nguồn hoặc chat AI.
6. Chạy ví dụ một lần và kiểm tra **Thiết bị kích hoạt** trên KHO KEY. Khi tích hợp vào ứng dụng, xác thực phiên hiện có ở lần chạy sau. Không tự kích hoạt lại khi gặp lỗi.

## Bảo vệ phiên

Mặc định phiên chỉ nằm trong bộ nhớ. Nếu cần lưu, dùng `KHOKEY_SESSION_FILE` với đường dẫn tuyệt đối ngoài kho Git và ngoài thư mục web. Mỗi tệp chỉ dùng cho một tiến trình. Python và C# dùng Windows DPAPI. Node.js và PHP cần thêm `KHOKEY_SESSION_KEY` gồm 32 byte ngẫu nhiên mã hóa thành 64 ký tự hex, lưu riêng với tệp phiên.

Giữ chế độ ngoại tuyến ở trạng thái tắt khi mới tích hợp. Với Electron, chỉ xử lý key và kiểm tra quyền trong tiến trình chính. Khi key bị thu hồi hoặc hết hạn, dừng tính năng cần bản quyền. Nếu hết suất thiết bị, kiểm tra [cổng khách hàng](https://khokey.xyz/portal). Nếu gặp HTTP 429, chờ theo Retry-After.

## Tích hợp bằng AI

Kết nối [MCP công khai](https://api.khokey.xyz/api/mcp) qua Streamable HTTP, không cần token. Yêu cầu AI gọi `khokey_integrate` với thông tin dự án công khai và chạy thử bằng dữ liệu giả trước. Xem [hướng dẫn Vibe Coding](https://khokey.xyz/vibe-coding).
