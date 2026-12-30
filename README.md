# DATN - MINI-SOC

## Đề tài

Xây dựng hệ thống phát hiện, ứng phó tự động và
đảm bảo tính toàn vẹn bằng chứng dựa trên mã nguồn mở.

## Giảng viên hướng dẫn

Nguyễn Đăng Quang

## Thành viên

- Nguyễn Văn An - 22162002
- Đỗ Phương Thùy - 22162045
- Mai Thị Huỳnh Như - 22162032

## Cấu trúc mã nguồn

| Thư mục | Nội dung |
|---|---|
| 01_Wazuh_Server | Mã nguồn, rule, decoder, Active Response, Worker, Verifier, HMAC, AI và Privacy |
| 02_Ubuntu_Agent | Wazuh Agent, Suricata, Auditd và Active Response |
| 03_Windows_Victim | Wazuh Agent, Sysmon, PowerShell, YARA, ClamAV và FIM |
| 04_Windows_Vat_Ly | Windows Signer RSA-3072 và chương trình hỗ trợ |
| 05_Kali_Linux | Vị trí dành cho script mô phỏng kiểm thử |
| TREE.txt | Cây thư mục mã nguồn |

## Kiểm tra mã nguồn bàn giao

Ngày kiểm tra: 30/12/2026

- Tổng số gói xuất: 5
- Tổng lượt tệp được xác minh SHA-256: 1219/1219
- Tệp sai lệch: 0
- Hai tệp rule/decoder Serv-U mặc định được giữ lại để rà soát.

Các bản xuất Wazuh Server có nội dung trùng nhau.
Số lượng trên không phải số tệp mã nguồn duy nhất.

## Video thực nghiệm

https://github.com/Anth1010/DATN/releases

## An toàn thông tin

Không bàn giao khóa bí mật, mật khẩu hoặc thông tin
xác thực production. Mã nguồn cần được rà soát trước
khi công bố.
