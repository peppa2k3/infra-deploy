# Private staging intents

Chỉ dùng trong repo private do Hải quản trị. Workflow **không chạy** cho đến khi có `CONTROL_STAGING_ENABLED=true` (repository Actions variable), đúng repo `peppa2k3/infra-control`, đúng nhánh `main`, và có một intent được duyệt.

Một lần: cài broker từ commit đã test, tạo **Repository Actions secrets** trong repo private này: `CONTROL_SSH_HOST`, `CONTROL_SSH_PORT` (mặc định 22), `CONTROL_SSH_KEY` và `CONTROL_SSH_KNOWN_HOSTS`. User SSH cố định `infra-ci-control`. Không gửi secret qua chat, không dùng SSH root/key pilot hoặc self-hosted runner trên VPS. Chỉ chủ sở hữu và người được tin cậy mới có quyền ghi/push: người sửa workflow có thể sử dụng key dù key bị giới hạn ở VPS. Không chạy workflow từ PR. GitHub Free không hỗ trợ Environment secrets trong repo private; không cần mua gói để dùng repository secrets này.

`requests/current.json` là danh sách một thao tác (enroll/deploy/status/rollback) hoặc đúng hai thao tác enroll + deploy cùng app. Bật variable **sau cùng**, push file intent lên main để chạy. Workflow không tự đọc repo khác, không tải script từ app, không sửa DNS, không build trên VPS. Cần wildcard DNS cho staging zone hoặc bản ghi riêng từ chủ DNS. Không commit runtime.env, private key, certificate secret, credential GHCR hay password chủ site.

Lấy digest từ run build/test đã xác minh, không dùng tag latest. Với bản đầu `expected:null`; sau đó đọc status và điền SHA hiện hành. Rollback điền cả `expected` (current) và `to` (previous); gửi lại rollback thành công không đảo lần hai. Không giả định "already-current" là health mới. Không đưa production vào repo này.

Nếu có nhiều thay đổi đang chờ, hoàn thành từng intent và xác nhận kết quả trước khi thay file: GitHub concurrency có thể gộp các run pending. Đây **không phải hàng đợi giữ nguyên từng lệnh**.

### Nhập secrets một lần trên Windows (tùy chọn)

Nếu GitHub CLI đã đăng nhập trên máy quản trị tin cậy, helper `tools/Set-ControlSecrets.ps1` kiểm tra private repo và host pin rồi ghi bốn secrets qua stdin (không hiện/chuyển private key qua chat hoặc tham số tiến trình). Dry-run mặc định. Ví dụ dùng từ PowerShell:

```powershell
.\tools\Set-ControlSecrets.ps1 -VpsHost 'HOST_VPS' -PrivateKeyPath "$env:USERPROFILE\.ssh\infra-control" -KnownHostsPath "$env:USERPROFILE\.ssh\known_hosts" -Port 22
# Đúng repo/host/pin rồi chạy lại thêm -Apply. Chỉ dùng -Replace khi chủ động muốn thay bốn secrets cũ.
```

File known_hosts phải có **khóa host đã xác minh trực tiếp từ VPS**, không tin kết quả keyscan không được xác minh. Helper không thay DNS, key VPS hay bật `CONTROL_STAGING_ENABLED`. Nếu không dùng CLI, nhập cùng bốn secrets trong Settings → Secrets and variables → Actions → Repository secrets. [Quyền GitHub Environments theo gói](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).
