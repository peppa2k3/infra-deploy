# Pilot: thử ở VPS thật nhưng không đụng dự án đang chạy

Pilot chỉ dùng nginx public, project riêng `infra-pilot-staging`, cổng loopback `127.0.0.1:19081`, không gắn Traefik, không DNS/HTTPS public, không database/volume production. RAM 128 MiB, CPU 0.25, giới hạn PID và log. Dùng key riêng của pilot; các key cũ không thay đổi.

## 1. Một lần: tạo key trên máy quản trị tin cậy

Trên máy có OpenSSH (PowerShell hoặc Linux):

```sh
ssh-keygen -t ed25519 -f ~/.ssh/infra-pilot-ci -N '' -C infra-pilot-ci
```

Key không passphrase để GitHub Actions dùng tự động; chỉ dùng đúng pilot. **Không đưa file private key vào chat, Git, email, hay VPS.** Copy duy nhất file `infra-pilot-ci.pub` sang VPS, ví dụ `~/infra-pilot-ci.pub` bằng scp qua phiên SSH quản trị hiện có. Nếu file đã tồn tại, không ghi đè key cũ; chọn tên riêng.

## 2. Một lần: operator cài controller/đăng ký pilot

Repo hiện public: tải ZIP của **commit đã PASS CI** từ GitHub hoặc clone HTTPS và checkout đúng SHA; không cần đăng nhập GitHub trên VPS. Nếu repo được chuyển private, dùng tài khoản GitHub đã được cấp quyền trên máy quản trị rồi chuyển ZIP sang VPS. Checkout **commit đã PASS CI**, review source. Không chạy mã root từ URL động hay branch chưa kiểm thử.

Trên VPS, trong thư mục source infra-deploy:

```sh
git rev-parse HEAD
sudo /usr/bin/python3 -I scripts/bootstrap_pilot.py --public-key "$HOME/infra-pilot-ci.pub"
```

Đây là dry-run kiểm tra quyền, vị trí SSH authorized_keys, Docker, port, dung lượng, sudoers; không sửa host. Pilot có bind loopback nên yêu cầu Docker **Engine** 28.0.0+ (không phải Compose version). Kiểm tra bằng `docker version --format '{{.Server.Version}}'`. [Docker ghi nhận](https://docs.docker.com/engine/network/port-publishing/) rằng Engine cũ hơn 28.0.0 cho phép máy cùng mạng L2 truy cập cổng publish localhost. Nếu thấp hơn, dừng pilot; không nâng cấp daemon production chỉ để thử demo. Cấu hình mạng đặc biệt vẫn cần kiểm chứng isolation trên VPS thực. Nếu PASS và bạn đồng ý cài account/key riêng:

```sh
sudo /usr/bin/python3 -I scripts/bootstrap_pilot.py --public-key "$HOME/infra-pilot-ci.pub" --apply
```

Installer không thay đổi sshd, firewall, Traefik, DNS hoặc container hiện có. Tạo account `infra-ci-pilot` không thuộc group Docker, root-controlled home và public key có forced command; sudoers chỉ cho `infra-deploy-host pilot staging`. Root-owned controller và manifest từ commit được duyệt. Không ghi đè file khác nội dung, không nhận account có sẵn không thuộc enrollment, không xóa dữ liệu. Kiểm tra sau setup:

```sh
id infra-ci-pilot
sudo -l -U infra-ci-pilot
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Nếu dry-run bị từ chối do SSH policy hoặc admin permission, giữ nguyên server và xử lý riêng. Nếu root bootstrap thất bại giữa chừng, không xóa account/dir/volume tùy tiện; cùng key+port có thể retry nếu marker đã tạo, nếu không thì operator review. Nếu cổng 19081 đã dùng, chọn `--port 19082` (hoặc port trống 18000–29999) cho cả hai lần chạy. Không áp dụng lại khi pilot đã chạy.

## 3. Một lần: GitHub Secrets, không gửi cho trợ lý

Repo infra-deploy > Settings > Environments > staging (nếu gói GitHub hỗ trợ), thêm:

| Secret | Giá trị |
|---|---|
| DEPLOY_SSH_HOST | IPv4 hoặc hostname VPS dùng khi SSH từ ngoài |
| DEPLOY_SSH_USER | infra-ci-pilot |
| DEPLOY_SSH_KEY | Nội dung private key `infra-pilot-ci` từ máy quản trị |
| DEPLOY_SSH_KNOWN_HOSTS | Dòng known_hosts được pin từ console VPS tin cậy |
| DEPLOY_SSH_PORT | Port SSH nếu khác 22; nếu không bỏ trống |

Nếu private repo không hỗ trợ Environment secrets, có thể dùng Settings > Secrets and variables > Actions **chỉ cho key pilot trong repo này**, vì quyền host bị khóa vào pilot. Không tái sử dụng cách này cho production. Không gửi các giá trị secret trên chat.

Known hosts: kiểm tra fingerprint trực tiếp từ console VPS, tạo dòng `<hostname-or-ip> ssh-ed25519 <base64-host-public-key>`; nếu port khác 22, dùng `[hostname-or-ip]:port ssh-ed25519 <base64>`. Không tự trust kết quả ssh-keyscan.

## 4. Run pilot

Actions > **Pilot - restricted VPS staging** > Run workflow (branch main).

1. `status` đầu tiên: SSH key, host key, forced command, sudo, manifest đúng. Status chưa có current là bình thường.
2. `deploy-a`: resolve public nginx:alpine thành digest và deploy. CI xác nhận HTTP nội bộ.
3. `deploy-b`: resolve nginx:stable-alpine thành digest để thử release thứ hai (nếu digest giống A, dừng và chọn image version khác trước khi thử rollback).
4. `rollback`: về previous image đã verify, không đụng dữ liệu live.
5. `status`: xem state.

Chỉ pilot này được phép. Không publish ứng dụng thật, không thay DNS. Sau khi PASS thì mới chọn app thật để thử staging trên domain đã duyệt.

Cách tự kiểm tra trên VPS:

```sh
curl -fsS http://127.0.0.1:19081/ >/dev/null && echo "HTTP PASS"
docker ps --filter label=com.docker.compose.project=infra-pilot-staging
```

Nếu muốn dừng pilot sau kiểm thử, báo để lên kế hoạch dừng riêng container của project pilot, giữ state và dữ liệu; không dùng prune/down -v.
