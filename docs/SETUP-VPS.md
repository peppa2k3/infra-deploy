# 1. Setup VPS (operator-only)

Không thực hiện các bước ghi vào server hiện hữu nếu chưa có backup và staging đã duyệt. Không thay Traefik, không thêm user vào group docker, không mở Docker API TCP. Không tái sử dụng key SSH cá nhân/production hiện có. Một VPS 2 vCPU / 4 GB RAM nên build trên GitHub, có ít nhất 3 GiB chỗ trống trước deploy, giới hạn CPU/RAM/PID và log. Không tự động prune volumes.

## Kiểm kê trước

```sh
docker compose version
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
docker system df
docker network ls
df -h /
free -h
```

Xác minh Traefik network, entrypoint HTTPS, resolver, domain staging và production. Chỉ lấy tên cấu hình; không xuất toàn bộ môi trường hay chứng chỉ. Traefik chạy sẵn giữ nguyên. Không gán host ports 80/443 cho app.

## Cài host controller từ phiên bản đã review

Yêu cầu: Ubuntu 22.04+ (Python 3.10+), Docker Engine và Docker Compose v2 có `up --wait`, OpenSSH và sudo. Tải/checkout **commit đã kiểm thử**, review file trước. Thực hiện bằng tài khoản quản trị ngoài CI:

```sh
# Từ thư mục repo chính xác; kiểm tra SHA và file trước khi chạy.
git rev-parse HEAD
sudo install -d -m 0755 /usr/local/lib/infra-deploy/infra_deploy
sudo install -m 0644 infra_deploy/*.py /usr/local/lib/infra-deploy/infra_deploy/
sudo install -m 0755 bin/infra-deploy-host /usr/local/sbin/infra-deploy-host
sudo install -m 0755 bin/infra-deploy-key /usr/local/sbin/infra-deploy-key
sudo install -d -m 0755 /etc/infra-deploy/apps
sudo install -d -m 0700 /etc/infra-deploy/docker /var/lib/infra-deploy
```

Đảm bảo cả cây thư mục chương trình đều root-owned, không ghi được bởi group/others. Không dùng script cài đặt từ URL động, không chạy `curl | sudo sh`. Khi upgrade, chặn deploy đang chạy và backup trạng thái; cài lại từ commit kiểm thử thay vì pull tự động làm root.

## GHCR trên VPS

Nếu image private, quản trị viên tạo credential **pull-only** (GitHub Packages read; giới hạn quyền repo/package theo khả năng GitHub). GitHub Packages hiện hỗ trợ classic PAT cho ngoài Actions; tài khoản máy riêng chỉ có quyền đọc các package cần thiết tốt hơn key cá nhân toàn quyền. Đăng nhập interactive vào cấu hình riêng:

```sh
sudo docker --config /etc/infra-deploy/docker login ghcr.io
```

Nhập credential ở prompt CLI, không shell history, không lưu vào repo. Docker credential file có thể chứa auth base64 nếu chưa cấu hình credential helper; giữ root-only, cân nhắc dùng credential helper. Không copy Docker config cũ của user deploy. Public images không cần credential.

## SSH tối thiểu theo app/env

Tạo user mới **không thuộc group docker, không có sudo khác**, shell `/bin/sh` để OpenSSH chạy forced command. Không dùng user đang quản lý stack cũ. Kiểm tra account policy và pubkey login trên staging trước khi thay đổi hệ thống SSH.

Ví dụ **minh họa** cho app `sample`, môi trường `staging`, user `infra-ci`:

- Key Ed25519 riêng cho từng app/env, tạo trên máy quản trị tin cậy; private key lưu vào secret phù hợp, public key lưu ở host. Không dán private key vào chat.
- Root quản lý file authorized keys, ví dụ `/etc/ssh/infra-authorized-keys/infra-ci` (root:root, mode 0644, thư mục root-owned, không writable). Dùng dòng:
  `restrict,command="/usr/local/sbin/infra-deploy-key sample staging" ssh-ed25519 <PUBLIC_KEY> infra-sample-staging`
- Trong một drop-in sshd được review cho user riêng, cấu hình `Match User infra-ci`, `AuthorizedKeysFile /etc/ssh/infra-authorized-keys/%u`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `AllowTcpForwarding no`, `AllowAgentForwarding no`, `X11Forwarding no`, `PermitTTY no`, `PermitTunnel no`, `PermitUserRC no`, `AuthenticationMethods publickey`. Đóng Match block bằng `Match all` nếu cấu hình cần. Không sử dụng ForceCommand chung ghi đè per-key binding.
- Sudoers riêng do `visudo` kiểm tra: chỉ cho đúng lệnh và đúng hai tham số:
  `infra-ci ALL=(root) NOPASSWD: /usr/local/sbin/infra-deploy-host sample staging`
  Không wildcard, không cho shell, Docker hoặc quyền chỉnh manifest. Sudo policy chỉ đúng app/env; public key binding là lớp giới hạn thứ hai.

Operator kiểm tra `sshd -t`, `visudo -cf <file>` và xác nhận quyền bằng `id infra-ci`, `sudo -l -U infra-ci` trước reload. Giữ phiên SSH quản trị hiện tại mở, test phiên SSH thứ hai rồi mới đóng. Không disable SSH hiện hữu.

Lấy host public key và fingerprint trực tiếp từ console VPS tin cậy (ví dụ `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), tự tạo known_hosts line đúng hostname và port; với port khác 22 dùng `[hostname]:port`. Không trust-first-use, không dùng ssh-keyscan trong pipeline để tin tự động.

## Bảo mật thực tế

Controller chạy quyền root để điều khiển rootful Docker, nên file chương trình/config phải được operator duyệt và bảo vệ. User thuộc group docker đã tương đương root; không cấp quyền đó cho CI key. SSH forced command và sudoers phải dùng cùng app/env. Cô lập production quan trọng hơn việc cho AI quyền SSH trực tiếp. Giữ backup và credential registry ngoài repo.
