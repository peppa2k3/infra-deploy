# infra-deploy v1.0

Bộ chuẩn CI/CD dùng lại cho các dự án của Hải: GitHub Actions + GHCR + Docker Compose + Traefik. Không cài control panel, không build trên VPS, không trao SSH root/shell cho workflow. Chưa thay đổi bất kỳ VPS, DNS hay ứng dụng đang chạy nào.

## Kiến trúc

```text
repo ứng dụng -> test/lint/build -> GHCR image@sha256
        |                                |
        |   staging tự động             |
        +--> reusable workflow --------->| SSH JSON, key theo app/env
               production: manual       v
      [host] forced command -> policy -> Compose pull/up --wait -> health
                                        | current/previous/pending
                                        + rollback image nếu lỗi
```

- Build và push chạy trên GitHub-hosted runner; một image/component. Caller phải chạy kiểm thử trước khi gọi build. Image publish theo Git SHA, deploy theo digest thực tế (không dùng tag `latest`).
- Host chỉ nhận JSON giới hạn 32 KiB. SSH key được gắn cố định với một app và một môi trường, không nhận lệnh shell, Compose YAML hoặc đường dẫn từ CI.
- Compose/manifest/runtime secrets do quản trị viên VPS thiết lập, root-owned; host kiểm tra dịch vụ + repository + digest, hạn chế host port, mount, privileges, resource limits.
- Staging và production khác tên dự án, network nội bộ, volume, secrets, router; dùng chung reverse proxy chỉ khi operator xác nhận cấu hình. Production workflow chỉ chạy từ `main` qua `workflow_dispatch`, kết hợp Environment approval khi gói GitHub hỗ trợ.
- Lock theo app/env, nhật ký trạng thái atomic, kiểm tra dung lượng trước pull, kiểm tra Docker health và HTTP HTTPS, rollback về release đã xác minh (image cũ còn trên máy). Không xóa volume/cache/image tự động. Không rollback database.

## Bắt đầu

**Bước kế tiếp:** [Pilot localhost một lần](docs/PILOT.md) (không DNS/Traefik, không dữ liệu thực), sau đó mới đăng ký app thật.

1. [Setup VPS an toàn](docs/SETUP-VPS.md): kiểm kê, cài host controller, user/key hạn chế, GHCR pull credential. Các bước do người quản trị thực hiện sau khi duyệt.
2. [Đăng ký một app và tích hợp GitHub](docs/ONBOARD-APP.md): cấu hình repo, staging, secrets và production.
3. [Vận hành & giới hạn](docs/OPERATIONS.md): health, rollback, sự cố, backup, upgrade.
4. [Ví dụ web Traefik](examples/web/): thay domain, network, resolver và image repository bằng giá trị thực. Không dùng digest minh họa làm release.
5. [Danh mục dự án ví dụ](examples/projects.example.json): metadata không chứa bí mật; host manifest là nguồn quyết định quyền cuối cùng.

## Cấu trúc

| Đường dẫn | Vai trò |
|---|---|
| `.github/workflows/build-image.yml` | Reusable build/publish và xuất image digest |
| `.github/workflows/deploy.yml` | Reusable SSH, Environment, release/status/rollback |
| `infra_deploy/protocol.py` | JSON schema strict, kiểm tra ảnh/digest/target |
| `infra_deploy/engine.py` | Container lifecycle, journal, health, rollback |
| `infra_deploy/host.py`, `bin/` | Entry point đặc quyền và forced SSH command |
| `tests/` | Unit tests + Docker drill trên runner cô lập |

## Test

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
sh -n bin/infra-deploy-host
sh -n bin/infra-deploy-key
```

CI chạy trên Ubuntu 22.04 và Ubuntu mới, thêm Docker integration drill thực tế với hai digest nginx, HTTP health, named volume và rollback. Drill chỉ dành cho GitHub-hosted runner dùng một lần, không chạy trên VPS đang phục vụ dữ liệu thật.

## Quyền và phạm vi

- Secret không commit, không gửi trong chat. Host registry credential chỉ có quyền pull package cần thiết. Workflow build dùng GITHUB_TOKEN `packages:write` và deploy workflow không cần quyền GitHub.
- Bảo vệ repository, branch, workflow và credentials. Chỉ người quản trị được thay host allowlist, Compose, SSH key và database migration. CI deploy được quyền chạy code trong image được cho phép, **không phải sandbox chống mã độc tuyệt đối**.
- Đây là v1 dành cho VPS nhỏ và ứng dụng web/container. DB có thể dùng image tĩnh được pin digest, nhưng di trú dữ liệu/backup/restore phải có quy trình riêng. Không tự nhận quản lý các stack cũ. Không hỗ trợ nhiều máy, rolling/zero downtime, Docker Swarm/Kubernetes, chia sẻ external volume, host bind mounts, SSH shell hay build trên host.
- Không coi một kiểm thử CI là chứng nhận VPS production. Cần pilot staging và kiểm tra HTTPS, tài nguyên, quyền SSH, rollback và backup thực tế trước khi bật production.

## Staging control plane v2 (feature, opt-in)

[Thiết lập broker một lần cho private control repo](docs/CONTROL-V2.md). Hai template cố định, deploy/rollback theo digest, không cấp SSH shell cho CI. Không thay đổi pilot v1, DNS hoặc VPS khi chỉ checkout nhánh này.
