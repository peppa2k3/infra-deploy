# 2. Đăng ký app và CI/CD

## 2.1 Host enrollment

Chọn app ID lowercase, tối đa 24 ký tự, môi trường `staging` hoặc `production`; tên project cố định `infra-<app>-<environment>`. Không dùng tên dự án đang chạy. Host controller từ chối project có container/network/volume label trùng khi chưa có release state. Không nhận stack cũ vào quản lý tự động.

Operator tạo `/etc/infra-deploy/apps/<app>/<environment>/`, root:root và mode 0755, chứa:

- `manifest.json`: ảnh được phép, biến image, các service tĩnh (nếu cần), HTTP health URL, timeout, dung lượng tối thiểu. Dùng mẫu `examples/web/manifest.json` với repository thật. Image tĩnh phải pin digest.
- `compose.yml`: do operator review, image động tham chiếu `DEPLOY_IMAGE_...`. Không bind mount, không container_name cố định, privileged/host networking, external volume hay port công khai; volume phải mang prefix project. Mỗi service đặt CPU/RAM/PID limits. Chỉ frontend kết nối network Traefik hiện có; các service backend/database ở mạng riêng.
- `runtime.env`: secrets/runtime config riêng từng môi trường, mode 0600. Không đặt biến `DEPLOY_IMAGE_*` thủ công. Không dùng Compose project hoặc Docker daemon override trong env file.

Domain/router label phải độc nhất cho mỗi môi trường. Traefik network, entrypoint và cert resolver khớp với cấu hình đang chạy. HTTPS health endpoint phải trả 2xx, không redirect và không đòi credentials. Nên dùng endpoint thực sự kiểm tra phụ thuộc quan trọng, không chỉ trả static 200. Trước deploy thật, operator inspect Compose render riêng tư, không in secrets. Không cấp quyền sửa cấu hình cho CI account.

## 2.2 GitHub setup

1. Repo infra-deploy private: Settings > Actions > General > Access, cho các repo cùng owner được dùng reusable workflows. GitHub [workflow reuse](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows).
2. Pin reusable workflow bằng **full commit SHA đã review**. Không dùng ref mutable `main` cho production; sau khi cập nhật infra, bump SHA qua PR.
3. Caller repository tạo Environment `staging` và `production`; phân key riêng. Đặt `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER`, `DEPLOY_SSH_KEY`, `DEPLOY_SSH_KNOWN_HOSTS`, tùy chọn `DEPLOY_SSH_PORT` trong Environment secrets. Reusable job gắn Environment cùng tên, ưu tiên environment secret. Nếu gói GitHub không hỗ trợ Environment secrets/required reviewers, dùng release repo riêng do owner kiểm soát hoặc triển khai production thủ công; **không coi workflow_dispatch là cơ chế phê duyệt độc lập**. Xem [GitHub environment limitations](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).
4. Protect branch `main` hoặc quy trình owner duyệt PR; giới hạn ai được sửa workflow. Không `secrets: inherit`. Không cấp production key trong PR/fork/untrusted build. Build/push workflow cần `contents:read`, `packages:write`; deploy không cần GitHub token.
5. Nếu dùng repo secrets tạm thời thay Environment, truyền từng secret rõ ràng và **riêng theo env**; repo writers có thể đổi workflow để truy cập secrets, nên không dùng cách này cho production không có kiểm soát.
6. GitHub-hosted runner cần kết nối được cổng SSH, host xác minh key pin và forced command. Không đổi firewall rộng tùy tiện. Nếu không muốn mở SSH, thiết kế agent pull riêng ở version sau.

## 2.3 Caller workflow ví dụ

Repo ứng dụng sở hữu test CI; không bỏ qua test khi gọi build. Ví dụ đầy đủ: `examples/caller-staging.yml`, `examples/caller-production.yml`. Thay mọi `INFRA_COMMIT_SHA` bằng commit SHA thật của infra đã pass CI; thay app ID, image repository, đường dẫn Dockerfile, lệnh test theo dự án.

- Push `dev` -> test -> build publish image -> tạo JSON release -> deploy staging. Với nhiều component, gọi build workflow riêng cho từng image, gom outputs vào một JSON duy nhất, host áp dụng cùng một transaction.
- Sau staging PASS, đưa source đã review vào main. Production workflow manual nhập **cùng digest đã kiểm thử** và SHA source. Không rebuild từ tag để promote. Nếu merge tạo SHA mới, xác minh mapping giữa source staged và main trước deploy.
- Status/rollback dùng JSON protocol, không upload shell code. Request rollback không chứa digest; host tự dùng previous state. Đối với production, chỉ main + manual + Environment gate.

## 2.4 Pilot

Chọn một app tĩnh/dummy, đăng ký staging riêng và subdomain thử nghiệm. Xác minh hostname key, request status, deploy digest đầu tiên, health, release thứ hai, rollback, key sai app bị từ chối và cố tình health fail. Kiểm tra dung lượng/RAM; sau đó mới thêm dự án thật. Không thay đổi DNS/Traefik live hoặc dùng DB live khi thử nghiệm.

## References

- [GitHub publish container images](https://docs.github.com/en/actions/tutorials/publish-packages/publish-docker-images)
- [GitHub actions security](https://docs.github.com/en/actions/reference/security/secure-use)
- [Docker Engine security](https://docs.docker.com/engine/security/)
- [Traefik Docker provider](https://doc.traefik.io/traefik/providers/docker/)
