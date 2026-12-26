# Control plane staging v2: cấp quyền một lần

Mã nguồn dưới nhánh feature; chỉ cài bản đã review và CI PASS. Không dùng cho production. Pilot v1 cũ hoạt động độc lập. Broker không nhận shell, Compose YAML, mount/path, port, domain tùy ý, env hay script từ CI.

## Phạm vi quyền

Một private repo điều khiển → GitHub-hosted runner → pinned SSH → `infra-ci-control` → forced command → đúng một sudo command không tham số. Chỉ `enroll`, `deploy`, `status`, `rollback` môi trường staging. CI không có shell/root/Docker socket. Không có API xóa stack, volume, đọc file/secret hay đổi host policy. Không tự tạo DNS, cấp sudo, mở port, thay firewall/sshd/Traefik daemon. Chỉ Traefik container có sẵn nhận labels của **stack mới**.

Policy root-owned cho phép GHCR của owner, prefix repo, suffix **riêng cho staging**, giới hạn app/RAM/CPU/disk. Với auto-enrollment tiêu chuẩn, app ID phải bằng repo bỏ underscore thành dấu gạch nối. Ví dụ repo `staging-docs` → `staging-docs.staging.techreview.io.vn`. Alias do operator duyệt một lần ràng buộc chính xác repo/template/domain (ví dụ `profile_personal` ↔ `personal-profile` ↔ `profile.techreview.io.vn`). Không tự tái sử dụng domain cũ. Đặt prefix rỗng chỉ khi thực sự tin mọi repo trong namespace owner. Bảo vệ quyền publish package: broker kiểm tra repository/digest và binding, **không chứng minh provenance hoặc commit→digest**. Private control repo và người có quyền ghi/publish là trusted.

Hai template cố định:
* `web8080-v1`: image `ghcr.io/<owner>/<repo>@sha256:...`, lắng nghe 8080, có wget và trả 2xx tại /. 192 MiB/0.25 CPU; không host port/volume, không app secret.
* `profile-pg-v1`: web + migrate `ghcr.io/<owner>/<repo>/web|migrate@sha256:...`, đúng hợp đồng của profile_personal: Next web port 3000, /health truy vấn DB; migrate chứa npm scripts db:migrate và owner, package pg, bảng Better Auth user. PostgreSQL 17 pin digest; db → initdb (role không SUPERUSER) → migrate/ensure owner → web; database volume riêng, chỉ web nối mạng proxy. Ngân sách bảo thủ 1280 MiB/1.55 CPU gồm cả job one-shot. Template sinh DB/admin/application/auth/owner credentials trên host, không đưa vào GitHub. Owner đã tồn tại đúng email thì không reset. Đây không phải template cho mọi app Next nếu schema/CLI khác.

## Chuẩn bị một lần

1. Repo private `peppa2k3/infra-control`, bảo vệ main và quyền duyệt code/workflow. Không trao key broker cho workflows ở repo app. Không dùng runner trực tiếp trên VPS. Chỉ owner và người thật sự tin cậy có quyền ghi; workflow không dùng PR. Dùng repository secrets trong private control repo để tương thích GitHub Free. Khi gói/quy trình hỗ trợ, có thể thêm Environment gate riêng (v2 vẫn chỉ staging).
2. Dành riêng DNS zone staging: ví dụ wildcard A `*.staging.techreview.io.vn` trỏ VPS và bản ghi A riêng cho `profile.techreview.io.vn`. Kiểm tra cả AAAA/CNAME, DNS proxy và đường HTTPS từ VPS. DNS không cần token nếu dùng wildcard + alias đã tạo; nếu muốn quản lý từng record bằng API, tích hợp provider sau khi chủ sở hữu chọn provider/quyền zone cụ thể. Không cấp credential toàn tài khoản. Wildcard DNS **không** tự cấp wildcard TLS; Traefik vẫn xin chứng chỉ từng host.
3. Xác minh network thật của Traefik, entrypoint HTTPS, resolver, các router Docker và nguồn file/ngoài Docker. VPS 2 vCPU/3.8 GiB: mặc định tối đa 2 app, tất cả service mới cộng lại tối đa 1536 MiB/2 CPU, yêu cầu còn ít nhất 4 GiB đĩa ở cả config/state/Docker root và 512 MiB RAM dự phòng. Endpoint phải trả trực tiếp 2xx (không redirect) qua HTTPS, cert hợp lệ ở system trust. Không xóa image/volume để lấy chỗ.
4. Tạo một key Ed25519 mới cho **private control repo**, lưu private trong Actions repository secret của private control repo, chỉ đưa .pub lên VPS. Không dùng key pilot hoặc tài khoản deploy có group docker. Tách biệt với GHCR read-only credential.
5. Trên VPS dùng checkout thuộc admin ở commit đã xác minh (không chạy từ cây người khác có quyền sửa). Tạo bản sao `examples/control/policy.json` riêng **ngoài repo**. Thay owner email thật, xác nhận toàn bộ alias/zone/Traefik/quota/prefix. `replace-me@example.invalid` bị từ chối. Chỉ cài nếu domain alias thật sự dành cho staging, không chuyển website hiện hữu.

```bash
git rev-parse HEAD   # so sánh với full SHA của run đã PASS
sudo /usr/bin/python3 -I -B scripts/bootstrap_control.py \
  --policy ~/infra-control-policy.json --public-key ~/infra-control-ci.pub
# DRY RUN PASS và đã duyệt mới chạy lại nguyên lệnh, thêm --apply.
id infra-ci-control
sudo -l -U infra-ci-control
```

Cài mới dưới /etc/infra-control-v2, /var/lib/infra-control-v2, /usr/local/lib/infra-control-v2 và hai wrapper riêng. Không ghi đè controller/SSH user của pilot. Marker+so sánh byte/mode cho phép retry **cùng** bản cài, key, policy; drift hoặc installation khác bị từ chối. Khi nâng cấp/đổi policy hoặc key thực hiện theo quy trình operator có backup; không tự chỉnh từ CI.

6. GHCR: nếu 2 package private, admin dùng tài khoản máy pull-only đăng nhập root config riêng **một lần**: `sudo docker --config /etc/infra-control-v2/registry login ghcr.io`. Cấp read:packages phù hợp package; không cung cấp PAT cho broker hay chat. Không tự đổi private → public. Test pull từng digest chuẩn trên VPS trước khi bật deploy.
7. Copy skeleton từ `examples/private-control/` vào private repo, không nhúng secret. Cấu hình 4 repository Actions secrets như README ở đó (có helper PowerShell tùy chọn để nhập một lần qua GitHub CLI). Verify host public-key line từ console tin cậy đúng `hostname keytype base64` hoặc `[host]:port keytype base64`, không dùng keyscan chưa xác minh. Mặc định không gửi intent thật. Khi DNS/quota/route/registry/secrets/enrollment đều sẵn sàng mới đặt repository variable `CONTROL_STAGING_ENABLED=true`.

## Deploy dự án profile

`examples/control/profile.intent.example.json` là cặp enroll + deploy với hai digest đã publish từ commit profile 1002ab66269c7784e0d04e6fd12a4818effb07ec. Kiểm tra đây vẫn là release muốn thử; không tự deploy example. Trước khi ghi vào `requests/current.json` của private repo, kiểm tra domain/route không trùng, alias trong policy, DNS truy cập được, không có config/stack *personal-profile* v1. Nếu đã bootstrap profile thủ công v1, không adopt; dừng để operator kiểm kê. Mỗi release mới phải test/build trên CI, lấy hai digest và SHA từ đúng run rồi viết intent với expected current. App repo không cần key VPS/secrets deploy riêng.

Kết quả `healthy` có nghĩa Compose đã chờ services/migration và host đã nhận HTTPS 2xx với header fingerprint đúng digest web qua Traefik (không chấp nhận 200 từ site khác/redirect). Sau đó kiểm tra giao diện và đăng nhập trên domain, không suy ra production sẵn sàng. Mật khẩu owner staging sinh ngẫu nhiên trong runtime.env root-only; quản trị viên lấy **riêng giá trị OWNER_PASSWORD qua console tin cậy** vào password manager, không in/gửi file hoặc dán vào chat/CI. Thay email sau khi site đã có owner không tự đổi database.

```json
[{"v":2,"env":"staging","op":"status","app":"personal-profile"}]
```

Rollback có precondition, ví dụ thay sha 40 ký tự tương ứng với status:
```json
[{"v":2,"env":"staging","op":"rollback","app":"personal-profile","expected":"<current-sha>","to":"<previous-sha>"}]
```

Enroll ghi nguyên thư mục atomically; deploy dùng khóa chung và journal. Submit lại release đã current là no-op (không khẳng định kiểm tra health mới). Lỗi first deploy: services dừng, giữ volume + pending journal; cho retry **cùng SHA và digest** đã ghi, không tự thay DB hay bỏ state. Lỗi ở lần nâng cấp: khôi phục image đã xác minh nếu còn cached. Rollback không đảo migration/database: chỉ dùng migration additive, backup pg_dump và kiểm thử restore ngoài project trước nâng cấp có dữ liệu. Không dùng production data trong staging.

## Biên vận hành

- Chỉ chạy image tin cậy. Mạng proxy chung không phải ranh giới bảo mật giữa các workload; chúng có thể liên lạc qua bridge. Nếu cần cô lập khỏi backends đang chạy, admin cấp một bridge ingress riêng chỉ cho Traefik và web staging, rồi chọn tên đó trong policy. Không chạy code bên ngoài không tin cậy.
- Quota CPU/RAM/PID và log rotation là hard container limits; dung lượng đĩa là ngưỡng preflight, **không giới hạn được tăng trưởng PostgreSQL volume hoặc image cache**. Docker root có thể dùng thêm dung lượng trong pull. Cần cảnh báo đĩa/backup ngoài máy và vận hành registry retention riêng.
- Broker kiểm tra project labels **và tên** container/network/volume trước khi nhận target, từ chối v1 paths và router names/domain Docker trùng, từ chối HTTPS rules mơ hồ. Không thể kiểm kê router do provider ngoài Docker hoặc rule mặc định Traefik tự sinh nếu không có explicit labels: operator phải thực sự dành riêng suffix/alias, xác nhận không trùng và cấu hình `exposedByDefault=false` trước khi bật. Xác minh external DNS/TLS và route sau deploy.
- Chỉ audit op/app/release/outcome/thời điểm, audit nội bộ tối đa khoảng 2 MiB trong state; không ghi private key/env vào log. Không tự delete tài nguyên. Không cấp quyền live production hay migration stack cũ.
- Chưa có secrets rotation, offsite backup/restore, queue delivery exactly-once, DNS provider adapter, provenance attestation hay bảo đảm zero downtime. Dùng CAS và tuần tự một ý định cho mỗi lần triển khai. Production cần quy trình riêng.

## Bản vá admin: nhóm PathPrefix trong Traefik

Nếu broker ban đầu được cài từ commit `8bcb071706e1ae43aee9de941fa27c3efc3065bf` và trả lỗi `Existing HTTPS router overlaps or is ambiguous` vì router cũ dùng `Host(...) && (PathPrefix(...) || PathPrefix(...))`, dùng đúng bản vá một file. Broker mới phân tích toàn bộ grammar Host/Path/PathPrefix, dấu ngoặc, AND/OR; chỉ chấp nhận rule có thể chứng minh ràng buộc ngoài domain staging. Rule OR cho phép host bất kỳ, matcher regex/negation/không hỗ trợ, cú pháp hỏng, hoặc có thể trùng domain vẫn bị từ chối. Không tắt kiểm tra route.

Chờ workflow đang chạy kết thúc. Trong checkout của **admin**, fetch nhánh `feat/typed-staging-control-v2`, checkout detached đúng full SHA đã review và có cả bốn CI job PASS. Chạy từ thư mục repo:

```bash
git rev-parse HEAD
sudo /usr/bin/python3 -I -B scripts/upgrade_control_router.py
# DRY RUN PASS rồi chạy:
sudo /usr/bin/python3 -I -B scripts/upgrade_control_router.py --apply
```

Bản vá kiểm tra root ownership/mode, SHA256 của toàn bộ module/wrapper cũ, policy/SSH key khớp installation marker và sudo rule thực tế. Giữ lock broker, thay duy nhất `/usr/local/lib/infra-control-v2/control_v2/broker.py` bằng atomic rename và verify SHA256. Không thay khóa, policy, SSH, sudo hoặc state release, không restart daemon hay container; không nhận lệnh nâng cấp từ CI. Nếu broker chưa từng được gọi, apply tạo lock file bình thường. Chạy lại cùng bản vá là no-op. Nếu hệ thống có file drift hoặc đang xử lý deploy, dừng và báo lỗi để admin kiểm tra. Không dùng lệnh ghi đè thủ công.

Nếu lần trước thất bại ở kiểm tra route trước enrollment, không có app config/volume mới; sau upgrade thành công, gửi lại đúng intent đã duyệt. Với lần trước đã enrolled/pending, dùng đúng state và digest theo quy trình status/CAS ở trên.

## Demo ecommerce (alias riêng, không phải production)

Template `ecommerce-mongo-v1` chỉ nhận đúng alias `ecommerce`, repo `peppa2k3/seo-ecommerce-sales`, domain `ecommerce.techreview.io.vn`. Ba image service refs: `web`, `backend` và `bootstrap`; hai ref backend/bootstrap **bắt buộc cùng digest**. Mongo 7 image pin digest, replica set authenticated single-member; root init tạo role readWrite riêng trên database `shop`. Mongo/DB init/backend/bootstrap không nối mạng proxy và không publish port. Chỉ web qua Traefik HTTPS; upload volume riêng. Staging khóa luồng khách hàng thật/email/AI, cấm index, chỉ admin test dữ liệu demo. Owner password phát sinh trên host và chỉ đưa vào bootstrap một lần. Không dùng dữ liệu khách hàng/DB cũ.

### Ngân sách demo và fail-closed

| Giai đoạn | RAM tối đa | CPU tối đa |
| --- | ---: | ---: |
| Mongo + DB init | 768 MiB | 450m |
| Mongo + owner bootstrap | 832 MiB | 500m |
| Mongo + API + web (steady) | 1216 MiB | 650m |
| Profile cũ (steady, nguyên cấu hình) | 832 MiB | 1050m |
| Tổng steady profile + ecommerce | 2048 MiB | 1700m |
| Tổng quota có tính peak profile | 2496 MiB | 2200m |

Mongo 576 MiB (WiredTiger cache 0.25GB); backend 320 MiB; frontend 320 MiB; DB init 192 MiB; owner bootstrap 256 MiB. Hai job một lần kết thúc tuần tự trước API/web. Để phase bound đúng khi redeploy/rollback, broker **dừng riêng stack ecommerce** trước khởi động; profile và stack ngoài beta không dừng. Đây là staging downtime chấp nhận được, không zero-downtime production. Trên 2 CPU, ceiling steady của hai stack là 1.7 CPU; peak policy 2.2 CPU chỉ trong lúc profile update (10% overcommit ceiling, không reservation CPU vật lý). Các dịch vụ cũ còn cạnh tranh CPU; chỉ demo lưu lượng thấp, không hứa thông lượng. Giới hạn container có thể gây fail/slow khi tải tăng.

Admin dry-run đọc CPU affinity, MemTotal/MemAvailable và Docker root disk thật; RAM preflight cần đủ 1216 MiB ecommerce + 832 MiB profile steady headroom + reserve hiện tại, chỉ trừ working-memory đã đo được của container profile đúng label và đúng hard cap (trừ thêm 8MiB/service để không ghi có quá nhiều). Không hạ reserve. Disk phải còn ít nhất ngưỡng cũ cộng 2048 MiB pull margin; kiểm tra lại sau pull, trước start. Nếu thiếu, **không nâng quota, không enroll/deploy**, tăng tài nguyên hoặc chuyển workload. Sau khi có ecommerce, lần deploy profile cũng kiểm tra thêm phần growth còn lại của ecommerce trước khi chạy migration.

### Nâng cấp từ bản profile thật đang chạy

Dùng checkout admin sạch, đúng commit đã review và mọi CI job PASS. Không chạy từ user CI hay thêm sudo rights. Script chỉ chấp nhận phiên bản router hotfix `ce023b8611c9ce2a115bf00d14ca1e207268800f`, policy profile-only đúng cấu hình ban đầu, và profile có release hiện hành, không pending. Kiểm tra toàn bộ installed hashes, SSH/sudo, profile config/runtime/state. Có thể retry an toàn cùng phiên bản nếu bị gián đoạn ở giữa file writes.

```bash
git rev-parse HEAD
sudo /usr/bin/python3 -I -B scripts/upgrade_control_ecommerce.py
# CAPACITY đủ và DRY RUN PASS, operator đồng ý mới chạy:
sudo /usr/bin/python3 -I -B scripts/upgrade_control_ecommerce.py --apply
```

Apply thêm một catalog module, thay broker và atomic cập nhật policy/installation marker đúng alias + quota. Không thay profile template, secret, release, router, container, SSH user/key/sudo. Không cấp thêm quyền của CI, không sửa DNS, không khởi động workload. Vẫn phải xác minh DNS và GHCR pull-only quyền truy cập, domain không bị router khác chiếm, rồi gửi intent enroll/deploy chính xác từ repo private. Không commit secret. Khi đã có app ecommerce trong state, không chạy lại installer; dùng status/deploy/rollback trong broker bao giờ cần.
