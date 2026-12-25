# 3. Vận hành

## Trạng thái, lock và rollback

Mỗi app/env lưu `/var/lib/infra-deploy/<app>/<env>/state.json` mode 0600, dữ liệu không bí mật: current, previous, pending. Lock file serialize mọi request (kể cả action từ repo khác). State được ghi atomic và fsync. `release.env` chỉ chứa image digest; secret runtime vẫn nằm trên host.

- Trước deploy: kiểm tra project/manifest/repository/digest, disk, render Compose, pull image. Nếu pull lỗi, chưa thay container đang chạy.
- Khi deploy: ghi pending, Compose up không build/pull, wait, probe HTTP. Khi thành công, promote state. Khi thất bại, re-apply last verified image từ cache, verify health; request vẫn báo failure để CI không báo xanh sai.
- Khi process chết giữa deploy, request deploy/rollback tiếp theo cố phục hồi release current trước khi tiếp tục. `status` chỉ trả trạng thái, không tự thay container. Nếu rollback cũng lỗi, pending còn lại và báo operator cần xử lý.
- First deploy chưa có previous: nếu fail, controller cố stop project mới, giữ volumes và journal. Operator kiểm tra, sửa lỗi, backup dữ liệu nếu có; không xóa state hoặc volume tùy tiện. Đây là tình huống cần phục hồi thủ công.
- Manual rollback dùng previous đã xác minh, không pull lại, đổi current/previous thành công. Nếu cached image mất, restore sẽ lỗi; operator phải pull lại chính digest đã lưu.

CI output không dump Compose/env hay container log; SSH chỉ trả JSON state hoặc lỗi ngắn. Operator truy cập log/inspect trên host riêng tư.

## Dữ liệu và giới hạn

Image rollback KHÔNG đảo ngược migration, side effects, schema hoặc dữ liệu. Không chạy migration phá vỡ tương thích tự động. Backup trước release, quy trình quiesce writes + backup volume/DB nếu cần, bản sao offsite/encrypted, kiểm thử restore staging. Nếu image cũ không tương thích DB mới, cần rollback DB do operator lên kế hoạch. V1 không tạo cron backup, DNS, certificates hoặc monitoring từ xa; thêm sau khi kiểm kê và có scope.

## Resource policy

VPS nhỏ: build trên runner, giới hạn memory/CPU/PIDs mỗi service, log rotation, giữ ít nhất current + previous digest per app và kiểm tra disk trước deploy. Không prune toàn bộ registry/cache hoặc volume bằng CI; nếu cần dọn image, operator đối chiếu toàn bộ containers và state, backup rồi xóa chính xác ảnh không còn cần. Không chạy nhiều staging nặng song song. Disk threshold là kiểm tra trước pull, không bảo đảm đủ cho image bất kỳ; monitor disk/RAM/HTTP độc lập.

## Security boundary & non-goals

Host manifest, compose, root-owned SSH config, code và runtime secrets được tin cậy. Người có quyền push image vào repository được phép vẫn có thể đưa mã ứng dụng bất kỳ; cần review và CI, production approval. Docker không thay thế VM boundary cho code không tin cậy. Controller không xác minh chữ ký image/SBOM, không tự chứng minh SHA trong JSON đúng với digest, không xác thực rollback database và không cung cấp zero-downtime; caller phải đưa digest thực từ run đã verify. Không dùng cho môi trường nhiều tenant không tin cậy.

Không dùng key của app A cho app B; revoke public key và environment secret nếu nghi compromise. Rotate GHCR pull credential và secret qua host/operator; giữ logs kiểm soát truy cập. Thử forced SSH command khi onboarding: phép `deploy` với đúng JSON; command khác, target khác hoặc digest khác repository phải bị từ chối.
