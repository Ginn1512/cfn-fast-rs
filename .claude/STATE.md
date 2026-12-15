# Trạng thái CFN-Fast-RS (sửa trong cùng PR với mọi việc)

Cập nhật: 15/12/2026

## Đang ở đâu
- main: 0.2.1. Bám cfn-lint 1.63.0, bản mới nhất trên PyPI ngày 15/12.
- Đã Publish: v0.1.0, v0.1.1, v0.2.0, v0.2.1 (anh Publish 18:50 ngày 15/12).
- Sổ lưu: 333 luật, 317 có bằng chứng, 1 chỉ qua kiểm đột biến (E3064), 15 chưa có ca gốc. extra 0.
- crates.io: chưa đăng (tên cfn-fast-rs còn trống ngày 15/12; `cargo package` thử: 2,9 MiB nén).
- GitHub Marketplace: chưa. Bài ra mắt: chưa đăng, nháp còn số của 1.61.0.

## Chờ anh (Claude ghi kèm chữ sẵn cho từng ô)
- [ ] crates.io: đăng nhập crates.io bằng GitHub, tạo API token (quyền publish-new và publish-update), rồi
      hoặc chạy `cargo publish` trên máy anh, hoặc thêm secret `CARGO_REGISTRY_TOKEN` vào repo để máy tự đăng.
- [ ] Marketplace: mở release v0.2.1, Edit, tick "Publish this Action to the GitHub Marketplace", chấp nhận
      thoả thuận, chọn danh mục "Code quality" và "Continuous integration", Update release.
- [ ] Đăng bài ra mắt (Show HN, r/aws, r/rust, Discussions của cfn-lint) sau khi Claude đo lại số (mục 3).
- [ ] Chọn một ngày trong tuần cho bản 0.x hằng tuần.

## Việc kế tiếp (làm theo thứ tự, mỗi mục một PR)
1. [ ] crates.io: thêm `include` vào Cargo.toml (bỏ tests/, corpus/, oracle/ khỏi gói), `cargo publish --dry-run`,
       thêm bước đăng crates.io vào release.yml chạy khi có `CARGO_REGISTRY_TOKEN`.
2. [ ] Soạn sẵn chữ Marketplace và trang crates.io (mô tả, từ khoá) để anh dán.
3. [ ] Đo lại và sửa nháp ra mắt theo số 1.63.0; thêm dòng template 1 MB vào README (anh chốt 12/12).
4. [ ] Workflow hằng ngày: thấy cfn-lint mới trên PyPI thì mở issue và chạy so.
5. [ ] Bằng chứng 1.63.0: chạy tiếp đột biến (đích 1,67 triệu như 1.61.0), xong các lô PC/Oracle,
       tìm ca cho E3716, E3732, E3733, E6103, W1019.
6. [ ] Phân phối: ảnh Docker trên ghcr trong release.yml; wheel PyPI (maturin, bindings bin), npm.
7. [ ] Tính năng: --baseline, tắt luật trong tệp, --update-specs, --update-iam-policies, thứ tự SARIF.
8. [ ] Ô Homepage của repo (đang trống) và dependabot cho Actions.

## Đã xong (mới nhất trên cùng)
- 15/12: trí nhớ dự án (CLAUDE.md, .claude/STATE.md, DECISIONS.md), hook giác quan, ghim v0.2.1 trong README
  và workflow action, CI chỉ chạy push trên main cộng PR, có timeout và huỷ lượt cũ của cùng PR.
- 15/12: 0.2.1, E3733 và W1019 bật mặc định, sổ lưu đưa vào repo.
- 15/12: 0.2.0, khớp cfn-lint 1.63.0.
- 14/12: 0.1.1. 13/12: 0.1.0.
