# Trạng thái CFN-Fast-RS (sửa trong cùng PR với mọi việc)

Cập nhật: 18/12/2026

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
- 18/12: bảng "Side by side" trong README (luật, định dạng, cấu hình, cờ, luật tự viết, số lõi, gợi ý, PR, VS Code,
  cài đặt) và dòng template 1 MB (`scripts/big_template.py`: cfn-lint 57,2 s · 198 MB, cfnrs 2,07 s · 39 MB, cùng 2
  dòng). VS Code: tiện ích chính thức chạy `cfnLint.path --format json --include-checks I -- tệp`, cfnrs in giống hệt,
  nên đặt `cfnLint.path` là `cfnrs` là chạy (đọc mã nguồn tiện ích, chưa thử trong VS Code thật). `-a` với thư mục
  có tệp .py: trước im lặng bỏ qua, nay in một dòng stderr. Còn thua: luật Python (-a), dùng như thư viện Python,
  `--update-specs`. Template 1 MB: 35 % thời gian là malloc/free trong `schema::Validator` (callgrind), chỗ tăng tốc kế.
- 18/12: nhiều vùng (`-r a b`, `regions:` trong `.cfnlintrc`, `-r ALL_REGIONS`, biến `AWS_REGION`). Trước: E1040/E1041
  im lặng hẳn khi có hơn một vùng; E1010/E6101 ghi "in ['us-east-1']" dù cfn-lint ghi các vùng của nhóm (dòng thừa).
  Nay theo nhóm vùng như `get_resource_schemas_by_regions`: vùng có loại tài nguyên đó (và, trong `Properties`, có cả
  loại của tài nguyên chứa nó); vùng không có tệp providers (me-south-1) đọc của us-east-1. Ca: tests/multi_region
  (12 bản ghi cfn-lint 1.63.0). Đo: 316 template aws-cloudformation-templates chạy từ gốc repo đó (có .cfnlintrc
  2 vùng) 315/316 giống hệt kể cả mã thoát (trước 313; tệp còn lại là .github/workflows/stale.yml, không phải
  CloudFormation, cfn-lint tự ra 2 hoặc 3 dòng tuỳ PYTHONHASHSEED); 575 template của corpus với
  `-r us-west-2 us-east-1 eu-west-1`: thừa 0 (trước 3; 4 dòng E3019 khác thứ tự tập hợp là do cfn-lint ngẫu nhiên),
  thiếu 20 (trước 36). Tốc độ: 575 tệp một lượt, main và nhánh cùng build: trung vị 484/480 ms (21 lần), không đổi.
  Còn thiếu: E3006 với `-r ALL_REGIONS` (cfnrs chỉ xét us-east-1), W1036 GetAZs khi nhiều vùng.
- 15/12: trí nhớ dự án (CLAUDE.md, .claude/STATE.md, DECISIONS.md), hook giác quan, ghim v0.2.1 trong README
  và workflow action, CI chỉ chạy push trên main cộng PR, có timeout và huỷ lượt cũ của cùng PR.
- 15/12: 0.2.1, E3733 và W1019 bật mặc định, sổ lưu đưa vào repo.
- 15/12: 0.2.0, khớp cfn-lint 1.63.0.
- 14/12: 0.1.1. 13/12: 0.1.0.
