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
- 18/12: nhanh hơn ~1/3 trên template lớn (template 1 MB của scripts/big_template.py: 1,99 s → 1,34 s, trung vị 7 lần;
  100 KB: 0,141 → 0,103 s; callgrind 100 KB: 1,297 → 0,924 tỷ lệnh). Ba chỗ: khuôn UpdatePolicy/Metadata/
  CreationPolicy đọc lại mỗi tài nguyên (nay đọc một lần), `Ctx.cfn_path` chép từng chuỗi mỗi bước xuống (nay
  `Rc<str>`), `scalar` chạy 3 bộ đọc số/ngày cho mọi chữ (nay chữ không mở đầu bằng số, dấu, chấm là chuỗi luôn; bài
  thử quét mọi chuỗi 1–4 ký tự). Thêm: `search_deep_keys` không tạo chuỗi đường dẫn trừ chỗ khớp, rules_raise dùng
  chung. Kết quả y hệt (ledger extra 0, compare 1110/1110, --json 1110/1110). Bài thử E3043 không còn để lại thư mục
  trong /tmp (90 thư mục cũ) và không đụng nhau khi chạy song song.
- 18/12: `-f json` giống cfn-lint cả ô Path (VS Code đọc json). Dùng thật thấy `!GetAtt X.Arn` thiếu chỉ số 0/1 (chuỗi
  dài: null/1); E1029, W8003, E8001–E8007 trả Path null; W2030/W2031/W2034/W1030 chưa trỏ về Parameters; Fn::Equals
  cfn-lint sắp lại thứ tự nên chỉ số đảo; E3060 đường dẫn lặp đôi; W2010 trong Fn::Sub thừa "Ref". Sửa hết, thêm
  `compare.py --json` (CI chạy cả 3 hệ), 5 ca ghi lại từ cfn-lint (tests/cli/json_path_*). 260 mẫu: 1110/1110 khớp
  json. 1077 mẫu khác: còn lệch đường dẫn ở bản sao Fn::ForEach giữ bản khác nhau, và chỗ cfn-lint ghi "Nones".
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
