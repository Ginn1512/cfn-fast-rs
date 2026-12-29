# Trạng thái CFN-Fast-RS (sửa trong cùng PR với mọi việc)

Cập nhật: 29/12/2026

## Đang ở đâu
- main: 0.2.1. Bám cfn-lint 1.64.0 (ra 17/12, nhánh claude/cfn-lint-1.64); 1.63.0 trước đó.
- Đã Publish: v0.1.0, v0.1.1, v0.2.0, v0.2.1 (anh Publish 18:50 ngày 15/12).
- Sổ lưu: 333 luật, 325 có bằng chứng, 1 chỉ qua kiểm đột biến (E3064), 7 không có ca gốc vì cfn-lint cũng không bao giờ in. extra 0.
- Cargo.toml: 0.2.4 (29/12, gộp 0.2.2 và 0.2.3 chưa Publish; ghi chú docs/releases/v0.2.4.md). Người tải về vẫn nhận v0.2.1 tới khi anh Publish.
  0.2.3 trước đó (19/12, bản theo cfn-lint 1.64.0; bản nháp v0.2.2 dựng từ f18d411 vẫn là bản 1.63.0 để anh bấm Publish).
  0.2.2 trước đó (chưa Publish). Có `include`: gói crates.io 92 tệp, 1,6 MiB nén, `cargo publish --dry-run` qua.
- crates.io và PyPI: chưa đăng, anh để riêng (22/12). `.github/workflows/publish.yml` chỉ chạy khi bấm "Run workflow" kèm tag;
  bấm Publish release KHÔNG đẩy lên đâu cả. PyPI cần bước 1 dưới, crates.io bước 2.
- GitHub Marketplace: chưa. Bài ra mắt: chưa đăng, nháp còn số của 1.61.0.

- 29/12, nhánh `claude/real-templates`: 3.246 mẫu thật từ 14 kho công khai (Duet gom, PC và Duet chạy) lộ 97 dòng thừa, 176 dòng
  sót mà kho mẫu bẻ hỏng không có. Hai thợ và phiên PC sửa ba phần, ghép lại; 66 mẫu cắt nhỏ thành `tests/outside/public_*`. Mỗi bản
  phải qua CẢ HAI thước: kho bẻ hỏng và mẫu thật. Còn sót có ý: W1019 (02953), W1030 (02396), E3019 (02637).
  Bộ kín thứ hai (2.877 mẫu, Duet gom, PC chấm một lần rồi mới mở) bắt thêm một ca treo (`dpll` không học từ mâu thuẫn) và 4 dòng thừa; đã sửa.
  Sót còn lại theo KQ 173: W1030 108, W1033 98, W1001 41, W1019 8. Bản phát hành sau: gom bộ kín mới, đừng dùng lại bộ này làm đề thi.

- 29/12, hai người soát độc lập trên PR 41 (20.077 mẫu mới cho dòng thừa, 600 mẫu ép cho treo và chậm; máy sinh: nha-dat/ban-thu/soat-thua
  ở kho TQHT). Đã sửa, mỗi ca một mẫu trong `tests/outside`: treo và sập khi hàm lồng hàm (`MOST_STEPS`), Join 500 mục, ForEach 100.000 tài
  nguyên (60 giây còn 0,5), `Fn::If` bọc cả `UpdatePolicy` (W1028, W1019, W1020), vị trí của `!Sub` sau LanguageExtensions, W1019 cạnh lỗi
  chuyển sang tham số, W8001 khi `Conditions` là một thẻ. PC nhận: E3707, E3054, E1041, E2530/I2530 (LỆNH 138).
  Thước thứ ba, bắt buộc trước khi gộp: bộ của máy sinh này. Kho bẻ hỏng 459.000 mẫu và 6.123 mẫu thật đều nói thừa 0 ở bản có 14 dòng thừa.
  Biết mà để 0.2.5: `Ref` lồng `Ref` lồng `Fn::If` in ở trong thay vì ở ngoài (E1020, E3024; chỉ gặp ở mẫu máy sinh); hàm viết trong khoá
  `Condition` in I1022 thay E8007; SAM có Globals Runtime mà hàm không có Properties (vị trí I2530); sót W1030 tới W1036 khi điều kiện của tài nguyên vừa
  đọc vùng vừa đọc tham số, hay đọc chính tham số trong giá trị (thử nới 29/12 thì thừa 14 dòng ở bộ người soát, đã gỡ:
  `Conditions.satisfiable` của cfn-lint xét từng giá trị, phải viết trọn mới được nới); sót I3010 ở mẫu SAM 450 tới 500 tài nguyên; điều kiện tự gọi mình.

- 29/12, nhánh `claude/0.2.5` (chờ người soát độc lập): sửa hàm dưới `Condition` (I1022 thành E8007), `Ref` lồng `Fn::If`, I2530 khi hàm SAM
  không có `Properties`, điều kiện tự phủ định, `True == 1`, đếm tài nguyên sau SAM transform (I3010, E3010). Bộ người soát
  19.837 mẫu: thừa 83 còn 4, sót 11.106 còn 10.990. Còn: E8007 trong `Rules` (`{"Condition": "Nope"}` ở `Assert`), 4 dòng thừa cũ
  (E1041 1, E1020 ['x'] trong Ref lồng Ref 2, W1032 1; đều có từ 0.2.4), W1030 tới W1036.
  Người soát độc lập đọc mã, thấy một dòng thừa mới mà cả ba thước không bắt được (biến của `Fn::Sub` tên `Condition` in E8007); mẫu ngẫu nhiên
  nhắm đúng chỗ vừa đổi bắt thêm một (`Fn::If` có `AWS::NoValue` dưới `Ref` trong `Conditions`, nay để im). Sửa xong: 2.940 mẫu, hai hạt, thừa 0
  ở chế độ mặc định. Còn, có từ trước và rất hiếm: `Conditions` chỉ có một điều kiện tên `Condition` (cfn-lint in E8007, ta in I1022); sót I2530 khi
  `AutoPublishAlias` nằm ở `Globals`. Máy sinh: kho TQHT, nha-dat/ban-thu/soat-thua/sinh-025.py.

## Chờ anh (Claude ghi kèm chữ sẵn cho từng ô)
- [ ] 1. PyPI (một lần): tạo tài khoản pypi.org nếu chưa có, bật xác thực hai bước, rồi vào
      https://pypi.org/manage/account/publishing/ , mục "Add a new pending publisher", chọn GitHub và điền:
      PyPI Project Name `cfn-fast-rs`, Owner `Ginn1512`, Repository name `cfn-fast-rs`,
      Workflow name `publish.yml`, Environment name `pypi`. Bấm Add. (Không cần token, không dán gì vào repo.)
- [ ] 2. crates.io (một lần): đăng nhập https://crates.io bằng GitHub, xác minh email trong Account Settings,
      vào https://crates.io/settings/tokens , New Token, tên `cfn-fast-rs-release`, chọn quyền `publish-new` và
      `publish-update`, Generate. Chép token vào repo: Settings > Secrets and variables > Actions >
      New repository secret, tên `CARGO_REGISTRY_TOKEN`. Không dán token vào chat.
- [ ] 3. Bản nháp v0.2.4 (có sau khi PR #39 gộp và release.yml chạy): mở https://github.com/Ginn1512/cfn-fast-rs/releases , bấm cây bút ở
      "CFN-Fast-RS v0.2.4", đọc dòng release-check trên cùng, bấm Publish release. Ba bản nháp cũ (v0.2.3 và hai v0.2.2) thì xoá được.
- [ ] Marketplace: mở release v0.2.1, Edit, tick "Publish this Action to the GitHub Marketplace", chấp nhận
      thoả thuận, chọn danh mục "Code quality" và "Continuous integration", Update release.
- [ ] Đăng bài ra mắt (Show HN, r/aws, r/rust, Discussions của cfn-lint) sau khi Claude đo lại số (mục 3).
- [ ] Chọn một ngày trong tuần cho bản 0.x hằng tuần.

## Việc kế tiếp (làm theo thứ tự, mỗi mục một PR)
1. [x] crates.io và PyPI: `include`, pyproject.toml (maturin, bindings bin), publish.yml (18/12).
2. [ ] Soạn sẵn chữ Marketplace và trang crates.io (mô tả, từ khoá) để anh dán.
3. [ ] Đo lại và sửa nháp ra mắt theo số 1.63.0; thêm dòng template 1 MB vào README (anh chốt 12/12).
4a. [x] Theo cfn-lint 1.64.0 (19/12): đáp án ghi lại bằng 1.64, dữ liệu nạp lại (2002 loại tài nguyên, 115 luật
       schema), port từng thay đổi: bộ giải điều kiện (FindInMap, hai Ref so nhau, giới hạn 128 kịch bản,
       true/false), Condition rỗng, E3004 viết lại (mọi cạnh của vòng xảy ra được, theo vùng), luật tự viết,
       E2015 so số Decimal, E3019 DataZone, E3039 VectorIndexes, E3064, E3695/E3704 hạ chữ Engine, E3051
       ChangeCalendar, E1029 thân API Gateway, E3601 States Fn::If, định dạng mạng non-strict, ngôn ngữ mở rộng
       (Fn::Join/Fn::Split, số, chuỗi rỗng), E3514. Sổ lưu với 1.64: 1502/1502, 2614/2614, 458/458 mẫu thật,
       1985/1985 đột biến, thừa 0; 316 tệp AWS y hệt từng byte (1266 dòng); compare 1107/1107 cả văn bản lẫn
       json; E3004 khớp trên 300 mẫu ngẫu nhiên × 2 bộ vùng. Còn: lô đột biến lớn với 1.64 chưa chạy.
4. [ ] Workflow hằng ngày: thấy cfn-lint mới trên PyPI thì mở issue và chạy so.
5. [ ] Bằng chứng 1.64.0 (22/12: hết phần tìm ca; còn lô lớn, máy Oracle đang chấm 1.64.0; giảm phần sót của gen_values): chạy tiếp đột biến (đích 1,67 triệu như 1.61.0), xong các lô PC/Oracle,
       tìm ca cho E3716, E3732, E3733, E6103, W1019.
6. [ ] Phân phối: ảnh Docker trên ghcr trong release.yml; npm. (Wheel PyPI đã có trong publish.yml.)
7. [ ] Tính năng: --baseline, tắt luật trong tệp, --update-specs, --update-iam-policies, thứ tự SARIF.
8. [ ] Sau khi v0.2.4 Publish: README, action.yml và macos.yml ghim @v0.2.4 (bỏ dòng `if` windows-11-arm) và thêm dòng `pip install cfn-fast-rs` / `cargo install cfn-fast-rs`;
       workflow action thêm bước `uses: Ginn1512/cfn-fast-rs@v0.2.3` kiểm `cfnrs --version` ra 0.2.4.
9. [ ] Ô Homepage của repo (đang trống) và dependabot cho Actions.

## Đã xong (mới nhất trên cùng)
- 29/12: hai người soát độc lập trước 0.2.4 (7.900 mẫu): dừng oan cả lượt khi gặp `08` hay ngày tháng, sập khi hàm đặt thẳng dưới `Resources` (`graph.rs`), `cfnrs -`, JSON `\\d` (`json_error.rs`), `--output-file` hỏng mà im,
  `=` và `<<` làm giá trị. `as_str` nay dùng chung bộ đọc số của `schema::scalar`. Còn sót đã biết: W1001 khi `Fn::GetAtt` đặt thẳng dưới `Resources`, E3724, `MinValue: true` ở tham số danh sách (thừa một E1019), Unicode chưa gán.
- 29/12: nhánh `claude/outside-combined` (Claude Duet) gộp vào: phần đọc YAML của libyaml-safer 0.3.0 nằm trong `src/libyaml` (MIT, so với bản gốc chỉ khác ba chỗ vá sập), template có Transform mà cfn-lint
  chết giữa chừng thì cfnrs cũng dừng, mã 1. Bắn YAML cắt vụn, đảo ký tự: 61.000 tệp không sập (trước: 14 trên 6.000), so từng tệp 1.300 với cfn-lint còn lệch 4 (khoá null trong flow, E8003 với ngày tháng,
  E3028 "maximum recursion depth", E1010 dừng sớm). Cùng đợt sửa: bí danh không có, neo trùng, neo trong chính nó, `repr()` ký tự ẩn (`load.rs::printable`). Ca: tests/outside.
- 29/12: bản 0.2.4 so với toàn bộ 377 lô máy Oracle chấm bằng cfn-lint 1.64.0 (436.000 mẫu, 2.231.967 dòng): sót 1.992, thừa 0. Lượt đầu thừa 1 (seed 6471 lo/000184):
  1.64 đổi `Default`/`AllowedValues` đúng sai sang `true` (`equals_string`), nay `resolve.rs::value_text`. Lệnh: `python -m tools.cfnlint_so_lo` ở kho TQHT. Sót nhiều nhất: E6101 243, E3030 158, E3003 156, E1011 127, E1020 124.
  PC làm người mới: mười chỗ README, `-l` xuống dòng kiểu Windows, ống đóng sớm không còn sập. Việc kế: 0.2.5 gợi ý cho năm lỗi người mới hay gặp (40 mẫu ở nhánh `claude/pc-ket-qua`, nha-dat/cfnrs-windows/goi-y).
- 29/12: #36, #37 (E3026 nhiều điều kiện, `Properties` là `Fn::If`) và #38 (W1030 trong `Fn::If` lồng). Gốc: hai chỗ thoát sớm trong `e3026_one`, và mỗi `Ref` chỉ xét một điều kiện.
  Nay gom mọi điều kiện đang ghim rồi xét một lần (`rules_fnval::keeps_value`), theo đúng vùng đang kiểm (`region_pin`), nên hết cả dòng thừa W1030 khi `-r` vùng khác. Ca: tests/cases_76 (5 mẫu).
  Còn sót đã biết: W1030 khi điều kiện so chính tham số đó hay hai `Ref`; W1032 trong `Fn::Join`; E3026 khi `CacheParameterGroupName` có `Fn::If` lồng.
- 29/12: Mac. README chỉ có lệnh tải tệp Linux nên dán trên Mac là hỏng: nay có khối cho macOS và Linux, khối cho Windows, CI chạy đúng khối in trong README.
  47 job Mac bị huỷ từ 14/12 thì 46 là GitHub không cấp máy M1, không phải lỗi mã: macos.yml sang `macos-15-intel`; release-check vẫn chạy cả hai loại Mac.
  Action chạy được trên Windows ARM (trước: "unsupported runner").
  Action tải tệp thử lại ba lần: máy Mac Intel rớt mạng 30 giây là bước đỏ. PC (Windows PowerShell 5.1 thật, máy tiếng Việt) thử v0.2.1: tải, dấu tiếng Việt, mã thoát đều đúng;
  nó bắt được lệnh mẫu README sai (`-o` là `--override-spec`), nay `tests/cli.rs::the_commands_of_the_readme_run` chạy mọi lệnh ở mục Use.
- 22/12: viết mẫu cho các luật "chưa có ca gốc" thì lộ lỗi thật: E3732 và E6103 đã viết mà còn khoá (UNPROVEN), E2010, I2010, W1040
  chưa có, tên export viết bằng hàm bị im, và W1030-W1035 in thừa (149 trên 13.205 dòng của `scripts/gen_values.py`, bản nháp 0.2.3
  cũ). Gốc của phần thừa: (1) lỗi enum/pattern/khoảng của giá trị từ tham số là cảnh báo W2030/W2031/W3034 nên nhánh `anyOf` vẫn
  hợp lệ; (2) `Condition` so `AWS::Region` không thoả ở vùng đang kiểm thì bỏ mọi giá trị. Bài học: `mutate.py` bẻ hỏng cấu trúc,
  không bẻ giá trị; thước mới `gen_values.py` giữ cấu trúc, làm sai giá trị. Còn sót 4,3 % dòng của thước này (0 thừa).
- 19/12: sửa lỗi của release-check (PR #23): job verdict sửa ghi chú bản nháp mà không gửi lại tag_name, và GitHub
  xoá tag của bản nháp khi đó (đọc thành "untagged-..."). Hệ quả: release.yml không tìm được bản nháp cũ theo phiên bản
  nên tạo bản thứ hai, và cả hai bản nháp v0.2.2 mất tag. Phiên này không được sửa hay xoá release (GitHub từ chối),
  nên hai bản nháp đó chờ anh: xoá bản cũ (target 8dfa9cf), và khi bấm Publish bản mới (target f18d411) thì chọn tag
  v0.2.2. Nay verdict gửi kèm tag_name và kiểm lại; "Which release" bỏ qua bản nháp không còn tag. Bản cũ chưa có
  `--hints` (v0.2.1 báo "unrecognized arguments: --hints") được kiểm mà không đòi ghi chú YAML. Trên PR, chỉ kiểm bản
  nháp mới nhất còn tag (bản đã phát hành dựng từ main cũ: v0.2.1 khác compare.py --json hôm nay, đúng như 0.2.2 đã
  sửa); không có thì bỏ qua. Chưa kiểm được việc verdict giữ tag trên bản nháp thật (cả hai bản nháp đều mất tag và
  phiên này không sửa được release): lần release.yml kế tiếp sẽ cho thấy, job verdict đỏ nếu tag mất.
- 19/12: E3039 (AttributeDefinitions khớp KeySchema của bảng DynamoDB) bỏ cổng transform. Trước: mọi transform trừ
  serverless là bỏ luật; cfn-lint thì không có cổng nào (macro, AWS::Include, `[]`, mapping đều chạy), và với
  AWS::LanguageExtensions chạy trên template đã mở rộng: mỗi bản sao của ForEach một dòng (tên trong thông điệp), từng
  kịch bản Fn::If, và E0002 khi một phần tử KeySchema không phải mapping (corpus/mut/011028.json). Ca:
  tests/e3039_langext (11 tệp, 7 kiểu Transform, dòng và mã thoát của cfn-lint 1.63.0). Đột biến 1975 → 1976/1976,
  thừa 0; 9 mẫu AWS và 95 tệp corpus có LanguageExtensions giống hệt.
- 19/12: E3050 (CodeBuild `ServiceRole` là `Ref` tới IAM role có `Path` khác "/"). Trước: chỉ xét `Path` là chuỗi.
  cfn-lint xét mọi giá trị "truthy" khác "/" (`if not iam_path` rồi `!= "/"`) và in bằng `str()` của Python: một hàm
  (`{"Fn::Cidr": [...]}`: corpus/mut/005679.json), số, true, list. Nay giống vậy. Ca: tests/e3050 (17 giá trị `Path`,
  YAML và JSON, 93 và 94 dòng, mã thoát 6). Cũng tìm `Ref` như `check_value`/`get_values` của cfn-lint: từng nhánh
  `Fn::If` (lồng, dạng ngắn và dài, bỏ `Ref: AWS::NoValue`), từng phần tử list, và các lần cfn-lint sập ra E0002
  (nhánh null: "'NoneType' object is not iterable"; Ref tới list hay mapping: "unhashable type"); hai nhánh `!Ref`
  dạng ngắn rơi cùng một chỗ chỉ in một lần. values.yaml: 13 dòng E3050/E0002 của cfn-lint. Đột biến tăng thêm 1
  dòng, thừa 0.
- 19/12: E6102 (`Outputs/*/Export/Name` phải là chuỗi). Trước: giá trị có `Ref`/`Fn::GetAtt`/`Fn::Sub` ở đâu đó bên
  trong là im, kể cả khi bản thân nó là object hay list thường (`{"Fn::Join ": ...}` có dấu cách thừa:
  corpus/mut/000311.json). Nay chỉ im khi bản thân giá trị là một hàm của danh sách E6102 (FUNCTIONS trừ
  Fn::GetStackOutput; hàm điều kiện cũng là object thường ở đây), vì cfn-lint kiểm hàm đó với danh sách tài nguyên
  rỗng: chưa theo. Object hay list khác ra "is not of type 'string'" như cfn-lint. Ca: tests/e6102 (3 tệp, 13 dòng
  và mã thoát của cfn-lint 1.63.0). Đột biến 1972 → 1973/1976, thừa 0. Còn sót (đã ghi bằng cfn-lint, /tmp, chưa vào test): hàm trong
  Export Name cfn-lint kiểm với chỉ tham số giả (Ref tới tài nguyên ra E1020, GetAtt ra E1010 "not one of []",
  nhánh Fn::If là object ra E6102).
- 19/12: `Ref` lồng trong `Ref` (`{"Ref": {"Ref": "X"}}`, lỗi gõ khi sửa Ref tới biến vòng lặp). Trước: có
  AWS::LanguageExtensions thì cfnrs im (bỏ sót E1020 trên tên bên trong, kể cả trong Fn::ForEach: corpus/mut/007941.json);
  `{"Ref": {"Ref": null}}` thiếu dòng "{} is not one of". Nay: có LanguageExtensions thì theo `then` của ref.json, chỉ
  với Ref bên trong (hàm khác bên trong vẫn im); Ref null bên trong ra cả hai lỗi trên khoá ngoài như cfn-lint (có
  Modules thì chỉ lỗi kiểu, như ref_value). Ca: tests/ref_in_ref (6 tệp, YAML và JSON; Ref lồng làm đối số của
  Fn::Join, FindInMap, Sub, Select, Base64, If; Ref tới biến vòng lặp trong ForEach). Còn sót: Ref lồng làm đối số đầu
  của Fn::GetAtt (cfn-lint báo tên, cfnrs chưa). Đột biến 1972 → 1973/1976, thừa 0; 316 mẫu AWS và
  103 tệp có LanguageExtensions (mẫu AWS + corpus) giống hệt, trừ một tệp cfn-lint tự sập (E0002).
- 19/12: `release-check.yml`: tải đúng tệp của một bản phát hành (cả bản nháp) về máy sạch của từng hệ: Linux x86 và
  ARM, Windows, macOS ARM và macOS Intel (macos-15-intel; trước nay chưa có gì chạy bản Intel). Kiểm SHA256SUMS,
  `--version` đúng số, một template hỏng như người mới viết (đầu ra và mã thoát giống cfn-lint, `--hints` có ghi chú
  YAML), rồi compare.py text và json với cfn-lint 1.63.0 cài bằng pip trên chính máy đó. release.yml gọi nó sau khi tạo
  bản nháp, và ghi kết quả lên đầu ghi chú của bản nháp (đỏ thì "DO NOT PUBLISH"), chỗ anh bấm Publish. PR sửa tệp
  này, release.yml, compare.py hay src/hints.rs thì nó kiểm bản mới nhất. Khoá ghi chỉ nằm ở job tải tệp và job ghi
  kết quả (chỉ chạy gh); job chạy pip và binary chỉ có quyền đọc, checkout không giữ khoá. Chỉ dùng REST
  (releases/tags/<tag> không thấy bản nháp). Chạy thử các bước trên máy này với bản nháp v0.2.2: tải 5 tệp, SHA khớp cả
  5, bản Linux x86 qua mọi bước, 1110/1110 cả text và json. Còn hở: retry.yml không chạy lại máy chưa được cấp nếu một
  máy khác đã đỏ thật (giữ luật mỗi job chạy lại tối đa một lần); khi đó chạy lại tay "Run workflow".
- 18/12: bản Linux tĩnh (musl) đỡ tốn bộ nhớ. Tải bản nháp v0.2.2 về chạy 316 mẫu AWS: giống hệt cfn-lint nhưng đỉnh
  bộ nhớ 92,7 MB, bản glibc 32,6 MB. Nguyên nhân: mimalloc (chỉ dùng trên musl) mặc định commit trước cả arena trên Linux
  và giữ suốt lượt chạy; thử bằng biến môi trường: MIMALLOC_ARENA_EAGER_COMMIT=0 còn 37,3 MB, nhanh như cũ
  (MIMALLOC_PURGE_DELAY=0 còn 58,7 MB nhưng chậm 1/3). Nay main() gọi `mi_option_set(arena_eager_commit, 0)` (số 4 ở cả
  header v2 và v3), khai báo extern, không thêm crate. Dựng musl-gcc như release.yml, 316 mẫu, trung vị 5 lần: 0,216 s ·
  38,7 MB (cùng cách dựng, trước khi sửa: 90,3 MB; 92,7 MB ở trên là tệp của bản nháp); 1 MB: 75,6 → 52 MB (trung vị 9 lần: 1,58 s · 51,7 MB; số đo bộ nhớ trên máy này dao động vài MB giữa các lượt).
  Không thấy arena nào dựng trước main() gây hụt: đặt bằng biến môi trường (trước mọi cấp phát) cũng ra 37,3 MB.
  Biến MIMALLOC_ARENA_EAGER_COMMIT nếu người dùng đặt thì vẫn thắng. tests/allocator.rs chặn cập nhật
  libmimalloc-sys khác 0.1.49 cho tới khi kiểm lại số 4. README ghi thêm số đo của bản tải về. Đầu ra 316 mẫu giống hệt cfn-lint; 190 test, clippy và compare
  1110/1110 chạy trên đích musl.
- 18/12: cài thử như người mới, đúng theo README, trong thư mục trống: (1) curl bản v0.2.1 + SHA256SUMS: khớp, chạy
  ra đúng 6 lỗi; nhưng `--hints` mà README nói tới thì bản 0.2.1 chưa có (in usage), phải chờ 0.2.2. (2) `cargo
  install --git --tag v0.2.1`: 54 s, chạy được. (3) pre-commit: dán đúng đoạn README vào tệp trống thì lỗi "Expected
  a Config map but got a list" vì thiếu `repos:`; README nay ghi đủ tệp và nói lần đầu dựng mất khoảng 1 phút (đo
  55 s); chạy lại theo README mới: hook chạy, báo lỗi đúng. (4) Action: chưa thử trên repo riêng (cần tạo repo trong
  tài khoản anh); CI đã dùng nó như người dùng (bản v0.2.1 và bản đang sửa).
- 18/12: bảng số đo trên README đo lại được. Dòng "300 templates 19.0 s / 0.32 s, 546 findings" cũ không lặp lại
  được (không rõ 300 tệp nào) nên thay bằng toàn bộ 316 tệp .json/.yaml/.yml của aws-cloudformation-templates ở
  a0f43bc, một lần chạy: cfn-lint 26.6 s · 163 MB, cfnrs 0.23 s · 33 MB (~116×), 1.290 dòng y hệt từng byte
  (429 lỗi). Tệp 1 MB: 57.2 s · 198 MB so với 1.42 s · 39 MB (~40×, sau PR #18). Biểu đồ vẽ lại, đã xem cả sáng
  lẫn tối.
- 18/12: bảng "Side by side" trong README (luật, định dạng, cấu hình, cờ, luật tự viết, số lõi, gợi ý, PR, VS Code,
  cài đặt) và dòng template 1 MB (`scripts/big_template.py`: cfn-lint 57,2 s · 198 MB, cfnrs 2,07 s · 39 MB trước PR #18, nay 1,42 s, cùng 2
  dòng). VS Code: tiện ích chính thức chạy `cfnLint.path --format json --include-checks I -- tệp`, cfnrs in giống hệt,
  nên đặt `cfnLint.path` là `cfnrs` là chạy (đọc mã nguồn tiện ích, chưa thử trong VS Code thật). `-a` với thư mục
  có tệp .py: trước im lặng bỏ qua, nay in một dòng stderr. Còn thua: luật Python (-a), dùng như thư viện Python,
  `--update-specs`. Template 1 MB: 35 % thời gian là malloc/free trong `schema::Validator` (callgrind), chỗ tăng tốc kế.
- 18/12: dùng thử như người mới (template tự làm có 8 lỗi). Ba chỗ vấp đã sửa, đều sau `--hints` hoặc trên stderr
  nên đầu ra mặc định vẫn y hệt cfn-lint: (1) `Status: On` ra "True is not one of ['Enabled', 'Suspended']" mà
  người viết không hề viết True: nay ghi "YAML reads the unquoted On as true; did you mean 'Enabled'?" (tìm chữ
  gốc trên dòng đó, đúng cách PyYAML đọc; không thấy đúng một chữ thì ghi chung "nếu anh viết On hay Yes…";
  viết true thật thì chỉ gợi ý chữ đúng); `'yes' is not of type 'boolean'` gợi ý true.
  (2) `Ref`/`GetAtt` tới tên không có và không tên nào gần: nay ghi "no resource named 'X' in this template".
  (3) `--help` in nguyên văn của cfn-lint ("Basic: cfn-lint test.yaml") và không nhắc `--hints`/`--extra-rules`:
  nay khi chạy trong terminal, stderr có 6 dòng về cfnrs ở đầu; trong script và CI
  không có gì thêm, stdout vẫn y hệt. Trên 316 mẫu AWS: 20 ghi chú mới, đều đúng
  (tên nằm trong module Rain). Luật mới của anh vào CLAUDE.md và DECISIONS.md.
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
- 18/12: máy macOS. Mọi job macOS bị huỷ hôm nay (8 job, 14:58–15:50 UTC) đều chưa từng được cấp máy: runner trống,
  GitHub ghi "The job was not acquired by Runner of type hosted even after multiple attempts" và "Due to capacity
  constraints, jobs targeting macOS arm64 runners may experience longer queue times", huỷ sau ~20 phút. Không phải lỗi
  mã hay timeout (timeout-minutes không tính lúc chờ máy). GitHub thiếu máy macOS từ đầu 11/2026 (actions/runner-images
  #15291); máy Intel cũng bị. Sửa: PR không chạy macOS nữa; macos.yml gom test + compare + action vào MỘT job (một máy
  thay vì bốn), chạy khi vào main, mỗi đêm và bằng tay; wheel macOS thành một wheel universal2 từ một máy (trước: hai
  máy), chỉ dựng khi phát hành; macos.yml dựng và cài thử đúng wheel đó mỗi đêm; release dựng cả hai binary macOS trên một máy; retry.yml chạy lại tối đa 3 lần, cách 10 phút, đúng những job
  không được cấp máy (job đã chạy mà hỏng thì không động; không chạy lại PR cũ hay commit đã có commit mới hơn). Không bao giờ thiếu gói: publish chỉ đẩy lên PyPI khi có đủ
  4 wheel + sdist (thiếu hay thừa là dừng), release chỉ tạo bản nháp khi đủ 5 binary.
- 18/12: đóng gói 0.2.2. Cargo.toml có `include` (gói chỉ có src, data, README, LICENSE). pyproject.toml dựng
  wheel bằng maturin (bindings bin): `pip install cfn-fast-rs` cho lệnh `cfnrs`. publish.yml: trên PR chỉ dựng và
  cài thử wheel 5 nền tảng; khi Publish release thì kiểm tag, đưa lên PyPI (trusted publishing, môi trường `pypi`)
  và crates.io (khi có secret). action.yml: bỏ trống `version` thì lấy đúng bản theo ref (`@v0.2.2` tải v0.2.2,
  `@main` tải bản mới nhất); trước đây `@v0.2.1` vẫn tải bản mới nhất. Thử: wheel cài bằng pip chạy được cfnrs;
  `cargo publish --dry-run` qua (92 tệp).
- 18/12: `--hints` (chỉ cfnrs, tắt mặc định): gợi ý sửa ở cuối thông điệp khi cfn-lint chỉ liệt kê cái được phép:
  loại tài nguyên gõ sai (E3006), Ref/GetAtt tới tên không có (E1010, E1020, E6101...), giá trị không nằm trong danh
  sách. Ngưỡng 0,8 như "Did you mean" của cfn-lint (0,6 gợi ý sai trên corpus, ví dụ 'headbucket' thành
  'createbucket'); bỏ E3025/E3647 (lớp máy không có ở vùng, không phải gõ sai). Trên 1117 tệp corpus: 31 gợi ý, đọc
  từng cái. Action: `annotations` (mặc định bật) gắn từng lỗi E/W lên dòng của nó trong PR qua problem matcher
  (`.github/cfnrs-problem-matcher.json`), đọc định dạng mặc định và parseable, không cần SARIF hay code scanning.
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
