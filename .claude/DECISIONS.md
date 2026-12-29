# Quyết định của anh Ginn về CFN-Fast-RS (mới nhất trên cùng; điều nào hết hiệu lực thì gạch)

- 29/12: "Repo phải chạy được trên Mac nữa nha. Windows, Mac, Linux." Và: phiên cloud, phiên PC và Claude Duet cùng làm repo này, như làm app
  (cloud sửa mã, PC thử trên Windows thật, Duet làm người mới và tra mạng).
- 22/12: "Tự phát hành luôn đi em" (bản 0.2.3 trên GitHub). PyPI và crates.io để riêng, chưa đăng: publish.yml đổi sang chạy tay.
- 22/12: "Chỗ nào còn yếu và mọi thứ khác em tự làm luôn nha, bóc tách nó và làm cho thật hiệu quả đi."
- 18/12: "Mình làm nhưng mà mình phải xài thì mình mới biết được tâm lý của khách hàng." Mọi thứ làm ra phải tự
  xài như khách trước khi đưa anh: mỗi bản cài mới đúng như README, chạy trên template lỗi thật, ghi chỗ khó hiểu,
  sửa, và đưa các ghi chú đó vào báo cáo cạnh các con số (luật trong CLAUDE.md).
- 18/12: Cái gì cũng phải hơn cfn-lint (nhỏ hơn, nhanh hơn, mọi chức năng hơn, thêm chức năng), mà đầu ra mặc định
  vẫn y hệt cfn-lint; phần hơn nằm sau tuỳ chọn (`--hints`, `--extra-rules`...).

- 15/12: "Còn lại toàn bộ mọi thứ pro giúp mình nhé. Phải thật hiệu quả." Claude phải tự dùng mọi skill và giác
  quan (xem ảnh, xem khung video, nghe, chạy thử, đọc log CI) mà không đợi anh bảo. Đăng crates.io, Marketplace
  và bài ra mắt vẫn do anh bấm; Claude chuẩn bị sẵn.
- 15/12: "Không lo hạn mức." Đừng tiết kiệm hạn mức Claude bằng cách làm ẩu: đọc đủ, kiểm đủ, dùng agent khi
  cần. Luật 11/12 "tiết kiệm token là luật số 1" hết hiệu lực. Máy vẫn làm việc nặng lặp lại vì nhanh hơn.
- 15/12: Mỗi dự án một phiên. CFN-Fast-RS chỉ làm trên repo này; repo này là nguồn sự thật duy nhất.
- 14/12: Bước nào anh phải bấm thì đưa sẵn chữ cho từng ô. Claude tự làm mọi thứ không cần tài khoản anh.
- 13/12: Ra bản ngay, sau đó mỗi tuần một bản. Anh tự đăng bài ra mắt bằng tài khoản anh.
  Issue và PR: Claude xem, anh quyết.
- 13/12: Không bao giờ để mất tài nguyên miễn phí (PC, Oracle, Kaggle, Drive).
- 12/12: Tên CFN-Fast-RS, gói cfn-fast-rs, lệnh cfnrs. README giữ thước "hơn mọi mặt": dung lượng cài,
  khởi động, bộ nhớ đỉnh, tốc độ với 1 tệp, nhiều tệp và một template 1 MB, số luật khớp, dòng thừa, dòng sót.
- ~~11/12: Tiết kiệm token là luật số 1: máy làm việc nặng, không đọc lại tệp dài.~~ Thay bằng điều 15/12 dưới.
- 09/12: Chạy cả trên macOS. Hướng phân phối: PyPI wheel, npm, Docker; máy tự theo mỗi bản cfn-lint mới.
- 08/12: Cho cài wheel trong lồng, dùng PC và GPU; cho dùng `aws cloudformation validate-template` trong lồng để so.
- 07/12: Viết lại cfn-lint bằng Rust. Khớp tối đa, không sót, 0 dòng thừa, cách REA, cùng thư viện libyaml.
  Số trên README chỉ từ đo thật. Mã bên ngoài chạy trong lồng.
