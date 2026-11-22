# Dữ liệu L2 của Tuấn

- `categories.csv`: 200 miền mô phỏng duy nhất, 6 nhóm. Các khóa nhóm dùng chung với giao diện trong `dashboard/policy-model.mjs`. `education`, `entertainment`, `unclassified` là khóa đề xuất cần Huy/Dương thống nhất; CONTRACT hiện chỉ minh họa `games`, `social`, `inappropriate`.
- `test_domains.csv`: 60 dòng vì chi tiết phân công 20 + 10 + 8 + 7 + 5 + 10 = 60, dù tiêu đề ghi 50. Không bỏ nhóm nào để ép về 50.
- 20 miền giáo dục là các cổng giáo dục/đại học Việt Nam để kiểm tra không chặn nhầm; chưa xác minh khả dụng DNS trong môi trường triển khai.
- Các nhóm còn lại dùng `.example.test`, không cần truy cập mạng thật, không chứa miền nội dung người lớn. `expected` là kết quả mong đợi với bộ luật kiểm thử tương ứng, không phải kết quả đo thực tế.
- 5 dòng `doh` chỉ là fixture tên miền mô phỏng. Chúng không phải máy chủ DoH thật và không chứng minh khả năng chống vượt DNS bằng DoH.
- Khi đo L3, Dương cần nạp fixture vào resolver/luật thử và tách lỗi DNS khỏi kết quả cho phép/chặn. Bộ này chưa chứng minh tỷ lệ chặn 95% trên mạng thật.
