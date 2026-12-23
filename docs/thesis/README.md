# Báo cáo và slide bảo vệ đồ án tốt nghiệp

## Đề tài

Phát triển công cụ phát hiện lỗ hổng mã nguồn kết hợp phân tích tĩnh nguồn mở và mô hình ngôn ngữ lớn.

## Tài liệu

- [Báo cáo đồ án tốt nghiệp](NguyenTuanKhoa_22025523_DATN.pdf): bản chỉnh sửa sau bảo vệ, gồm 71 trang.
- [Slide bảo vệ đồ án](NguyenTuanKhoa_22025523_Slides_DATN.pptx): bản trình chiếu tại hội đồng, gồm 18 slide.
- [Mã nguồn LaTeX](latex/): mã nguồn dùng để biên dịch báo cáo.

Slide được giữ nguyên theo phiên bản đã bảo vệ. Số trang tham chiếu trong slide có thể khác với báo cáo sau chỉnh sửa.

## Biên dịch báo cáo

Mở thư mục latex và thực hiện:

    latexmk -lualatex -synctex=1 -interaction=nonstopmode -halt-on-error -file-line-error main.tex

## Phạm vi cập nhật

Chỉ bổ sung tài liệu báo cáo và slide bảo vệ.
Không thay đổi mã nguồn sản phẩm hoặc kết quả thực nghiệm đã công bố.