# Phát triển công cụ phát hiện lỗ hổng mã nguồn kết hợp phân tích tĩnh nguồn mở và mô hình ngôn ngữ lớn

Đồ án tốt nghiệp ngành Mạng máy tính và truyền thông dữ liệu, Trường Đại học Công nghệ, Đại học Quốc gia Hà Nội.

Công cụ sử dụng OpenGrep để phát hiện cảnh báo trên mã Java, Qwen3.5-9B chạy cục bộ qua Ollama để phân tích từng cảnh báo, bộ kiểm chứng để đối chiếu căn cứ và Human Review để người dùng đưa ra quyết định. Giao diện React/Vite kết nối với HTTP API Python; SQLite và các tệp hiện vật lưu kết quả, bằng chứng và lịch sử kiểm duyệt.

## Trạng thái sau bảo vệ

Sản phẩm đã đóng băng. Báo cáo chỉnh sửa sau bảo vệ, slide đã trình bày và mã nguồn frontend demo được công bố ngày 23/12/2026. Việc công bố không đồng nghĩa với nghiệm thu đầy đủ kết quả nghiên cứu, không triển khai lại backend và không khắc phục lỗi CLI R03 đã biết.

| Mốc | Commit và phạm vi |
| --- | --- |
| 27/11/2026 | [`c5a778a`](https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis/commit/c5a778a4cf198d8edabd3f9582431536400b4af6): tích hợp mã nguồn backend/frontend tại thời điểm đó |
| 23/12/2026 | [`1982154`](https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis/commit/1982154495732862e0a67236273ee4fa3a66285a): bổ sung báo cáo, slide và LaTeX |
| 23/12/2026 | [`15d7a19`](https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis/commit/15d7a190826a0eeca3c55cd548890bfc59f6936f): tích hợp frontend demo bảo vệ, 17 tệp trong `src/`, đối chiếu 17/17 tệp với bản demo; lint, 134/134 test và production build đạt trên laptop |

## Tài liệu và hướng dẫn bàn giao

| Tài liệu | Nội dung |
| --- | --- |
| [Sổ tay lưu trữ, vận hành và tái lập](docs/SO_TAY_DO_AN.md) | Kiến thức nền, kiến trúc, bản đồ mã nguồn, cài đặt từ đầu trên máy mới, cách sử dụng, kiểm thử, xử lý lỗi và bảo toàn dữ liệu trước khi dọn máy |
| [Báo cáo đồ án cuối cùng](docs/thesis/NguyenTuanKhoa_22025523_DATN.pdf) | Bản sau bảo vệ, 71 trang PDF |
| [Slide bảo vệ](docs/thesis/NguyenTuanKhoa_22025523_Slides_DATN.pptx) | Bản trình chiếu 18 slide, giữ nguyên theo phiên bản đã bảo vệ |
| [Mã nguồn LaTeX](docs/thesis/latex/) | Nguồn báo cáo, hình ảnh và giấy phép bộ khung |
| [Hướng dẫn tài liệu](docs/thesis/README.md) | Cách biên dịch báo cáo |
| [Trạng thái ngày 27/11](docs/trang-thai-hien-tai.md) | Hồ sơ lịch sử, kết quả và giới hạn tại thời điểm tích hợp |

Slide có thể tham chiếu số trang của bản trước chỉnh sửa. Không thay số liệu thực nghiệm chính thức bằng kết quả bổ sung. Repository không chứa đầy đủ dữ liệu runtime, raw HTTP, cơ sở dữ liệu vận hành, các phiên quét lịch sử hoặc trọng số mô hình; cần bản sao riêng để tái lập các hiện vật đó.

## Phạm vi và kiến trúc

- Java, CWE-22 (Path Traversal) và CWE-89 (SQL Injection). Bộ mẫu giảng viên có thêm CWE-78/79 nhưng không thuộc thực nghiệm chính.
- Detection do OpenGrep thực hiện. LLM chỉ phân tích các ứng viên đã phát hiện, không tìm lại những ca engine bỏ sót.
- Suy luận cục bộ qua Ollama; không tự chuyển mã nguồn đến dịch vụ LLM đám mây. Không tự sửa mã hoặc tự loại cảnh báo.

```mermaid
flowchart TD
    U[Trình duyệt React/Vite] --> A[HTTP API: GitHub hoặc ZIP]
    A --> B[OpenGrep: JSON và SARIF]
    B --> C[Ngữ cảnh Java và bằng chứng]
    C --> D[Qwen3.5-9B qua Ollama]
    D --> E[Layer 1 và Integration Gate]
    E --> F[Hiện vật phiên quét và SQLite]
    F --> G[Human Review và báo cáo JSON]
    G --> U
```

Layer 1 kiểm tra cấu trúc, trích dẫn và phiên bản nguồn. Integration Gate kiểm tra nhất quán, phụ thuộc hàm chưa xác minh và căn cứ tĩnh độc lập cho đề xuất REFUTED. Nhận định có thể được giữ nguyên hoặc hạ về UNDETERMINED. SUPPORTED không phải chứng minh tồn tại lỗ hổng; MATCHED không chứng minh lập luận đúng.

| Nhận định | Ý nghĩa |
| --- | --- |
| `SUPPORTED` | Ủng hộ nguy cơ được cảnh báo theo căn cứ hiện có |
| `REFUTED` | Đề xuất bác bỏ cảnh báo |
| `UNDETERMINED` | Chưa đủ căn cứ kết luận |

Nhận định thô, nhận định sau kiểm chứng và trạng thái Human Review được lưu riêng. Cảnh báo mới OPEN, kể cả REFUTED; người duyệt mới có quyền xác nhận hoặc mở lại. Trước confirm-false, API đối chiếu phiên bản nguồn bằng SHA-256 và từ chối nếu không đạt (source drift: HTTP 409 STALE_SOURCE). Không giám sát liên tục hoặc chứng minh an toàn tuyệt đối.

## Nguồn gốc và phần phát triển

Kế thừa [simple_semgrepAI v0.2.0](https://github.com/hardw00t/simple_semgrepAI/tree/2c79a58a16d11e9dea3723e30d2a7faffba7bdc9), vốn đã có SAST + LLM, giải thích/gợi ý sửa và quản lý cảnh báo. Giữ giấy phép MIT của [upstream](v2/baseline/upstream/LICENSE) và [fork](v2/baseline/fork/LICENSE). Bộ mã tham chiếu giảng viên đã có các mẫu OpenGrep, ngữ cảnh, exact quote và kiểm duyệt. Đồ án tập trung tích hợp/mở rộng bộ luật Java, ngữ cảnh và phụ thuộc, blind prompt, kiểm chứng hai tầng, raw HTTP capture và tái tính ngoại tuyến, kiểm duyệt có ràng buộc phiên bản nguồn, giao diện và thực nghiệm. Xem Bảng 2.1 trong báo cáo để phân định các phần.

## Cấu trúc repository

| Thư mục | Nội dung |
| --- | --- |
| [v2/api/](v2/api/) | API, điều phối job, OpenGrep, ngữ cảnh Java, Gate |
| [v2/triage/](v2/triage/) | Evidence, Ollama, Layer 1, SQLite, verifier và CLI lịch sử |
| [v2/baseline/](v2/baseline/) | Mã kế thừa, bản vá, luật demo và hồ sơ ban đầu |
| [v2/g1_integration/](v2/g1_integration/) | Luồng tích hợp CLI, fixture và tài liệu kiểm chứng |
| [v2/g1_audit/](v2/g1_audit/), [v2/g1_runtime/](v2/g1_runtime/) | Kiểm toán và kiểm tra biên nhận |
| [apps/22025523-thesis/](apps/22025523-thesis/) | Frontend React/Vite |
| [docs/](docs/) | Sổ tay, báo cáo, slide, tài liệu tiến độ |

## Cài đặt và sử dụng

Đọc [sổ tay, mục 5-7](docs/SO_TAY_DO_AN.md#5-cài-mới-từ-số-0-hướng-dẫn-mới-chưa-chạy-trên-máy-sạch) trước khi cài trên máy mới. Cấu hình lịch sử: Python 3.11.9, PyYAML 6.0.3, OpenGrep 1.25.0, Ollama 0.40.7, model `qwen3.5:9b-q4_K_M`, Node.js 20+ (kiểm thử frontend cuối dùng 24.19.0, npm 11.17.0). Môi trường tham chiếu giảng viên OpenGrep 1.33.1/Ollama 0.40.16 được theo dõi riêng. Phiên bản khác cần ghi nhận và kiểm tra mới.

Tóm tắt khởi động một máy mới:

1. Cài Git, Python 3.11, Node.js, OpenGrep phù hợp hệ điều hành và Ollama. Dùng Linux/WSL cùng backend nếu không có scanner native phù hợp; phương án Windows+WSL cũ cần wrapper riêng không có đầy đủ trong Git.
2. Clone repository, chọn mốc `15d7a190826a0eeca3c55cd548890bfc59f6936f` để tái lập mã sản phẩm. Tạo Python venv, cài PyYAML 6.0.3, kiểm tra `python -m v2.api --help` tại root.
3. Kiểm tra `opengrep --version`, khởi động Ollama loopback và `ollama pull qwen3.5:9b-q4_K_M`. Kiểm tra model/tag và health từ backend.
4. Tạo token phiên riêng (ít nhất 12 ký tự), cấu hình backend với `--host 127.0.0.1 --port 18771 --read-auth required --cors-origins http://127.0.0.1:4173`, dùng `--opengrep-binary` đúng đường dẫn và `--data-dir` mới ngoài checkout. Sổ tay mục 6 cung cấp lệnh đầy đủ Windows/Linux; `python -X utf8 -B -m v2.api` là entry point.
5. Trong terminal khác, từ `apps/22025523-thesis/`, thực hiện `npm ci` rồi `npm run dev -- --host 127.0.0.1 --port 4173 --strictPort`. PowerShell có thể dùng `npm.cmd`.
6. Mở `http://127.0.0.1:4173`, nhập API URL `http://127.0.0.1:18771` và token phiên qua giao diện. Kiểm tra health, gửi ZIP nhỏ hoặc URL GitHub công khai được phép quét, theo dõi job, xem cảnh báo, kiểm duyệt và tải JSON.

Mô hình hai máy dùng mạng riêng được phép, cấu hình đúng CORS và firewall; không mở API/Ollama ra Internet. Không đặt token trong biến `VITE_*`, `.env` được commit, URL hoặc mã nguồn. Không cần javisOS/Antigravity/Codex để chạy. Launcher laptop cũ phụ thuộc workspace cũ; lệnh npm thay thế khi cài mới. Hướng dẫn cài sạch chưa được kiểm chứng E2E trên máy khác tại thời điểm lập tài liệu.

Các tài liệu chi tiết: [Backend API](v2/api/README.md), [Frontend](apps/22025523-thesis/README.md), [Triage](v2/triage/README.md), [Baseline](v2/baseline/README.md), [Tích hợp G1](v2/g1_integration/README.md).

## Kết quả nghiên cứu và giới hạn

Thực nghiệm OWASP BenchmarkJava v1.2 gồm 100 ca trên CWE-22/89 (50 có lỗ hổng, 50 không). Kết quả OpenGrep độc lập:

| Tập | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: |
| dev40 | 15 | 6 | 5 | 14 |
| holdout60 | 19 | 13 | 11 | 17 |
| Tổng | 34 | 19 | 16 | 31 |

Cấu hình v2.2.5: FP được bác bỏ đúng 0/6 (dev40), 0/13 (holdout60); TP bị bác bỏ nhầm 0/15, 0/19. Trên holdout60, UNDETERMINED giảm từ 26/32 ở v2.2.4 xuống 9/32 ở v2.2.5, nhưng FP được giữ SUPPORTED tăng từ 5/13 lên 10/13. Tất cả cảnh báo vẫn OPEN. **Chưa chứng minh được khả năng giảm cảnh báo giả nhờ LLM.** Không có đối chứng OWASP v2.2.6 trong báo cáo.

Kiểm chứng vận hành API v2.2.6: JavaVulnerableLab 8 cảnh báo (7 SUPPORTED, 1 UNDETERMINED), WebGoat 14 (9 SUPPORTED, 5 UNDETERMINED). Sáu nhận định bị hạ cấp không phải sáu FP được loại. Hai dự án không có Ground Truth đầy đủ. Thực nghiệm bổ sung Semgrep/OpenGrep intrafile và simple_semgrepAI trong slide được theo dõi riêng, không gộp vào benchmark chính.

G3 `PARTIAL`, holdout freeze `NOT_PROVEN`, G4 `NOT_TESTED`, CLI R03 `OUTSTANDING`, Pha B `ACCEPTED_WITH_LIMITATIONS`. Runtime mô hình và kết luận bảo mật chưa được chứng thực độc lập. Một số yêu cầu sau bảo vệ chưa được đáp ứng đầy đủ: chuẩn hóa tài liệu tham khảo/ngày truy cập, kiểm thử nguồn đổi khi vẫn CONFIRMED_FALSE và đối chứng OWASP trên v2.2.6; báo cáo giữ các giới hạn tương ứng. Không tuyên bố đã nghiệm thu hội đồng.

## Kiểm thử và CI

Frontend ở commit `15d7a19`: 134/134 bài kiểm thử, lint và build đạt tại laptop; [workflow hồ sơ nhánh chính](https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis/actions/runs/51304319757) success. Workflow này không chạy lại toàn bộ backend. Backend có kết quả lịch sử 168 triage PASS, 305 API PASS/14 SKIP, 50 baseline PASS/1 SKIP; giữ cả kết quả chưa đạt. Tại `c5a778a`, [CI OpenGrep nền tảng](https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis/actions/runs/45990840614/job/140477975871) thất bại ở CLI R03, chưa được sửa. Xem [trạng thái lịch sử](docs/trang-thai-hien-tai.md) và sổ tay. Kiểm thử thành công không thay thế độ chính xác LLM, kiểm toán độc lập hoặc nghiệm thu runtime trên máy mới.

## Lịch sử, lưu trữ và giấy phép

Nhánh `main` lưu mã nguồn hiện hành. Bản sao [Thesis-History](https://github.com/TuanKhoa1201/Thesis-History) (Private) ghi nhận 127 commit, 5 nhánh và 1 tag tại mốc sao lưu 27/11/2026; cần quyền truy cập hợp lệ. Không bao gồm mọi dữ liệu ngoài Git.

| Nhánh cũ | Commit trong bản sao |
| --- | --- |
| `history/legacy-thesis-20261114` | [`78012d08`](https://github.com/TuanKhoa1201/Thesis-History/tree/78012d08deb0075b57f6d099338f1d77b58ddaf0) |
| `v2/antigravity-review` | [`cc9c4c9f`](https://github.com/TuanKhoa1201/Thesis-History/tree/cc9c4c9facfb0d418a33c786f7591c680492fc9a) |
| `v2/codex-core` | [`a099ac67`](https://github.com/TuanKhoa1201/Thesis-History/tree/a099ac67) |
| `v2/javis-benchmark` | [`4de45981`](https://github.com/TuanKhoa1201/Thesis-History/tree/4de45981cd83dcada56186d707fe9f11609ed006) |

Giữ lịch sử đã công bố, tag và giấy phép của các thành phần kế thừa; không force-push. Không công bố raw capture, token, trọng số hoặc dữ liệu riêng. Nếu cần dọn máy, thực hiện sao lưu riêng và thử khôi phục trước, xem sổ tay mục 12. [AGENTS.md](AGENTS.md) và [quy trình cập nhật GitHub](docs/quy-trinh-cap-nhat-github.md) vẫn áp dụng.
