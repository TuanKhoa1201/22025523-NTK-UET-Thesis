# Sổ tay lưu trữ, vận hành và tái lập đồ án tốt nghiệp

**Đề tài:** Phát triển công cụ phát hiện lỗ hổng mã nguồn kết hợp phân tích tĩnh nguồn mở và mô hình ngôn ngữ lớn.
**Đơn vị:** Trường Đại học Công nghệ, Đại học Quốc gia Hà Nội; ngành Mạng máy tính và truyền thông dữ liệu.
**Mốc tổng hợp:** 23/12/2026.
**Trạng thái:** Đã bảo vệ, báo cáo đã chỉnh sửa theo phạm vi được sinh viên chốt, sản phẩm đóng băng. Đây là tài liệu bàn giao kỹ thuật, không phải biên bản nghiệm thu của hội đồng.

## 0. Đọc trước khi sử dụng

Sổ tay này dành cho người chưa từng tham gia dự án. Cùng với repository và báo cáo PDF, tài liệu cung cấp mô hình khái niệm, bản đồ mã nguồn, cách cài mới, vận hành, kiểm thử, đọc kết quả và bảo toàn lịch sử. Không cần javisOS, Antigravity hoặc Codex để chạy sản phẩm. Tuy nhiên, không thể khôi phục các phiên quét cũ, dữ liệu nghiên cứu hoặc byte trọng số lịch sử chỉ từ tài liệu và GitHub nếu những hiện vật đó chưa được sao lưu.

- **[Mã]**: thông tin đối chiếu với tệp nguồn hoặc README trên GitHub tại `15d7a190826a0eeca3c55cd548890bfc59f6936f`.
- **[Báo cáo]**: thông tin trong báo cáo cuối 71 trang (số trang dẫn là số in trên báo cáo).
- **[Hồ sơ]**: thông tin ghi nhận trong hồ sơ bàn giao, log hoặc kết quả kiểm tra do người vận hành cung cấp; không phải xác minh lại runtime ngày 23/12.
- **[Hướng dẫn mới]**: quy trình phục hồi được xây dựng từ hợp đồng mã nguồn và tài liệu cài đặt chính thức. Chưa thực hiện cài đặt E2E trên máy sạch trong đợt lập sổ tay này.

Không chạy lệnh khôi phục trên môi trường đang vận hành. Chỉ dùng mã Java được phép phân tích hoặc fixture nghiên cứu. Không công bố thông tin xác thực, dữ liệu quét riêng, raw HTTP, SQLite vận hành hoặc hồ sơ cá nhân. Chỉ xóa workspace cũ sau khi hoàn thành [danh sách bảo toàn](#12-bảo-toàn-trước-khi-xóa-máy-cũ).

## Mục lục nhanh

- [1. Điểm vào và định danh](#1-điểm-vào-và-định-danh)
- [2. Kiến thức nền và lý do thiết kế](#2-kiến-thức-nền-và-lý-do-thiết-kế)
- [3. Kiến trúc và luồng vận hành](#3-kiến-trúc-và-luồng-vận-hành)
- [4. Bản đồ repository và nơi đọc code](#4-bản-đồ-repository-và-nơi-đọc-code)
- [5. Cài mới từ số 0](#5-cài-mới-từ-số-0-hướng-dẫn-mới-chưa-chạy-trên-máy-sạch)
- [6. Khởi động mới trên một máy](#6-khởi-động-mới-trên-một-máy)
- [7. Hai máy và khôi phục môi trường lịch sử](#7-hai-máy-và-khôi-phục-môi-trường-lịch-sử)
- [8. Cấu hình vận hành tham chiếu](#8-cấu-hình-vận-hành-tham-chiếu)
- [9. Cách sử dụng giao diện và API](#9-cách-sử-dụng-giao-diện-và-api)
- [10. Kiểm thử, lỗi thường gặp và cách đọc kết quả](#10-kiểm-thử-lỗi-thường-gặp-và-cách-đọc-kết-quả)
- [11. Kết quả nghiên cứu, minh chứng và giới hạn](#11-kết-quả-nghiên-cứu-minh-chứng-và-giới-hạn)
- [12. Bảo toàn trước khi xóa máy cũ](#12-bảo-toàn-trước-khi-xóa-máy-cũ)
- [13. Lịch sử, vai trò và nguồn tra cứu](#13-lịch-sử-vai-trò-và-nguồn-tra-cứu)
- [14. Giới hạn của bản bàn giao này](#14-giới-hạn-của-bản-bàn-giao-này)

## 1. Điểm vào và định danh

Repository chính: <https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis>.

| Thành phần | Định danh và căn cứ |
|---|---|
| Mốc mã tích hợp backend | `c5a778a4cf198d8edabd3f9582431536400b4af6` (27/11/2026) |
| Mốc tài liệu trạng thái trước bảo vệ | `4615c41b` (tra Git log) |
| Báo cáo/slide/LaTeX | `1982154495732862e0a67236273ee4fa3a66285a` (23/12/2026, 33 tệp mới) |
| Frontend demo cuối và baseline sổ tay | `15d7a190826a0eeca3c55cd548890bfc59f6936f` (23/12/2026, 17 tệp, +3896/-832 dòng) |
| Backend vận hành lịch sử | HEAD `128122bb13fd34f635a805633293ca830f236836`; fingerprint Windows `702d041097c243276c1f0fa18f314e4c3bfbf1c538880694272db4a962b5e90e` (không phải commit); hồ sơ chuẩn hóa LF `7e9ccb0f` |
| Frontend gốc trên laptop | HEAD `f16dfd5d0a987c1ca6d83500daacf052134aa619`, Git tree thư mục app `9280be3e2519b4f67632f47deb4d950fd904be57` trước demo |
| Frontend demo trước tích hợp | HEAD `11c2736b17b476c1d4b3331f78daafbc7fffb016`, tree app `08076fa46f5a1a558c45c2ede119a2899f858833`, 17 tệp chưa commit; phần khác biệt HEAD có 2 tệp, đã chuyển cả hai patch |

Commit `15d7a19` có parent `1982154`, chỉ sửa frontend `src/`. 17 blob đã stage được đối chiếu với bản demo (17/17 MATCH), lint, 134/134 test, build và kiểm tra whitespace đạt trên laptop. Workflow `Kiem tra ho so nhanh chinh` thành công ([run 51304319757](https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis/actions/runs/51304319757)). Đây không phải kết quả chạy lại toàn bộ backend hay chứng minh độc lập danh tính frontend của Pha B lịch sử. Không coi `git commit`, Git tree và SHA-256 byte runtime là cùng một khái niệm.

Tài liệu trong GitHub:

- [Báo cáo cuối](thesis/NguyenTuanKhoa_22025523_DATN.pdf), 71 trang PDF, SHA-256 `cede535127a819ee64dd9d372628650d011d8ca7844d3e47afaf0e804b53cb23`.
- [Slide bảo vệ](thesis/NguyenTuanKhoa_22025523_Slides_DATN.pptx), 18 slide, SHA-256 `9fff802d321fb230a2b4c3caea35e3e839b905326dbf3a31077b612b3fa95766`.
- [LaTeX](thesis/latex/), [hướng dẫn tài liệu](thesis/README.md). Slide giữ nguyên phiên bản bảo vệ; số trang tham chiếu có thể khác báo cáo sau chỉnh sửa.
- [Trạng thái 27/11](trang-thai-hien-tai.md), [quy trình Git](quy-trinh-cap-nhat-github.md), [AGENTS](../AGENTS.md).
- [Thesis-History](https://github.com/TuanKhoa1201/Thesis-History) (Private): snapshot 127 commit, 5 nhánh, 1 tag, đã kiểm tra khôi phục ngày 27/11 theo hồ sơ. Cần quyền hợp lệ; không thay thế bản sao runtime.

Hai mốc cần phân biệt: tài liệu nộp trước bảo vệ và bản sửa sau bảo vệ. Ngày cam đoan 06/12/2026. HT01-05, ND01 và phần làm rõ giới hạn của ND04 đã chỉnh; HT06 (chuẩn hóa tài liệu tham khảo/ngày truy cập), ND02 (test giữ CONFIRMED_FALSE khi nguồn đổi), ND03 (đối chứng cuối v2.2.6) chưa hoàn thiện đầy đủ theo quyết định chốt của sinh viên. Không tự nhận hội đồng đã nghiệm thu các mục còn thiếu.

## 2. Kiến thức nền và lý do thiết kế

### 2.1. Bài toán

SAST (Static Application Security Testing) tìm dấu hiệu điểm yếu từ mã mà không chạy ứng dụng Java. Detection tạo ứng viên; Validation/Triage phân tích ứng viên và căn cứ; Human Review quyết định. Đồ án không dùng LLM tìm lại các FN hoặc quét toàn bộ repository thay engine. Chỉ hỗ trợ Java, CWE-22 (Path Traversal: đường dẫn đích có thể vượt vùng được phép) và CWE-89 (SQL Injection: dữ liệu không đáng tin có thể thay đổi cấu trúc câu SQL). CWE là danh mục điểm yếu, không phải CVE của một sản phẩm cụ thể. Công cụ không tự khai thác, không tự vá mã và không chứng minh mã an toàn khi không có cảnh báo.

AST là cây cấu trúc cú pháp. CFG biểu diễn các hướng thực thi. Data-flow analysis theo dõi giá trị qua câu lệnh, nhánh và phạm vi phân tích. Taint analysis đánh dấu dữ liệu có nguồn không đáng tin. Bốn thành phần: source (điểm vào), propagator (lan truyền), sanitizer (mẫu xử lý theo luật), sink (thao tác nhạy cảm). Sanitizer được luật nhận diện chưa chắc đủ về ngữ nghĩa. Interprocedural phân tích qua hàm; intrafile giới hạn trong một tệp, khác interfile qua nhiều tệp. Program slicing chọn dữ kiện liên quan đến một vị trí; abstract interpretation xấp xỉ các thuộc tính trạng thái (chẳng hạn hằng số/không rõ) thay vì liệt kê mọi đường thực thi. Đồ án vận dụng nguyên lý các phương pháp này trong kiểm chứng giới hạn, không tuyên bố xây dựng bộ chứng minh hình thức tổng quát. Báo cáo Chương 1, mục 2.3-2.4 và 3.3; slide 3-13.

### 2.2. Ba trục so sánh của giảng viên

1. **Semgrep CE và OpenGrep:** OpenGrep fork từ Semgrep 1.100.0, dùng luật tương thích, hỗ trợ JSON/SARIF và intrafile. Phép thử bổ sung 20 ca CWE-89 (10 có lỗi, 10 an toàn) ở slide 4: Semgrep CE 1.147.0 và OpenGrep 1.25.0 mặc định đều 10 TP, 5 FP; OpenGrep bật intrafile 10 TP, 1 FP. Precision 66,67% so với 90,91%. Đây là lợi ích cấu hình phân tích tĩnh trên tập nhỏ, không phải hiệu quả LLM, không khái quát mọi phiên bản.
2. **simple_semgrepAI:** upstream v0.2.0 `2c79a58a16d11e9dea3723e30d2a7faffba7bdc9` đã gọi Semgrep, có đánh giá cảnh báo bằng LLM, giải thích/gợi ý sửa, hỗ trợ Ollama và quản lý trạng thái. Phép thử slide 5 dùng Qwen2.5-Coder 1.5B trên 15 cảnh báo từ thử nghiệm trước: mô hình đề xuất tất cả là giả, trong đó 10 là TP theo nhãn. Không coi đó là độ chính xác của Qwen3.5-9B hay benchmark chính.
3. **Đồ án:** thay/tích hợp OpenGrep, ngữ cảnh Java theo cảnh báo, hợp đồng prompt không cung cấp nhãn, kiểm tra trích dẫn và phiên bản nguồn, kiểm tra phụ thuộc và căn cứ bác bỏ, ghi raw/validated và lịch sử, API và frontend hoàn chỉnh theo phạm vi. Không nhận việc kết hợp SAST và LLM là ý tưởng mới. Bộ mã giảng viên đã có mẫu OpenGrep, exact quote, Java context và SQLite/drift cơ bản; phần đồ án là tích hợp, mở rộng và kiểm chứng, xem Bảng 2.1 tr.13.

### 2.3. LLM và cơ sở kiểm chứng

Qwen3.5-9B là mô hình đã huấn luyện sẵn, chạy trọng số lượng tử GGUF Q4_K_M qua Ollama, không fine-tune. Prompt engineering là thiết kế hợp đồng input/output, không huấn luyện. Mô hình có thể trích dẫn đúng nhưng suy luận sai. Hợp đồng blind không đưa Ground Truth, đáp án dự kiến hoặc tín hiệu heuristic định hướng kết luận vào prompt; không chứng minh mô hình chưa từng gặp Benchmark khi huấn luyện.

Assurance Case phân biệt claim (luận điểm), argument (lập luận) và evidence (bằng chứng); đây là khung tham khảo, không phải chứng nhận ISO. SHA-256 là hàm băm đối chiếu byte nguồn, không phải mã hóa, chữ ký số hoặc chứng minh tính đúng đắn bảo mật. TOCTOU là khoảng cách giữa thời điểm kiểm tra và sử dụng; kiểm tra lại nguồn trước ghi giảm rủi ro nhưng không khóa mọi thao tác hệ thống tệp. SQLite transaction bảo toàn đồng thời trạng thái và lịch sử ở cấp ứng dụng, không chống sửa DB bởi người có quyền hệ điều hành. Xem slide 9, báo cáo mục 2.4-2.5 và tài liệu tham khảo [9], [21], [22].

## 3. Kiến trúc và luồng vận hành

```mermaid
flowchart TD
    U[Người dùng / trình duyệt] --> FE[React và Vite]
    FE -->|HTTP API| API[Python ThreadingHTTPServer]
    API --> A[1. Tiếp nhận nguồn]
    A --> B[2. OpenGrep JSON và SARIF]
    B --> C[3. Bằng chứng và ngữ cảnh Java]
    C --> D[4. Qwen qua Ollama loopback]
    D --> E[5. Layer 1 và Integration Gate]
    E --> F[6. Ghi hiện vật và công bố phiên]
    F --> S[SQLite và thư mục phiên]
    S --> API
    FE --> H[Human Review qua API]
    H --> S
```

Kiến trúc logic không buộc hai máy vật lý. Lịch sử: backend Python Windows trên máy chủ, OpenGrep trong WSL2 qua cầu nối, Ollama native Windows dùng GPU; frontend laptop Vite, truy cập bằng Tailscale. Trên máy mới có thể đặt toàn bộ thành phần cùng máy và dùng loopback. Không cần Java JDK chỉ để đọc mã tĩnh; các dự án Java không được biên dịch hay chạy như một phần pipeline.

### 3.1. Sáu giai đoạn

1. Intake: clone HTTPS GitHub công khai hoặc giải nén ZIP; ghi commit thực lấy về, kiểm tra kích thước, đường dẫn, liên kết và số tệp. Không chạy ứng dụng được quét. Có giới hạn timeout clone và không chấp nhận dự án rỗng như phiên thành công.
2. OpenGrep: sử dụng bộ luật Java `v2/api/rules/java_cwe22_cwe89.yml`. Hai lượt JSON/SARIF độc lập; kiểm tra đối ứng theo luật, vị trí và số lần xuất hiện. JSON gốc là căn cứ định danh. SARIF phục vụ trao đổi, không cần giống byte JSON. Tệp Java tiếp nhận khác số tệp thực sự quét, và tỷ lệ quét tệp không phải Recall.
3. Evidence: xác định nguồn, trung gian, sink, dòng/cột/offset, phương thức bao chứa, hàm liên quan trong phạm vi xác minh. Ghi SHA-256 byte gốc, không sửa số dòng để hợp thức hóa kết quả. Loại trùng, giới hạn prompt, ghi nhận thiếu ngữ cảnh/phụ thuộc.
4. Qwen: mỗi cảnh báo một yêu cầu `/api/chat` đến Ollama loopback; output JSON schema; lưu HTTP body trước parse. Nếu tắt mô hình (`no_llm`), lưu cảnh báo với trạng thái chưa đủ căn cứ và lý do disabled; không gọi giả mô hình.
5. Kiểm chứng: Layer 1 và Integration Gate. Có thể xen kẽ với giai đoạn 4 cho từng cảnh báo. Không gán thời gian stage chưa đo thành 0, không cộng đếm trùng.
6. Ghi: hồ sơ hiện vật, checkpoint, nhận định, `review.sqlite`, metadata và dấu hiệu công bố. Lỗi phiên chung (ví dụ JSON/SARIF không đối ứng) ngăn công bố; lỗi từng cảnh báo được giữ riêng. Chỉ xem phiên hoàn chỉnh qua API, không tự đánh dấu hoàn chỉnh bằng sửa metadata.

### 3.2. Ba trục trạng thái độc lập

| Trường/nhóm | Ý nghĩa |
|---|---|
| `raw_model_status` | Nhận định mô hình ban đầu, giữ nguyên |
| `validated_status` | Nhận định sau kiểm chứng: `SUPPORTED` ủng hộ nguy cơ; `REFUTED` đề xuất bác bỏ; `UNDETERMINED` thiếu căn cứ |
| `citation_check` / `failure_kind` | Mức kiểm tra trích dẫn và nguyên nhân lỗi; MATCHED không phải TP |
| `human_review_state` | `OPEN`, `CONFIRMED_TRUE`, `CONFIRMED_FALSE`; chỉ người kiểm duyệt có thao tác hợp lệ mới đổi |
| Ground Truth / TP FP FN TN | Nhãn nghiên cứu theo ca có nhãn, không phải trạng thái do LLM hoặc người duyệt demo đặt |

Không tự loại cảnh báo theo REFUTED. Mặc định hàng đợi chỉ ẩn cảnh báo đã được người duyệt CONFIRMED_FALSE. Mở lại không xóa lịch sử. Trường `security_conclusion_verified=false` nhắc rằng kết luận bảo mật chưa được chứng minh độc lập.

### 3.3. Kiểm chứng hai tầng

Layer 1 (`v2/triage/ollama.py`, `validate_answer`, `inspect_citations_provenance`): kiểm tra kết thúc gọi, parse JSON, kiểu/giá trị trường, số lượng và nội dung trích dẫn, phạm vi prompt, bằng chứng, phiên bản nguồn, điều kiện sơ bộ REFUTED. Trích dẫn gồm `path`, `start_line`, `end_line`, `quote`, `sha256`. Với v2.2.6, tối đa ba trích dẫn đơn dòng, không trùng; kết luận cần trích dẫn. Dòng phải thuộc nguồn/ngữ cảnh đã cung cấp, đúng vị trí và nội dung nguyên văn (kể cả khoảng trắng, trừ ký tự kết thúc dòng). Hash của citation đối chiếu snapshot; kiểm tra nguồn hiện tại là bước riêng. Không tự sửa quote hoặc tìm dòng gần giống.

Integration Gate (`v2/api/triage_gate.py`, `apply_integration_gate`), gọi từ `v2/api/qwen_triage.py`:

```text
answer = validate_answer(response, evidence)
status, conflict = resolve_status(answer)
citations = verify_citations(answer, evidence)  # Gate 0
if conflict: downgrade_to_UNDETERMINED()
else if status == UNDETERMINED: recheck_or_restore_valid_citations_keep_U()
else if citations invalid: downgrade_to_UNDETERMINED()
else if unverified_helper_dependency: downgrade_to_UNDETERMINED()  # Gate 1
else if status == SUPPORTED: keep_SUPPORTED()
else if REFUTED_preconditions_and_independent_static_proof: keep_REFUTED()  # Gate 2
else: downgrade_to_UNDETERMINED()
```

Đây là mã giả rút gọn, không phải mã chạy. Gate 0 kiểm tra nhất quán và trích dẫn; U không đi qua Gate 1/2, có thể khôi phục trích dẫn hợp lệ nhưng không nâng nhận định. Gate 1 kiểm tra phụ thuộc liên quan đến luồng, dữ liệu và điều khiển, không giải quyết được toàn bộ hàm liên tệp/kế thừa. Gate 2 chỉ dành cho REFUTED, cần tiền điều kiện và căn cứ tĩnh độc lập; ít nhất một dòng căn cứ giao với trích dẫn hợp lệ theo phạm vi hiện thực. Một số dạng hỗ trợ: giá trị hằng đã xác minh tại đích, tham số hóa SQL phù hợp, điều kiện bao chứa đường dẫn chính tắc chi phối thao tác. Không suy rộng từ tên API hoặc một lời gọi kiểm tra. SUPPORTED không qua bước chứng minh ngữ nghĩa tương đương Gate 2. Báo cáo tr.18-20, tr.29-30.

### 3.4. Human Review và source drift

`ReviewStore` ghi `scans`, `warnings`, `events`, `rejected_decisions`. Phiên có nhiều cảnh báo; cảnh báo có nhiều sự kiện, một trạng thái hiện tại. Xác nhận giả đòi hỏi bản ghi phiên bản nguồn đầy đủ và tất cả tệp liên quan có byte băm khớp tại các mốc kiểm tra. Nếu thiếu hoặc thay đổi, từ chối (source drift: HTTP 409 `STALE_SOURCE`), giữ trạng thái trước thao tác và ghi lịch sử bị từ chối. Nếu trước đó OPEN thì vẫn OPEN; không mặc định OPEN trong mọi trường hợp. `confirm-true` và `reopen` không áp dụng cùng chốt chặn xác nhận giả, vẫn ghi thông tin quan sát theo hợp đồng. `actor` do người dùng cung cấp, không phải xác thực danh tính cá nhân đầy đủ.

Không giám sát nguồn liên tục sau khi đã CONFIRMED_FALSE. Chưa kiểm thử trường hợp thay đổi nguồn trong khi cảnh báo vẫn CONFIRMED_FALSE (ND02). Muốn đánh giá phiên bản mới phải quét lại. Không loại trừ thay đổi rồi phục hồi giữa các mốc. Xem tr.21-23, tr.31-32 và Bảng 4.9 tr.48.

### 3.5. Provenance, capture và an toàn mạng

Định danh scan gắn SHA-256 byte JSON gốc, định danh finding còn có chỉ số gốc phân biệt các cảnh báo cùng vị trí (công thức Phụ lục D). `llm_io/` lưu request/response body và metadata cùng lượt gọi; `verify_http_capture.py` đối chiếu hash, liên kết ID, hợp đồng và tái tính nhận định. `RECOMPUTED_EXACT_MATCH` chứng minh khớp phép tái tính trên hiện vật, không chứng thực trọng số thật, không phải raw TCP và không chứng minh kết luận đúng. Không công bố raw capture. Tính toàn vẹn của manifest có giới hạn; checkpoint và một số mốc lịch sử không được niêm phong đầy đủ.

Backend loopback/mạng riêng, CORS allowlist không wildcard, Bearer token cho ghi và đọc theo cấu hình. Frontend token chỉ trong RAM, ràng buộc origin, xóa phiên và hủy request cũ khi đổi kết nối, không đưa vào biến `VITE_*`. Không mở cổng API/Ollama ra Internet. HTTP trên loopback không dùng TLS; cấu hình hai máy dựa trên mạng riêng có mã hóa và giới hạn truy cập. Dữ liệu mock phải tách khỏi dữ liệu vận hành. Fail-closed với phân trang, total count, provenance và thiếu bằng chứng; không suy diễn `NO_FINDINGS` khi dữ liệu API thiếu.

## 4. Bản đồ repository và nơi đọc code

| Đường dẫn (từ root) | Vai trò |
|---|---|
| `v2/api/__main__.py`, `config.py` | Entry point, tham số và giới hạn |
| `v2/api/server.py` | HTTP server, auth, CORS, định tuyến |
| `v2/api/jobs.py`, `service.py` | Điều phối phiên, công bố và truy vấn |
| `v2/api/intake.py` | Tiếp nhận GitHub/ZIP |
| `v2/api/opengrep_runner.py` | Gọi OpenGrep, timeout và đối ứng |
| `v2/api/rules/java_cwe22_cwe89.yml` | Hai luật Java chính |
| `v2/api/java_context_v2.py` | Thu thập ngữ cảnh và phân tích phụ thuộc |
| `v2/api/qwen_triage.py`, `triage_gate.py` | Điều phối Qwen và Integration Gate |
| `v2/api/qwen_cache.py` | Cache kết luận bị khóa tắt |
| `v2/triage/evidence.py` | SourceTree, collect, snapshot/trace |
| `v2/triage/ollama.py` | Hợp đồng, HTTP capture, Layer 1 |
| `v2/triage/store.py` | SQLite ReviewStore và drift |
| `v2/triage/verify_http_capture.py` | Verifier ngoại tuyến |
| `v2/triage/cli.py` | CLI lịch sử, không tương đương API (R03) |
| `v2/baseline/` | Upstream, fork, patch và LICENSE MIT |
| `v2/g1_integration/` | Overlay CLI, demo fixtures, tài liệu runtime |
| `v2/g1_audit/`, `v2/g1_runtime/` | Kiểm toán/biên nhận |
| `apps/22025523-thesis/` | React/Vite, lockfile, tests |
| `docs/`, `.github/workflows/`, `AGENTS.md` | Hồ sơ, quy định công bố, CI |

Frontend: `src/App.jsx` định tuyến; `components/layout/AppShell.jsx` kết nối và điều hướng; `pages/Scanner.jsx` gửi job và polling; `components/scanner/ScanStageVisual.jsx` và `SecurityAnalysisScene.jsx` hiển thị tiến trình; `data/scanGuide.js` giải thích pipeline; `pages/Results.jsx`, `LiveFindings.jsx`, `components/results/FindingsExplorer.jsx` hiển thị/lọc; `HumanReviewPanel.jsx`, `ReviewPage.jsx` quản lý giao diện duyệt; `ReportsPage.jsx`, `HistoryPage.jsx` truy vấn báo cáo/lịch sử; `Overview.jsx`, `OverviewCharts.jsx`, `Ui.jsx`, `UtilityPages.jsx`, `styles/v2-monochrome-system.css` hoàn thiện trình bày. Toàn bộ 17 tệp thay đổi cuối nằm trong `src/`.

Các module dịch vụ `src/services/api.js`, `findingPresentation.js`, `jobModel.js`, `liveScan.js`, `reviewModel.js`, `reportModel.js`, `scanHistory.js`, `historySync.js`, `scanOverview.js` tổ chức hợp đồng dữ liệu và trạng thái, tránh tự suy diễn từ frontend. Khi đọc mã, dùng đúng commit; số dòng ở hồ sơ cũ có thể thay đổi. Để liệt kê đường dẫn thực tế: `git ls-tree -r --name-only HEAD -- v2 apps/22025523-thesis`.

## 5. Cài mới từ số 0 (hướng dẫn mới, chưa chạy trên máy sạch)

### 5.1. Chọn môi trường và tài nguyên

Ưu tiên máy Windows x64 hoặc Linux x64, RAM khoảng 16-32 GB trở lên và ổ trống 20-30 GB trở lên để có chỗ cho dependencies, model và dữ liệu. Đây là dự trù, không phải yêu cầu tối thiểu đã đo. Máy cũ RTX 4060 Ti 16 GB, Python 3.11.9, SQLite 3.45.1, PyYAML 6.0.3, OpenGrep 1.25.0, Ollama 0.40.7, model `qwen3.5:9b-q4_K_M` (~6,6 GB theo thư viện Ollama), React 18.3.1, Vite chạy 5.4.21. CPU-only có thể chậm hoặc không đáp ứng timeout; GPU/driver phải tương thích Ollama. Không thay model để rồi gán kết quả cho mô hình lịch sử.

Lựa chọn A: Windows native cùng máy, nếu có binary OpenGrep 1.25.0 tương thích. Lựa chọn B: Linux hoặc WSL2 chạy cả backend và OpenGrep trong cùng môi trường, Ollama cùng loopback; frontend cũng chạy trong môi trường đó để đơn giản hóa. Không truyền đường dẫn Windows trực tiếp cho OpenGrep Linux. Kiến trúc Windows backend + WSL scanner cũ cần cầu nối riêng, xem mục 7. Không có bằng chứng mọi hệ điều hành/kiến trúc đều tương thích.

Cài Git, Python 3.11.x (ưu tiên 3.11.9), Node.js 20+ (đợt cập nhật cuối dùng 24.19.0, npm 11.17.0), trình duyệt Chrome hoặc tương đương. Nguồn chính thức: <https://git-scm.com/downloads>, <https://www.python.org/downloads/>, <https://nodejs.org/en/download>, <https://learn.microsoft.com/windows/wsl/install>. Trên Windows bật thêm Python launcher nếu dùng `py -3.11`. Không cần cài javisOS, Docker, cơ sở dữ liệu riêng hoặc framework FastAPI.

### 5.2. Clone đúng mốc mã

PowerShell trên Windows (dùng thư mục mới):

```powershell
Set-Location $HOME
git clone https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis.git Thesis-Restore
Set-Location "$HOME\Thesis-Restore"
git switch --detach 15d7a190826a0eeca3c55cd548890bfc59f6936f
git rev-parse HEAD
git status --short
```

Linux: `cd "$HOME"; git clone https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis.git Thesis-Restore; cd Thesis-Restore; git switch --detach 15d7a190826a0eeca3c55cd548890bfc59f6936f`. Nếu repository Private, đăng nhập GitHub bằng phương thức chính thức; không nhúng credential vào URL. Detached checkout để tái lập đúng mốc mã sản phẩm; sổ tay và README công bố sau mốc này sẽ không nằm trong checkout detached đó, vì vậy giữ một bản tài liệu ngoài checkout hoặc mở nhánh main trong clone riêng. Không áp dụng lệnh detach lên workspace đang chạy.

### 5.3. Cài backend Python

Mọi lệnh Python phải chạy từ root repository. Windows:

```powershell
py -3.11 -m venv .venv
$py = "$PWD\.venv\Scripts\python.exe"
& $py -m pip install PyYAML==6.0.3
& $py -c "import sys, sqlite3, yaml; print(sys.version); print(sqlite3.sqlite_version); print(yaml.__version__)"
& $py -X utf8 -B -m v2.api --help
```

Linux/WSL (cài gói `python3.11-venv` nếu distro có, hoặc cài Python 3.11 bằng nguồn đáng tin cậy; không mặc định apt nào cũng cung cấp phiên bản đó):

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install PyYAML==6.0.3
.venv/bin/python -c 'import sys, sqlite3, yaml; print(sys.version, sqlite3.sqlite_version, yaml.__version__)'
.venv/bin/python -X utf8 -B -m v2.api --help
```

Luồng API chủ yếu standard library và PyYAML. Nếu cần các công cụ CLI lịch sử/test baseline, CI nền tảng ghim `typer==0.17.5`, `rich==15.0.0`, `PyYAML==6.0.2`; README G1 ghi `typer==0.29.1`, `rich==15.0.0` trong môi trường phát triển Python 3.12.3; có thể cài thêm trong venv riêng theo `v2/g1_integration/README.md`, không đồng nhất với lock đầy đủ lịch sử. Nếu thiếu module, xem traceback và khai báo trong `v2/baseline/upstream/pyproject.toml`; không cài nguyên hệ RAG/cloud cũ để chạy API. Ghi lại `python -m pip freeze` sau cài; GitHub không chứa venv nguyên bản.

### 5.4. Cài OpenGrep

Mốc [OpenGrep v1.25.0](https://github.com/opengrep/opengrep/releases/tag/v1.25.0), hướng dẫn [INSTALL](https://github.com/opengrep/opengrep/blob/main/INSTALL.md). Tải asset chính thức phù hợp OS/kiến trúc; xác minh chữ ký/hash nếu nhà phát hành cung cấp. Danh sách asset v1.25.0 đã đối chiếu qua GitHub API: có `opengrep_windows_x86.exe`, `opengrep_manylinux_x86`, `opengrep_manylinux_aarch64`, các bản musllinux và macOS. Trên Windows x64, tải executable chính thức vào thư mục công cụ riêng, có thể đặt tên `opengrep.exe` để gọi. Nếu bản phân phối kèm DLL, giữ các tệp cùng thư mục; thêm PATH hoặc dùng đường dẫn tuyệt đối. Bản Windows native chưa được chạy thử trong đợt này. Không đổi tên Semgrep thành OpenGrep. Nếu phiên bản đó không có binary tương thích trên Windows, dùng Linux/WSL cùng backend thay vì đoán đường dẫn wrapper.

Linux x86_64 glibc/Ubuntu: asset [opengrep_manylinux_x86](https://github.com/opengrep/opengrep/releases/download/v1.25.0/opengrep_manylinux_x86). Với ARM64 dùng asset manylinux_aarch64, với Alpine/musl chọn musllinux phù hợp. Tải vào thư mục công cụ riêng, đặt tên `opengrep`, xác minh chữ ký theo hướng dẫn của dự án, cấp quyền thực thi; ví dụ sau khi tải đúng tệp vào `~/tools/opengrep`:

```bash
chmod u+x "$HOME/tools/opengrep"
"$HOME/tools/opengrep" --version
```

Trên Windows kiểm tra `opengrep --version` hoặc `& 'C:\Tools\OpenGrep\opengrep.exe' --version` (đường dẫn ví dụ, thay thực tế). Không phụ thuộc registry rule `auto`; luật local đã có trong Git. Backend yêu cầu basename bắt đầu `opengrep`, mặc định health chấp nhận tối thiểu 1.25.0 và giới hạn major 1. Bất kỳ phiên bản khác baseline đều phải ghi lại và kiểm chứng mới. Không nới min/max hoặc tắt health để ép chạy.

### 5.5. Cài Ollama và model

Tải [Ollama v0.40.7](https://github.com/ollama/ollama/releases/tag/v0.40.7) nếu phù hợp nền tảng hoặc tham khảo [download](https://ollama.com/download) và [Linux](https://docs.ollama.com/linux). Linux installer hỗ trợ `OLLAMA_VERSION`; tải và xem script chính thức trước khi chạy (không thực thi script không rõ nguồn). Trên Windows cài bản chính thức, dùng dịch vụ/tray hoặc `ollama serve` trong terminal riêng nếu chưa chạy. Trên Linux dùng dịch vụ nếu installer đã tạo, hoặc `ollama serve` trong terminal; không khởi chạy hai tiến trình tranh cùng cổng.

```text
ollama --version
ollama pull qwen3.5:9b-q4_K_M
ollama list
ollama show qwen3.5:9b-q4_K_M
```

Kiểm tra HTTP từ chính môi trường backend:

PowerShell: `Invoke-RestMethod http://127.0.0.1:11434/api/tags`.
Linux: `curl -fsS http://127.0.0.1:11434/api/tags`.

Model phải xuất hiện với đúng tên/tag, ghi digest trả về. [Trang model](https://ollama.com/library/qwen3.5:9b-q4_K_M) hiển thị prefix `56671c2ab938` tại lúc tra cứu 23/12. Tag có thể thay đổi về sau; muốn giữ đúng byte lịch sử cần sao lưu manifest/blobs hợp lệ và digest thực tế. Không dùng model cloud, không cần API key của nhà cung cấp LLM. GPU có thể kiểm tra bằng `ollama ps` khi suy luận và công cụ driver; phiên bản API không chứng minh GPU đã thực sự dùng. Ollama phải lắng nghe loopback `127.0.0.1:11434` từ backend; không đặt endpoint mạng ngoài.

## 6. Khởi động mới trên một máy

### 6.1. Windows, Terminal A: backend

Tạo token mới, dài ít nhất 12 ký tự, lưu trong trình quản lý mật khẩu hoặc giữ riêng cho phiên. Không dùng token cũ của máy chủ. Đoạn sau nhập token mà không echo, chuyển sang biến môi trường của tiến trình để backend đọc; không ghi giá trị ra tệp. Không chạy terminal có transcript hoặc chia sẻ màn hình khi nhập. Dùng Windows PowerShell 5.1 hoặc PowerShell 7.

```powershell
Set-Location "$HOME\Thesis-Restore"
$py = "$PWD\.venv\Scripts\python.exe"
$og = (Get-Command opengrep -CommandType Application -ErrorAction Stop).Source
# Nếu binary chưa trên PATH, thay $og bằng đường dẫn đầy đủ đã kiểm tra.
$secure = Read-Host 'Nhap token moi cua rieng ban (>=12 ky tu)' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try { $env:NTK_API_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
if ($env:NTK_API_TOKEN.Trim().Length -lt 12) { throw 'Token qua ngan' }
$env:NTK_JOB_TIMEOUT = '600'
$env:NTK_OLLAMA_TIMEOUT = '120'
$env:NTK_OPENGREP_TIMEOUT = '90'
$env:NTK_OPENGREP_JOBS = '1'
$env:NTK_GIT_CLONE_TIMEOUT = '60'
$env:NTK_MAX_CONCURRENT_SCANS = '1'
$env:NTK_MAX_QUEUED_JOBS = '4'
$env:NTK_MAX_PROMPT_BYTES = '32000'
$env:NTK_ENABLE_QWEN_CACHE = '0'
$env:NTK_RUNTIME_ORIGIN = 'unverified'
$env:NTK_PROMPT_CONTRACT = 'blind'
$data = Join-Path $HOME 'Thesis-Runtime-New'
& $py -X utf8 -B -m v2.api --host 127.0.0.1 --port 18771 `
  --data-dir $data --read-auth required `
  --cors-origins 'http://127.0.0.1:4173' `
  --opengrep-binary $og --rules-path "$PWD\v2\api\rules\java_cwe22_cwe89.yml" `
  --ollama-endpoint 'http://127.0.0.1:11434' --ollama-model 'qwen3.5:9b-q4_K_M'
```

Giữ terminal A mở. Nếu báo CONFIG_ERROR, đọc lỗi và kiểm tra đường dẫn/cổng/config; không thay đổi mã để bỏ guard. `18771` là cổng ví dụ phù hợp lịch sử; mặc định mã là 8780, không phải 18771. Cấm 8765. Dữ liệu đặt ngoài checkout, không ghi vào các thư mục sealed. Không dùng thư mục đã có bằng chứng nghiên cứu để chạy lượt thử mới. Sau khi dừng API bằng Ctrl+C có thể `Remove-Item Env:NTK_API_TOKEN` trong terminal A (chỉ xóa biến phiên, không xóa tệp). Không sử dụng biến `NTK_RUNTIME_ORIGIN=mock` cho vận hành.

### 6.2. Linux/WSL, Terminal A: backend

Chạy các lệnh tại root clone trong Linux, scanner và Ollama cùng môi trường (nếu Ollama ở Windows cần chứng minh khả năng loopback forwarding, không giả định WSL NAT luôn hỗ trợ). Tạo mới token và nhập kín:

```bash
cd "$HOME/Thesis-Restore"
read -r -s -p 'Token moi (>=12 ky tu): ' NTK_API_TOKEN; echo
export NTK_API_TOKEN
export NTK_JOB_TIMEOUT=600 NTK_OLLAMA_TIMEOUT=120 NTK_OPENGREP_TIMEOUT=90
export NTK_OPENGREP_JOBS=1 NTK_GIT_CLONE_TIMEOUT=60 NTK_MAX_CONCURRENT_SCANS=1
export NTK_MAX_QUEUED_JOBS=4 NTK_MAX_PROMPT_BYTES=32000 NTK_ENABLE_QWEN_CACHE=0
export NTK_RUNTIME_ORIGIN=unverified
export NTK_PROMPT_CONTRACT=blind
.venv/bin/python -X utf8 -B -m v2.api --host 127.0.0.1 --port 18771 \
 --data-dir "$HOME/Thesis-Runtime-New" --read-auth required \
 --cors-origins http://127.0.0.1:4173 \
 --opengrep-binary "$HOME/tools/opengrep" --rules-path "$PWD/v2/api/rules/java_cwe22_cwe89.yml" \
 --ollama-endpoint http://127.0.0.1:11434 --ollama-model qwen3.5:9b-q4_K_M
```

Thay đường dẫn binary nếu khác. Sau Ctrl+C, `unset NTK_API_TOKEN`. Nếu truy cập từ trình duyệt host Windows vào WSL, kiểm tra localhost forwarding của WSL; không chuyển bind thành wildcard để chữa lỗi. Có thể dùng trình duyệt trong cùng môi trường hoặc thiết lập mạng riêng đúng mục 7.

### 6.3. Terminal B: frontend

Windows:

```powershell
Set-Location "$HOME\Thesis-Restore\apps\22025523-thesis"
node --version
npm.cmd --version
npm.cmd ci
if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
npm.cmd run dev -- --host 127.0.0.1 --port 4173 --strictPort
```

Linux/WSL:

```bash
cd "$HOME/Thesis-Restore/apps/22025523-thesis"
node --version && npm --version && npm ci
npm run dev -- --host 127.0.0.1 --port 4173 --strictPort
```

Mở `http://127.0.0.1:4173`. Nhập API URL `http://127.0.0.1:18771` vào thanh kết nối; nhập token vừa tạo qua UI. Không nhập `/api` thừa nếu giao diện yêu cầu base URL. Chỉ dùng chính origin đã cấu hình CORS. Không đưa token vào `.env`, `VITE_*`, lệnh build hay Git. `VITE_API_BASE_URL` chỉ là URL tùy chọn; có thể dùng trực tiếp UI để tránh sửa file.

Trình tự khởi động: Ollama -> xác nhận scanner -> API -> Vite -> UI. Chờ health hợp lệ, OpenGrep VERIFIED và Ollama/model sẵn sàng; probe có TTL, không phải xanh một lần là luôn tốt. Nếu chỉ cần preview build: `npm run build`, rồi `npm run preview -- --host 127.0.0.1 --port 4173 --strictPort` (không chạy đồng thời dev cùng cổng). Vite preview phục vụ bản build thử, không phải deployment Internet.

### 6.4. Smoke test mới (không dùng dữ liệu nghiên cứu cũ)

- Trong PowerShell riêng, `Invoke-RestMethod http://127.0.0.1:18771/api/health`; Linux `curl -fsS http://127.0.0.1:18771/api/health`. Nếu `AUTH_REQUIRED`, HTTP đã tới được dịch vụ nhưng chưa xác thực; hoàn tất kết nối UI bằng token riêng. Không coi đó là health đầy đủ.
- Dùng một ZIP nhỏ từ fixture repo hoặc dự án Java được phép quét. Ví dụ Windows tạo ZIP mới chỉ chứa fixture công khai: `Compress-Archive -LiteralPath "$HOME\Thesis-Restore\v2\g1_integration\demo_fixtures\Demo1TruePositive.java" -DestinationPath "$HOME\thesis-smoke-new.zip"` (tên file chưa tồn tại). Không chạy ứng dụng Java. Trước tiên chọn không gọi LLM để kiểm tra intake/scan/lưu trữ, sau đó lượt mới có Qwen nếu tài nguyên và quyền cho phép. Không dùng kết quả smoke thay thế benchmark.
- Chờ job COMPLETED và xem phiên trong History. Đối chiếu số cảnh báo với Findings, tệp tiếp nhận/thực quét, tình trạng trích dẫn. Nếu FAILED/CANCELLED, đọc lý do; không báo 0 lỗ hổng như phiên hoàn chỉnh.
- Kiểm tra mở chi tiết, tải báo cáo JSON; nếu thử Human Review, dùng phiên fixture riêng, nhập lý do đúng phạm vi. Không ghi lên phiên nghiên cứu đã niêm phong. Không khẳng định nhận định mới phải trùng kết quả cũ.

## 7. Hai máy và khôi phục môi trường lịch sử

### 7.1. Hai máy độc lập

Backend và Ollama đặt cùng máy chủ; frontend laptop. Cài các thành phần tương ứng ở mục 5-6. Dùng mạng riêng Tailscale theo chính sách và quyền của người vận hành, không mở port router/public. Xác định IP riêng thực của máy chủ bằng công cụ quản trị mạng trên chính máy; thay `--host 127.0.0.1` bằng địa chỉ riêng được phép (không phải IP cũ), giữ cổng 18771, `--read-auth required`, allowlist chính xác `http://127.0.0.1:4173`. Chỉ cho phép thiết bị được ủy quyền truy cập cổng API qua ACL/firewall; không mở Ollama 11434 ra mạng. Laptop chạy frontend loopback như mục 6.3, nhập `http://<IP-riêng-máy-chủ>:18771` vào giao diện. Dùng token mới. Kiểm tra Tailscale và kết nối cổng từ laptop bằng `Test-NetConnection <IP-riêng-máy-chủ> -Port 18771`. Không tắt firewall hoặc xác thực để xử lý lỗi. Tailscale không là dependency Python/JS; là phương án kết nối lịch sử. Nếu máy khác không có quyền mạng riêng, chọn mô hình một máy.

### 7.2. Cầu nối Windows/WSL và launcher cũ

Hồ sơ lịch sử dùng WSL2 distro `Ubuntu-IRIS`, OpenGrep 1.25.0 qua `.cmd -> .py -> wsl.exe`, chuyển đúng đường dẫn Windows và bảo toàn JSON/SARIF; không có đủ byte script wrapper để tái tạo nguyên trạng từ GitHub. `opengrep_counted.cmd` được nhắc trong hồ sơ. Cần lưu wrapper và cả script Python đi kèm, cấu hình distro, version binary, hash và cách gọi từ máy cũ. Không thay bằng `wsl opengrep` trực tiếp khi API Windows truyền đường dẫn Windows. Nếu không lưu được wrapper, phương án cùng OS mục 5-6 tránh phụ thuộc này.

Launcher demo cũ trên laptop là script PowerShell `start-fe-demo-dev.ps1`. Nó phụ thuộc baseline và workspace lịch sử, không phải entry point portable. Script chính xác chưa nằm trong bộ mã GitHub đã xác minh. Mốc launcher báo Vite 4173, API 18771, backend fingerprint 702d0410; probe ban đầu DEGRADED, sau đó OK/VERIFIED. Không giả định còn chạy hiện tại. Không sao chép token/đường dẫn private từ script vào tài liệu công khai. Bản cài sạch dùng `npm run dev` ở mục 6 thay launcher. Backend cũ có script `start_staging_resume_18771.ps1` (theo hồ sơ); không dùng nó để mở dữ liệu trên máy mới nếu chưa kiểm tra đường dẫn, hash và quyền.

### 7.3. Khôi phục dữ liệu phiên cũ

Git không lưu dữ liệu ignored. Cần backup toàn bộ root runtime có nguồn, metadata, capture, DB, đường dẫn và quyền phù hợp. Dừng các thao tác ghi, chờ job hoàn tất trước khi sao lưu nhất quán. Giữ bản gốc read-only và tạo bản sao làm việc. Restore đường dẫn nguồn/phiên đúng metadata, cùng byte và line ending; đổi OS/đường dẫn có thể khiến xác minh provenance thất bại. Không sửa hash, metadata hoặc JSON để vượt kiểm chứng. `--readonly-scan-dirs` cho thư mục scan cũ đọc-only (dấu `;` giữa các thư mục), `--reviewable-scan-dirs` chỉ cho bản sao được phép duyệt; `--data-dir` riêng cho lượt mới. Xem `v2/api/config.py`, `service.py` để xác định root phù hợp từng bố cục. Không coi xuất JSON từ UI là bản sao đầy đủ để import, không có cơ sở khẳng định công cụ hỗ trợ import báo cáo JSON thành phiên. Nếu không thể khôi phục source path, giữ hiện vật lịch sử để đọc ngoại tuyến, không ép xác nhận cảnh báo.

## 8. Cấu hình vận hành tham chiếu

| Tham số | Lịch sử hoặc mặc định | Ý nghĩa |
|---|---|---|
| `NTK_API_HOST`, `NTK_API_PORT` | mặc định 127.0.0.1:8780; lịch sử 18771 | Bind riêng, cấm 8765 |
| `NTK_API_TOKEN`, `NTK_API_READ_AUTH` | token >=12, required | Xác thực, không lưu secret trong Git |
| `NTK_CORS_ORIGINS` | origin frontend chính xác | Phân cách dấu phẩy |
| `NTK_API_DATA_DIR`, `NTK_READONLY_SCAN_DIRS`, `NTK_REVIEWABLE_SCAN_DIRS` | thư mục dữ liệu ngoài vùng niêm phong | Path list phân cách `;` |
| `OPENGREP_BINARY`, `NTK_RULES_PATH` | opengrep, luật API local | Dùng binary đúng nền tảng |
| `NTK_OLLAMA_ENDPOINT`, `NTK_OLLAMA_MODEL` | 127.0.0.1:11434, qwen3.5:9b-q4_K_M | Chỉ loopback và model Qwen local |
| `NTK_PROMPT_CONTRACT` | `blind` | Tên chế độ hợp đồng trong config; `v2.2.6-cwe22-cwe89-strict-singleline-max3-citations` là định danh phiên bản prompt ghi trong hồ sơ, không phải giá trị biến môi trường |
| `NTK_JOB_TIMEOUT`, `NTK_OLLAMA_TIMEOUT` | lịch sử 600s/120s; mặc định mã 300s/90s | Giới hạn toàn phiên và lời gọi |
| `NTK_OPENGREP_TIMEOUT`, `NTK_OPENGREP_JOBS` | lịch sử 90s/1 | Timeout engine mỗi lượt, worker |
| `NTK_GIT_CLONE_TIMEOUT` | 60s | Clone |
| `NTK_MAX_CONCURRENT_SCANS`, `NTK_MAX_QUEUED_JOBS` | 1/4 | Giới hạn job |
| `NTK_MAX_PROMPT_BYTES` | 32000 | Byte không phải token |
| `NTK_ENABLE_QWEN_CACHE` | 0, bật bị từ chối | Không tái dùng kết luận |
| `NTK_RUNTIME_ORIGIN` | unverified | Không tự gắn provenance đã xác minh |
| `NTK_OPENGREP_HEALTH_TTL` | 300s | Thời hạn probe |

Giới hạn intake mặc định: 500 tệp Java, mỗi Java 1.000.000 byte, ZIP 25 MiB, tổng giải nén 50 MiB, 2.000 mục, tỷ lệ nén tối đa 100, mỗi tệp bất kỳ 10 MiB. Chính sách phiên bản scanner min 1.25.0, max major 1. Tham số suy luận theo báo cáo v2.2.6: `temperature=0`, `num_ctx=8192`, `num_predict=1200`, `think=false`, `stream=false`, tối đa 3 trích dẫn đơn dòng. README CLI cũ có thông số 4096; không áp dụng mặc định đó cho cấu hình API cuối. Kiểm tra `v2/triage/ollama.py` và cấu hình capture của đúng lượt nếu có mâu thuẫn.

## 9. Cách sử dụng giao diện và API

1. Status/Thanh kết nối: nhập URL và token, kiểm tra trạng thái API/engine/model/luật. Có thể gặp AUTH_REQUIRED, DEGRADED, EXPIRED; probe hết hạn cần kiểm tra lại.
2. Scanner: nhập URL HTTPS kho công khai và tùy chọn SHA commit hoặc ZIP; có tùy chọn tắt mô hình. Nhấn phân tích một lần, theo dõi 6 giai đoạn. Job ID điều phối khác scan ID truy vấn dữ liệu.
3. Overview/Results: chọn phiên, xem tổng quan, số tệp tiếp nhận/thực quét/bỏ qua, phân bố CWE, raw/validated/human. Lọc theo file, CWE, trạng thái. Click một cảnh báo để xem nguồn, trace, trích dẫn, nhận định, nguyên nhân hạ cấp.
4. Review: nhập actor và lý do, chỉ xác nhận khi có căn cứ. REFUTED chưa phải CONFIRMED_FALSE. Khi source drift, không thử lại tự động; giữ trạng thái, xem lịch sử từ chối, đánh giá phiên nguồn mới. Bật hiển thị tất cả để xem cảnh báo đã ẩn; reopen nếu cần.
5. History/Reports: mở phiên đã công bố mà không quét lại; export JSON theo `ntk-thesis-scan-report-1`. Báo cáo lấy trạng thái kiểm duyệt hiện tại từ SQLite. JSON xuất là biểu diễn lại, không phải HTTP body gốc đã capture hay bản ký số.

API contract `ntk-thesis-web-api-1`, tham chiếu [v2/api/README.md](../v2/api/README.md). S = `/api/scans/{scan_id}`, F = `S/findings/{finding_id}`. Các route dưới đây là nhóm chức năng, không khẳng định số endpoint tuyệt đối (alias và route parameter có thể đếm khác):

| Method | Route | Chức năng |
|---|---|---|
| GET | `/api/health`, `/api/model` | Trạng thái |
| POST | `/api/scan-jobs` | JSON repo_url/commit_sha/no_llm hoặc multipart ZIP |
| GET | `/api/scan-jobs`, `/api/scan-jobs/{job_id}` | Job và tiến độ |
| GET | `/api/scans`, S, S/summary | Phiên quét/tổng quan |
| GET | S/findings, F | Cảnh báo và chi tiết |
| GET | S/review-queue, S/review-history, F/history | Hàng đợi/lịch sử |
| POST | F/confirm-true, F/confirm-false, F/reopen | actor và reason, cần auth |
| GET | S/report | Báo cáo |

Đọc qua UI là phương án đơn giản nhất; không cần script API token. 401 kiểm tra token, 403 kiểm tra CORS/quyền, 409 STALE_SOURCE không bypass, 404 kiểm tra scan/job ID, 413 kiểm tra giới hạn input, 503 đọc tình trạng dịch vụ. Không tiết lộ token khi chụp log.

### 9.1. Demo học thuật (nếu còn lưu phiên lịch sử)

Dùng JVL/WebGoat đã lưu; mở một cảnh báo và chỉ ra dữ liệu OpenGrep, mã nguồn, trích dẫn do Qwen đề xuất, kết quả do validator đối chiếu và quyết định do người duyệt. AddPage.java dòng 48 (JVL): kiểm tra trực tiếp phiên nếu muốn khẳng định số trích dẫn cụ thể. Qwen tạo citation; bộ kiểm chứng không sáng tác lại trích dẫn hợp lệ, chỉ kiểm tra/giữ/loại hoặc khôi phục trích dẫn hợp lệ từ phản hồi đã lưu theo hợp đồng. ProfileZipSlip và SqlInjectionChallenge minh họa hai lỗi khác nhau (mục 11). Nếu chỉ có ảnh lưu, gọi đó là minh họa từ phiên đã lưu, không giả là chạy live. Không sửa dữ liệu niêm phong để trình diễn.

## 10. Kiểm thử, lỗi thường gặp và cách đọc kết quả

### 10.1. Test trong clone riêng, không dùng dữ liệu cũ

Windows từ app (kích hoạt venv trước để các test có thể tìm Python):

```powershell
Set-Location "$HOME\Thesis-Restore\apps\22025523-thesis"
$env:Path = "$HOME\Thesis-Restore\.venv\Scripts;$env:Path"
npm.cmd ci
npm.cmd run lint
$tests = @(Get-ChildItem .\tests\v2-*.test.cjs -File | Select-Object -ExpandProperty FullName)
node --test @tests
npm.cmd run build
```

Linux từ app: `export PATH="$HOME/Thesis-Restore/.venv/bin:$PATH"; npm ci && npm run lint && node --test tests/v2-*.test.cjs && npm run build`. Kiểm tra exit code từng bước, không dùng dấu `;` như xác nhận thành công. Windows `npm.cmd` tránh xung đột execution policy npm.ps1. Frontend tests gồm 18 tệp; bản cuối 134 PASS, 0 fail/cancel/skip/todo, lint/build exit 0 trên laptop. Có cảnh báo ESLint deprecated, esbuild allow-scripts và bundle JS 861,95 kB (>500 kB); không phải lỗi build. Không thay dependency/lockfile chỉ để làm đẹp warning. Các bài test frontend có thể khởi động API fixture Python cục bộ; bảo đảm Python và PyYAML trong PATH của terminal chạy test (kích hoạt venv hoặc thêm đường dẫn Scripts/bin của venv vào PATH trước khi chạy). Nếu npm mới chặn install script cần thiết, xem package tin cậy và tài liệu npm, không bật tất cả script mù quáng.

Backend từ root clone (Windows dùng `$py` ở mục 5; Linux thay bằng `.venv/bin/python`). Với baseline CLI cần cài thêm `typer==0.17.5 rich==15.0.0` theo CI trong môi trường test riêng; workflow audit còn dùng `pytest==8.4.2`. CI ghim PyYAML 6.0.2, không đồng nhất với runtime 6.0.3:

```powershell
Set-Location "$HOME\Thesis-Restore"
$py = "$PWD\.venv\Scripts\python.exe"
& $py -X utf8 -B -m unittest discover -s v2/triage/tests -p 'test_*.py' -v
& $py -X utf8 -B -m unittest discover -s v2/api/tests -p 'test_*.py' -v
& $py -X utf8 -B -m unittest discover -s v2/baseline/tests -p 'test_*.py' -v
```

Các test có fixture/mock, một số cần scanner hoặc môi trường phù hợp; xem README từng module trước khi chạy. Không dùng dữ liệu production, không tự sửa fixture để chuyển FAIL thành PASS. Audit G1 có yêu cầu detached SHA, thư mục kiểm tra ngoài checkout, xem `v2/g1_integration/README.md` và `v2/g1_audit/`. CLI R03 là giới hạn đã biết, không tương đương API, không phải lỗi cần tự sửa để phục hồi. Đọc help `python -m v2.triage --help`, `python -m v2.triage.verify_http_capture --help`; verifier ngoại tuyến không tạo suy luận mới. Dùng bản sao hiện vật, không chạy replay ghi lên dữ liệu gốc.

### 10.2. Xử lý lỗi

| Hiện tượng | Kiểm tra đúng phạm vi |
|---|---|
| Không tìm thấy Python, node, npm, opengrep | PATH/venv, đúng terminal, version và kiến trúc |
| Port already in use | Kiểm tra tiến trình đang nghe; không kill tiến trình không liên quan; chọn cổng riêng hợp lệ và cập nhật URL/CORS tương ứng |
| API có 401/AUTH_REQUIRED | Nhập token phiên đúng; reload làm mất token RAM; không tắt read-auth |
| CORS 403 | Origin gồm scheme, host và port chính xác, localhost khác 127.0.0.1 |
| OpenGrep health DEGRADED/EXPIRED | Binary, phiên bản, local rules, probe, quyền đọc, WSL mapping; không tắt probe |
| Ollama unreachable/model missing | Kiểm tra /api/tags từ backend, tag, RAM/VRAM, dịch vụ loopback |
| Timeout/response truncated | Giảm quy mô input mới; kiểm tra tài nguyên và timeout từng phần; giữ kết quả lỗi, không gán REFUTED |
| No Java/ZIP bị từ chối | Kiểm tra archive thực, dung lượng, quyền, giới hạn; không bỏ qua guard |
| Citation INVALID_CITATION | Xem quote/dòng/hash/phạm vi prompt; không chỉnh quote thủ công |
| UNVERIFIED_HELPER_FLOW | Thiếu căn cứ phụ thuộc; tiếp tục kiểm duyệt thủ công |
| HTTP 409 STALE_SOURCE | Nguồn phiên đã thay đổi/thiếu; không sửa hash, dùng phiên mới |
| Không thấy phiên cũ | Kiểm tra data-dir, readonly-scan-dirs, metadata và đường dẫn nguồn; Git clone không chứa phiên |
| Vite build chunk warning | Không phải lỗi build; không cần tối ưu sản phẩm đã đóng băng |

### 10.3. Dừng và khởi động lại

Chờ job hoàn tất hoặc xử lý theo giao diện/hợp đồng, Ctrl+C frontend, Ctrl+C backend, dừng Ollama nếu đó là tiến trình riêng do bạn khởi động và không có công việc khác. Không xóa data-dir, không chạy lệnh dọn toàn máy. Khởi động lại với đúng root runtime và cấu hình, token mới nếu cần. Xác nhận health và lịch sử trước khi chạy thêm. Không dùng lần khởi động lại làm chứng minh kết quả cũ.

## 11. Kết quả nghiên cứu, minh chứng và giới hạn

### 11.1. Phương pháp chính thức

OWASP BenchmarkJava v1.2: 2.740 ca toàn bộ, 772 ca CWE-22/89. Tập chọn 100 ca cân bằng: dev40 gồm 10 mỗi phân tầng CWE/nhãn, holdout60 gồm 15 mỗi phân tầng; chọn holdout ngoài dev40/pilot64, seed 20261125. Nhãn từ expectedresults-1.2.csv, ghép theo tên ca và CWE; mỗi ca có tối đa một cảnh báo phù hợp trong tập này. Không đưa nhãn vào prompt. Hồ sơ khóa holdout thiếu chứng thực thời gian độc lập (`NOT_PROVEN`). Tái lập chính xác cần manifest/danh sách ca và artifact, không chỉ seed. Nguồn báo cáo tr.37-44, Phụ lục C-D.

TP phát hiện đúng ca có lỗi; FP báo nhầm ca không có lỗi; FN bỏ sót ca có lỗi; TN không báo ca không có lỗi. Precision = TP/(TP+FP); Recall = TP/(TP+FN); F1 = 2TP/(2TP+FP+FN); FPR = FP/(FP+TN). Không đồng nhất FP/(TP+FP) với FPR. Tỷ lệ U tính trên cảnh báo đã ghép, không trên toàn bộ ca.

| Tập/CWE | Số ca | TP | FP | FN | TN | Precision % | Recall % | F1 % | FPR % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dev40/22 | 20 | 5 | 3 | 5 | 7 | 62,50 | 50,00 | 55,56 | 30,00 |
| dev40/89 | 20 | 10 | 3 | 0 | 7 | 76,92 | 100,00 | 86,96 | 30,00 |
| dev40 | 40 | 15 | 6 | 5 | 14 | 71,43 | 75,00 | 73,17 | 30,00 |
| holdout60/22 | 30 | 5 | 6 | 10 | 9 | 45,45 | 33,33 | 38,46 | 40,00 |
| holdout60/89 | 30 | 14 | 7 | 1 | 8 | 66,67 | 93,33 | 77,78 | 46,67 |
| holdout60 | 60 | 19 | 13 | 11 | 17 | 59,38 | 63,33 | 61,29 | 43,33 |
| Tổng (tính từ bảng) | 100 | 34 | 19 | 16 | 31 | 64,15 | 68,00 | 66,02 | 38,00 |

| Tập | Prompt | TP: S/R/U | FP: S/R/U | Tổng U |
|---|---|---|---|---:|
| dev40 | v2.2.4 | 3/0/12 | 2/0/4 | 16/21 |
| dev40 | v2.2.5 | 15/0/0 | 6/0/0 | 0/21 |
| holdout60 | v2.2.4 | 1/0/18 | 5/0/8 | 26/32 |
| holdout60 | v2.2.5 | 13/0/6 | 10/0/3 | 9/32 |

S/R/U là SUPPORTED/REFUTED/UNDETERMINED. Raw đều SUPPORTED trong 53 cảnh báo ở mỗi cấu hình. V2.2.5 bác bỏ đúng FP 0/6, 0/13; bác bỏ nhầm TP 0/15, 0/19. Tất cả OPEN. Nếu giả định lọc REFUTED, ma trận nhầm lẫn giữ nguyên. Holdout U giảm 81,25% -> 28,13% nhưng FP SUPPORTED tăng 5 -> 10, không chứng minh phân biệt tốt hơn. Chưa chạy đối chứng OWASP trên v2.2.6 (ND03). Kết luận: hỗ trợ tổ chức bằng chứng và kiểm duyệt; chưa chứng minh giảm FP nhờ LLM.

### 11.2. Kiểm chứng vận hành API v2.2.6

| Dự án | Tệp Java danh mục/thực quét | Cảnh báo | Raw S | Validated S/R/U | Cảnh báo MATCHED | Thời gian |
|---|---|---:|---:|---|---:|---:|
| JavaVulnerableLab | 19/19 | 8 (3 CWE-22, 5 CWE-89) | 8 | 7/0/1 | 7 | 132,422 s |
| WebGoat | 498/389 (109 bỏ qua) | 14 (2/12) | 14 | 9/0/5 | 11 | 359,844 s |

22 cảnh báo, 6 nhận định hạ cấp; không phải 6 FP được loại bỏ. Không có GT đầy đủ. WebGoat 14/14 HTTP capture tái tính khớp, 14 lượt Qwen, không cache, 34 raw citations -> 28 stored valid (cả tập trích dẫn bị loại nếu một citation vi phạm theo trường hợp). Thời gian OpenGrep 154,859 s gồm version 4,265 + JSON 77,609 + SARIF 72,563 + phần khác; timeout 90s nội bộ từng lượt, process limit tối đa 120s, job 600s. Qwen và kiểm chứng xen kẽ 186,422 s, Gate riêng đo 0,267 s, không phải toàn stage 5. Báo cáo tr.45-49.

Ba kịch bản Human Review: WebGoat confirm-true/reopen (2 event); fixture nguồn nguyên vẹn confirm-false/reopen (2 event); fixture drift confirm-false/reopen rồi sửa nguồn, 2 lần từ chối tích lũy (API có HTTP 409 trực tiếp; Chrome có bản ghi SQLite/report nhưng thiếu capture 409 riêng). Cả ba kết thúc OPEN. PB-DR-02 NOT_PROVEN, không được nâng thành PASS. Không đồng nhất thao tác demo với Ground Truth.

### 11.3. Ca minh họa và đối chứng phụ

- `BenchmarkTest01010.java` (FP holdout v2.2.5): sau ba lần thêm phần tử và xóa phần tử đầu, phần tử index 1 là hằng an toàn. Qwen suy luận sai vị trí, trích đúng 3 dòng nhưng vẫn SUPPORTED/MATCHED/OPEN. Báo cáo tr.44-45. Chứng minh hạn chế ngữ nghĩa, không kết luận mọi LLM đều sai.
- `ProfileZipSlip.java:73` WebGoat: Qwen viện dẫn dòng 67,72,73 đúng; hai helper lớp cha ở 68/69 chưa xác minh, Gate 1 hạ SUPPORTED -> U `UNVERIFIED_HELPER_FLOW`, giữ 3/3 MATCHED. Hình 3.7 tr.36.
- `SqlInjectionChallenge.java` WebGoat: Qwen ghép nội dung hai dòng vào citation một dòng, Layer 1 phát hiện; hai ca Lesson8/9 vi phạm đơn dòng. Không tự sửa citation để qua kiểm chứng.
- `AllowlistedQuery.java` fixture: đối chiếu phiên bản nguồn trước confirm-false, ghi quyết định/từ chối. Ca REFUTED giả lập để kiểm tra Gate 2 không phải suy luận Qwen live.
- Thực nghiệm bổ sung 03-04/12 (slide 4-5, hồ sơ `Thực nghiệm 4 công cụ.pdf`) tách khỏi báo cáo chính thức. CaseA/C TP được SUPPORTED, CaseB không cảnh báo, CaseD FP vẫn SUPPORTED dù citation MATCHED trong mini-set 4 tệp ngày 04/12. Không gộp với 100 ca.
- Mốc lịch sử CLI 16/11: 61 cảnh báo, 41 TP/20 FP, 1/20 FP đề xuất bác bỏ, 0/41 TP bác bỏ nhầm, 6/61 U; v2.2.2, luật và đường chạy khác, `G3_AUDIT_CONDITIONAL`. Không cộng vào chính thức.
- Đối chứng scanner-only 772 ca dùng hai bộ luật lịch sử khác nhau, không có LLM: theo hồ sơ 70 cảnh báo (40 TP,30 FP) và 515 cảnh báo (373 TP,142 FP). Không dùng để suy ra hiệu quả Qwen.
- Gate 2 hậu nghiệm giả lập REFUTED: theo hồ sơ 3/6 FP dev và 3/13 FP holdout qua Gate 1 (4/13 khi kiểm tra trực tiếp), 0 TP bác bỏ nhầm trong phép thử. Không coi là Qwen đã bác bỏ các FP ấy hay chứng minh nguyên nhân duy nhất nằm ở LLM.
- Bộ mã tham chiếu GV 8 cảnh báo: Colab T4 3 REFUTED/5 review; ADMIN-PC hai lượt 0 REFUTED/7 thiếu bằng chứng/1 invalid response, cả 8 review. Khác phiên bản/môi trường; chưa có thí nghiệm cô lập nguyên nhân.

### 11.4. Kiểm thử lịch sử và giới hạn bắt buộc giữ

| Hạng mục | Kết quả báo cáo/hồ sơ |
|---|---|
| API, triage, baseline | 305 PASS /14 SKIP; 168 PASS; 50 PASS/1 SKIP |
| Layer 1 + Gate matrix | 15/15; 8 tamper HTTP bị từ chối |
| Writer/verifier; HTTP | 22/26 và 24/25, còn FAIL |
| Historical replay | 150 matched; 43 HISTORICAL_TEMPLATE_MISMATCH, tổng 193, không gọi mới |
| CLI R03 | OUTSTANDING, setUpClass ERROR, 15 test chưa chạy; CI nền tảng c5a778a fail |
| G3 nghiên cứu | PARTIAL |
| G4 API | NOT_TESTED |
| Holdout freeze | NOT_PROVEN |
| Pha B | ACCEPTED_WITH_LIMITATIONS; PB-FE-01, PB-DR-02, PB-T3-03 NOT_PROVEN |
| Runtime mô hình và kết luận bảo mật | `independently_verified_model_runtime=false`, `security_conclusion_verified=false` |

Không cộng các suite thành tỷ lệ thành công chung, không tính skip là pass, không đồng nhất mock/replay/unit test/live. Không chứng minh giảm FP, không khái quát Java/CWE khác, không chứng minh an toàn tuyệt đối. Hướng nghiên cứu: tăng năng lực suy luận, kiểm chứng từng luận điểm ngữ nghĩa của SUPPORTED, phân tích liên tệp, đánh giá tập dữ liệu mới và đối chứng độc lập; chưa triển khai/đánh giá. Không tự chạy lại holdout để chọn kết quả thuận lợi.

## 12. Bảo toàn trước khi xóa máy cũ

**Điều kiện dừng: nếu chưa kiểm tra được bản sao, chưa khôi phục được trên máy mới hoặc còn hiện vật không thể thay thế chưa lưu, không xóa bản gốc.** GitHub hiện public; chỉ công bố nội dung đã được phép. Lưu riêng tư dữ liệu có quyền lưu, mã hóa ổ sao lưu, hạn chế quyền truy cập. Không đưa token/private key, raw HTTP, SQLite hoặc model weights vào repository public. Không sao lưu bí mật không cần thiết; tạo token mới khi khôi phục. Nếu cần dữ liệu có giấy phép riêng, kiểm tra điều kiện lưu và chia sẻ.

### 12.1. Danh mục không thể thay thế bằng Git clone

| Nhóm | Tối thiểu cần bảo toàn | Tình trạng |
|---|---|---|
| Git sản phẩm | clone/bundle đầy đủ ref cần giữ, commit 15d7a19, báo cáo, slide | Đã công bố trên GitHub; chưa kiểm tra bản sao offline mới |
| Git lịch sử | Thesis-History private, 127 commit/5 nhánh/1 tag lịch sử, ref còn tồn tại | Hồ sơ kiểm tra 27/11; cần xác minh hiện tại |
| Workspace server | snapshot đúng HEAD và overlay byte thực, tracked diff, untracked cần thiết; config đã loại secret | Chưa truy cập máy chủ trong lượt này |
| Workspace laptop | frontend demo, 2 patch ngày 23/12, launcher và tài liệu cấu hình không secret | 17 tệp đã tích hợp, launcher/patch gốc chưa sao lưu tại lượt này |
| Runtime | toàn bộ root phiên, source trees, JSON/SARIF, manifests, metadata, checkpoints, DB và journal nhất quán, raw HTTP, log daemon | Không nằm đầy đủ trên GitHub |
| Nghiên cứu | dev40/holdout60/pilot64 manifest, nhãn, danh sách ca, seed, rules, request/response, kết quả v2.2.4/v2.2.5, replay và kết quả FAIL | Cần kiểm kê server |
| Vận hành Pha A/B | JVL, WebGoat, clean/drift fixtures và log, báo cáo Chrome, biên nhận, ảnh, NOT_PROVEN | Cần kiểm kê cả hai máy |
| Thử bổ sung | 03-04/12, mini-set, tài liệu 4 công cụ, 20 ca, cấu hình và output; bộ mẫu GV nếu được lưu | Không gộp chính thức |
| Toolchain | OpenGrep binary + DLL/wrapper, Ollama installer/version, model manifest/blobs/digest nếu cần tái lập byte cũ, Python/npm lock/freeze | Có thể tải lại nhưng phiên bản/tag có thể đổi |
| Hồ sơ học thuật | bản đã nộp trước bảo vệ, cuối sau bảo vệ, LaTeX, slide, phản biện, tài liệu tham khảo, hướng dẫn trường, transcript và quyền công bố | Bản cuối ở GitHub; hồ sơ riêng cần backup |
| Agent/hồ sơ kỹ thuật | 00_MASTER_CONTEXT, 01_SOURCE_AND_EVIDENCE, 02_PROJECT_SKILLS, 03_VIETNAMESE_WRITING_STYLE, 6 tệp bàn giao javisOS, DEFENSE_PROGRESS_HANDOVER, log công việc có giá trị | Lưu offline/private, không công bố nguyên trạng |

Các đường dẫn tuyệt đối của workspace và dữ liệu máy cũ được giữ trong bản kiểm kê riêng, không cần thiết để cài mới. Hãy tìm trực tiếp trên mỗi máy trước khi sao lưu. Hồ sơ `05_JAVISOS_ROLE_DEFENSE_AND_INVENTORY.md` là chỉ mục lịch sử, không phải kết quả kiểm kê hiện tại.

### 12.2. Git bundle offline (một ví dụ không xóa nguồn)

Trong clone tích hợp sạch, thay ổ E bằng ổ backup riêng đang có sẵn. Dùng tên thư mục mới, không ghi đè bản sao cũ:

```powershell
$backup = 'E:\Thesis-Archive-20261223'
New-Item -ItemType Directory -Path $backup -ErrorAction Stop | Out-Null
Set-Location "$HOME\Thesis-Restore" # thay bang clone chinh da dong bo
git fetch origin main
if ($LASTEXITCODE -ne 0) { throw 'fetch failed' }
git status --short
git rev-parse HEAD
git bundle create "$backup\thesis-main.bundle" --all
if ($LASTEXITCODE -ne 0) { throw 'bundle failed' }
git bundle verify "$backup\thesis-main.bundle"
if ($LASTEXITCODE -ne 0) { throw 'verify failed' }
Get-FileHash "$backup\thesis-main.bundle" -Algorithm SHA256
```

Nếu đã cập nhật README mới, bundle sẽ chứa mốc mới miễn là clone đã đồng bộ. Tạo thêm mirror/bundle của Thesis-History trong thư mục riêng nếu có quyền; clone mirror từ URL chính thức, kiểm tra `git show-ref`, `git fsck --full`, `git bundle create <đường-dẫn-mới> --all`, `git bundle verify`. Bundle chỉ gồm object Git đến được từ refs, không lưu dirty/untracked/ignored, không lưu database, LFS object hoặc service bên ngoài. Với workspace dirty, lưu `git diff HEAD --binary --output=<private.patch>` và danh sách `git ls-files --others --exclude-standard`, cùng tệp cần thiết đã rà soát; không push cả nhánh agent.

### 12.3. Sao lưu dữ liệu nhất quán

Trước khi sao lưu runtime: chờ hoàn thành job, dừng dịch vụ ghi dữ liệu theo quyền của bạn; không copy SQLite đang ghi rồi coi là nhất quán. Lưu cả DB và sidecar liên quan nếu tồn tại, hoặc dùng backup nhất quán do quản trị viên thực hiện. Giữ nguyên đường dẫn tương đối và byte. Với thư mục lớn, dùng ổ ngoài mã hóa, sao chép bằng công cụ tin cậy; kiểm tra symbolic link/junction để không đi ra ngoài phạm vi. Tạo SHA-256 manifest cho bản sao, không công khai manifest có đường dẫn riêng. Ví dụ kiểm tra một thư mục backup đã sao chép, không đọc token ra màn hình:

```powershell
$root = 'E:\Thesis-Archive-20261223\runtime-copy' # thay bang thu muc backup da co
Get-ChildItem -LiteralPath $root -Recurse -File | ForEach-Object {
    [pscustomobject]@{
        RelativePath = $_.FullName.Substring($root.Length + 1)
        Length = $_.Length
        SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
} | Export-Csv -LiteralPath 'E:\Thesis-Archive-20261223\runtime-copy-sha256.csv' -Encoding UTF8 -NoTypeInformation
```

Kiểm tra tương ứng bản nguồn tại thời điểm đã dừng ghi, tổng số tệp, kích thước, checksum. Manifest không chứng minh dữ liệu đã đủ phạm vi hoặc đúng ngữ nghĩa. Không lưu các bí mật không cần thiết, không tải raw data lên dịch vụ không được phép.

### 12.4. Bài kiểm tra phục hồi bắt buộc

1. Tạo một clone mới từ GitHub hoặc bundle ở ổ khác. Kiểm tra commit, tài liệu PDF/PPTX, `git fsck`, mở file PDF/slide. Đối chiếu SHA-256.
2. Cài theo mục 5-6, chạy lint/build, test, smoke mới, xác nhận UI/API/engine/model/SQLite; ghi log và sai khác. Không cần giữ `node_modules`, `.venv` và build cache nếu cài sạch đã đạt và phụ thuộc vẫn tải được. Nếu cần offline hoàn toàn, lưu installer/wheel/npm cache đã kiểm tra phù hợp OS; lockfile không phải bản sao binary.
3. Khôi phục một bản sao phiên cũ read-only, kiểm tra báo cáo và hash, xác định phần không khôi phục được; không sửa bản gốc. Kiểm tra model digest nếu muốn tái lập đúng phiên bản.
4. Đọc thử backup riêng các hồ sơ nghiên cứu, manifest nhãn, raw artifact và nhật ký; xác nhận có quyền truy cập Thesis-History. Kiểm tra ít nhất hai bản sao trên hai phương tiện/vị trí độc lập, một bản offline.
5. Chỉ sau khi các mục trên đạt, người vận hành tự quyết định dọn đúng workspace và công cụ riêng của đồ án. Không xóa Python/Node/WSL/Ollama/Tailscale hoặc thư mục chung nếu còn dự án khác dùng. Không xóa dữ liệu đã biết chưa có bản sao. Không có lệnh xóa tự động trong sổ tay.

## 13. Lịch sử, vai trò và nguồn tra cứu

Mốc ban đầu kế thừa simple_semgrepAI, thay engine, kiểm tra CLI scan-only và chuyển hiện vật; tiếp đến G1 tích hợp local triage; G2/G3 hoàn thiện hợp đồng prompt, ngữ cảnh, kiểm chứng và thực nghiệm; Pha A/B vận hành API/frontend 26-27/11; thực nghiệm bổ sung 03-04/12; chỉnh frontend phục vụ bảo vệ; cuối 23/12 công bố tài liệu và frontend. Không gán tất cả code cho một agent. javisOS hỗ trợ máy chủ/inventory, Antigravity hỗ trợ phát triển frontend và các phần được giao, Codex hỗ trợ kiểm toán/phản chứng; sinh viên điều phối, lựa chọn, đánh giá, chịu trách nhiệm học thuật. Orchestrator đã dừng phát triển, không cần khôi phục để sử dụng.

Nhánh lịch sử (tra private repo nếu có quyền): `history/legacy-thesis-20261114` 78012d08; `v2/antigravity-review` cc9c4c9f; `v2/codex-core` a099ac67; `v2/javis-benchmark` 4de45981. Không xóa lịch sử hoặc tag. Giữ giấy phép upstream, framework LaTeX và model; quyền công bố tài liệu riêng cần xác nhận.

### Nguồn theo mục đích

- Báo cáo cuối: [PDF](thesis/NguyenTuanKhoa_22025523_DATN.pdf), Ch1 tr.3-11, Ch2 tr.12-23, Ch3 tr.24-36, Ch4 tr.37-50, phụ lục A-D tr.52-59, tài liệu tham khảo tr.60 trở đi. Slide 4-5 cho so sánh bổ sung, slide 7-14 cho thiết kế, 15-17 cho thực nghiệm.
- Mã: [commit 15d7a19](https://github.com/TuanKhoa1201/22025523-NTK-UET-Thesis/tree/15d7a190826a0eeca3c55cd548890bfc59f6936f), [API README](../v2/api/README.md), [triage README](../v2/triage/README.md), [G1 README](../v2/g1_integration/README.md), [frontend README](../apps/22025523-thesis/README.md), [baseline README](../v2/baseline/README.md). Các CLI cũ có phạm vi khác, đọc đúng phiên bản.
- Hồ sơ riêng đã tham khảo: `00_MASTER_CONTEXT.md`, `01_SOURCE_AND_EVIDENCE.md`, `02_PROJECT_SKILLS.md`, `03_VIETNAMESE_WRITING_STYLE.md`, `JAVISOS_PROJECT_HANDOVER.md`, `01_ARCHITECTURE_AND_BACKEND.md`, `02_FRONTEND_AND_INTEGRATION.md`, `03_DEVELOPMENT_HISTORY_AND_DECISIONS.md`, `04_EXPERIMENTAL_RESULTS_AND_EVIDENCE.md`, `05_JAVISOS_ROLE_DEFENSE_AND_INVENTORY.md`, `DEFENSE_PROGRESS_HANDOVER.md`. Dùng các bản gốc để truy lịch sử và giới hạn, không coi mọi diễn giải trong hồ sơ AI là bằng chứng độc lập. Không công bố các hồ sơ riêng nguyên trạng.
- Nguồn học thuật: CWE [22](https://cwe.mitre.org/data/definitions/22.html), [89](https://cwe.mitre.org/data/definitions/89.html); [OWASP Benchmark](https://owasp.org/www-project-benchmark/); [NIST FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final); [SQLite transactions](https://www.sqlite.org/lang_transaction.html); [Ollama chat](https://docs.ollama.com/api/chat), [structured outputs](https://docs.ollama.com/capabilities/structured-outputs); nghiên cứu Livshits & Lam, Johnson và cs., Klieber & Flynn, Munson và cs., Ullah và cs. tra danh mục tài liệu tham khảo báo cáo. Tham khảo nền tảng Kildall, Weiser, Cousot & Cousot, ISO/IEC/IEEE 15026-2:2022 trong slide 9; không tuyên bố tuân thủ tiêu chuẩn chứng nhận.

## 14. Giới hạn của bản bàn giao này

Tại ngày lập, đã kiểm tra tài liệu nguồn, hợp đồng API/config và GitHub mốc frontend cuối. Chưa truy cập trực tiếp laptop/server để kiểm kê, chưa có bản sao launcher/wrapper, chưa sao lưu dữ liệu runtime, chưa chạy lại hệ thống trên máy sạch. Không thể bảo đảm phục hồi đầy đủ lịch sử nếu không có hiện vật ngoài Git. Hướng dẫn chạy cùng máy Windows/Linux là phương án mới dựa trên mã, không phải biên bản đã chạy thành công ở mọi nền tảng. Giữ nguyên mọi kết quả chưa đạt, và ghi riêng mọi kết quả phục hồi sau này. Mục tiêu hoàn thành lưu trữ chỉ đạt khi checklist mục 12 được người vận hành xác nhận có bằng chứng.
