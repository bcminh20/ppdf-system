# BÁO CÁO THỰC NGHIỆM BENCHMARK: RUNTIME & PRIVACY (100% AUTOPSY CORPUS)

- **Thời điểm chạy**: 2026-12-18 16:24:04
- **Môi trường phần cứng**: `Windows-11-10.0.26300-SP0` | Python `3.14.8` | `8` CPU threads
- **Nguồn dữ liệu**: **100% KetQua/Autospy (autopsy.db: PC, rm#1, RM#2)** — trích xuất được `859` bản ghi thực tế từ `autopsy.db` trong `0.604s` (dùng tập lồng nhau `300` bản ghi độc nhất cho benchmark, trong đó có `14` bản ghi khớp `secret_project AND proposal`).
- **Tham số mật mã dùng chung**: Lattice HE `n = 8`, `t = 128-bit`, `bit_width = 8`, `q = 2`; `T_keygen = 0.11s`.

> **Lưu ý phân pha thời gian:** Hệ thống tách bạch rõ **One-Time Ingestion Setup (`T_setup`)** (mã hóa kho `vault.bin`, lập chỉ mục HMAC `tags.bin`, và HE Algorithm 2 chạy 1 lần lúc niêm phong) và **Per-Query Analytics & Decryption (`T_query = T_analytics + T_decrypt`)** (thời gian chạy cho mỗi truy vấn điều tra).

---

## 1. Thí nghiệm 1: Đối sánh trên dữ liệu thật `KetQua/Autospy` ($N = 150$, trung bình 5 lần truy vấn)

| Mô hình | Setup 1 lần `T_setup` (s) | Analytics `T_ana` (s) | Decrypt `T_dec` (s) | **`T_query` (s)** | Query Speedup vs Pure HE | Tổng `T_total` (s) | Cặp mạch HE | Bản ghi giải mã | Exposure Rate (%) | Privacy Preservation (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Pure SSE (OR)** | 0.244 | 0.0257 | 0.0092 | **0.0349 ± 0.0019** | **535.13x** | 0.279 | 0 | 44/150 | **29.33%** | **70.67%** |
| **Pure SSE (AND)** | 0.244 | 0.0026 | 0.0031 | **0.0057 ± 0.0003** | **3276.47x** | 0.249 | 0 | 14/150 | **9.33%** | **90.67%** |
| **Pure HE** | 0.242 | 17.3872 | 1.2888 | **18.6759 ± 5.0920** | **1.0x** | 18.918 | 11,175 | 33/150 | **22.00%** | **78.00%** |
| **Hybrid (SSE + HE)** | 0.262 | 0.1651 | 0.0151 | **0.1802 ± 0.0196** | **103.64x** | 0.443 | 91 | 2/150 | **1.33%** | **98.67%** |

### Kết luận chính từ Thí nghiệm 1
- **Về hiệu năng truy vấn (`T_query`) & tổng thời gian (`T_total`):** Nhờ SSE thu hẹp từ `150` xuống chỉ còn `14` ứng viên trước khi chạy Algorithm 3 (`91` cặp mạch thay vì `11,175` cặp), **Hybrid nhanh hơn Pure HE `103.64x` ở pha truy vấn** (`0.1802s` so với `18.6759s`) và nhanh hơn cả về **tổng thời gian End-to-End `T_total` (`42.75x`)** (`0.443s` so với `18.918s`).
- **Về chi phí Setup ban đầu (`T_setup`):** Nhờ Bước 2.1 lọc OR loại bỏ ngay `106/150` bản ghi không liên quan trước khi lập chỉ mục HMAC, `T_setup` của Hybrid chỉ ở mức **`0.262s`** (tương đương `0.244s` của Pure SSE dù phải chạy thêm mã hóa vector đặc trưng HE Algorithm 2).
- **Về quyền riêng tư (Lợi thế kép của Hybrid):** Hybrid chỉ giải mã đúng Cụm nguy cơ cao $C'_1$ (`2/150` bản ghi = **`1.33%`**): giảm **`85.7%`** so với Pure SSE (AND) (`14` bản ghi), giảm **`95.5%`** so với Pure SSE (OR) (`44` bản ghi), và giảm **`93.9%`** so với Pure HE (`33` bản ghi bị mở nhầm do Pure HE không có bộ lọc từ khóa nên gom cả các file orphan/đổi đuôi không chứa từ khóa vụ án vào $C'_1$).
- **Kiểm chứng rò rỉ (Leakage Audit):** Toàn bộ chạy thực nghiệm ghi nhận `pre_stage4_plaintext = 0` và `stage3_membership_leak = 0`.

![Thí nghiệm 1](results/fig1_runtime_privacy_e2e.svg)

---

## 2. Thí nghiệm 2: Khả năng mở rộng theo quy mô dữ liệu ($N$) và độ chọn lọc ($\sigma$)

### 2a. Scalability theo tổng số bản ghi $N \in \{25 \dots 300\}$ (Lấy mẫu lồng nhau trên `KetQua/Autospy`)

| $N$ | Pure SSE `T_query` (s) | Pure HE `T_query` (s) | Pure HE `T_total` (s) | Cặp HE (Pure HE) | Hybrid `T_query` (s) | Hybrid `T_total` (s) | Cặp HE (Hybrid) | Query Speedup | Total Speedup |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 25 | 0.0125 | 0.681 | 0.72 | 300 | **0.2030** | **0.35** | 91 | **3.35x** | **2.04x** |
| 50 | 0.0107 | 2.688 | 2.77 | 1,225 | **0.2178** | **0.40** | 91 | **12.34x** | **6.91x** |
| 100 | 0.0102 | 8.719 | 8.88 | 4,950 | **0.2078** | **0.42** | 91 | **41.96x** | **20.91x** |
| 150 | 0.0217 | 23.201 | 23.44 | 11,175 | **0.2103** | **0.47** | 91 | **110.32x** | **49.6x** |
| 200 | 0.0209 | 38.900 | 39.22 | 19,900 | **0.2181** | **0.53** | 91 | **178.36x** | **74.61x** |
| 300 | 0.0211 | 74.778 | 75.17 | 44,850 | **0.1021** | **0.44** | 91 | **732.4x** | **171.18x** |

### 2b. Độ nhạy theo độ chọn lọc truy vấn $\sigma = M / N$ (tại $N = 200$)

| Số bản ghi vào HE ($M$) | $\sigma$ (%) | Cặp mạch HE | Hybrid `T_query` (s) | Pure HE `T_query` Baseline (s) | Query Speedup vs Pure HE |
|---:|---:|---:|---:|---:|---:|
| 10/200 | 5.0% | 45 | **0.1004** | 38.900 | **387.45x** |
| 20/200 | 10.0% | 190 | **0.3785** | 38.900 | **102.77x** |
| 50/200 | 25.0% | 1,225 | **2.3137** | 38.900 | **16.81x** |
| 100/200 | 50.0% | 4,950 | **9.6339** | 38.900 | **4.04x** |
| 150/200 | 75.0% | 11,175 | **21.1940** | 38.900 | **1.84x** |
| 200/200 | 100.0% | 19,900 | **27.4381** | 38.900 | **1.42x** |

### Kết luận chính từ Thí nghiệm 2
- Khi quy mô tăng lên **$N = 300$**, `T_query` của **Pure HE bùng nổ theo parabol $\mathcal{O}(N^2)$ lên `74.78s`** (`44,850` cặp mạch), trong khi **Hybrid giữ ổn định quanh `0.102s`** — đạt **tốc độ truy vấn nhanh hơn `732.4x`** và **End-to-End nhanh hơn `171.18x`**.
- Trong vùng điều tra thực tế ($\sigma \le 25\%$), Hybrid luôn giữ lợi thế tốc độ áp đảo; chỉ khi $\sigma \to 100\%$ (trường hợp biên 100% file đều trúng từ khóa) thì `T_query` của Hybrid mới tiệm cận Pure HE.

![Thí nghiệm 2](results/fig2_scalability_selectivity.svg)

---

## 3. Thí nghiệm 3: Phân tích đánh đổi Privacy – Runtime (Pareto) & Bảng Leakage Profile

| Tập dữ liệu | Mô hình | Mức độ truy vấn | `T_query` (s) | `T_total` (s) | Bản ghi giải mã | Exposure Rate (%) | Privacy Preservation (%) |
|---|---|---|---:|---:|---:|---:|---:|
| Autospy (N=150) | Pure HE | Không lọc (Pure HE) | 18.6759 | 18.92 | 33/150 | 22.00% | 78.00% |
| Autospy (N=150) | Pure SSE | Hẹp (3 từ AND) | 0.0044 | 0.25 | 1/150 | 0.67% | 99.33% |
| Autospy (N=150) | Hybrid (SSE+HE) | Hẹp (3 từ AND) | 0.0018 | 0.26 | 1/150 | 0.67% | 99.33% |
| Autospy (N=150) | Pure SSE | Vừa (2 từ AND) | 0.0061 | 0.25 | 14/150 | 9.33% | 90.67% |
| Autospy (N=150) | Hybrid (SSE+HE) | Vừa (2 từ AND) | 0.2365 | 0.50 | 2/150 | 1.33% | 98.67% |
| Autospy (N=150) | Pure SSE | Rộng (1 từ) | 0.0086 | 0.25 | 20/150 | 13.33% | 86.67% |
| Autospy (N=150) | Hybrid (SSE+HE) | Rộng (1 từ) | 0.4149 | 0.68 | 3/150 | 2.00% | 98.00% |
| Autospy (N=150) | Pure SSE | Toàn bộ OR | 0.0372 | 0.28 | 44/150 | 29.33% | 70.67% |
| Autospy (N=150) | Hybrid (SSE+HE) | Toàn bộ OR | 1.9892 | 2.25 | 12/150 | 8.00% | 92.00% |
| Autospy (N=300) | Pure HE | Không lọc (Pure HE) | 74.7779 | 75.17 | 77/300 | 25.67% | 74.33% |
| Autospy (N=300) | Pure SSE | Hẹp (3 từ AND) | 0.0033 | 0.37 | 1/300 | 0.33% | 99.67% |
| Autospy (N=300) | Hybrid (SSE+HE) | Hẹp (3 từ AND) | 0.0010 | 0.34 | 1/300 | 0.33% | 99.67% |
| Autospy (N=300) | Pure SSE | Vừa (2 từ AND) | 0.0032 | 0.37 | 14/300 | 4.67% | 95.33% |
| Autospy (N=300) | Hybrid (SSE+HE) | Vừa (2 từ AND) | 0.0850 | 0.42 | 2/300 | 0.67% | 99.33% |
| Autospy (N=300) | Pure SSE | Rộng (1 từ) | 0.0051 | 0.37 | 30/300 | 10.00% | 90.00% |
| Autospy (N=300) | Hybrid (SSE+HE) | Rộng (1 từ) | 0.3941 | 0.73 | 5/300 | 1.67% | 98.33% |
| Autospy (N=300) | Pure SSE | Toàn bộ OR | 0.0278 | 0.39 | 73/300 | 24.33% | 75.67% |
| Autospy (N=300) | Hybrid (SSE+HE) | Toàn bộ OR | 2.4390 | 2.78 | 26/300 | 8.67% | 91.33% |

### Ma trận kiểm chứng Rò rỉ thông tin (Leakage Profile Comparison)

| Tiêu chí bảo mật / Rò rỉ | Pure SSE | Pure HE | Hybrid (SSE + HE) |
|---|---|---|---|
| Niêm phong nội dung bản ghi trước phê duyệt | Có (AES-256) | Có (AES-256 / Bản mã HE) | **Có (AES-256 trong `vault.bin`)** |
| Độ phức tạp pha phân tích (`T_query`) | $\mathcal{O}(N)$ (rất nhanh) | $\mathcal{O}(N^2)$ (rất chậm) | **$\mathcal{O}(N + M^2), M \ll N$** |
| Search / Access Pattern Leakage | Có (khớp token HMAC) | Không (mù hoàn toàn) | Có ở tầng lọc thô SSE; **Ẩn ở tầng HE** |
| Rò rỉ nhãn phân cụm / đặc trưng nhạy cảm trước Stage 4 | Không hỗ trợ phân cụm mù (phải giải mã hết) | Không (`artifact_ids: []`) | **Không (`artifact_ids: []` trên bản mã $\mathbb{Z}_d$)** |
| Tối thiểu hóa giải mã đầu ra (Data Minimization) | Giải mã thừa Cụm $C'_2$ (nguy cơ thấp) | Giải mã thừa file ẩn giấu ngoài vụ án (lệch chủ đề) | **Cao nhất — Chặn cả 2 loại nhiễu, chỉ mở đúng $C'_1$** |

![Thí nghiệm 3](results/fig3_privacy_runtime_pareto.svg)
