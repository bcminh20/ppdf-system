# BÁO CÁO THỰC NGHIỆM BENCHMARK: RUNTIME & PRIVACY (100% AUTOPSY CORPUS)

- **Thời điểm chạy**: 2026-12-09 18:41:24
- **Môi trường phần cứng**: `Windows-11-10.0.26300-SP0` | Python `3.14.8` | `8` CPU threads
- **Nguồn dữ liệu**: **100% KetQua/Autospy (autopsy.db: PC, rm#1, RM#2)** — trích xuất được `859` bản ghi thực tế từ `autopsy.db` trong `0.4986s` (dùng tập lồng nhau `300` bản ghi độc nhất cho benchmark, trong đó có `14` bản ghi khớp `secret_project AND proposal`).
- **Tham số mật mã dùng chung**: Lattice HE `n = 8`, `t = 128-bit`, `bit_width = 8`, `q = 2`; `T_keygen = 0.0885s`.

> **Lưu ý phân pha thời gian:** Hệ thống tách bạch rõ **One-Time Ingestion Setup (`T_setup`)** (mã hóa kho `vault.bin`, lập chỉ mục HMAC `tags.bin`, và HE Algorithm 2 chạy 1 lần lúc niêm phong) và **Per-Query Analytics & Decryption (`T_query = T_analytics + T_decrypt`)** (thời gian chạy cho mỗi truy vấn điều tra).

---

## 1. Thí nghiệm 1: Đối sánh trên dữ liệu thật `KetQua/Autospy` ($N = 150$, trung bình 5 lần truy vấn)

| Mô hình | Setup 1 lần `T_setup` (s) | Analytics `T_ana` (s) | Decrypt `T_dec` (s) | **`T_query` (s)** | Query Speedup vs Pure HE | Tổng `T_total` (s) | Cặp mạch HE | Bản ghi giải mã | Exposure Rate (%) | Privacy Preservation (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Pure SSE (OR)** | 0.267 | 0.0284 | 0.0127 | **0.0411 ± 0.0102** | **577.89x** | 0.308 | 0 | 44/150 | **29.33%** | **70.67%** |
| **Pure SSE (AND)** | 0.267 | 0.0030 | 0.0040 | **0.0070 ± 0.0012** | **3393.04x** | 0.274 | 0 | 14/150 | **9.33%** | **90.67%** |
| **Pure HE** | 0.266 | 22.2232 | 1.5281 | **23.7513 ± 1.3483** | **1.0x** | 24.017 | 11,175 | 99/150 | **66.00%** | **34.00%** |
| **Hybrid (SSE + HE)** | 0.184 | 0.1789 | 0.0160 | **0.1950 ± 0.0031** | **121.8x** | 0.379 | 91 | 2/150 | **1.33%** | **98.67%** |

### Kết luận chính từ Thí nghiệm 1
- **Về hiệu năng truy vấn (`T_query`) & tổng thời gian (`T_total`):** Nhờ SSE thu hẹp từ `150` xuống chỉ còn `14` ứng viên trước khi chạy Algorithm 3 (`91` cặp mạch thay vì `11,175` cặp), **Hybrid nhanh hơn Pure HE `121.8x` ở pha truy vấn** (`0.1950s` so với `23.7513s`) và nhanh hơn cả về **tổng thời gian End-to-End `T_total` (`63.32x`)** (`0.379s` so với `24.017s`).
- **Về chi phí Setup ban đầu (`T_setup`):** Nhờ Bước 2.1 lọc OR loại bỏ ngay `106/150` bản ghi không liên quan trước khi lập chỉ mục HMAC, `T_setup` của Hybrid chỉ còn **`0.184s`** (giảm đáng kể so với `0.267s` của Pure SSE).
- **Về quyền riêng tư (Lợi thế kép của Hybrid):** Hybrid chỉ giải mã đúng Cụm nguy cơ cao $C'_1$ (`2/150` bản ghi = **`1.33%`**): giảm **`85.7%`** so với Pure SSE (AND) (`14` bản ghi), giảm **`95.5%`** so với Pure SSE (OR) (`44` bản ghi), và giảm **`98.0%`** so với Pure HE (`99` bản ghi bị mở nhầm do Pure HE không có bộ lọc từ khóa nên gom cả các file orphan/đổi đuôi không chứa từ khóa vụ án vào $C'_1$).
- **Kiểm chứng rò rỉ (Leakage Audit):** Toàn bộ chạy thực nghiệm ghi nhận `pre_stage4_plaintext = 0` và `stage3_membership_leak = 0`.

![Thí nghiệm 1](results/fig1_runtime_privacy_e2e.svg)

---

## 2. Thí nghiệm 2: Khả năng mở rộng theo quy mô dữ liệu ($N$) và độ chọn lọc ($\sigma$)

### 2a. Scalability theo tổng số bản ghi $N \in \{25 \dots 300\}$ (Lấy mẫu lồng nhau trên `KetQua/Autospy`)

| $N$ | Pure SSE `T_query` (s) | Pure HE `T_query` (s) | Pure HE `T_total` (s) | Cặp HE (Pure HE) | Hybrid `T_query` (s) | Hybrid `T_total` (s) | Cặp HE (Hybrid) | Query Speedup | Total Speedup |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 25 | 0.0122 | 0.649 | 0.69 | 300 | **0.1981** | **0.27** | 91 | **3.28x** | **2.58x** |
| 50 | 0.0123 | 2.560 | 2.64 | 1,225 | **0.2003** | **0.30** | 91 | **12.78x** | **8.73x** |
| 100 | 0.0109 | 10.153 | 10.34 | 4,950 | **0.1944** | **0.33** | 91 | **52.23x** | **30.89x** |
| 150 | 0.0278 | 23.222 | 23.49 | 11,175 | **0.2325** | **0.42** | 91 | **99.88x** | **56.35x** |
| 200 | 0.0252 | 41.648 | 42.00 | 19,900 | **0.2095** | **0.44** | 91 | **198.8x** | **95.27x** |
| 300 | 0.0332 | 98.534 | 99.06 | 44,850 | **0.2105** | **0.52** | 91 | **468.09x** | **191.26x** |

### 2b. Độ nhạy theo độ chọn lọc truy vấn $\sigma = M / N$ (tại $N = 200$)

| Số bản ghi vào HE ($M$) | $\sigma$ (%) | Cặp mạch HE | Hybrid `T_query` (s) | Pure HE `T_query` Baseline (s) | Query Speedup vs Pure HE |
|---:|---:|---:|---:|---:|---:|
| 10/200 | 5.0% | 45 | **0.1032** | 41.648 | **403.57x** |
| 20/200 | 10.0% | 190 | **0.3981** | 41.648 | **104.62x** |
| 50/200 | 25.0% | 1,225 | **2.5926** | 41.648 | **16.06x** |
| 100/200 | 50.0% | 4,950 | **10.5476** | 41.648 | **3.95x** |
| 150/200 | 75.0% | 11,175 | **23.7591** | 41.648 | **1.75x** |
| 200/200 | 100.0% | 19,900 | **42.8223** | 41.648 | **0.97x** |

### Kết luận chính từ Thí nghiệm 2
- Khi quy mô tăng lên **$N = 300$**, `T_query` của **Pure HE bùng nổ theo parabol $\mathcal{O}(N^2)$ lên `98.53s`** (`44,850` cặp mạch), trong khi **Hybrid giữ ổn định quanh `0.210s`** — đạt **tốc độ truy vấn nhanh hơn `468.09x`** và **End-to-End nhanh hơn `191.26x`**.
- Trong vùng điều tra thực tế ($\sigma \le 25\%$), Hybrid luôn giữ lợi thế tốc độ áp đảo; chỉ khi $\sigma \to 100\%$ (trường hợp biên 100% file đều trúng từ khóa) thì `T_query` của Hybrid mới tiệm cận Pure HE.

![Thí nghiệm 2](results/fig2_scalability_selectivity.svg)

---

## 3. Thí nghiệm 3: Phân tích đánh đổi Privacy – Runtime (Pareto) & Bảng Leakage Profile

| Tập dữ liệu | Mô hình | Mức độ truy vấn | `T_query` (s) | `T_total` (s) | Bản ghi giải mã | Exposure Rate (%) | Privacy Preservation (%) |
|---|---|---|---:|---:|---:|---:|---:|
| Autospy (N=150) | Pure HE | Không lọc (Pure HE) | 23.7513 | 24.02 | 99/150 | 66.00% | 34.00% |
| Autospy (N=150) | Pure SSE | Hẹp (3 từ AND) | 0.0046 | 0.27 | 1/150 | 0.67% | 99.33% |
| Autospy (N=150) | Hybrid (SSE+HE) | Hẹp (3 từ AND) | 0.0021 | 0.19 | 1/150 | 0.67% | 99.33% |
| Autospy (N=150) | Pure SSE | Vừa (2 từ AND) | 0.0063 | 0.27 | 14/150 | 9.33% | 90.67% |
| Autospy (N=150) | Hybrid (SSE+HE) | Vừa (2 từ AND) | 0.1929 | 0.38 | 2/150 | 1.33% | 98.67% |
| Autospy (N=150) | Pure SSE | Rộng (1 từ) | 0.0071 | 0.27 | 20/150 | 13.33% | 86.67% |
| Autospy (N=150) | Hybrid (SSE+HE) | Rộng (1 từ) | 0.4000 | 0.58 | 3/150 | 2.00% | 98.00% |
| Autospy (N=150) | Pure SSE | Toàn bộ OR | 0.0386 | 0.31 | 44/150 | 29.33% | 70.67% |
| Autospy (N=150) | Hybrid (SSE+HE) | Toàn bộ OR | 2.0579 | 2.24 | 12/150 | 8.00% | 92.00% |
| Autospy (N=300) | Pure HE | Không lọc (Pure HE) | 98.5335 | 99.06 | 220/300 | 73.33% | 26.67% |
| Autospy (N=300) | Pure SSE | Hẹp (3 từ AND) | 0.0084 | 0.48 | 1/300 | 0.33% | 99.67% |
| Autospy (N=300) | Hybrid (SSE+HE) | Hẹp (3 từ AND) | 0.0028 | 0.31 | 1/300 | 0.33% | 99.67% |
| Autospy (N=300) | Pure SSE | Vừa (2 từ AND) | 0.0081 | 0.48 | 14/300 | 4.67% | 95.33% |
| Autospy (N=300) | Hybrid (SSE+HE) | Vừa (2 từ AND) | 0.1927 | 0.50 | 2/300 | 0.67% | 99.33% |
| Autospy (N=300) | Pure SSE | Rộng (1 từ) | 0.0102 | 0.48 | 30/300 | 10.00% | 90.00% |
| Autospy (N=300) | Hybrid (SSE+HE) | Rộng (1 từ) | 0.8966 | 1.20 | 6/300 | 2.00% | 98.00% |
| Autospy (N=300) | Pure SSE | Toàn bộ OR | 0.0658 | 0.54 | 73/300 | 24.33% | 75.67% |
| Autospy (N=300) | Hybrid (SSE+HE) | Toàn bộ OR | 5.6960 | 6.00 | 28/300 | 9.33% | 90.67% |

### Ma trận kiểm chứng Rò rỉ thông tin (Leakage Profile Comparison)

| Tiêu chí bảo mật / Rò rỉ | Pure SSE | Pure HE | Hybrid (SSE + HE) |
|---|---|---|---|
| Niêm phong nội dung bản ghi trước phê duyệt | Có (AES-256) | Có (AES-256 / Bản mã HE) | **Có (AES-256 trong `vault.bin`)** |
| Độ phức tạp pha phân tích (`T_query`) | $\mathcal{O}(N)$ (rất nhanh) | $\mathcal{O}(N^2)$ (rất chậm) | **$\mathcal{O}(N + M^2), M \ll N$** |
| Search / Access Pattern Leakage | Có (khớp token HMAC) | Không (mù hoàn toàn) | Có ở tầng lọc thô SSE; **Ẩn ở tầng HE** |
| Rò rỉ nhãn phân cụm / đặc trưng nhạy cảm trước Stage 4 | Không hỗ trợ phân cụm mù (phải giải mã hết) | Không (`artifact_ids: []`) | **Không (`artifact_ids: []` trên bản mã $\mathbb{Z}_d$)** |
| Tối thiểu hóa giải mã đầu ra (Data Minimization) | Giải mã thừa Cụm $C'_2$ (nguy cơ thấp) | Giải mã thừa file ẩn giấu ngoài vụ án (lệch chủ đề) | **Cao nhất — Chặn cả 2 loại nhiễu, chỉ mở đúng $C'_1$** |

![Thí nghiệm 3](results/fig3_privacy_runtime_pareto.svg)
