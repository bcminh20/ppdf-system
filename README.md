# PPDF Hybrid System (HE + SSE)
## Privacy-Preserving Digital Forensics Framework

Hệ thống điều tra pháp chứng số bảo toàn quyền riêng tư kết hợp **Searchable Symmetric Encryption (SSE)** và **Homomorphic Encryption (HE)** theo bài báo khoa học:
> T. B. Ogunseyi & O. M. Adedayo, *"Cryptographic Techniques for Data Privacy in Digital Forensics"*, **IEEE Access**, vol. 11, pp. 142392–142408, 2023. DOI: [10.1109/ACCESS.2023.3343360](https://doi.org/10.1109/ACCESS.2023.3343360).

---

## 1. Sơ đồ Luồng Dữ liệu (4 Giai đoạn)

```text
[DỮ LIỆU GỐC TRÍCH XUẤT TỪ AUTOPSY: U_D] (PC, RM1, RM2)
   │ (Khử trùng lặp theo từng thiết bị (source, sha256) — giữ nguyên bản RM1 & RM2 độc lập)
   ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ GIAI ĐOẠN 1 & 2: KHỞI TẠO KHÓA, LỌC SƠ BỘ OR & MÃ HÓA KÉP                 │
│                                                                           │
│  [Stage 1] Sinh khóa tách biệt (Algorithm 1 + Key Separation):            │
│     • HE Pub_key (d, r) -> public_key.json | HE Pri_key (w_i lẻ) -> .env  │
│     • K_SSE -> sse_search.key (tạo index/trapdoor) | K_AES -> .env        │
│                                                                           │
│  [Bước 2.1] Lọc từ khóa vòng 1 (Disjunctive Search - OR) trước mã hóa:    │
│     ├─► File KHÔNG khớp (barn.gif, cave.png, eggs.gif...)                 │
│     │     ──► [LOẠI BỎ NGAY] (0 byte vào vault.bin, 0 text ra đĩa)        │
│     └─► File KHỚP (Cr_kw): đưa sang mã hóa kép theo hai nhánh             │
│           ├─────────────────────────────┬─────────────────────────────────┤
│           ▼ (Nhánh Văn bản - SSE)       ▼ (Nhánh Số học - HE)             │
│  [Bước 2.2a] Index Mù & AES Vault      [Bước 2.2b] Đặc trưng & HE Alg 2   │
│   • Băm n-gram bằng HMAC(K_SSE, w)      • V_i = [Số_từ_khóa, Điểm_ẩn]     │
│     tạo Blind Index (tags.bin).         • Mã hóa bit-slice (Pub_key)      │
│   • Niêm phong file bằng AES-256-GCM      ──► Cr_kwt_prime.json           │
│     (K_AES) vào vault.bin (0 giải mã).  • Cầu nối mù handle ↔ bản mã HE:  │
│                                           Cr_kwt_by_handle.json           │
└───────────┼─────────────────────────────┼─────────────────────────────────┘
            │                             │
            ▼                             ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ GIAI ĐOẠN 3: TRUY VẤN MÙ (SSE) & MẠCH ĐỒNG HÌNH (HE) — MÙ 100%            │
│ (Không đọc audit/features.json, không chạm .env hay K_AES, không giải mã) │
│                                                                           │
│  [Bước 3.1] Lọc tinh mù bằng SSE (Conjunctive Search - AND, --keywords):  │
│     • Băm từ khóa bằng K_SSE thành Trapdoor                               │
│     • Tra tags.bin ──► Trả về danh sách blind handle thỏa AND (Crv'_kw)   │
│                                                                           │
│  [Bước 3.2] Đánh giá Mạch Đồng hình trên Z_d (Algorithm 3):               │
│     • Chỉ lấy bản mã HE của các handle khớp AND từ Cr_kwt_by_handle.json  │
│     • Chạy mạch XOR/AND/Kogge-Stone (|V_i - V_j|) & so sánh GT bằng Pub.d │
│     • Xuất encrypted_clusters.json (artifact_ids: [] — chưa lộ phân cụm)  │
└─────────────────────────────────────────┼─────────────────────────────────┘
                                          │
                                          ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ GIAI ĐOẠN 4: GIẢI MÃ CÓ CHỌN LỌC & TRÌNH BÀY BẰNG CHỨNG                   │
│                                                                           │
│  [Bước 4.1] Giải mã & Kiểm chứng chéo bằng Pri_key (Algorithm 4):         │
│     • Dùng w_i giải mã chính xác V_i và kiểm chứng mạch |V_i - V_j|       │
│     • Phân cụm K-Means xác định:                                          │
│         + Cụm C'_1: HIGH SUSPICION (Nguy cơ cao nhất / Che giấu, đổi đuôi)│
│         + Cụm C'_2: LOW / MODERATE SUSPICION (Tài liệu gốc không che giấu)│
│                                                                           │
│  [Bước 4.2] Giải mã Chọn lọc từ vault.bin bằng K_AES:                     │
│     • CHỈ giải mã các file thuộc Cụm C'_1 ra selective_evidence/          │
│     • Toàn bộ Cụm C'_2 (SEALED_IN_VAULT) và file khác giữ nguyên niêm phong│
└───────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Các lệnh thực thi từng giai đoạn

```powershell
# 1. Kiểm thử toàn bộ 27 unit & integration tests
.\run.ps1 test
# (hoặc: .\.venv\Scripts\python ppdf_main.py test)

# 2. Giai đoạn 1: Sinh khóa HE (Pub_key, Pri_key), K_SSE (sse_search.key) và K_AES (.env)
.\run.ps1 stage1 --overwrite
# (hỗ trợ cả alias: .\run.ps1 keygen --overwrite)

# 3. Giai đoạn 2: Lọc sơ bộ OR (2.1) + Lập chỉ mục SSE/Vault (2.2a) + Mã hóa đặc trưng V_i (2.2b)
.\run.ps1 stage2 --evidence-dir "..\KetQua" --overwrite

# 4. Giai đoạn 3: Lọc AND mù (SSE 3.1) + Mạch đồng hình K-Means trên Z_d (HE Alg 3)
.\run.ps1 stage3 --evidence-dir "..\KetQua" --keywords "secret_project,proposal"
# Tuỳ chọn bổ sung: --mode conjunctive|disjunctive, --q-clusters 2, --verify (đối chứng học thuật)

# 5. Giai đoạn 4: Giải mã phân cụm (HE Alg 4) + Giải mã chọn lọc file Cụm C'_1 (AES-256)
.\run.ps1 stage4 --evidence-dir "..\KetQua"

# Hoặc: Chạy liên hoàn toàn bộ quy trình 4 giai đoạn từ đầu đến cuối
.\run.ps1 full --evidence-dir "..\KetQua" --keywords "secret_project,proposal" --overwrite
```

> Lưu ý: Có thể chạy trực tiếp bằng `.\.venv\Scripts\python ppdf_main.py ...` hoặc dùng launcher `.\run.ps1` (PowerShell) / `run.bat` (CMD).

---

## 3. Cấu trúc khóa & Ranh giới quyền riêng tư

| Thành phần / Tệp đầu ra | Vai trò trong PPDF | Ranh giới truy cập |
|---|---|---|
| `public_key.json` | Khóa công khai Lattice `(d, r)` | Công khai cho Stage 2 (Alg 2) và Stage 3 (Alg 3 qua `d`) |
| `sse_search.key` | Khóa tìm kiếm đối xứng `K_SSE` | Dùng tại Stage 2 (tạo `tags.bin` & `handle`) và Stage 3 (tạo Trapdoor) |
| `.env` | Chứa `PPDF_PRIVATE_KEY_W` (`Pri_key`) và `PPDF_AES_VAULT_KEY` (`K_AES`) | Niêm phong cục bộ (`0600`); Stage 3 tuyệt đối không đọc; chỉ mở ở Stage 4 (và `K_AES` lúc đóng gói vault Stage 2) |
| `outputs/sse_work/server/vault.bin` | Kho lưu trữ AES-256-GCM các file khớp OR (`Cr_kw`) | Giữ nguyên niêm phong toàn bộ file không thuộc Cụm `C'_1` |
| `outputs/sse_work/server/tags.bin`, `index.json` | Chỉ mục đảo mù HMAC-SHA256 | Stage 3 tra cứu mù không thấy tên file, đường dẫn hay nội dung |
| `outputs/he_stage2/share/Cr_kwt_by_handle.json` | Cầu nối mù `handle` ↔ bản mã bit-slice `Cr'_kwt` | Chỉ chứa mã `handle` hex và bản mã HE (0 chứa đường dẫn hay `V_i` bản rõ) |
| `outputs/sse_work/stage3/encrypted_clusters.json` | Kết quả mạch khoảng cách/so sánh đồng hình Stage 3 | `artifact_ids: []` trước Stage 4 — không rò rỉ danh sách thành viên cụm |
| `outputs/sse_work/results/selective_evidence/` | Chứng cứ gốc được cấp phép mở khóa AES ở Stage 4.2 | Chỉ chứa các file thuộc Cụm nguy cơ cao nhất `C'_1` |
| `outputs/sse_work/stage4/bao_cao_phap_chung_ppdf.md` | Báo cáo pháp chứng tổng hợp sau Stage 4 | Hiển thị file đã mở ở `C'_1` và trạng thái `SEALED_IN_VAULT` ở `C'_2` |

---

## 4. Tóm tắt các cơ chế mật mã & pháp chứng đã cài đặt

* **Thuật toán 1 (`ppdf/he/keygen.py`):** Sinh khóa trên vành đa thức cyclotomic $f(x) = x^n + 1$ với $n = 2^k$ (mặc định $n = 8, t = 128$), khôi phục đúng công thức truy hồi $w_{k+1} = [r \cdot w_k]_d$, bắt buộc $d$ lẻ và chọn hệ số $w_i$ lẻ nguyên tố cùng nhau với $d$ thỏa mãn biên nhiễu $\|a \times W\|_\infty < d/2$ để giải mã chính xác tuyệt đối.
* **Thuật toán 2 (`ppdf/he/encrypt.py`, `ppdf/he/extract_encrypt.py`):** Mã hóa bit-slice không dấu (8-bit LSB-first) cho vector đặc trưng $V_i = [\text{keyword\_count}, \text{concealment\_score}]$.
* **Thuật toán 3 & 4 (`ppdf/he/kmeans.py`):**
  * Stage 3 đánh giá mạch số học đồng hình thuần túy trên $\mathbb{Z}_d$ (`homomorphic_xor`, `homomorphic_and`, `homomorphic_not`, `homomorphic_mux`, bộ trừ song song Kogge-Stone `homomorphic_sub_unsigned`, `homomorphic_abs_diff`, và `homomorphic_gt`) bằng `PublicKey.d`.
  * Stage 4 dùng `Pri_key` giải mã từng bit $[c \cdot w_0]_d \bmod 2$, kiểm chứng chéo kết quả mạch đồng hình để phát hiện tràn nhiễu, và phân cụm xác định $C'_1$ / $C'_2$.
* **Chính xác hóa tìm kiếm & khử trùng lặp (`ppdf/sse/se/`):**
  * Khử trùng lặp theo từng thiết bị `(source_name, sha256)` trong `extractor.py` để không gộp nhầm bản sạch trên `RM1` với bản xóa/đổi đuôi cùng hash trên `RM2/$OrphanFiles`.
  * Hỗ trợ tham số `--keywords` tùy chọn cho tìm kiếm AND với chuẩn khớp exact whole-word (`literal=True, whole=True`), đồng bộ hoàn toàn với chỉ mục n-gram của SSE.
  * Tắt tự động giải mã sớm (`auto_release=False`) và không lưu text thô ra `extracted_text/` trong Stage 2–3.

---

## 5. Kết quả kiểm chứng mẫu trên bộ `KetQua`

Khi chạy lệnh toàn trình:
```powershell
.\.venv\Scripts\python ppdf_main.py full --evidence-dir "..\KetQua" --keywords "secret_project,proposal" --overwrite
```
* **Bước 2.1 (OR Filter):** Quét `54` tài liệu độc lập trên `PC`, `RM1`, `RM2` $\rightarrow$ giữ lại `29` tài liệu liên quan `Cr_kw`, loại bỏ ngay `25` file cá nhân không khớp trước khi đóng gói vào `vault.bin` (`0` file trong `results/released/` và `0` file trong `client/extracted_text/`).
* **Bước 3.1 & 3.2 (Blind AND + HE Alg 3):** Khoanh vùng được `7` handle mù khớp đồng thời `secret_project` VÀ `proposal`, đánh giá `21` cặp mạch đồng hình trên $\mathbb{Z}_d$.
* **Bước 4.1 & 4.2 (Algorithm 4 + Selective AES):**
  * **Cụm $C'_1$ (`HIGH SUSPICION - DELIBERATE CONCEALMENT`, 5 file `RM2/$OrphanFiles/...`, `V_i = [2, 5]`):** Tách chính xác 5 tài liệu bị xóa và đổi đuôi ngụy trang (`super_bowl.avi`, `diary_#2d.txt`, `new_year_calendar.one`, `a_gift_from_you.gif`, `landscape.png`) $\rightarrow$ giải mã chọn lọc vào `outputs/sse_work/results/selective_evidence/`.
  * **Cụm $C'_2$ (`LOW SUSPICION - ROUTINE / UNMODIFIED FILE`, 2 file gốc, `V_i = [3, 0]`):** Tiếp tục giữ nguyên niêm phong `SEALED_IN_VAULT` trong `vault.bin`.
