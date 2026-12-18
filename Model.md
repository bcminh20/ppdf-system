Dưới đây là sơ đồ luồng dữ liệu (Data Pipeline) và ví dụ minh họa bằng con số cụ thể dựa trên chính các file mock data nhóm bạn đã trích xuất từ bộ NIST (`PC`, `RM1`, `RM2`) để cả 4 thành viên hình dung rõ cách **SSE** và **HE** phối hợp với nhau.
### 1. Sơ đồ Kiến trúc Luồng Dữ liệu (Hybrid PPDF: SSE + HE)

Plaintext

```
[DỮ LIỆU GỐC TRÍCH XUẤT TỪ AUTOPSY: U_D] (PC, RM1, RM2)
   │  (Bao gồm: emails.csv, Secret Project Data, $OrphanFiles_đổi đuôi, barn.gif, cave.png...)
   ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ GIAI ĐOẠN 1 & 2: KHỞI TẠO KHÓA, LỌC SƠ BỘ & MÃ HÓA KÉP                    │
│                                                                           │
│  [Bước 2.1] Lọc từ khóa vòng 1 (Disjunctive Search - OR): F_kywd          │
│     • Điều kiện: Chứa "secret" HOẶC "pricing" HOẶC "proposal"             │
│     ├─► File KHÔNG khớp (barn.gif, cave.png, eggs.gif)                    │
│     │     ──► [LOẠI BỎ NGAY] -> Bảo vệ quyền riêng tư 100%                │
│     │                                                                     │
│     └─► File KHỚP (Cr_kw): Giả sử lọc ra được 3 file (F1, F2, F3)         │
│           │                                                               │
│           ├─────────────────────────────┬─────────────────────────────────┤
│           ▼ (Nhánh Văn bản - SSE)       ▼ (Nhánh Số học - HE)             │
│  [Bước 2.2a] Tạo Index & Mã hóa File   [Bước 2.2b] Trích xuất & Mã hóa HE │
│   • Băm từ khóa bằng HMAC(K_SSE, w)     • Chấm điểm đặc trưng mỗi file:   │
│     để tạo Encrypted Inverted Index.      V_i = [Số_từ_khóa, Điểm_ẩn_giấu]│
│   • Mã hóa nội dung F1, F2, F3          • Mã hóa V_i bằng Pub_key (d, r)  │
│     bằng AES (K_AES).                     (Algorithm 2) -> Bản mã Cr'_kw  │
└───────────┼─────────────────────────────┼─────────────────────────────────┘
            │                             │
            ▼                             ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ GIAI ĐOẠN 3: TRUY VẤN TỪ KHÓA (SSE) & PHÂN CỤM ĐỒNG HÌNH (HE)             │
│ (Toàn bộ quá trình diễn ra trên dữ liệu đã mã hóa - Ciphertext)           │
│                                                                           │
│  [Bước 3.1] Lọc tinh bằng SSE (Conjunctive Search - AND): S_kywd          │
│     • Điều tra viên tìm: "secret" VÀ "pricing"                            │
│     • Tạo Trapdoor: T1 = HMAC("secret"), T2 = HMAC("pricing")             │
│     • Tra bảng Encrypted Index ──► Tìm ra tập giao: F1 và F3 (Crv'_kw)    │
│     • (File F2 bị loại vì chỉ chứa 1 từ khóa)                             │
│                                                                           │
│  [Bước 3.2] Phân cụm K-Means trên bản mã HE (Algorithm 3):                │
│     • Chỉ lấy vector mã hóa HE của F1 và F3 đưa vào K-Means (q = 2 cụm)   │
│     • Tính khoảng cách trên bản mã ──► Chia thành:                        │
│         + Cụm C'_1 (Mức độ nghi vấn CAO - Dấu vết cố tình che giấu)       │
│         + Cụm C'_2 (Mức độ nghi vấn THẤP - File liên quan thông thường)   │
└─────────────────────────────────────────┼─────────────────────────────────┘
                                          │
                                          ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ GIAI ĐOẠN 4: GIẢI MÃ CÓ CHỌN LỌC & TRÌNH BÀY BẰNG CHỨNG                   │
│                                                                           │
│  [Bước 4.1] Giải mã kết quả phân cụm bằng Pri_key (Algorithm 4):          │
│     • Mở khóa C'_1, C'_2 ──► Biết được F3 thuộc Cụm 1 (Nguy hiểm nhất)    │
│                                                                           │
│  [Bước 4.2] Giải mã nội dung file bằng chứng (K_AES):                     │
│     • Chỉ giải mã nội dung file F3 ($OrphanFiles_đổi đuôi) để trình bày!  │
└───────────────────────────────────────────────────────────────────────────┘
```

### 2. Ví dụ Minh họa Trực quan bằng Dữ liệu Thật của Nhóm

Giả sử trong thư mục `mock_data` của nhóm có **5 file** tiêu biểu lấy từ ảnh chụp màn hình của bạn:

  

- `F1`: `PC/emails.csv` (Chứa từ khóa: `"secret"`, `"pricing"`, `"drive"`)
    
      
    
- `F2`: `RM1/Secret Project Data/proposal.doc` (Chứa từ khóa: `"secret"`, `"proposal"`)
    
      
    
- `F3`: `RM2/$OrphanFiles_đổi đuôi/PRICIN~1.bak` (Chứa từ khóa: `"secret"`, `"pricing"`, nằm trong vùng xóa/đổi đuôi)
    
      
    
- `F4`: `RM2/barn.gif` (Ảnh cá nhân, không chứa từ khóa)
    
      
    
- `F5`: `RM2/cactus.png` (Ảnh cá nhân, không chứa từ khóa)
    
      
    

#### Chuyện gì xảy ra qua từng bước?

**1. Khi chạy Lọc sơ bộ (Stage 2 - Disjunctive Search OR):**

  

- Bộ từ khóa đầu tiên $F_{kywd} = \{\text{"secret"}, \text{"pricing"}, \text{"proposal"}\}$.
    
      
    
- Hệ thống quét qua 5 file: **`F4` (`barn.gif`) và `F5` (`cactus.png`) bị loại ngay lập tức**. Điều tra viên hoàn toàn không thu thập hay chạm vào 2 bức ảnh cá nhân này.
    
      
    
- Còn lại tập $Cr_{kw} = \{F1, F2, F3\}$ được đưa đi mã hóa.
    
      
    

**2. Khi Mã hóa Kép (Stage 2 - SSE & HE Encryption):**

  

- **Bảng Encrypted Index (do SSE tạo bằng HMAC):**
    
    Điều tra viên hoặc Cloud nhìn vào bảng này chỉ thấy các chuỗi băm vô nghĩa, không biết từ khóa thật là gì:
    
      
    
    |**Search Token (HMAC của từ khóa)**|**Danh sách File ID chứa từ khóa**|
    |---|---|
    |`0x8f3a...` _( đại diện cho "secret" )_|`[F1, F2, F3]`|
    |`0x4b1c...` _( đại diện cho "pricing" )_|`[F1, F3]`|
    |`0x9d2e...` _( đại diện cho "proposal" )_|`[F2]`|
    
- **Bảng Vector Đặc trưng (do HE mã hóa bằng Algorithm 2):** Thành viên 3 & 4 thiết lập quy tắc chấm điểm cho mỗi file dựa trên 2 đặc trưng số nguyên: `[Tổng số lần xuất hiện từ khóa, Điểm bất thường về vị trí lưu trữ]` (Ví dụ: Nằm ở PC = 1 điểm; nằm ở USB RM1 = 5 điểm; nằm ở vùng `$OrphanFiles_đổi đuôi` hoặc `-slack` = 10 điểm):
    
      
    
    |**File ID**|**Vector Gốc (Plaintext ∈Z)**|**Sau khi qua Algorithm 2 của HE (Crkw′​)**|
    |---|---|---|
    |**F1**|`[15, 1]` _(15 lần khớp, nằm trên PC)_|`[Enc(15), Enc(1)]` $\rightarrow$ `[849201, 391024]`|
    |**F2**|`[8, 5]` _(8 lần khớp, nằm trên USB 1)_|`[Enc(8), Enc(5)]` $\rightarrow$ `[192834, 748291]`|
    |**F3**|`[42, 10]` _(42 lần khớp, bị xóa & đổi đuôi)_|`[Enc(42), Enc(10)]` $\rightarrow$ `[561920, 918273]`|
    

**3. Khi Truy vấn & Phân cụm (Stage 3 - SSE Search & HE K-Means):**

  

- **Bước 3.1 (Lọc AND bằng SSE):** Điều tra viên muốn tìm tài liệu vừa thuộc dự án mật (`"secret"`) vừa liên quan đến bảng giá (`"pricing"`).
    
      
    - Hệ thống băm 2 từ này ra `0x8f3a...` và `0x4b1c...`, đối chiếu bảng Index bên trên:
        
          
        
    - `[F1, F2, F3]` $\cap$ `[F1, F3]` $=$ **`[F1, F3]`** (Loại được `F2` mà không cần giải mã).
        
          
        
- **Bước 3.2 (Chạy K-Means bằng HE - Algorithm 3):**
    
      
    - Hệ thống lấy 2 vector đang bị mã hóa của `F1` (`[849201, 391024]`) và `F3` (`[561920, 918273]`) đưa vào thuật toán K-Means để phân loại mức độ nghiêm trọng.
        
          
        
    - Nhờ tính chất đồng hình (cộng/trừ trên bản mã tương đương cộng/trừ trên bản rõ), thuật toán K-Means tự động tách `F3` vào **Cụm Nguy hiểm Cao ($c'_1$)** (do có chỉ số ẩn giấu và số lượng từ khóa vượt trội) và `F1` vào **Cụm Liên quan Thứ cấp ($c'_2$)**.
        
          
        

**4. Khi Giải mã & Kết luận (Stage 4 - Decryption):**

  

- Điều tra viên dùng khóa bí mật $Pri_{key}$ giải mã nhãn cụm (Algorithm 4), thấy **`F3` (`RM2/$OrphanFiles_đổi đuôi/PRICIN~1.bak`)** nằm đầu bảng cảnh báo đỏ.
    
      
    
- Lúc này, Điều tra viên mới dùng khóa AES mở duy nhất file `F3` ra để lấy bằng chứng thép buộc tội nghi phạm, giữ nguyên tính bí mật cho các file còn lại.
