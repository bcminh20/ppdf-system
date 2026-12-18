Khi chạy hệ thống Hybrid PPDF trên bộ dữ liệu nhóm bạn đã trích xuất, mục tiêu không chỉ là tìm ra các file phạm tội (**True Positives**) để giải mã ở Stage 4, mà còn phải chứng minh hệ thống **loại bỏ được hoàn toàn** các file cá nhân không liên quan (**True Negatives**) để bảo vệ quyền riêng tư.

  

### 1. Các file bằng chứng chính BẮT BUỘC phải tìm ra (Cụm Nguy hiểm Cao)

Hệ thống cần lọc qua 2 vòng từ khóa (SSE) và gom vào cụm ưu tiên giải mã (K-Means HE) 4 nhóm file cốt lõi sau:

  

|**Nhóm bằng chứng**|**Media**|**Các file / Thư mục mục tiêu cần tìm ra**|**Ý nghĩa chứng minh trong vụ án**|
|---|---|---|---|
|**Liên lạc & Thông đồng**|`PC`|`emails.csv`, các file trong `EmailNguon/`|Chứng minh nghi phạm trao đổi với đối thủ (`spy.conspirator@nist.gov`), gửi file mẫu bị đổi tên (`space_and_earth.mp4`) và gửi link Google Drive.|
|**Rò rỉ qua Đám mây**|`PC`|`sync_log.log`|Ghi nhận dấu vết đồng bộ, tải lên và xóa 2 file mật bị đổi đuôi (`happy_holiday.jpg`, `do_u_wanna_build_a_snow_man.mp3`) qua Google Drive cá nhân.|
|**Nguồn tài liệu mật gốc**|`RM1`|Các file trong `Secret Project Data/` (`[secret_project]_proposal.docx`, `[secret_project]_design_concept.ppt`, `[secret_project]_detailed_design.pptx`, `[secret_project]_revised_points.ppt`, `[secret_project]_detailed_proposal.docx`)|Xác định tập tài liệu gốc của công ty bị truy cập và sao chép trái phép từ USB được cấp phép.|
|**Tẩu tán & Che giấu (Anti-forensics)**|`RM2`|• Các file trong `$OrphanFiles/` thuộc 5 thư mục mật: `design`, `PRICIN~1`, `progress`, `proposal`, `TECHNI~1`<br><br>  <br>  <br><br>• Các file trong `$OrphanFiles_đổi đuôi/` (như `new_years_day.jpg`, `my_friends.svg`, `my_smartphone.png`...)<br><br>  <br>  <br><br>• Các file `-slack` có chứa mảnh dữ liệu dự án mật|Bằng chứng mạnh nhất (trọng số đặc trưng cao nhất khi chạy K-Means HE): chứng minh nghi phạm đã chép tài liệu mật ra USB cá nhân, đổi đuôi giả mạo và xóa/format để qua mặt cổng an ninh.|

### 2. Các file cá nhân BẮT BUỘC phải loại bỏ (Chứng minh tính Privacy-Preserving)

Để bảo vệ lập luận rằng hệ thống PPDF thực sự bảo vệ quyền riêng tư, kết quả sau Stage 2 (lọc OR) và Stage 4 (giải mã) **tuyệt đối không được chứa** các file ảnh cá nhân và file hệ thống vô hại nằm trong `RM2/$OrphanFiles/`:

  

- `amalfi.bmp`, `barn.gif`, `blini.gif`, `boudicca.bmp`, `cactus.png`, `cave.png`, `CUTTY-~1.JPG`, `eggs.gif`
    
- `desktop.ini`
    

_(Lưu ý: Riêng các file `-slack` đi kèm những ảnh này như `amalfi.bmp-slack`, `barn.gif-slack`... chỉ được đưa vào tập kết quả nếu bên trong slack space thực sự có chứa chuỗi khớp với từ khóa dự án mật, còn bản thân file ảnh gốc vẫn phải bị loại bỏ)._

  

### 3. Cách kiểm chứng kết quả (Ground-Truth Verification)

Sau khi chạy xong Stage 4 và giải mã ra danh sách file cuối cùng, nhóm dùng trực tiếp 2 file đối chiếu đã xuất sẵn từ Autopsy để tính độ chính xác (**Precision / Recall**):

  

- Đối chiếu các file tài liệu mật tìm được với **`hits_secret_project.csv`**.
    
- Đối chiếu các mảnh dữ liệu ẩn tìm được trong vùng slack với **`hits_secret_project_space.csv`**.
    

Nếu tập kết quả giải mã của PPDF khớp tối đa với 2 file CSV trên và không làm lộ bất kỳ ảnh cá nhân nào trong `RM2`, hệ thống của nhóm bạn đạt yêu cầu hoàn hảo cho cả hai mục tiêu: **điều tra chính xác** và **bảo vệ quyền riêng tư**.

  

Nhóm bạn có muốn chốt luôn danh sách từ khóa $F_{kywd}$ (vòng 1) và $S_{kywd}$ (vòng 2) cụ thể để đảm bảo quét trúng toàn bộ các file ở bảng trên mà không dính các file ảnh cá nhân không?