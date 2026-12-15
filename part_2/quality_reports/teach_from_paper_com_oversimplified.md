# Teaching Package: COM Oversimplified (with Kazuar & .NET Interop Bridge)
**Audience:** undergrad · **Budget:** 60 min (~30 slides) · **Date:** 2026-12-15
**Primary Source:** *COM Oversimplified: Understanding The Windows Technology Behind COM Hijacking, DCOM, and Modern Tradecraft* — Duncan Ochieng (Medium)
**Targeted Supplements (for Kazuar comprehension):** `An0nUD4Y/Offensive-COM` (`01-com-fundamentals.md`, §§4.1–4.2, §11 .NET Bridge, §13 Tooling) · James Forshaw, *Demystifying COM* (TROOPERS 17, Slides 8–15 for ABI/vtable intuition)

---

## 1. Lecture Outline
- **Motivation:** Một dòng lệnh tưởng chừng vô hại (`$excel = New-Object -ComObject Excel.Application`) làm thế nào tìm, khởi chạy và điều khiển một ứng dụng nằm ở tiến trình khác — và vì sao các nhóm APT (như Turla với backdoor Kazuar) lại chọn COM thay vì tạo tiến trình/service mới?
- **Setup:** Bài toán chuẩn hóa giao tiếp giữa các phần mềm trên Windows (Plugin ABI không phụ thuộc ngôn ngữ), mô hình "danh mục năng lực" (Capabilities), định danh `ProgID → CLSID` và cơ sở dữ liệu Registry `HKCR`.
- **Key Results (5 Core Mechanisms):** (R1) `HKCR = HKCU + HKLM` (Merged View), (R2) `InProcServer32` vs `LocalServer32` & COM SCM, (R3) Interfaces (`IUnknown` & `IDispatch`), (R4) Marshaling (Proxy/Stub) & Apartments (STA/MTA), (R5) DCOM/AppID & Cầu nối `.NET COM Interop` (`mscoree.dll` — chìa khóa đọc hiểu Kazuar).
- **Method:** Theo dấu (trace) một lời gọi COM từ đầu đến cuối (End-to-End Walkthrough) bằng công cụ phân tích tĩnh & động (`reg query`, PowerShell `Get-Member`, `OleViewDotNet`, ProcMon).
- **Takeaways:** COM không phải "lỗ hổng" mà là cơ chế tin cậy theo thiết kế của Windows; hiểu đúng 3 lớp (Interfaces – Communication – Execution) và quy tắc phân giải Registry giúp giải mã ngay lập tức COM Hijacking, DCOM Lateral Movement, LOTL (`Schedule.Service`), và cách Kazuar dùng `.NET COM Loader`.

---

## 2. Results Worth Presenting

### R1 — Registry là "cơ sở dữ liệu" của COM và `HKCR` là góc nhìn gộp ưu tiên User (`HKCU > HKLM`)
- **Statement:** Mọi lớp COM được định danh bằng 128-bit `CLSID` (và tên thân thiện `ProgID`). Khi kích hoạt, Windows tra cứu `HKEY_CLASSES_ROOT (HKCR)` — thực chất là bảng gộp giữa `HKCU\Software\Classes` (quyền user thường ghi được) và `HKLM\Software\Classes` (cần quyền Admin), trong đó **HKCU luôn ghi đè HKLM**.
- **Intuition:** Hãy tưởng tượng `HKLM` là danh bạ điện thoại chung của cả công ty, còn `HKCU` là tờ giấy ghi chú dán trên bàn làm việc của riêng bạn. Khi Windows gọi điện cho một dịch vụ, nó luôn nhìn tờ giấy trên bàn bạn trước. Nếu ai đó sửa số điện thoại trên tờ giấy đó, Windows sẽ gọi nhầm số mà không cần quyền sửa danh bạ công ty.
- **Breaks when:** Cơ chế nâng quyền UAC (Elevation Moniker) bắt buộc kiểm tra `HKLM` và từ chối `HKCU`; ngoài ra Registration-Free COM (SxS Manifest) có thể bỏ qua Registry hoàn toàn.

### R2 — `InProcServer32` (DLL) vs `LocalServer32` (EXE): Ranh giới tiến trình quyết định kiến trúc
- **Statement:** Trong khóa `HKCR\CLSID\{GUID}`, `InProcServer32` chỉ định một DLL được nạp trực tiếp vào tiến trình gọi (`LoadLibrary`), còn `LocalServer32` chỉ định một EXE được COM Service Control Manager (SCM — dịch vụ `rpcss.dll` / `DcomLaunch`) khởi chạy thành tiến trình riêng.
- **Intuition:** `InProcServer32` giống như mời đầu bếp vào thẳng nhà bạn nấu (nhanh, dùng chung không gian bộ nhớ, không cần giao tiếp liên tiến trình); `LocalServer32` giống như đặt đồ từ nhà hàng khác (an toàn tách biệt tiến trình, nhưng mọi yêu cầu phải đóng gói gửi qua lại).
- **Breaks when:** Kiến trúc 32-bit vs 64-bit không khớp (`WOW6432Node`) thì DLL in-process không thể nạp trực tiếp vào tiến trình khác bitness (phải dùng out-of-process hoặc `dllhost.exe` surrogate).

### R3 — COM xoay quanh *Interfaces* (`IUnknown` & `IDispatch`), không phải Object
- **Statement:** Mọi COM object chỉ có thể tương tác thông qua Interface (ở mức bộ nhớ là con trỏ tới `vtable` — bảng địa chỉ hàm). Mọi interface đều kế thừa `IUnknown` (`QueryInterface`, `AddRef`, `Release`). Ngôn ngữ script (PowerShell, VBScript) dùng thêm `IDispatch` (`GetIDsOfNames`, `Invoke`) để tìm và gọi hàm theo tên lúc chạy (late binding).
- **Intuition:** COM Object là một tòa nhà, còn Interface là các cánh cửa — mỗi cửa chỉ cho phép làm một nhóm việc nhất định. `IUnknown` là quầy lễ tân ("Tòa nhà này có cửa X không?", đếm số khách đang ở trong để biết lúc nào đóng cửa), còn `IDispatch` là phiên dịch viên cho phép PowerShell gọi tên chức năng bằng chuỗi văn bản.
- **Breaks when:** Nếu một COM object không hỗ trợ `IDispatch` (chỉ có custom vtable), PowerShell/VBScript sẽ không thể gọi trực tiếp bằng `New-Object -ComObject` mà cần C/C++ hoặc C# `[ComImport]` khai báo đúng bố cục vtable.

### R4 — Marshaling (Proxy/Stub) và Apartments (STA/MTA) giúp lời gọi xuyên ranh giới "có cảm giác như cục bộ"
- **Statement:** Vì mỗi tiến trình có không gian địa chỉ ảo riêng, con trỏ bộ nhớ của `excel.exe` vô nghĩa với `powershell.exe`. COM dùng **Proxy** (bên gọi) để tuần tự hóa yêu cầu (**Marshaling**), gửi qua `LRPC`/`RPC` tới **Stub** (bên server) để giải nén và thực thi. Để tránh xung đột đa luồng (race condition), **Apartments** (`STA` dùng hàng đợi thông điệp cửa sổ ẩn; `MTA` cho phép đa luồng tự đồng bộ) quy định luồng nào được chạm trực tiếp vào object.
- **Intuition:** Marshaling giống dịch vụ chuyển phát nhanh: thay vì đưa chìa khóa nhà (con trỏ RAM), bạn viết tờ hướng dẫn ("Mở cửa sổ = True"), bỏ phong bì (Proxy), shipper giao qua nhà bên kia (LRPC/RPC), người nhận mở phong bì làm theo (Stub). Còn STA giống quầy giao dịch chỉ có 1 nhân viên xếp hàng từng người một.
- **Breaks when:** Một luồng STA không chạy vòng lặp xử lý thông điệp (message pump) hoặc đang bị kẹt hộp thoại modal sẽ khiến lời gọi COM bị treo hoặc trả lỗi `Server Busy`.

### R5 — DCOM (COM qua mạng) & Cầu nối `.NET COM Interop` (`mscoree.dll`) — Chìa khóa hiểu Kazuar
- **Statement:** Thay `LRPC` bằng `RPC` (qua cổng `TCP/135` Endpoint Mapper + cổng động) và gắn thêm lớp quyền `AppID` (`LaunchPermission`, `AccessPermission`, `RunAs`) ta có **DCOM**. Tương tự, với `.NET COM Interop`, một thư viện C#/.NET có thể đóng giả COM Server bằng cách đặt `InProcServer32 = mscoree.dll` kèm metadata `Class`/`Assembly`/`CodeBase` (qua CCW/RCW).
- **Intuition:** DCOM không phải công nghệ mới — chỉ là shipper đi qua mạng LAN thay vì đi bộ sang nhà kế bên. Còn `.NET COM Interop` giống một "ổ cắm chuyển đổi" (`mscoree.dll`): Windows tưởng đang nạp một COM DLL truyền thống, nhưng thực chất lại khởi động .NET CLR để chạy mã C# (đây chính là cách loader của Kazuar hoạt động trong bộ nhớ).
- **Breaks when:** DCOM yêu cầu `AppID` hợp lệ, quyền xác thực (từ bản vá CVE-2021-26414 bắt buộc tối thiểu `PKT_INTEGRITY`), và tường lửa mở cổng RPC; còn `.NET COM` phụ thuộc vào phiên bản CLR (`RuntimeVersion`) có sẵn trên máy.

---

## 3. Slide Skeleton (→ `/create-lecture`)

| # | Title | Content note | Figure/diagram |
|---|---|---|---|
| 1 | Title: Giải mã Windows COM | Từ 1 dòng PowerShell đến kiến trúc cốt lõi của Windows & phân tích mã độc | Sơ đồ tổng quan 1 lệnh → 5 lớp COM |
| 2 | Câu hỏi mở đầu | `$excel = New-Object -ComObject Excel.Application` — 4 câu hỏi tưởng đơn giản | Code block PowerShell + 4 dấu chấm hỏi |
| 3 | Bài toán COM ra đời để giải quyết | Tái sử dụng tính năng giữa mọi ngôn ngữ (C/C++/VB/.NET/PS) không viết lại từ đầu | So sánh: Không có COM (mỗi app 1 kiểu) vs Có COM (1 chuẩn chung) |
| 4 | Tư duy COM như "Danh mục năng lực" | `Excel.Application`, `Shell.Application`, `Schedule.Service` — xin năng lực, không xin file | Bảng mapping: Nhu cầu → ProgID |
| 5 | Chuyển cảnh: Act 1 → Tìm kiếm & Định danh | Windows tìm thấy Excel ở đâu? | Transition slide |
| 6 | ProgID và CLSID | Tên cho người (`Excel.Application`) vs định danh 128-bit cho máy (`{00024500-...}`) | Sơ đồ chuỗi `ProgID → CLSID → HKCR\CLSID` |
| 7 | Cơ sở dữ liệu Registry: `HKCR` là ảo ảnh | `HKCR = HKCU\Software\Classes + HKLM\Software\Classes` — **HKCU luôn thắng** | Biểu đồ 2 lớp chồng nhau (HKCU phủ lên HKLM) |
| 8 | Cấu trúc một khóa CLSID điển hình | `InProcServer32`, `LocalServer32`, `TreatAs`, `AppID`, `ThreadingModel` | Cây Registry minh họa đầy đủ |
| 9 | COM Activation & COM SCM | `CoCreateInstance()` → COM Runtime → `rpcss.dll` (COM SCM, không phải Services SCM) | Flowchart 6 bước kích hoạt COM |
| 10 | `InProcServer32` (DLL) | Nạp DLL thẳng vào tiến trình gọi qua `LoadLibrary` — nhanh, chung không gian nhớ | Sơ đồ 1 tiến trình `powershell.exe` chứa DLL |
| 11 | `LocalServer32` (EXE) | Khởi chạy tiến trình riêng qua `DcomLaunch` — tách biệt bộ nhớ, xuất hiện ranh giới | Sơ đồ 2 tiến trình `powershell.exe` ↔ `excel.exe` |
| 12 | Ví dụ điều tra nhanh (Defender Lens) | Dùng `reg query` truy vết một CLSID lạ ra `LocalServer32` → kiểm tra chữ ký & hash | Terminal output mẫu `reg query` |
| 13 | Chuyển cảnh: Act 2 → Tương tác & Giao tiếp | Hai tiến trình tách biệt nói chuyện với nhau bằng cách nào? | Transition slide |
| 14 | COM xoay quanh Interfaces | Ẩn dụ Tòa nhà (Object) và Cánh cửa (Interface); mỗi cửa là một tập Method/Property | Sơ đồ Building → Door 1, Door 2, Door 3 |
| 15 | Bên dưới Interface: VTable (mức nhập môn) | Con trỏ object trỏ tới bảng địa chỉ hàm (ABI cố định) — lý do mọi ngôn ngữ gọi được nhau | Sơ đồ 3 ô nhớ: `pItf → vptr → vtable[0..3]` |
| 16 | `IUnknown`: Nền móng của mọi COM Object | `QueryInterface()` (hỏi cửa khác), `AddRef()` & `Release()` (đếm tham chiếu dọn rác) | Sơ đồ vòng đời Reference Count `0 → 1 → 2 → 1 → 0` |
| 17 | `IDispatch`: Cầu nối cho PowerShell | `GetIDsOfNames()` + `Invoke()` — khám phá & gọi hàm động (`$excel \| Get-Member`) | Luồng `Visible → DISPID → Invoke()` |
| 18 | Nested COM Objects | Property trả về COM Object khác: `Excel → Workbooks → Workbook → Worksheet` | Cây đối tượng lồng nhau |
| 19 | Bài toán cô lập bộ nhớ & Marshaling | Địa chỉ `0x2000` ở PowerShell ≠ `0x2000` ở Excel → không thể truyền con trỏ thô | So sánh không gian địa chỉ ảo 2 tiến trình |
| 20 | Proxy & Stub (Dịch vụ chuyển phát) | Proxy đóng gói (Marshal) → LRPC/RPC → Stub mở gói (Unmarshal) & thực thi | Sơ đồ `Client → Proxy → [Boundary] → Stub → Object` |
| 21 | Apartments: Quy tắc giao thông đa luồng | Tại sao 2 luồng cùng gọi `Add()` và `Quit()` gây hỗn loạn? | Kịch bản Race Condition giữa Thread A & Thread B |
| 22 | STA vs MTA | STA (1 luồng sở hữu + hàng đợi thông điệp cửa sổ ẩn) vs MTA (đa luồng tự khóa) | Sơ đồ hàng đợi STA vs đa luồng vào MTA |
| 23 | Mô hình tư duy 3 lớp của COM | Layer 1: Interfaces · Layer 2: Communication · Layer 3: Execution | Biểu đồ 3 tầng xếp chồng end-to-end |
| 24 | Chuyển cảnh: Act 3 → DCOM, Bảo mật & Case Study Kazuar | Khi ranh giới tiến trình trở thành ranh giới mạng và bề mặt tấn công | Transition slide |
| 25 | DCOM: COM vượt qua mạng LAN | Thay `LRPC` bằng `RPC`; cổng `TCP/135` (Endpoint Mapper = lễ tân) + cổng động; lớp `AppID` | Sơ đồ `Machine A → TCP/135 → Machine B` |
| 26 | Cơ chế COM Hijacking (Góc nhìn kiến trúc) | Không cần injection/patch: thay đổi ánh xạ `HKCU\...\InProcServer32` hoặc `TreatAs` | Sơ đồ `Legit App → HKCR Lookup → HKCU Override` |
| 27 | UAC Elevation & Living-Off-The-Land | Các COM có đặc quyền (`Elevation\Enabled`, `ICMLuaUtil`) và COM tiện ích (`Schedule.Service`) | Bảng phân loại bề mặt lạm dụng COM |
| 28 | Case Study: Kazuar dùng COM như thế nào? | 3 điểm chạm: (1) `.NET COM Loader` (`mscoree.dll`), (2) COM Hijacking (`T1546.015`), (3) `Schedule.Service` (`schlist`) | Sơ đồ kiến trúc `.NET COM Interop` (`mscoree.dll` → CLR → Kazuar) |
| 29 | Góc nhìn Phòng thủ & Truy vết (Hunting) | Dấu hiệu nhận diện: đường dẫn `AppData/Temp`, DLL không ký số, `HKCU` đè `HKLM`, `dllhost.exe`, Event 10016/10036 | Checklist truy vết với `reg query`, ProcMon, `OleViewDotNet` |
| 30 | Tổng kết & Hành trình End-to-End | Nhìn lại 1 dòng PowerShell ban đầu với con mắt hoàn toàn mới | Full pipeline diagram từ `ProgID` đến `Object` |

---

## 4. Discussion Questions

1. **[Comprehension]** Vì sao một tiến trình chạy bằng quyền người dùng thường (không có quyền Admin) vẫn có thể làm thay đổi kết quả tra cứu `HKEY_CLASSES_ROOT\CLSID\{GUID}` của chính phiên làm việc đó?
2. **[Comprehension]** Khác biệt cốt lõi về kiến trúc giữa `InProcServer32` và `LocalServer32` là gì? Tại sao `InProcServer32` không cần Marshaling khi cùng Apartment, còn `LocalServer32` thì bắt buộc?
3. **[Application]** Khi bạn dùng PowerShell chạy `$sched = New-Object -ComObject Schedule.Service` (tương tự lệnh `schlist` trong Kazuar), hãy mô tả các bước từ lúc nhập lệnh đến lúc gọi được phương thức liệt kê tác vụ (ProgID, CLSID, Interface nào tham gia?).
4. **[Application]** Một nhân viên SOC thấy tiến trình hợp lệ `explorer.exe` nạp một file DLL không có chữ ký số nằm trong `C:\Users\...\AppData\Local\...` mà không có dấu hiệu Process Injection. Dựa vào kiến trúc COM, bạn sẽ kiểm tra những khóa Registry nào đầu tiên?
5. **[Critique]** Bài viết *COM Oversimplified* nhấn mạnh việc kiểm tra `HKCU\Software\Classes\CLSID` để săn tìm COM Hijacking. Phương pháp săn tìm này sẽ **bỏ sót** những trường hợp nào trong thực tế? *(Gợi ý: `TreatAs`, `ProxyStubClsid32`, Registration-Free COM SxS Manifest, và `.NET COM` dùng `mscoree.dll` hợp lệ nhưng `CodeBase` lạ).*

---

## 5. Exercise Brief (→ `/scaffold-exercises`)

- **E1 — Truy vết tĩnh một COM Object thật trên Windows:** Chọn 2 ProgID có sẵn (`Schedule.Service` và `Shell.Application`), dùng `reg query` và `OleViewDotNet` (chỉ đọc) để lần ra CLSID, loại server (`InProcServer32` hay `LocalServer32`), đường dẫn file thực thi, `ThreadingModel`, và danh sách phương thức qua `Get-Member`.
  - *Drills:* Đọc hiểu cấu trúc `HKCR\CLSID`, phân biệt In-Proc vs Out-of-Proc, hiểu `IDispatch`.
  - *Answer shape:* Bảng đối chiếu 2 COM object gồm 6 trường thông tin + sơ đồ ngắn luồng kích hoạt của mỗi object.

- **E2 — Quan sát hành vi `HKCR` Merged View & Dynamic Tracing (Lab cô lập):** Trong máy ảo lab, dùng Process Monitor (ProcMon) lọc theo tiến trình PowerShell khi khởi tạo `New-Object -ComObject WScript.Shell`, quan sát thứ tự Windows truy vấn `HKCU\Software\Classes` trước `HKLM\Software\Classes`.
  - *Drills:* Hiểu bằng thực chứng quy tắc ưu tiên `HKCU > HKLM` và cách dùng ProcMon để phân tích COM activation.
  - *Answer shape:* Danh sách 5–8 dòng sự kiện `RegOpenKey` / `RegQueryValue` theo đúng thứ tự thời gian kèm giải thích ngắn từng bước.

- **E3 — Phân tích kiến trúc phòng thủ cho kịch bản kiểu Kazuar:** Cho trước một mẫu log Registry giả lập gồm: (a) một khóa `HKCU\...\CLSID\{...}\InprocServer32` trỏ tới `mscoree.dll` kèm giá trị `CodeBase = file:///C:/Users/.../loader.dll`, và (b) lưu lượng mạng TCP/135 kèm Event ID 10036. Học viên viết báo cáo phân tích ngắn: cơ chế COM nào đang diễn ra, vì sao công cụ kiểm tra chữ ký `InprocServer32` đơn thuần có thể bị qua mặt ở (a), và đề xuất 3 quy tắc giám sát/phát hiện.
  - *Drills:* Kết nối kiến thức COM nền tảng với `.NET COM Interop`, DCOM hardening, và tư duy Blue Team / Malware Analysis.
  - *Answer shape:* Báo cáo ngắn 1 trang gồm: Phân tích kỹ thuật (2 kịch bản) + Bảng 3 tín hiệu phát hiện (Artifact / Nguồn log / Lý do).
