# Nhận định cá nhân về các tính năng Evasion trong Kazuar v3 Loader

## 1. Patchless ETW/AMSI Bypass (Hardware Breakpoints)

**Chức năng:** Vô hiệu hóa ETW (Event Tracing for Windows) và AMSI (Antimalware Scan Interface) mà không cần sửa đổi (patch) bất kỳ byte nào trong memory của tiến trình.

**Cách hoạt động:** Đặt Hardware Breakpoint (Dr0/Dr1) lên `NtTraceControl` và `AmsiScanBuffer`, khi hàm được gọi thì VEH handler chặn lại và return ngay — ETW không ghi log, AMSI luôn trả về "clean".

**Nhận định:**
- Đây là kỹ thuật bypass **tiên tiến nhất** trong bộ Kazuar v3. Hầu hết các bypass ETW/AMSI truyền thống đều patch trực tiếp vào memory (ví dụ ghi `ret` vào đầu hàm), và EDR hiện đại có thể phát hiện bằng cách scan integrity của các hàm này. Patchless bypass hoàn toàn tránh được kiểu detect đó.
- Dùng `NtContinue` thay vì `SetThreadContext` để set debug register — đây là cách né thêm một lớp monitoring nữa, vì một số EDR hook `SetThreadContext`.
- Điểm yếu: nếu EDR giám sát việc đăng ký VEH handler hoặc theo dõi thay đổi debug register, kỹ thuật này vẫn có thể bị phát hiện. Nhưng thực tế rất ít EDR làm điều này.

---

## 2. Thread Suspension

**Chức năng:** Tạm dừng tất cả thread khác trong tiến trình trước khi thực hiện các thao tác nhạy cảm (hook, bypass).

**Cách hoạt động:** Dùng `CreateToolhelp32Snapshot` liệt kê thread, rồi `SuspendThread` từng thread ngoại trừ thread hiện tại.

**Nhận định:**
- Mục đích chính là **tránh race condition** — nếu có thread khác đang chạy trong lúc hook return address hoặc set hardware breakpoint, kết quả có thể không ổn định hoặc crash.
- Đồng thời, việc suspend thread cũng ngăn các thread monitoring/EDR agent trong cùng process phát hiện hành vi bất thường trong khoảng thời gian thực hiện evasion.
- Kỹ thuật này không mới nhưng **cần thiết** cho độ ổn định. Nó cho thấy Kazuar được phát triển cẩn thận, không chỉ chạy được mà còn chạy ổn định.

---

## 3. Control Flow Redirection (LoadLibrary Return Address Hook)

**Chức năng:** Chuyển hướng luồng thực thi sau khi `LoadLibrary` return, thay vì gọi trực tiếp hàm payload.

**Cách hoạt động:** Stack walk tìm return address của `LoadLibrary`, ghi đè bằng `MOV R10, <target>; CALL R10` → khi LoadLibrary return, nó nhảy vào hàm payload thay vì quay về caller gốc.

**Nhận định:**
- Đây là kỹ thuật **chống phân tích** (anti-analysis) rất hiệu quả. Khi nhà phân tích dùng IDA/Ghidra nhìn static, họ sẽ không thấy `DllMain` gọi trực tiếp đến payload — luồng thực thi bị "ẩn" qua một lớp hook runtime.
- Ngoài ra, vì payload chạy trong context của `LoadLibrary` return, call stack lúc đó trông "bình thường" hơn so với việc gọi trực tiếp từ `DllMain`, giúp tránh heuristic detection dựa trên call stack analysis.
- Điểm đáng chú ý: Kazuar unhook ngay sau khi redirect thành công (restore original bytes), nên dấu vết hook rất khó phát hiện bằng memory scan sau khi đã chạy.

---

## 4. DLL Sideloading (MFC Satellite DLL)

**Chức năng:** Lợi dụng một ứng dụng hợp lệ có chữ ký số (hpbprndi.exe của HP) để load DLL độc hại.

**Cách hoạt động:** `hpbprndi.exe` tự động tìm và load `hpbprndiLOC.dll` (MFC satellite DLL cho localization). Kazuar đặt DLL độc hại với tên này cạnh exe → exe load nó một cách tự nhiên.

**Nhận định:**
- Đây là bước **đầu tiên và quan trọng nhất** của chuỗi evasion. Vì exe có chữ ký hợp lệ từ HP, nhiều EDR/AV sẽ tin tưởng (whitelist) tiến trình này và giảm mức giám sát.
- DLL sideloading qua satellite DLL thông minh hơn các kiểu sideloading thông thường (thay thế DLL hệ thống), vì satellite DLL ít được giám sát và ít có hash reference để so sánh.
- Điểm yếu: nếu EDR kiểm tra hash hoặc chữ ký của DLL được load (không chỉ exe), kỹ thuật này sẽ bị phát hiện. Tuy nhiên, không phải EDR nào cũng làm điều này cho mọi DLL.

---

## 5. COM Abuse (WMI Registry, Shell Folder, ADODB.Stream)

**Chức năng:** Thực hiện các thao tác nhạy cảm (ghi registry, tạo folder, ghi file) thông qua COM object, khiến hành động xuất phát từ process khác.

**Cách hoạt động:**
- **WMI StdRegProv** → registry write xuất phát từ `wmiprvse.exe`
- **IShellWindows** → folder create xuất phát từ `explorer.exe`
- **ADODB.Stream** → file write không qua `CreateFile`/`WriteFile`

**Nhận định:**
- Đây là chiến lược **process proxy** — Kazuar không tự tay làm gì cả, mà nhờ các process hệ thống đáng tin cậy làm hộ. EDR thường theo dõi theo process: "process A ghi file X" → đánh dấu nghi ngờ. Nhưng khi hành động đến từ `wmiprvse.exe` hay `explorer.exe`, nó trông hoàn toàn bình thường.
- ADODB.Stream là cách cổ điển nhưng vẫn hiệu quả để né file I/O hook. Nhiều EDR hook `NtCreateFile`/`NtWriteFile` ở kernel level, nhưng ADODB.Stream đi qua COM → OLE → khác call path, nên có thể bypass được.
- Kết hợp tất cả lại: Kazuar gần như **không để lại dấu vết trực tiếp** nào từ process của mình. Mọi thao tác disk/registry đều qua proxy.

---

## Tổng kết

Điểm nổi bật nhất của Kazuar v3 Loader không phải từng kỹ thuật riêng lẻ, mà là **cách kết hợp chúng thành một chuỗi hoàn chỉnh**:

1. Sideloading vào process tin cậy (tránh AV/EDR trust check)
2. Suspend thread (ổn định + ngăn monitoring thread)
3. Patchless bypass ETW/AMSI (vô hiệu hóa logging/scanning không để dấu vết)
4. Control Flow Redirection (ẩn luồng thực thi khỏi static analysis)
5. COM proxy cho mọi thao tác disk/registry (không để dấu vết trực tiếp)

Mỗi lớp bảo vệ một khía cạnh khác nhau, tạo thành defense-in-depth **từ phía attacker**. Đây là mức độ kỹ thuật đặc trưng của nhóm APT cấp quốc gia (Turla/Snake), không phải malware thông thường.
